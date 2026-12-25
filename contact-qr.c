/* SPDX-License-Identifier: GPL-2.0-or-later */
#include "contact-qr.h"
#include "address.h"
#include "vendor/qrcodegen/qrcodegen.h"
#include <gdk-pixbuf/gdk-pixbuf.h>
#include <string.h>

#define MAX_PAYLOAD 1024
#define MODULE_PIXELS 4
#define QUIET_MODULES 4

char *
barev_contact_payload(const char *address, unsigned port, const char *public_key)
{
    static const char hex[] = "0123456789ABCDEF";
    char *numeric;
    GString *uri;
    size_t i;
    if (!port || port > 65535 || !public_key || strlen(public_key) != 64) return NULL;
    for (i = 0; i < 64; ++i)
        if (!g_ascii_isxdigit(public_key[i])) return NULL;
    numeric = barev_address_identity(address, FALSE);
    if (!numeric) return NULL;
    uri = g_string_new("barev://contact/v1/");
    for (const unsigned char *p = (const unsigned char *)numeric; *p; ++p) {
        if (g_ascii_isalnum(*p) || *p == '-' || *p == '_' || *p == '.' || *p == '~')
            g_string_append_c(uri, *p);
        else {
            g_string_append_c(uri, '%');
            g_string_append_c(uri, hex[*p >> 4]);
            g_string_append_c(uri, hex[*p & 15]);
        }
    }
    g_free(numeric);
    g_string_append_printf(uri, "?port=%u&key=", port);
    for (i = 0; i < 64; ++i) g_string_append_c(uri, g_ascii_tolower(public_key[i]));
    if (uri->len > MAX_PAYLOAD) {
        g_string_free(uri, TRUE);
        return NULL;
    }
    return g_string_free(uri, FALSE);
}

guchar *
barev_contact_qr_png(const char *payload, gsize *size)
{
    uint8_t temporary[qrcodegen_BUFFER_LEN_MAX], code[qrcodegen_BUFFER_LEN_MAX];
    GdkPixbuf *pixbuf;
    guchar *pixels;
    gchar *png = NULL;
    int modules, edge, stride, x, y, dx, dy;
    size_t length;
    gboolean okay;
    if (!size) return NULL;
    *size = 0;
    if (!payload) return NULL;
    for (length = 0; length <= MAX_PAYLOAD && payload[length]; ++length) {}
    if (!length || length > MAX_PAYLOAD || !g_utf8_validate(payload, length, NULL)) return NULL;
    if (!qrcodegen_encodeText(payload, temporary, code, qrcodegen_Ecc_MEDIUM,
            qrcodegen_VERSION_MIN, qrcodegen_VERSION_MAX, qrcodegen_Mask_AUTO, false)) return NULL;
    modules = qrcodegen_getSize(code);
    edge = (modules+2*QUIET_MODULES)*MODULE_PIXELS;
    pixbuf = gdk_pixbuf_new(GDK_COLORSPACE_RGB, FALSE, 8, edge, edge);
    if (!pixbuf) return NULL;
    gdk_pixbuf_fill(pixbuf, 0xffffffff);
    pixels = gdk_pixbuf_get_pixels(pixbuf);
    stride = gdk_pixbuf_get_rowstride(pixbuf);
    for (y = 0; y < modules; ++y) {
        for (x = 0; x < modules; ++x) {
            if (!qrcodegen_getModule(code, x, y)) continue;
            for (dy = 0; dy < MODULE_PIXELS; ++dy) {
                guchar *row = pixels+((y+QUIET_MODULES)*MODULE_PIXELS+dy)*stride;
                for (dx = 0; dx < MODULE_PIXELS; ++dx)
                    memset(row+((x+QUIET_MODULES)*MODULE_PIXELS+dx)*3, 0, 3);
            }
        }
    }
    okay = gdk_pixbuf_save_to_buffer(pixbuf, &png, size, "png", NULL, NULL);
    g_object_unref(pixbuf);
    if (!okay) {
        g_free(png);
        *size = 0;
        return NULL;
    }
    return (guchar *)png;
}
