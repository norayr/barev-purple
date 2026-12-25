/* SPDX-License-Identifier: GPL-2.0-or-later */
#ifndef BAREV_CONTACT_QR_H
#define BAREV_CONTACT_QR_H

#include <glib.h>

/* Returns a canonical version-1 contact URI, or NULL for invalid input.
 * The caller frees the returned string with g_free(). */
char *barev_contact_payload(const char *address, unsigned port, const char *public_key);

/* Encodes 1..1024 UTF-8 bytes at medium error correction, with four-pixel
 * modules and a four-module quiet zone. Returns NULL and sets size to zero
 * on failure. The caller frees the returned PNG bytes with g_free(). */
guchar *barev_contact_qr_png(const char *payload, gsize *size);

#endif
