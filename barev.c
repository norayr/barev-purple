/*
 * purple - Barev Protocol Plugin
 *
 * Purple is the legal property of its developers, whose names are too numerous
 * to list here.  Please refer to the COPYRIGHT file distributed with this
 * source distribution.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02111-1301  USA
 */
#include <glib.h>
#ifndef _WIN32
#include <pwd.h>
#else
#define UNICODE
#include <winsock2.h>
#include <windows.h>
#include <lm.h>
#endif

#include "internal.h"

#include <account.h>
#include <accountopt.h>
#include <debug.h>
#include <util.h>
#include <version.h>

#include "barev.h"
#include "address.h"
#include "contact-qr.h"
#include "image-ui.h"
#include "jabber.h"
#include "jingle/jingle.h"
#ifdef USE_VV
#include "jingle/rtp.h"
#endif
#include "buddy.h"
#include "bonjour_ft.h"

#include <request.h> //for purple_request_fields
#include <imgstore.h>
#include "peer-pins.h"
#include "dbus-api.h"
#include <blist.h> // for barev
#include <eventloop.h>
#include "libpurple/server.h" //for typing notifications

#include <errno.h>
#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <sys/socket.h>
#endif
#include <stdio.h>

#ifndef BAREV_BUILD_ID
#define BAREV_BUILD_ID "unknown"
#endif

#ifdef __GNUC__
__attribute__((used, visibility("default")))
#endif
const char barev_build_id[] = "barev-purple " BAREV_BUILD_ID;


#ifdef BAREV_DEBUG
/* ─── diagnostic file logger (written to /tmp/barev-debug.log) ─── */
#define BAREV_LOG_FILE "/tmp/barev-debug.log"
static FILE              *barev_log_fp   = NULL;
static PurpleDebugUiOps  *barev_orig_ops = NULL;

static void
barev_diag_print(PurpleDebugLevel level, const char *cat, const char *msg)
{
    if (barev_log_fp && cat && strncmp(cat, "barev", 7) == 0) {
        fputs(msg, barev_log_fp);
        fflush(barev_log_fp);
    }
    if (barev_orig_ops && barev_orig_ops->print)
        barev_orig_ops->print(level, cat, msg);
}

static PurpleDebugUiOps barev_diag_ops = { barev_diag_print, NULL,
    NULL, NULL, NULL, NULL };

static void barev_diag_init(void) {
    if (barev_log_fp) return;
    barev_log_fp = fopen(BAREV_LOG_FILE, "w");
    barev_orig_ops = purple_debug_get_ui_ops();
    purple_debug_set_ui_ops(&barev_diag_ops);
}

static void barev_diag_cleanup(void) {
    purple_debug_set_ui_ops(barev_orig_ops);
    barev_orig_ops = NULL;
    if (barev_log_fp) { fclose(barev_log_fp); barev_log_fp = NULL; }
}
#endif /* BAREV_DEBUG */

typedef struct {
  PurpleConnection *pc;
  PurpleBuddy *buddy;
} BarevAddBuddyData;

static void bonjour_set_status(PurpleAccount *account, PurpleStatus *status);
static void bonjour_login(PurpleAccount *account);

static BarevDBus *dbus_service;
static GList *dbus_accounts;

static gboolean dbus_enumerate(void *owner, BarevDBusAddAccount add, void *sink)
{
  GList *item;
  (void)owner;
  for (item = dbus_accounts; item; item = item->next) {
    PurpleAccount *account = item->data;
    PurpleConnection *gc = purple_account_get_connection(account);
    BonjourData *bd = gc ? purple_connection_get_protocol_data(gc) : NULL;
    char identity[65];
    const char *address = bd && bd->jid ? strrchr(bd->jid, '@') : NULL;
    if (bd && barev_identity_identifier(&bd->identity, identity) &&
        (!address || !add(sink, identity, purple_account_get_username(account), address + 1))) return FALSE;
  }
  return TRUE;
}

static void bonjour_login_barev(PurpleAccount *account);

static void bonjour_get_info(PurpleConnection *gc, const char *who);
static GList *barev_account_actions(PurplePlugin *plugin, gpointer context);

/* Structure for parsing manual buddy format */
typedef struct {
  char *nick;
  char *ipv6_address;
  int port;
} BarevBuddyInfo;

static unsigned int
bonjour_send_typing(PurpleConnection *gc, const char *who, PurpleTypingState state)
{
    PurpleAccount *account;
    PurpleBuddy *pb;
    BonjourBuddy *bb;

    if (!gc || !who) return 0;

    account = purple_connection_get_account(gc);
    pb = purple_find_buddy(account, who);
    if (!pb) return 0;

    bb = purple_buddy_get_protocol_data(pb);
    if (!bb) return 0;

    /* Send a pure chat-state message (no body) */
    bonjour_jabber_send_typing(pb, state);

    /* libpurple expects “how long until you consider it stale” */
    return BAREV_CHATSTATE_TIMEOUT_SECONDS;
}

/* Helper function to check if a socket is really connected */
static gboolean
is_socket_really_connected(int socket_fd)
{
    int error = 0;
    socklen_t len = sizeof(error);

    if (socket_fd < 0)
        return FALSE;

    /* Check for pending socket errors */
	#if defined(_WIN32)
	/* In Windows Sockets, the 4th argument is char *optval */
	int res = getsockopt(socket_fd, SOL_SOCKET, SO_ERROR, (char *)&error, &len);
	#else
	int res = getsockopt(socket_fd, SOL_SOCKET, SO_ERROR, &error, &len);
	#endif
    if (res != 0) {
        return FALSE; /* getsockopt itself failed */
    }

    if (error != 0) {
        /* Socket has an error, consider it dead */
        errno = error;
        return FALSE;
    }

    /* Try to peek a byte */
    char buf;
    int result = recv(socket_fd, &buf, 1, MSG_PEEK | MSG_DONTWAIT);

    /*
     * recv() semantics:
     *   > 0 : there is data -> definitely alive
     *   == 0: orderly shutdown (EOF) -> closed
     *   < 0 : error; EAGAIN/EWOULDBLOCK means "no data now" but socket OK
     */
    if (result > 0)
        return TRUE;

    if (result == 0)
        return FALSE; /* closed by peer */

    /* result < 0 */
    if (barev_sock_transient())
        return TRUE;  /* no data yet, but socket is fine */

    return FALSE;      /* real error */
}

/* Parse buddy string in format: nick@ipv6_address */
static BarevBuddyInfo *
parse_barev_buddy_string(const char *buddy_str)
{
  BarevBuddyInfo *info;
  char *at_sign;
  char *str_copy;
  char *colon_pos;
  char *percent_pos;

  if (!buddy_str || strlen(buddy_str) == 0) {
    purple_debug_error("barev", "Empty buddy string\n");
    return NULL;
  }

  /* Check for minimum length - at least "a@b" */
  if (strlen(buddy_str) < 3) {
    purple_debug_error("barev", "Buddy string too short: '%s'\n", buddy_str);
    return NULL;
  }

  info = g_new0(BarevBuddyInfo, 1);
  str_copy = g_strdup(buddy_str);

  /* Look for @ separator - REQUIRED for Barev buddies */
  at_sign = strchr(str_copy, '@');
  if (!at_sign) {
    purple_debug_error("barev", "Invalid Barev buddy format '%s' - must be nick@ipv6\n", buddy_str);
    g_free(info);
    g_free(str_copy);
    return NULL;
  }

  /* Check that @ is not at the beginning or end */
  if (at_sign == str_copy || *(at_sign + 1) == '\0') {
    purple_debug_error("barev", "Invalid Barev buddy format '%s' - @ at wrong position\n", buddy_str);
    g_free(info);
    g_free(str_copy);
    return NULL;
  }

  /* Extract nick */
  *at_sign = '\0';
  info->nick = g_strdup(str_copy);

  /* Validate nick is not empty */
  if (!info->nick || strlen(info->nick) == 0) {
    purple_debug_error("barev", "Invalid Barev buddy format '%s' - empty nickname\n", buddy_str);
    g_free(info->nick);
    g_free(info);
    g_free(str_copy);
    return NULL;
  }

  /* Extract IPv6 address */
  char *ipv6_start = at_sign + 1;
  info->ipv6_address = g_strdup(ipv6_start);
  info->port = BONJOUR_DEFAULT_PORT; /* Default port */

  /* Validate IPv6 is not empty */
  if (!info->ipv6_address || strlen(info->ipv6_address) == 0) {
    purple_debug_error("barev", "Invalid Barev buddy format '%s' - empty IPv6 address\n", buddy_str);
    g_free(info->nick);
    g_free(info->ipv6_address);
    g_free(info);
    g_free(str_copy);
    return NULL;
  }

  /* Check for IPv6 scope identifier (after %) */
  percent_pos = strchr(info->ipv6_address, '%');
  if (percent_pos) {
    /* Has scope ID, port would be after another colon if present */
    colon_pos = strrchr(info->ipv6_address, ':');
    if (colon_pos && colon_pos > percent_pos) {
      /* Port specified after scope ID, like 2001:db8::1%eth0:5299 */
      char *port_str = colon_pos + 1;
      if (*port_str != '\0') {
        info->port = atoi(port_str);
        *colon_pos = '\0'; /* Remove port from IP string */
      }
    }
  } else {
    /* No scope ID, check for port at the end (last colon after the last colon in IPv6) */
    /* This is tricky because IPv6 has colons. We'll look for pattern: ]:port or :port after double colon */
    if (info->ipv6_address[0] == '[') {
      /* Bracketed IPv6: [2001:db8::1]:5299 */
      char *bracket_end = strchr(info->ipv6_address, ']');
      if (bracket_end && *(bracket_end + 1) == ':') {
        char *port_str = bracket_end + 2;
        if (*port_str != '\0') {
          info->port = atoi(port_str);
          *(bracket_end + 1) = '\0'; /* Remove :port */
          /* Also remove the closing bracket */
          *bracket_end = '\0';
        }
      }
    } else {
      /* Simple IPv6, look for pattern after last colon that's not part of IPv6 */
      /* For simplicity, we'll assume no port specification without brackets for now */
    }
  }

  purple_debug_info("barev", "Parsed Barev buddy: nick=%s, ipv6=%s, port=%d\n",
    info->nick, info->ipv6_address, info->port);

  g_free(str_copy);
  return info;
}

static gboolean
barev_auto_connect_timer(gpointer data)
{
  PurpleConnection *gc = data;
  BonjourData *bd;
  GSList *buddies;
  GHashTable *seen_buddies;

  if (!gc)
    return FALSE;

  bd = gc->proto_data;

  if (!PURPLE_CONNECTION_IS_CONNECTED(gc) || !bd || !bd->jabber_data)
    return FALSE;

  purple_debug_info("barev", "Barev: auto-connecting to buddies\n");

  buddies = purple_find_buddies(gc->account, NULL);
  seen_buddies = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
  for (GSList *l = buddies; l; l = l->next) {
    PurpleBuddy *pb = l->data;
    PurpleBuddy *canonical;
    BonjourBuddy *bb;
    const char *who = purple_buddy_get_name(pb);

    /* Pidgin can contain the same buddy in more than one group/contact node.
     * Opening one socket per duplicate produces several simultaneous connect
     * callbacks for the same JID.  Use the same canonical PurpleBuddy that
     * purple_find_buddy() will later return to the connection callbacks. */
    if (!who) {
      purple_debug_warning("barev",
                           "Barev: skipping buddy entry with no name\n");
      continue;
    }

    canonical = purple_find_buddy(gc->account, who);
    if ((canonical && canonical != pb) ||
        g_hash_table_lookup(seen_buddies, who) != NULL) {
      purple_debug_warning("barev",
                           "Barev: skipping duplicate buddy entry %s\n", who);
      continue;
    }
    g_hash_table_insert(seen_buddies, g_strdup(who), GINT_TO_POINTER(1));

    bb = purple_buddy_get_protocol_data(pb);
    if (!bb) {
      purple_debug_info("barev", "Barev: buddy %s has no protocol data\n",
                        who ? who : "(null)");
      continue;
    }

    if (!bb->ips || !bb->ips->data) {
      purple_debug_info("barev", "Barev: buddy %s has no IP addresses\n",
                        who ? who : "(null)");
      continue;
    }

    if (bb->conversation) {
      BonjourJabberConversation *bconv = bb->conversation;

      /*
       * Don't claim "really connected" if the XMPP stream has never started.
       * That means connect() may still be in progress, or the peer accepted
       * TCP but never sent <stream:stream>.
       * Apply a hard deadline so stuck connections are cleaned up and retried.
       */
      if (!bconv->recv_stream_start) {
        time_t pending_secs = time(NULL) - bconv->last_activity;
        if (pending_secs < PENDING_STREAM_TIMEOUT) {
          purple_debug_info("barev",
                            "Barev: buddy %s has pending conversation (no stream yet, %lds), not treating as connected\n",
                            who ? who : "(null)", (long)pending_secs);
          continue;
        }
        purple_debug_info("barev",
                          "Barev: buddy %s pending connection timed out (%lds), reconnecting\n",
                          who ? who : "(null)", (long)pending_secs);
        bonjour_jabber_close_conversation(bconv);
        /* bconv is freed; skip to open_stream below */
      } else if (bconv->socket >= 0 && is_socket_really_connected(bconv->socket)) {
        purple_debug_info("barev",
                          "Barev: buddy %s really connected (sent=%d ping_timer=%u)\n",
                          who ? who : "(null)",
                          bconv->sent_stream_start, bconv->ping_timer);

        /* Stream is fully up on both sides but the FULLY_SENT block never fired
         * (ping not started).  Retry stream_started so presence gets sent. */
        if (bconv->sent_stream_start == STREAM_FULLY_SENT &&
            bconv->recv_stream_start &&
            bconv->ping_timer == 0) {
          purple_debug_info("barev",
              "Barev: buddy %s connected but no ping/presence — retrying stream_started\n",
              who ? who : "(null)");
          bonjour_jabber_stream_started(bconv);
        }

        continue;
      } else {
        /* Socket or stream is dead – clean up and let the loop reconnect */
        purple_debug_info("barev",
                          "Barev: buddy %s has DEAD connection, cleaning\n",
                          who ? who : "(null)");

        bonjour_jabber_close_conversation(bconv);
      }
    }

    purple_debug_info("barev", "Barev: attempting connection to %s at %s\n",
                      who ? who : "(null)", (char *)bb->ips->data);

    /* Just ensure a stream/connection exists */
    bonjour_jabber_open_stream(bd->jabber_data, purple_buddy_get_name(pb));
  }

  g_slist_free(buddies);
  g_hash_table_destroy(seen_buddies);
  return TRUE;
}

static gchar *
barev_contacts_filename(PurpleAccount *account)
{
  /* One-time migration source (old flat file, deleted after migration) */
  return g_strdup_printf("%s" G_DIR_SEPARATOR_S "barev-contacts-%s.txt",
                         purple_user_dir(),
                         purple_account_get_username(account));
}

/* Persistent contacts file — read every startup, never deleted */
static gchar *
barev_persistent_filename(PurpleAccount *account)
{
  /* Haze sets purple_user_dir() to a per-run temp directory that is deleted
   * on exit.  Use ~/.purple directly so the file survives across sessions. */
  gchar *fname = g_strdup_printf("barev-contacts-%s.conf",
                                 purple_account_get_username(account));
  gchar *path  = g_build_filename(g_get_home_dir(), ".purple", fname, NULL);
  g_free(fname);
  return path;
}

/*
 * Read the persistent contacts file and ensure every listed buddy exists
 * in the libpurple blist.  Lines: "nick@ipv6" or "nick@ipv6 port".
 * Comments start with '#'.
 */
static void
barev_load_persistent_contacts(PurpleAccount *account)
{
  gchar *filename = barev_persistent_filename(account);
  gchar *contents = NULL;
  gsize  len      = 0;
  char **lines;
  guint  i, n = 0;
  PurpleGroup *group;

  if (!g_file_get_contents(filename, &contents, &len, NULL)) {
    g_free(filename);
    return;
  }

  group = purple_find_group(BONJOUR_GROUP_NAME);
  if (!group) {
    group = purple_group_new(BONJOUR_GROUP_NAME);
    purple_blist_add_group(group, NULL);
  }

  lines = g_strsplit(contents, "\n", 0);
  for (i = 0; lines[i]; i++) {
    char *trimmed = g_strstrip(lines[i]);
    if (!*trimmed || *trimmed == '#')
      continue;

    char *space = strchr(trimmed, ' ');
    char *jid;
    int   port = BONJOUR_DEFAULT_PORT;

    if (space) {
      jid  = g_strndup(trimmed, (gsize)(space - trimmed));
      port = atoi(space + 1);
      if (port <= 0) port = BONJOUR_DEFAULT_PORT;
    } else {
      jid = g_strdup(trimmed);
    }

    if (!strchr(jid, '@')) { g_free(jid); continue; }
    {
      char *numeric = barev_address_identity(jid, FALSE);
      if (numeric) { g_free(jid); jid = numeric; }
    }

    const char *at = strchr(jid, '@');
    char *nick = g_strndup(jid, (gsize)(at - jid));
    PurpleBuddy *bare_pb = purple_find_buddy(account, nick);
    PurpleBuddy *full_pb = purple_find_buddy(account, jid);
    PurpleBuddy *pb;

    /* Mission Control restores contacts by their user-facing bare name.  Use
     * that canonical buddy when present instead of creating a second full-JID
     * buddy whose presence is invisible to the Telepathy contact list. */
    if (bare_pb) {
      pb = bare_pb;
      if (full_pb && full_pb != bare_pb) {
        purple_debug_info("barev",
            "Removing duplicate full-JID buddy %s in favor of roster contact %s\n",
            jid, nick);
        purple_blist_remove_buddy(full_pb);
      }
    } else {
      pb = full_pb;
    }

    if (!pb) {
      pb = purple_buddy_new(account, jid, NULL);
      purple_blist_add_buddy(pb, NULL, group, NULL);
      if (*nick) {
        purple_blist_alias_buddy(pb, nick);
      }
    }

    /* Extract IP from JID and persist on the blist node */
    const char *ip  = (at && *(at + 1)) ? at + 1 : NULL;
    bonjour_buddy_save_to_blist(pb, ip, port);

    n++;
    g_free(nick);
    g_free(jid);
  }

  g_strfreev(lines);
  g_free(contents);
  g_free(filename);

  if (n > 0)
    purple_debug_info("barev",
        "Loaded %u contact(s) from persistent contacts file\n", n);
}

/*
 * Write the current buddy list (those with a known IP) to the persistent
 * contacts file.  Rewrites the whole file on every call — it is small.
 */
void
barev_save_persistent_contacts(PurpleAccount *account)
{
  GSList  *buddies = purple_find_buddies(account, NULL);
  GSList  *iter;
  GString *buf     = g_string_new(NULL);

  for (iter = buddies; iter; iter = iter->next) {
    PurpleBuddy  *pb   = iter->data;
    BonjourBuddy *bb   = purple_buddy_get_protocol_data(pb);
    const char   *name = purple_buddy_get_name(pb);
    const char   *ip   = NULL;
    int           port = BONJOUR_DEFAULT_PORT;

    if (!name || !*name) continue;

    if (bb && bb->ips)        ip   = (const char *)bb->ips->data;
    if (bb && bb->port_p2pj > 0) port = bb->port_p2pj;

    /* Fall back to blist-node setting if protocol_data has no IP */
    if (!ip) {
      PurpleBlistNode *node = (PurpleBlistNode *)pb;
      ip = purple_blist_node_get_string(node, "barev_ip");
      int np = purple_blist_node_get_int(node, "barev_port");
      if (np > 0) port = np;
    }

    if (strchr(name, '@')) {
      /* JID already encodes the IP */
      if (port != BONJOUR_DEFAULT_PORT)
        g_string_append_printf(buf, "%s %d\n", name, port);
      else
        g_string_append_printf(buf, "%s\n", name);
    } else if (ip && *ip) {
      if (port != BONJOUR_DEFAULT_PORT)
        g_string_append_printf(buf, "%s@%s %d\n", name, ip, port);
      else
        g_string_append_printf(buf, "%s@%s\n", name, ip);
    }
    /* skip buddies whose IP is unknown — they'll be saved once IP is learned */
  }

  g_slist_free(buddies);

  gchar  *filename = barev_persistent_filename(account);
  GError *err      = NULL;
  if (!g_file_set_contents(filename, buf->str, (gssize)buf->len, &err)) {
    purple_debug_warning("barev",
        "Failed to write contacts file %s: %s\n",
        filename, err ? err->message : "(unknown)");
    if (err) g_error_free(err);
  } else {
    purple_debug_info("barev",
        "Saved contacts to %s (%zu bytes)\n", filename, buf->len);
  }
  g_free(filename);
  g_string_free(buf, TRUE);
}

/**
 * One-time migration: if the legacy flat contacts file still exists, read
 * every entry, create or locate the corresponding PurpleBuddy, persist its
 * IP and port via bonjour_buddy_save_to_blist(), and then delete the flat
 * file.  On all subsequent logins the file is gone so the function returns
 * immediately.
 */
static void
barev_migrate_flat_file_to_blist(PurpleAccount *account)
{
    gchar   *filename, *contents = NULL;
    gsize    len = 0;
    char   **lines;
    guint    i;
    PurpleGroup *group;

    filename = barev_contacts_filename(account);

    if (!g_file_get_contents(filename, &contents, &len, NULL)) {
        g_free(filename);
        return;   /* Nothing to migrate */
    }

    purple_debug_info("barev", "Migrating %s to blist.xml\n", filename);

    /* Ensure the destination group exists */
    group = purple_find_group(BONJOUR_GROUP_NAME);
    if (!group) {
        group = purple_group_new(BONJOUR_GROUP_NAME);
        purple_blist_add_group(group, NULL);
    }

    lines = g_strsplit(contents, "\n", 0);
    for (i = 0; lines[i]; i++) {
        char   **parts;
        const char *id_or_name, *ip, *port_str;
        int         port;
        char       *jid   = NULL;
        PurpleBuddy *pb;
        char       *trimmed;

        trimmed = g_strstrip(lines[i]);
        if (!*trimmed || *trimmed == '#')
            continue;

        parts = g_strsplit(trimmed, ",", 3);
        if (!parts[0] || !parts[1]) { g_strfreev(parts); continue; }

        id_or_name = parts[0];
        ip         = parts[1];
        port_str   = parts[2];
        port       = (port_str && *port_str) ? atoi(port_str) : BONJOUR_DEFAULT_PORT;

        /*
         * Old format: "nick@ip , ip , port"   (parts[0] contains '@')
         * New format: "nick    , ip , port"   (parts[0] has no '@')
         */
        if (strchr(id_or_name, '@') != NULL)
            jid = g_strdup(id_or_name);
        else
            jid = g_strdup_printf("%s@%s", id_or_name, ip);

        pb = purple_find_buddy(account, jid);
        if (!pb) {
            const char *at;
            pb = purple_buddy_new(account, jid, NULL);
            purple_blist_add_buddy(pb, NULL, group, NULL);

            /* Set alias to the localpart (nick) */
            at = strchr(jid, '@');
            if (at && at != jid) {
                char *nick = g_strndup(jid, (gsize)(at - jid));
                purple_blist_alias_buddy(pb, nick);
                g_free(nick);
            }
        }

        /* Persist IP + port as blist settings (also clears NO_SAVE) */
        bonjour_buddy_save_to_blist(pb, ip, port);

        purple_debug_info("barev", "Migrated contact: %s ip=%s port=%d\n",
                          jid, ip, port);

        g_free(jid);
        g_strfreev(parts);
    }

    g_strfreev(lines);
    g_free(contents);

    /* Remove the old file — migration is done */
    if (remove(filename) != 0)
        purple_debug_warning("barev",
            "Could not remove old contacts file %s: %s\n",
            filename, g_strerror(errno));
    else
        purple_debug_info("barev", "Migration complete; %s removed\n", filename);

    g_free(filename);
}

static gchar *
get_localpart(const char *name)
{
    const char *at = strchr(name, '@');
    return at ? g_strndup(name, at - name) : g_strdup(name);
}

/* Keep encoded input out of the numeric wire and persisted socket addresses. */
gboolean
barev_prepare_buddy(PurpleBuddy *buddy)
{
    const char *name = purple_buddy_get_name(buddy);
    const char *at = name ? strchr(name, '@') : NULL;
    char *lower, *numeric;
    gboolean candidate;
    if (!name || !*name) return FALSE;
    if (!at) return TRUE; /* Haze also restores bare nicknames. */
    if (at == name || !at[1] || strchr(at+1, '@')) return FALSE;
    lower = g_ascii_strdown(at+1, -1);
    candidate = strstr(lower, ".v6.alt") != NULL;
    g_free(lower);
    if (!candidate) return TRUE;
    numeric = barev_address_identity(name, FALSE);
    if (!numeric) return FALSE;
    purple_blist_rename_buddy(buddy, numeric);
    g_free(numeric);
    return TRUE;
}

static const char *
barev_normalize(const PurpleAccount *account, const char *name)
{
    static char output[1024];
    char *numeric = barev_address_identity(name, FALSE), *normalized;
    (void)account;
    if (!numeric) return NULL; /* Preserve libpurple's legacy normalization. */
    normalized = g_utf8_normalize(numeric, -1, G_NORMALIZE_DEFAULT);
    g_free(numeric);
    if (!normalized) return NULL;
    g_strlcpy(output, normalized, sizeof(output));
    g_free(normalized);
    return output;
}

void
barev_address_info(PurpleNotifyUserInfo *info, const char *who, BonjourBuddy *buddy)
{
    char *jid = NULL, *numeric, *encoded;
    if (!who) return;
    if (!strchr(who, '@') && buddy && buddy->ips && buddy->ips->data)
        jid = g_strdup_printf("%s@%s", who, (char *)buddy->ips->data);
    numeric = barev_address_identity(jid ? jid : who, FALSE);
    encoded = numeric ? barev_address_identity(numeric, TRUE) : NULL;
    if (encoded) {
        purple_notify_user_info_add_pair_plaintext(info, "IPv6", strchr(numeric, '@')+1);
        purple_notify_user_info_add_pair_plaintext(info, "Barev address", encoded);
    }
    g_free(encoded);
    g_free(numeric);
    g_free(jid);
}

static void
barev_address_closed(gpointer data)
{
    int id = GPOINTER_TO_INT(data);
    if (id > 0) purple_imgstore_unref_by_id(id);
}

static void
barev_my_address(PurplePluginAction *action)
{
    PurpleConnection *gc = action->context;
    BonjourData *bd = purple_connection_get_protocol_data(gc);
    PurpleNotifyUserInfo *info;
    int qr_id = 0;
    char *encoded = bd ? barev_address_identity(bd->jid, TRUE) : NULL;
    if (!encoded) {
        purple_notify_error(gc, _("My Barev address"), _("No Yggdrasil address selected"),
                            _("Connect this account using a Yggdrasil IPv6 address first."));
        return;
    }
    g_free(encoded);
    info = purple_notify_user_info_new();
    purple_notify_user_info_add_pair_plaintext(info, "JID", bd->jid);
    barev_address_info(info, bd->jid, NULL);
    {
        char identifier[65], fingerprint[72];
        if (barev_identity_identifier(&bd->identity, identifier) &&
            barev_identity_fingerprint(&bd->identity, fingerprint)) {
            int port = bd->jabber_data ? bd->jabber_data->port : 0;
            char *payload = barev_contact_payload(bd->jid, port > 0 ? (unsigned)port : 0, identifier);
            purple_notify_user_info_add_pair_plaintext(info, _("Ed25519 public key"), identifier);
            purple_notify_user_info_add_pair_plaintext(info, _("Identity fingerprint"), fingerprint);
            if (payload) {
                gsize size = 0;
                guchar *png = barev_contact_qr_png(payload, &size);
                purple_notify_user_info_add_pair_plaintext(info, _("Contact URI"), payload);
                if (png) {
                    qr_id = purple_imgstore_add_with_id(png, size, "barev-contact.png");
                    if (qr_id <= 0) g_free(png);
                }
                g_free(payload);
            }
            if (qr_id > 0) {
                char *markup = g_strdup_printf("<img id=\"%d\" alt=\"Barev contact QR code\"/>", qr_id);
                purple_notify_user_info_add_pair(info, _("Contact QR code"), markup);
                g_free(markup);
            } else {
                purple_notify_user_info_add_pair_plaintext(info, _("Contact QR code"),
                    _("QR code unavailable. Share the address, listening port and public key separately."));
            }
            purple_notify_user_info_add_pair_plaintext(info, _("Chat authentication"),
                _("New connections to pinned contacts require mutual TLS 1.3 and SASL EXTERNAL."));
        } else {
            purple_notify_user_info_add_pair_plaintext(info, _("Local identity"),
                _("Protected identity storage is unavailable on this platform."));
        }
    }
    purple_notify_userinfo(gc, bd->jid, info, barev_address_closed, GINT_TO_POINTER(qr_id));
    purple_notify_user_info_destroy(info);
}

static GList *
barev_account_actions(PurplePlugin *plugin, gpointer context)
{
    (void)plugin; (void)context;
    return g_list_append(NULL, purple_plugin_action_new(_("My Barev address"), barev_my_address));
}

static char *pin_buddy_address(PurpleBuddy *buddy)
{
    BonjourBuddy *bb = purple_buddy_get_protocol_data(buddy);
    const char *who = purple_buddy_get_name(buddy);
    char *full = NULL, *canonical;
    if (!strchr(who, '@') && bb && bb->ips && bb->ips->data)
        full = g_strdup_printf("%s@%s", who, (char *)bb->ips->data);
    canonical = barev_address_identity(full ? full : who, FALSE);
    g_free(full); return canonical;
}

static char *pin_contact(PurpleAccount *account, const char *who)
{
    GSList *buddies = purple_find_buddies(account, NULL), *item;
    char *result = NULL;
    for (item = buddies; item; item = item->next) {
        PurpleBuddy *buddy = item->data;
        char *canonical = pin_buddy_address(buddy);
        if (canonical && (!strcmp(who, canonical) || !strcmp(who, purple_buddy_get_name(buddy)))) {
            result = canonical; break;
        }
        g_free(canonical);
    }
    g_slist_free(buddies); return result;
}

static char *pin_profile(void)
{
    const char *ui = purple_core_get_ui();
    return ui && strstr(ui, "haze") ? g_build_filename(g_get_home_dir(), ".purple", NULL) : g_strdup(purple_user_dir());
}

static int pin_load(gpointer owner, const char *who, char key[65], char fingerprint[72])
{
    PurpleAccount *account = owner;
    PurpleConnection *gc = purple_account_get_connection(account);
    BonjourData *bd = gc ? purple_connection_get_protocol_data(gc) : NULL;
    char own[65], *canonical, *profile;
    int status;
    if (!bd || !barev_identity_identifier(&bd->identity, own)) return BAREV_PIN_STORAGE;
    canonical = pin_contact(account, who);
    if (!canonical) return BAREV_PIN_INVALID;
    profile = pin_profile(); status = barev_pin_load(profile, own, canonical, key, fingerprint);
    g_free(profile); g_free(canonical); return status;
}
static gboolean pin_describe(gpointer owner, const char *text, char key[65], char fingerprint[72])
{ (void)owner; return barev_pin_describe(text, key, fingerprint); }
static int pin_save(gpointer owner, const char *who, const char *expected, const char *replacement)
{
    PurpleAccount *account = owner;
    PurpleConnection *gc = purple_account_get_connection(account);
    BonjourData *bd = gc ? purple_connection_get_protocol_data(gc) : NULL;
    char own[65], *canonical, *profile;
    int status;
    if (!bd || !barev_identity_identifier(&bd->identity, own)) return BAREV_PIN_STORAGE;
    canonical = pin_contact(account, who);
    if (!canonical) return BAREV_PIN_INVALID;
    profile = pin_profile(); status = barev_pin_save(profile, own, canonical, expected, replacement);
    g_free(profile); g_free(canonical); return status;
}
static BarevPinUI *pin_ui(PurpleConnection *gc)
{
    BonjourData *bd = gc ? purple_connection_get_protocol_data(gc) : NULL;
    if (!bd) return NULL;
    if (!bd->pins) {
        BarevPinBackend backend = {purple_connection_get_account(gc), pin_load, pin_describe, pin_save};
        bd->pins = BarevPinUI_New(purple_connection_get_account(gc), &backend);
    }
    return bd->pins;
}
void barev_peer_pin_info(PurpleConnection *gc, const char *who, PurpleNotifyUserInfo *info)
{ BarevPinUI_Info(pin_ui(gc), who, info); }
static void peer_identity(PurpleBlistNode *node, gpointer data)
{
    PurpleBuddy *buddy = (PurpleBuddy *)node;
    PurpleConnection *gc;
    char *canonical;
    (void)data;
    if (!PURPLE_BLIST_NODE_IS_BUDDY(node)) return;
    gc = purple_account_get_connection(purple_buddy_get_account(buddy));
    canonical = pin_buddy_address(buddy);
    BarevPinUI_Open(pin_ui(gc), canonical ? canonical : purple_buddy_get_name(buddy));
    g_free(canonical);
}
static GList *buddy_menu(PurpleBlistNode *node)
{
    if (!PURPLE_BLIST_NODE_IS_BUDDY(node)) return NULL;
    return g_list_append(NULL, purple_menu_action_new(_("Peer identity..."), (PurpleCallback)peer_identity, NULL, NULL));
}

static void
barev_save_ip_to_account(PurpleAccount *account, const char *name,
                          const char *ip, int port)
{
    gchar *lp  = get_localpart(name);
    gchar *key = g_strdup_printf("barev_ip_%s", lp);
    purple_account_set_string(account, key, ip);
    g_free(key);
    key = g_strdup_printf("barev_port_%s", lp);
    purple_account_set_int(account, key, port > 0 ? port : BONJOUR_DEFAULT_PORT);
    g_free(key);
    g_free(lp);
}

static void
barev_add_buddy(PurpleConnection *gc, PurpleBuddy *buddy, PurpleGroup *group)
{
    BonjourBuddy *bb;
    BarevBuddyInfo *info;
    const char *full_buddy_name;

    if (!barev_prepare_buddy(buddy)) {
        /* Pidgin inserts the local buddy before the protocol callback. */
        purple_blist_remove_buddy(buddy);
        if (PURPLE_CONNECTION_IS_VALID(gc))
            purple_notify_error(gc, _("Barev contact"), _("Contact not added"),
                _("Use nick@<encoded>.barev.v6.alt or nick@IPv6, with exactly one '@' separator. Check for repeated pasted text."));
        return;
    }
    full_buddy_name = purple_buddy_get_name(buddy);

    purple_debug_info("barev", "Barev: adding buddy %s\n", full_buddy_name);

    /* Haze calls add_buddy again on reconnect for contacts it remembers from
     * Mission Control.  If we already have protocol_data (from blist.xml load
     * or a previous add_buddy call) keep it — overwriting loses bb->ips,
     * bb->conversation, and any other live state. */
    if (purple_buddy_get_protocol_data(buddy) != NULL) {
        purple_debug_info("barev",
            "Barev: buddy %s already has protocol_data, skipping re-init\n",
            full_buddy_name);
        /* Still ensure NO_SAVE is cleared so the buddy persists across restarts. */
        bonjour_buddy_save_to_blist(buddy, NULL, 0);
        return;
    }

    info = parse_barev_buddy_string(full_buddy_name);

    bb = g_new0(BonjourBuddy, 1);
    bb->name    = g_strdup(full_buddy_name);
    bb->account = gc->account;

    if (info) {
        bb->port_p2pj = info->port;
        if (info->ipv6_address)
            bb->ips = g_slist_append(NULL, g_strdup(info->ipv6_address));
        bb->first = g_strdup(info->nick);
        if (!purple_buddy_get_local_buddy_alias(buddy))
            purple_blist_alias_buddy(buddy, info->nick);
        bonjour_buddy_save_to_blist(buddy, info->ipv6_address, info->port);
        if (info->ipv6_address)
            barev_save_ip_to_account(gc->account, full_buddy_name,
                                     info->ipv6_address, info->port);
        purple_debug_info("barev", "Barev: buddy %s ip=%s port=%d\n",
                          info->nick,
                          info->ipv6_address ? info->ipv6_address : "(none)",
                          info->port);
        g_free(info->nick);
        g_free(info->ipv6_address);
        g_free(info);
    } else {
        purple_debug_warning("barev", "Barev: buddy name '%s' not in nick@ipv6 format; "
                             "bb->ips left empty (blist.xml or stream will provide IP)\n",
                             full_buddy_name);
        bb->first = g_strdup(full_buddy_name);
        /* Clear NO_SAVE unconditionally: even bare-nick contacts must survive
         * across disable/re-enable so Haze does not remove them from MC and
         * osso-abook does not drop the EDS contact field. */
        bonjour_buddy_save_to_blist(buddy, NULL, BONJOUR_DEFAULT_PORT);
    }

    /* Recover a previously saved IP if name parsing gave none.
     * Layer 1: blist node (works when buddy name matches saved name).
     * Layer 2: account settings keyed by localpart (survives Haze roster
     *          sync renaming inky@ip → inky). */
    if (!bb->ips) {
        PurpleBlistNode *node = (PurpleBlistNode *)buddy;
        const char *saved_ip = purple_blist_node_get_string(node, "barev_ip");
        int saved_port = purple_blist_node_get_int(node, "barev_port");
        if (saved_ip && *saved_ip) {
            bb->ips = g_slist_append(NULL, g_strdup(saved_ip));
            if (bb->port_p2pj <= 0 && saved_port > 0)
                bb->port_p2pj = saved_port;
            purple_debug_info("barev", "Barev: restored IP from blist for %s: %s\n",
                              full_buddy_name, saved_ip);
        }
    }

    if (!bb->ips) {
        gchar *lp  = get_localpart(full_buddy_name);
        gchar *key = g_strdup_printf("barev_ip_%s", lp);
        const char *saved_ip = purple_account_get_string(gc->account, key, NULL);
        g_free(key);
        if (saved_ip && *saved_ip) {
            bb->ips = g_slist_append(NULL, g_strdup(saved_ip));
            key = g_strdup_printf("barev_port_%s", lp);
            int saved_port = purple_account_get_int(gc->account, key, 0);
            g_free(key);
            if (bb->port_p2pj <= 0 && saved_port > 0)
                bb->port_p2pj = saved_port;
            purple_debug_info("barev",
                "Barev: restored IP from account settings for %s: %s\n",
                full_buddy_name, saved_ip);
        }
        g_free(lp);
    }

    bb->last   = g_strdup("");
    bb->status = g_strdup("offline");
    bb->msg    = g_strdup("");

    purple_buddy_set_protocol_data(buddy, bb);

    purple_prpl_got_user_status(gc->account,
                                full_buddy_name,
                                BONJOUR_STATUS_ID_OFFLINE,
                                NULL);

    /* Persist so the contact survives Haze clearing its ephemeral roster */
    barev_save_persistent_contacts(gc->account);
}

static char *default_firstname;
static char *default_lastname;

const char *
bonjour_get_jid(PurpleAccount *account)
{
  PurpleConnection *conn;
  BonjourData *bd;

  if (account == NULL)
    return NULL;

  conn = purple_account_get_connection(account);
  if (conn == NULL)
    return NULL;

  bd = conn->proto_data;
  if (bd == NULL)
    return NULL;

  return bd->jid;
}


static void
bonjour_login_barev(PurpleAccount *account)
{
  PurpleConnection *gc;
  BonjourData *bd;
  PurpleStatus *status;
  PurplePresence *presence;

  g_return_if_fail(account != NULL);

  gc = purple_account_get_connection(account);
  g_return_if_fail(gc != NULL);

  gc->flags |= PURPLE_CONNECTION_HTML;

  purple_debug_info("barev", "=== BAREV MODE STARTUP ===\n");
  purple_debug_info("barev", "Build: %s\n", barev_build_id);
  purple_debug_info("barev", "Account: %s\n",
                    purple_account_get_username(account));

  bd = g_new0(BonjourData, 1);
  purple_connection_set_protocol_data(gc, bd);

  const char *accname = purple_account_get_username(account);
  if (!accname || !*accname)
      accname = "barev";

  {
      const char *ui = purple_core_get_ui();
      /* Haze can discard its active libpurple profile between sessions. */
      gchar *profile = ui && strstr(ui, "haze")
          ? g_build_filename(g_get_home_dir(), ".purple", NULL) : g_strdup(purple_user_dir());
      char identifier[65];
      const char *expected = purple_account_get_string(account, "barev_identity", "");
      int result = barev_identity_open(profile, accname,
          expected, &bd->identity);
      g_free(profile);
      if (result == BAREV_IDENTITY_UNSUPPORTED && !*expected) {
          purple_debug_warning("barev", "Protected identity storage is unavailable; peer identity pins cannot be checked.\n");
      } else if (result || !barev_identity_identifier(&bd->identity, identifier)) {
          purple_debug_error("barev", "Identity initialization failed (code %d).\n", result);
          purple_connection_set_protocol_data(gc, NULL);
          barev_identity_clear(&bd->identity); g_free(bd);
          purple_connection_error_reason(gc, PURPLE_CONNECTION_ERROR_INVALID_SETTINGS,
              _("Cannot load the Barev identity. Check the profile's barev directory, private permissions and account identity setting. Restore missing keys from backup; do not delete the identity to fix a login error."));
          return;
      } else {
          purple_account_set_string(account, "barev_identity", identifier);
      }
  }

  /* Prefer a local IPv6 (e.g. Yggdrasil) as our domain */
  GSList *ips = bonjour_jabber_get_local_ips(-1);
  const char *self_ip = ips ? (const char *)ips->data : NULL;

  if (self_ip && *self_ip) {
      /* nick@ipv6 */
      bd->jid = g_strdup_printf("%s@%s", accname, self_ip);
      purple_debug_info("barev", "Our JID: %s\n", bd->jid);
  } else {
      /* Fallback */
      purple_debug_warning("barev", "No local IPv6 address found, using fallback\n");
      bd->jid = g_strdup_printf("%s@localhost", accname);
  }

  /* free list from bonjour_jabber_get_local_ips() */
  if (ips) {
      g_slist_free_full(ips, g_free);
  }

  bd->jabber_data = g_new0(BonjourJabber, 1);
  bd->jabber_data->account = account;
  bd->jabber_data->port =
      purple_account_get_int(account, "port", BONJOUR_DEFAULT_PORT);

  if (bonjour_jabber_start(bd->jabber_data) == -1) {
    purple_connection_error_reason(gc,
      PURPLE_CONNECTION_ERROR_NETWORK_ERROR,
      _("Unable to listen for incoming IM connections"));
    /* purple_connection_error_reason() only schedules the disconnect; the
     * protocol's close() runs later from the event loop.  Detach our data
     * first so close() does not touch this freed BonjourData. */
    purple_connection_set_protocol_data(gc, NULL);
    g_free(bd->jabber_data);
    g_free(bd->jid);
    barev_identity_clear(&bd->identity);
    g_free(bd);
    return;
  }

  purple_debug_info("barev", "Jabber listener started on port %d\n",
                    bd->jabber_data->port);

  /* Set initial presence */
  presence = purple_account_get_presence(account);
  if (!presence) {
      purple_debug_error("barev", "No presence for account!\n");
  } else {
      status = purple_presence_get_active_status(presence);
      if (!status) {
          purple_debug_error("barev", "No active status!\n");
      }
  }

  /* 1. Migrate flat file → blist.xml (one-time; no-op on subsequent logins) */
  barev_migrate_flat_file_to_blist(account);

  /* 2. Load contacts from our own persistent file (survives Haze ephemeral
   *    contact management which clears blist.xml between sessions). */
  barev_load_persistent_contacts(account);

  /* 3. Reconstruct protocol data for every saved contact in blist.xml */
  bonjour_buddies_load_from_blist(account);

  /* 4. For any remaining buddies with no protocol_data yet, build bb from name */
  GSList *buddies = purple_find_buddies(account, NULL);
  purple_debug_info("barev", "Found %d existing buddies\n",
                    g_slist_length(buddies));

  for (GSList *l = buddies; l; l = l->next) {
    PurpleBuddy *buddy = l->data;
    if (!purple_buddy_get_protocol_data(buddy)) {
      barev_add_buddy(gc, buddy, NULL);
    }
  }
  g_slist_free(buddies);

  /* Signal connected only after contacts are in blist so that Haze's
   * connected_cb calls set_list_received() with the full roster already
   * populated.  Moving this earlier caused set_list_received to see an
   * empty blist, making the initial Telepathy contact list empty. */
  bd->images = barev_images_new(account);
  bd->security = BarevSecurityUI_New(account, bonjour_jabber_security, account);
  purple_debug_info("barev", "Pidgin security indicator: %s\n",
      bd->security ? "available" : "unavailable in this frontend or build");
  dbus_accounts = g_list_prepend(dbus_accounts, account);
  purple_connection_set_state(gc, PURPLE_CONNECTED);
  BarevDBus_AccountsChanged(dbus_service);

#ifdef USE_VV
  /* Seed Purple's buddy capability cache after Haze is connected. Clients
   * such as osso-addressbook may otherwise retain the zero capabilities they
   * observed while the roster was being constructed. */
  buddies = purple_find_buddies(account, NULL);
  for (GSList *l = buddies; l; l = l->next) {
    PurpleBuddy *buddy = l->data;
    purple_prpl_got_media_caps(account, purple_buddy_get_name(buddy));
  }
  g_slist_free(buddies);
#endif

  purple_debug_info("barev", "=== BAREV MODE READY ===\n");

  /* 5. Connect once now, then keep streams up while peers are reachable. */
  barev_auto_connect_timer(gc);
  bd->reconnect_timer = purple_timeout_add_seconds(30,
                                                   barev_auto_connect_timer,
                                                   gc);
  purple_debug_info("barev", "Auto-connect timer started (30s)\n");
}

static void
bonjour_login(PurpleAccount *account)
{
  /* Barev-only build: no mDNS support, always use Barev mode */
  bonjour_login_barev(account);
}

static void
bonjour_close(PurpleConnection *connection)
{
  BonjourData *bd = connection->proto_data;
  PurpleAccount *account = purple_connection_get_account(connection);

  dbus_accounts = g_list_remove(dbus_accounts, account);
  BarevDBus_AccountsChanged(dbus_service);

  if (bd && bd->security) {
    BarevSecurityUI *security = bd->security; bd->security = NULL; BarevSecurityUI_Close(security);
  }

  if (bd && bd->pins) {
    BarevPinUI *pins = bd->pins; bd->pins = NULL; BarevPinUI_Close(pins);
  }

  if (bd && bd->images) {
    BarevImages *images = bd->images; bd->images = NULL; barev_images_close(images);
  }

  /* Barev buddies are manually added contacts — persist their IPs and mark
   * them offline instead of removing them from the buddy list. */
  GSList *buddies = purple_find_buddies(account, NULL);
  GSList *iter;
  for (iter = buddies; iter; iter = iter->next) {
    PurpleBuddy *pb = (PurpleBuddy *)iter->data;
    BonjourBuddy *bb = purple_buddy_get_protocol_data(pb);
    if (bb && bb->ips) {
      bonjour_buddy_save_to_blist(pb, (const char *)bb->ips->data, bb->port_p2pj);
      barev_save_ip_to_account(account, purple_buddy_get_name(pb),
                               (const char *)bb->ips->data, bb->port_p2pj);
    }
    bonjour_buddy_cancel_deferred_offline(bb);
    purple_prpl_got_user_status(account,
                                purple_buddy_get_name(pb),
                                BONJOUR_STATUS_ID_OFFLINE, NULL);
  }

  /* Save the roster with resolved IPs so contacts survive Haze clearing
   * its ephemeral MC store between sessions. */
  barev_save_persistent_contacts(account);

  /* Barev-only: just stop Jabber listener, no mDNS */
  if (bd != NULL && bd->jabber_data != NULL)
  {
    bonjour_jabber_stop(bd->jabber_data);
    g_free(bd->jabber_data);
  }

  /* Stopping the listener closes active streams.  Do not leave their
   * deferred-offline callbacks alive after the account has shut down. */
  for (iter = buddies; iter; iter = iter->next) {
    PurpleBuddy *pb = (PurpleBuddy *)iter->data;
    bonjour_buddy_cancel_deferred_offline(
        purple_buddy_get_protocol_data(pb));
  }
  g_slist_free(buddies);

  if (bd != NULL && bd->reconnect_timer != 0) {
    purple_timeout_remove(bd->reconnect_timer);
    bd->reconnect_timer = 0;
  }

  /* Cancellation callbacks remove transfers from this list themselves. */
  while (bd != NULL && bd->xfer_lists != NULL)
  {
    PurpleXfer *xfer = bd->xfer_lists->data;
    bd->xfer_lists = g_slist_delete_link(bd->xfer_lists, bd->xfer_lists);
    if (xfer != NULL) {
      if (purple_xfer_get_type(xfer) == PURPLE_XFER_RECEIVE)
        purple_xfer_cancel_remote(xfer);
      else
        purple_xfer_cancel_local(xfer);
    }
  }

  connection->proto_data = NULL;
  if (bd) barev_identity_clear(&bd->identity);
  g_free(bd);
}

static const char *
bonjour_list_icon(PurpleAccount *account, PurpleBuddy *buddy)
{
  return BONJOUR_ICON_NAME;
}

static int
bonjour_send_im(PurpleConnection *connection, const char *to, const char *msg, PurpleMessageFlags flags)
{
  BonjourData *bd;

  if(!connection || !to || !msg)
    return 0;

  bd = connection->proto_data;
  if (bd == NULL || bd->jabber_data == NULL)
    return 0;

  {
    char *stripped = NULL;
    int handled = barev_images_send(bd->images, to, msg, &stripped), result;
    /* Image selection errors already have a specific, non-logged notice. */
    if (handled == -EINVAL) return 0;
    if (handled < 0) return handled;
    if (!PURPLE_CONNECTION_IS_VALID(connection) || purple_connection_get_protocol_data(connection) != bd) {
      g_free(stripped); return handled ? 1 : -1;
    }
    if (!handled) return bonjour_jabber_send_message(bd->jabber_data, to, msg);
    result = 1;
    if (stripped && *stripped) result = bonjour_jabber_send_message(bd->jabber_data, to, stripped);
    g_free(stripped); return result;
  }
}

static void
bonjour_set_status(PurpleAccount *account, PurpleStatus *status)
{
  PurpleConnection *gc;
  BonjourData *bd;
  const char *message;
  gchar *stripped;
  const char *protocol_id;
  gboolean is_barev = FALSE;

  if (!account)
    return;

  gc = purple_account_get_connection(account);
  if (!gc)
    return;

  bd = gc->proto_data;
  if (!bd)
    return;

  protocol_id = purple_account_get_protocol_id(account);
  if (protocol_id &&
      (strstr(protocol_id, "barev") ||
       strstr(protocol_id, "prpl-barev")))
    is_barev = TRUE;

  message = purple_status_get_attr_string(status, "message");
  if (!message)
    message = "";
  stripped = purple_markup_strip_html(message);

  /* Figure out which logical state we are in */
  PurpleStatusType *stype = purple_status_get_type(status);
  const char *id = stype ? purple_status_type_get_id(stype) : NULL;

  gboolean offline = FALSE;
  const char *show = NULL;          /* XMPP <show> */

  if (id && g_strcmp0(id, BONJOUR_STATUS_ID_OFFLINE) == 0) {
    offline = TRUE;
  } else if (id && g_strcmp0(id, BONJOUR_STATUS_ID_AWAY) == 0) {
    show = "away";
  } else if (id && g_strcmp0(id, BONJOUR_STATUS_ID_BUSY) == 0) {
    show = "dnd";
  } else {
    /* Default: available */
    show = NULL;
  }

  /* Barev: send XMPP-ish presence to peers */
  if (is_barev && bd->jabber_data) {
    GSList *buddies = purple_find_buddies(account, NULL);
    for (GSList *l = buddies; l; l = l->next) {
      PurpleBuddy *pb = l->data;
      BonjourBuddy *bb = purple_buddy_get_protocol_data(pb);

      if (!bb || !bb->conversation)
        continue;

      bonjour_jabber_send_presence(pb, show, stripped, offline);

      /* If going offline, also send stream end */
      if (offline && bb->conversation->socket >= 0) {
        size_t len = strlen(STREAM_END);
        send(bb->conversation->socket, STREAM_END, len, MSG_NOSIGNAL);
      }
    }
    g_slist_free(buddies);
  }

  g_free(stripped);
}

static void
bonjour_add_buddy(PurpleConnection *gc, PurpleBuddy *buddy, PurpleGroup *group)
{
  /* Barev-only build: always use Barev add buddy logic */
  barev_add_buddy(gc, buddy, group);
}

static void bonjour_remove_buddy(PurpleConnection *pc, PurpleBuddy *buddy, PurpleGroup *group) {
  BonjourBuddy *bb = purple_buddy_get_protocol_data(buddy);

  barev_images_forget(buddy);

  if (bb) {
    purple_debug_info("barev", "Removing buddy: %s\n", purple_buddy_get_name(buddy));

    /* Clean up the conversation if it exists */
    if (bb->conversation) {
        bonjour_jabber_close_conversation(bb->conversation);
        bb->conversation = NULL;
    }

    /* Delete the protocol data */
    bonjour_buddy_delete(bb);
    purple_buddy_set_protocol_data(buddy, NULL);
  } else {
    /* Nothing to do — Purple removes the node from blist.xml automatically */
    purple_debug_info("barev", "Removing buddy without protocol data: %s\n",
                      purple_buddy_get_name(buddy));
  }

  /* Rewrite the contacts file without this buddy */
  barev_save_persistent_contacts(purple_connection_get_account(pc));
}

static GList *
bonjour_status_types(PurpleAccount *account)
{
  GList *status_types = NULL;
  PurpleStatusType *type;

  g_return_val_if_fail(account != NULL, NULL);

  type = purple_status_type_new_with_attrs(PURPLE_STATUS_AVAILABLE,
                       BONJOUR_STATUS_ID_AVAILABLE,
                       NULL, TRUE, TRUE, FALSE,
                       "message", _("Message"),
                       purple_value_new(PURPLE_TYPE_STRING), NULL);
  status_types = g_list_append(status_types, type);

  type = purple_status_type_new_with_attrs(PURPLE_STATUS_AWAY,
                       BONJOUR_STATUS_ID_AWAY,
                       NULL, TRUE, TRUE, FALSE,
                       "message", _("Message"),
                       purple_value_new(PURPLE_TYPE_STRING), NULL);
  status_types = g_list_append(status_types, type);

  type = purple_status_type_new_with_attrs(PURPLE_STATUS_UNAVAILABLE,
                       BONJOUR_STATUS_ID_BUSY,
                       _("Do Not Disturb"), TRUE, TRUE, FALSE,
                       "message", _("Message"),
                       purple_value_new(PURPLE_TYPE_STRING), NULL);
  status_types = g_list_append(status_types, type);

  type = purple_status_type_new_full(PURPLE_STATUS_OFFLINE,
                   BONJOUR_STATUS_ID_OFFLINE,
                   NULL, TRUE, TRUE, FALSE);
  status_types = g_list_append(status_types, type);

  return status_types;
}

static void
bonjour_convo_closed(PurpleConnection *connection, const char *who)
{
  /* Barev keeps TCP streams open regardless of chat window lifecycle.
   * Closing the XMPP stream here would make the buddy appear offline
   * whenever the user closes a conversation window. */
  (void)connection; (void)who;
}

static void
bonjour_set_buddy_icon(PurpleConnection *conn, PurpleStoredImage *img)
{
    PurpleAccount *account;
    PurpleStatus *status;
    const char *message;
    gchar *stripped;
    gboolean offline = FALSE;
    const char *show = NULL;
    GSList *buddies, *l;

    (void)img;

    if (!conn || !(account = conn->account))
        return;

    status = purple_account_get_active_status(account);
    if (!status)
        return;

    message = purple_status_get_attr_string(status, "message");
    if (!message)
        message = "";

    stripped = purple_markup_strip_html(message);

    /* Same mapping logic as bonjour_set_status() */
    {
        PurpleStatusType *stype = purple_status_get_type(status);
        const char *id = stype ? purple_status_type_get_id(stype) : NULL;

        if (id && g_strcmp0(id, BONJOUR_STATUS_ID_OFFLINE) == 0) {
            offline = TRUE;
        } else if (id && g_strcmp0(id, BONJOUR_STATUS_ID_AWAY) == 0) {
            show = "away";
        } else if (id && g_strcmp0(id, BONJOUR_STATUS_ID_BUSY) == 0) {
            show = "dnd";
        } else {
            show = NULL;
        }
    }

    /* Notify only buddies that currently have an active pipe */
    buddies = purple_find_buddies(account, NULL);
    for (l = buddies; l; l = l->next) {
        PurpleBuddy *pb = (PurpleBuddy *)l->data;
        BonjourBuddy *bb = pb ? purple_buddy_get_protocol_data(pb) : NULL;

        if (bb && bb->conversation) {
            bonjour_jabber_send_presence(pb, show, stripped, offline);
        }
    }
    g_slist_free(buddies);

    g_free(stripped);
}

static char *
bonjour_status_text(PurpleBuddy *buddy)
{
  const PurplePresence *presence;
  const PurpleStatus *status;
  const char *message;
  gchar *ret = NULL;

  presence = purple_buddy_get_presence(buddy);
  status = purple_presence_get_active_status(presence);

  message = purple_status_get_attr_string(status, "message");

  if (message != NULL) {
    ret = g_markup_escape_text(message, -1);
    purple_util_chrreplace(ret, '\n', ' ');
  }

  return ret;
}

static void
bonjour_tooltip_text(PurpleBuddy *buddy, PurpleNotifyUserInfo *user_info, gboolean full)
{
  PurplePresence *presence;
  PurpleStatus *status;
  BonjourBuddy *bb = purple_buddy_get_protocol_data(buddy);
  const char *status_description;
  const char *message;

  presence = purple_buddy_get_presence(buddy);
  status = purple_presence_get_active_status(presence);
  message = purple_status_get_attr_string(status, "message");

  if (purple_presence_is_available(presence))
    status_description = purple_status_get_name(status);
  else if (purple_presence_is_idle(presence))
    status_description = _("Idle");
  else
    status_description = purple_status_get_name(status);

  purple_notify_user_info_add_pair(user_info, _("Status"), status_description);
  if (message != NULL)
    purple_notify_user_info_add_pair(user_info, _("Message"), message);

  if (bb == NULL) {
    purple_debug_error("barev", "Got tooltip request for a buddy without protocol data.\n");
    return;
  }

  /* Only show first/last name if there is a nickname set (to avoid duplication) */
  if (bb->nick != NULL && *bb->nick != '\0') {
    if (bb->first != NULL && *bb->first != '\0')
      purple_notify_user_info_add_pair(user_info, _("First name"), bb->first);
    if (bb->last != NULL && *bb->last != '\0')
      purple_notify_user_info_add_pair(user_info, _("Last name"), bb->last);
  }

  if (bb->email != NULL && *bb->email != '\0')
    purple_notify_user_info_add_pair(user_info, _("Email"), bb->email);

  if (bb->AIM != NULL && *bb->AIM != '\0')
    purple_notify_user_info_add_pair(user_info, _("AIM Account"), bb->AIM);

  if (bb->jid != NULL && *bb->jid != '\0')
    purple_notify_user_info_add_pair(user_info, _("XMPP Account"), bb->jid);
}

static void
bonjour_do_group_change(PurpleBuddy *buddy, const char *new_group) {
  PurpleBlistNodeFlags oldflags;

  if (buddy == NULL)
    return;

  oldflags = purple_blist_node_get_flags((PurpleBlistNode *)buddy);

  /* If we're moving them out of the bonjour group, make them persistent */
  if (purple_strequal(new_group, BONJOUR_GROUP_NAME))
    purple_blist_node_set_flags((PurpleBlistNode *)buddy, oldflags | PURPLE_BLIST_NODE_FLAG_NO_SAVE);
  else
    purple_blist_node_set_flags((PurpleBlistNode *)buddy, oldflags & ~PURPLE_BLIST_NODE_FLAG_NO_SAVE);

}

static void
bonjour_group_buddy(PurpleConnection *connection, const char *who, const char *old_group, const char *new_group)
{
  PurpleBuddy *buddy = purple_find_buddy(connection->account, who);

  bonjour_do_group_change(buddy, new_group);

}

static void
bonjour_rename_group(PurpleConnection *connection, const char *old_name, PurpleGroup *group, GList *moved_buddies)
{
  GList *cur;
  const char *new_group;
  PurpleBuddy *buddy;

  new_group = purple_group_get_name(group);

  for (cur = moved_buddies; cur; cur = cur->next) {
    buddy = cur->data;
    bonjour_do_group_change(buddy, new_group);
  }

}

static gboolean
bonjour_can_receive_file(PurpleConnection *connection, const char *who)
{
  PurpleBuddy *buddy = purple_find_buddy(connection->account, who);

  return (buddy != NULL && purple_buddy_get_protocol_data(buddy) != NULL);
}

static gboolean
plugin_load(PurplePlugin *plugin)
{
  (void)plugin;
  if (!dbus_service) dbus_service = BarevDBus_Start("org.barev.C",
      BAREV_DBUS_C_PATH, "c", dbus_enumerate, NULL);
  return TRUE;
}

static gboolean
plugin_unload(PurplePlugin *plugin)
{
  if (dbus_accounts) return FALSE;
  BarevDBus_Stop(&dbus_service);
  if (!BarevDBus_Idle()) return FALSE;
#ifdef BAREV_DEBUG
  barev_diag_cleanup();
#endif

  /* These shouldn't happen here because they are allocated in _init() */

  g_free(default_firstname); default_firstname = NULL;
  g_free(default_lastname); default_lastname = NULL;

  return TRUE;
}

static PurplePlugin *my_protocol = NULL;

#ifdef USE_VV
static gboolean
barev_initiate_media(PurpleAccount *account, const char *who,
                     PurpleMediaSessionType type)
{
  PurpleBuddy *pb = purple_find_buddy(account, who);
  BonjourBuddy *bb;

  if (!pb) return FALSE;
  bb = purple_buddy_get_protocol_data(pb);
  if (!bb || !bb->conversation || !bb->conversation->recv_stream_start)
    return FALSE;

  return jingle_rtp_initiate_media(bb->conversation, who, type);
}

static PurpleMediaCaps
barev_get_media_caps(PurpleAccount *account, const char *who)
{
  PurpleBuddy *pb = purple_find_buddy(account, who);
  BonjourBuddy *bb;

  if (!pb) return PURPLE_MEDIA_CAPS_NONE;
  bb = purple_buddy_get_protocol_data(pb);
  if (!bb || !bb->ips || !bb->ips->data)
    return PURPLE_MEDIA_CAPS_NONE;

  /* Capabilities describe the configured peer, not whether its auto-connect
   * stream happened to be established when Haze queried the contact. Haze
   * maps AUDIO and VIDEO individually; AUDIO_VIDEO does not imply VIDEO. */
  return PURPLE_MEDIA_CAPS_AUDIO | PURPLE_MEDIA_CAPS_VIDEO |
         PURPLE_MEDIA_CAPS_AUDIO_VIDEO;
}
#endif /* USE_VV */

static PurplePluginProtocolInfo prpl_info =
{
  OPT_PROTO_NO_PASSWORD | OPT_PROTO_IM_IMAGE,
  NULL,                                                    /* user_splits */
  NULL,                                                    /* protocol_options */
  {"png,gif,jpeg", 0, 0, 96, 96, 65535, PURPLE_ICON_SCALE_DISPLAY}, /* icon_spec */
  bonjour_list_icon,                                       /* list_icon */
  NULL,                                                    /* list_emblem */
  bonjour_status_text,                                     /* status_text */
  bonjour_tooltip_text,                                    /* tooltip_text */
  bonjour_status_types,                                    /* status_types */
  buddy_menu,                                              /* blist_node_menu */
  NULL,                                                    /* chat_info */
  NULL,                                                    /* chat_info_defaults */
  bonjour_login,                                           /* login */
  bonjour_close,                                           /* close */
  bonjour_send_im,                                         /* send_im */
  NULL,                                                    /* set_info */
  bonjour_send_typing,                                     /* send_typing */
  bonjour_get_info,                                        /* get_info */
  bonjour_set_status,                                      /* set_status */
  NULL,                                                    /* set_idle */
  NULL,                                                    /* change_passwd */
  bonjour_add_buddy,                                       /* add_buddy */
  NULL,                                                    /* add_buddies */
  bonjour_remove_buddy,                                    /* remove_buddy */
  NULL,                                                    /* remove_buddies */
  NULL,                                                    /* add_permit */
  NULL,                                                    /* add_deny */
  NULL,                                                    /* rem_permit */
  NULL,                                                    /* rem_deny */
  NULL,                                                    /* set_permit_deny */
  NULL,                                                    /* join_chat */
  NULL,                                                    /* reject_chat */
  NULL,                                                    /* get_chat_name */
  NULL,                                                    /* chat_invite */
  NULL,                                                    /* chat_leave */
  NULL,                                                    /* chat_whisper */
  NULL,                                                    /* chat_send */
  NULL,                                                    /* keepalive */
  NULL,                                                    /* register_user */
  NULL,                                                    /* get_cb_info */
  NULL,                                                    /* get_cb_away */
  NULL,                                                    /* alias_buddy */
  bonjour_group_buddy,                                     /* group_buddy */
  bonjour_rename_group,                                    /* rename_group */
  NULL,                                                    /* buddy_free */
  bonjour_convo_closed,                                    /* convo_closed */
  barev_normalize,                                         /* normalize */
  bonjour_set_buddy_icon,                                  /* set_buddy_icon */
  NULL,                                                    /* remove_group */
  NULL,                                                    /* get_cb_real_name */
  NULL,                                                    /* set_chat_topic */
  NULL,                                                    /* find_blist_chat */
  NULL,                                                    /* roomlist_get_list */
  NULL,                                                    /* roomlist_cancel */
  NULL,                                                    /* roomlist_expand_category */
  bonjour_can_receive_file,                                /* can_receive_file */
  bonjour_send_file,                                       /* send_file */
  bonjour_new_xfer,                                        /* new_xfer */
  NULL,                                                    /* offline_message */
  NULL,                                                    /* whiteboard_prpl_ops */
  NULL,                                                    /* send_raw */
  NULL,                                                    /* roomlist_room_serialize */
  NULL,                                                    /* unregister_user */
  NULL,                                                    /* send_attention */
  NULL,                                                    /* get_attention_types */
  sizeof(PurplePluginProtocolInfo),                        /* struct_size */
  NULL,                                                    /* get_account_text_table */
#ifdef USE_VV
  barev_initiate_media,                                    /* initiate_media */
  barev_get_media_caps,                                    /* get_media_caps */
#else
  NULL,                                                    /* initiate_media */
  NULL,                                                    /* get_media_caps */
#endif
  NULL,                                                    /* get_moods */
  NULL,                                                    /* set_public_alias */
  NULL,                                                    /* get_public_alias */
  NULL,                                                    /* add_buddy_with_invite */
  NULL,                                                    /* add_buddies_with_invite */
  NULL,                                                    /* get_cb_alias */
  NULL,                                                    /* chat_can_receive_file */
  NULL,                                                    /* chat_send_file */
};

static PurplePluginInfo info =
{
  PURPLE_PLUGIN_MAGIC,
  PURPLE_MAJOR_VERSION,
  PURPLE_MINOR_VERSION,
  PURPLE_PLUGIN_PROTOCOL,                           /**< type           */
  NULL,                                             /**< ui_requirement */
  0,                                                /**< flags          */
  NULL,                                             /**< dependencies   */
  PURPLE_PRIORITY_DEFAULT,                          /**< priority       */

  "prpl-barev",                                     /**< id             */
  "Barev",                                          /**< name           */
  BAREV_BUILD_ID,                                   /**< version        */
                                                    /**  summary        */
  N_("Barev Protocol Plugin"),
                                                    /**  description    */
  N_("Barev Protocol Plugin"),
  NULL,                                             /**< author         */
  PURPLE_WEBSITE,                                   /**< homepage       */

  plugin_load,                                      /**< load           */
  plugin_unload,                                    /**< unload         */
  NULL,                                             /**< destroy        */

  NULL,                                             /**< ui_info        */
  &prpl_info,                                       /**< extra_info     */
  NULL,                                             /**< prefs_info     */
  barev_account_actions,                                   /**< actions        */

  /* padding */
  NULL,
  NULL,
  NULL,
  NULL
};

#ifdef WIN32
static gboolean
_set_default_name_cb(gpointer data) {
  gchar *fullname = data;
  const char *splitpoint;
  GList *tmp = prpl_info.protocol_options;
  PurpleAccountOption *option;

  if (!fullname) {
    purple_debug_info("barev", "Unable to look up First and Last name or Username from system; using defaults.\n");
    return FALSE;
  }

  g_free(default_firstname);
  g_free(default_lastname);

  /* Split the real name into a first and last name */
  splitpoint = strchr(fullname, ' ');
  if (splitpoint != NULL) {
    default_firstname = g_strndup(fullname, splitpoint - fullname);
    default_lastname = g_strdup(&splitpoint[1]);
  } else {
    default_firstname = g_strdup(fullname);
    default_lastname = g_strdup("");
  }
  g_free(fullname);


  for(; tmp != NULL; tmp = tmp->next) {
    option = tmp->data;
    if (purple_strequal("first", purple_account_option_get_setting(option)))
      purple_account_option_set_default_string(option, default_firstname);
    else if (purple_strequal("last", purple_account_option_get_setting(option)))
      purple_account_option_set_default_string(option, default_lastname);
  }

  return FALSE;
}

static gpointer
_win32_name_lookup_thread(gpointer data) {
  gchar *fullname = NULL;
  wchar_t username[UNLEN + 1];
  DWORD dwLenUsername = UNLEN + 1;

  GetUserNameW((LPWSTR) &username, &dwLenUsername);

  if (username != NULL && *username != '\0') {
    LPBYTE servername = NULL;
    LPBYTE info = NULL;

    NetGetDCName(NULL, NULL, &servername);

    /* purple_debug_info("barev", "Looking up the full name from the %s.\n", (servername ? "domain controller" : "local machine")); */

    if (NetUserGetInfo((LPCWSTR) servername, username, 10, &info) == NERR_Success
        && info != NULL && ((LPUSER_INFO_10) info)->usri10_full_name != NULL
        && *(((LPUSER_INFO_10) info)->usri10_full_name) != '\0') {
      fullname = g_utf16_to_utf8(
        ((LPUSER_INFO_10) info)->usri10_full_name,
        -1, NULL, NULL, NULL);
    }
    /* Fall back to the local machine if we didn't get the full name from the domain controller */
    else if (servername != NULL) {
      /* purple_debug_info("barev", "Looking up the full name from the local machine"); */

      if (info != NULL) NetApiBufferFree(info);
      info = NULL;

      if (NetUserGetInfo(NULL, username, 10, &info) == NERR_Success
          && info != NULL && ((LPUSER_INFO_10) info)->usri10_full_name != NULL
          && *(((LPUSER_INFO_10) info)->usri10_full_name) != '\0') {
        fullname = g_utf16_to_utf8(
          ((LPUSER_INFO_10) info)->usri10_full_name,
          -1, NULL, NULL, NULL);
      }
    }

    if (info != NULL) NetApiBufferFree(info);
    if (servername != NULL) NetApiBufferFree(servername);

    if (!fullname)
      fullname = g_utf16_to_utf8(username, -1, NULL, NULL, NULL);
  }

  purple_timeout_add(0, _set_default_name_cb, fullname);

  return NULL;
}
#endif

static void
initialize_default_account_values(void)
{
#ifndef _WIN32
  struct passwd *info;
#endif
  const char *fullname = NULL, *splitpoint, *tmp;
  gchar *conv = NULL;

#ifndef _WIN32
  /* Try to figure out the user's real name */
  info = getpwuid(getuid());
  if ((info != NULL) && (info->pw_gecos != NULL) && (info->pw_gecos[0] != '\0'))
    fullname = info->pw_gecos;
  else if ((info != NULL) && (info->pw_name != NULL) && (info->pw_name[0] != '\0'))
    fullname = info->pw_name;
  else if (((fullname = getlogin()) != NULL) && (fullname[0] == '\0'))
    fullname = NULL;
#else
  /* The Win32 username lookup functions are synchronous so we do it in a thread */
  g_thread_create(_win32_name_lookup_thread, NULL, FALSE, NULL);
#endif

  /* Make sure fullname is valid UTF-8.  If not, try to convert it. */
  if (fullname != NULL && !g_utf8_validate(fullname, -1, NULL)) {
    fullname = conv = g_locale_to_utf8(fullname, -1, NULL, NULL, NULL);
    if (conv == NULL || *conv == '\0')
      fullname = NULL;
  }

  if (fullname == NULL)
    fullname = _("Purple Person");

  /* Split the real name into a first and last name */
  splitpoint = strchr(fullname, ' ');
  if (splitpoint != NULL) {
    default_firstname = g_strndup(fullname, splitpoint - fullname);
    tmp = &splitpoint[1];

    /* The last name may be followed by a comma and additional data.
     * Only use the last name itself.
     */
    splitpoint = strchr(tmp, ',');
    if (splitpoint != NULL)
      default_lastname = g_strndup(tmp, splitpoint - tmp);
    else
      default_lastname = g_strdup(tmp);
  } else {
    default_firstname = g_strdup(fullname);
    default_lastname = g_strdup("");
  }

  g_free(conv);
}

static void
init_plugin(PurplePlugin *plugin)
{
  PurpleAccountOption *option;

#ifdef BAREV_DEBUG
  barev_diag_init();
#endif

  initialize_default_account_values();

  /* Creating the options for the protocol */
  option = purple_account_option_int_new(_("Local Port"), "port", BONJOUR_DEFAULT_PORT);
  prpl_info.protocol_options = g_list_append(prpl_info.protocol_options, option);

  option = purple_account_option_string_new(_("First name"), "first", default_firstname);
  prpl_info.protocol_options = g_list_append(prpl_info.protocol_options, option);

  option = purple_account_option_string_new(_("Last name"), "last", default_lastname);
  prpl_info.protocol_options = g_list_append(prpl_info.protocol_options, option);

  option = purple_account_option_string_new(_("Email"), "email", "");
  prpl_info.protocol_options = g_list_append(prpl_info.protocol_options, option);

  option = purple_account_option_string_new(_("AIM Account"), "AIM", "");
  prpl_info.protocol_options = g_list_append(prpl_info.protocol_options, option);

  option = purple_account_option_string_new(_("XMPP Account"), "jid", "");
  prpl_info.protocol_options = g_list_append(prpl_info.protocol_options, option);

  my_protocol = plugin;
  prpl_info.protocol_options = BarevImageUI_Options(prpl_info.protocol_options);
}

static void
bonjour_get_info(PurpleConnection *gc, const char *who)
{
    PurpleAccount *account;
    PurpleBuddy *pb;
    BonjourBuddy *bb = NULL;
    PurpleNotifyUserInfo *info;

    if (!gc || !who)
        return;

    account = purple_connection_get_account(gc);
    pb = purple_find_buddy(account, who);
    if (pb)
        bb = purple_buddy_get_protocol_data(pb);

     if (pb && bb && bb->conversation && bb->conversation->socket >= 0) {
         /* Only go into the async "Retrieving..." path if we truly sent the IQ */
         if (bonjour_jabber_request_vcard(pb, TRUE))
             return;
     }


    /* No stream: show whatever we know locally */
    info = purple_notify_user_info_new();
    purple_notify_user_info_add_pair_plaintext(info, "JID", who);
    barev_address_info(info, who, bb);
    barev_peer_pin_info(gc, who, info);

    if (bb) {
        if (bb->status)
            purple_notify_user_info_add_pair_plaintext(info, "Show", bb->status);
        if (bb->msg)
            purple_notify_user_info_add_pair_plaintext(info, "Status", bb->msg);
        if (bb->phsh)
            purple_notify_user_info_add_pair_plaintext(info, "Avatar SHA1", bb->phsh);
    }

    purple_notify_userinfo(gc, who, info, NULL, NULL);
    purple_notify_user_info_destroy(info);
}

PURPLE_INIT_PLUGIN(bonjour, init_plugin, info);
