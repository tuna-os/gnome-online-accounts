/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */

/*
 * An iCloud account's addresses and the check of its app-specific password.
 * No GTK here, so that the tests can use it on its own.
 *
 * TunaOS addition (tuna-os/ohio#396); not in upstream GOA.
 */

#include "config.h"

#include <string.h>

#include <glib/gi18n-lib.h>
#include <goa/goa.h>
#include <libsoup/soup.h>

#include "goaicloud.h"

#define CHECK_TIMEOUT_SECONDS 20

/* The domains of iCloud Mail addresses. */
static const char * const domains[] = { "icloud.com", "me.com", "mac.com" };

gboolean
goa_icloud_address_is_valid (const char *address)
{
  const char *at;

  if (address == NULL)
    return FALSE;

  at = strchr (address, '@');
  if (at == NULL || at == address)
    return FALSE;

  /* A colon would end the user name in HTTP Basic authentication. */
  for (const char *p = address; p < at; p++)
    if (!g_ascii_isgraph (*p) || *p == ':')
      return FALSE;

  for (size_t i = 0; i < G_N_ELEMENTS (domains); i++)
    if (g_ascii_strcasecmp (at + 1, domains[i]) == 0)
      return TRUE;

  return FALSE;
}

/* "This is usually the name part of your iCloud Mail email address". */
char *
goa_icloud_dup_imap_user_name (const char *address)
{
  const char *at = strchr (address, '@');

  return at != NULL ? g_strndup (address, at - address) : g_strdup (address);
}

/* The address the password is checked against: Apple's, unless a test names a
 * server of its own on the loopback interface. Nothing else is accepted.
 */
char *
goa_icloud_dup_check_uri (const char *test_uri)
{
  g_autoptr(GUri) uri = test_uri != NULL ? g_uri_parse (test_uri, SOUP_HTTP_URI_FLAGS, NULL) : NULL;

  if (uri != NULL
      && g_str_equal (g_uri_get_scheme (uri), "http")
      && g_uri_get_userinfo (uri) == NULL
      && g_strcmp0 (g_uri_get_host (uri), "127.0.0.1") == 0)
    return g_strdup (test_uri);

  return g_strdup (GOA_ICLOUD_CALDAV_URI);
}

/* Asks the CalDAV server who is signed in. A 401 is GOA_ERROR_NOT_AUTHORIZED,
 * which makes the account ask for a new password; every other failure leaves
 * it alone. Blocks.
 */
gboolean
goa_icloud_check_sync (const char    *uri,
                       const char    *address,
                       const char    *password,
                       GCancellable  *cancellable,
                       GError       **error)
{
  static const char body[] =
    "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
    "<propfind xmlns=\"DAV:\"><prop><current-user-principal/></prop></propfind>";
  g_autoptr(SoupSession) session = NULL;
  g_autoptr(SoupMessage) msg = NULL;
  g_autoptr(GBytes) request = NULL;
  g_autoptr(GBytes) response = NULL;
  g_autofree char *pair = NULL;
  g_autofree char *encoded = NULL;
  g_autofree char *authorization = NULL;
  guint status;

  msg = soup_message_new ("PROPFIND", uri);
  if (msg == NULL)
    {
      g_set_error (error, GOA_ERROR, GOA_ERROR_FAILED, _("Invalid URI: %s"), uri);
      return FALSE;
    }

  /* The password stays with this server. */
  soup_message_add_flags (msg, SOUP_MESSAGE_NO_REDIRECT);
  pair = g_strdup_printf ("%s:%s", address, password);
  encoded = g_base64_encode ((const guchar *) pair, strlen (pair));
  authorization = g_strconcat ("Basic ", encoded, NULL);
  soup_message_headers_replace (soup_message_get_request_headers (msg), "Authorization", authorization);
  soup_message_headers_replace (soup_message_get_request_headers (msg), "Depth", "0");
  request = g_bytes_new_static (body, sizeof body - 1);
  soup_message_set_request_body_from_bytes (msg, "application/xml; charset=utf-8", request);

  session = soup_session_new ();
  soup_session_set_timeout (session, CHECK_TIMEOUT_SECONDS);
  soup_session_set_user_agent (session, "gnome-online-accounts/" PACKAGE_VERSION " ");
  response = soup_session_send_and_read (session, msg, cancellable, error);
  if (response == NULL)
    return FALSE;

  status = soup_message_get_status (msg);
  if (status == SOUP_STATUS_MULTI_STATUS)
    return TRUE;

  if (status == SOUP_STATUS_UNAUTHORIZED)
    g_set_error_literal (error, GOA_ERROR, GOA_ERROR_NOT_AUTHORIZED,
                         _("Apple refused the password. Use an app-specific password; "
                           "changing your Apple Account password revokes the old ones."));
  else
    g_set_error (error, GOA_ERROR, GOA_ERROR_FAILED, _("iCloud answered with HTTP status %u"), status);

  return FALSE;
}

char *
goa_icloud_dup_dialog_account (const char *address)
{
  return address != NULL ? g_markup_escape_text (address, -1) : NULL;
}
