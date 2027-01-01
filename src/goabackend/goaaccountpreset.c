/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */

#include "config.h"

#include <glib/gi18n-lib.h>

#include "goaaccountpreset.h"
#include "goamatrixauth.h"

#define PRESET_KEY "goa-account-preset"

static gboolean
copy_url (const char  *url,
          char       **out,
          GError     **error)
{
  if (!goa_matrix_endpoint_is_safe (url, FALSE))
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                   _("%s is not a secure (https) address"), url != NULL ? url : "");
      return FALSE;
    }

  *out = g_strdup (url);
  return TRUE;
}

static gboolean
not_found (GError     **error,
           const char  *address)
{
  g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND,
               _("%s has no such service"), address);
  return FALSE;
}

/* Whether the OAuth mail provider can use @server as discovery found it: it
 * only does TLS from the start, on @port, with the address as the user name.
 */
static gboolean
check_mail_server (const GoaDiscoveryServer  *server,
                   guint16                    port,
                   const char                *address,
                   GError                   **error)
{
  if (server->port == port && !server->starttls
      && (server->username == NULL || g_ascii_strcasecmp (server->username, address) == 0))
    return TRUE;

  g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
               _("%s needs mail settings that cannot be set up yet"), server->host);
  return FALSE;
}

static gboolean
fill (GoaAccountPreset    *preset,
      const GoaDiscovery  *discovery,
      const char          *provider_type,
      GError             **error)
{
  if (g_str_equal (provider_type, "matrix"))
    {
      if (discovery->matrix == NULL)
        return not_found (error, preset->address);
      preset->user_id = g_strdup (discovery->matrix->user_id);
      return copy_url (discovery->matrix->homeserver_url, &preset->server, error)
             && copy_url (discovery->matrix->issuer, &preset->issuer, error);
    }

  if (g_str_equal (provider_type, "owncloud"))
    {
      if (discovery->nextcloud_url == NULL)
        return not_found (error, preset->address);
      return copy_url (discovery->nextcloud_url, &preset->server, error);
    }

  if (g_str_equal (provider_type, "mail_oauth"))
    {
      const GoaDiscoveryMail *mail = discovery->mail;
      const GoaDiscoveryDav *calendar = discovery->calendar;
      const GoaDiscoveryDav *contacts = discovery->contacts;

      if (mail == NULL || mail->imap == NULL || mail->smtp == NULL || mail->issuer == NULL)
        return not_found (error, preset->address);
      if (!check_mail_server (mail->imap, 993, preset->address, error)
          || !check_mail_server (mail->smtp, 465, preset->address, error))
        return FALSE;
      preset->imap_host = g_strdup (mail->imap->host);
      preset->smtp_host = g_strdup (mail->smtp->host);
      if (!copy_url (mail->issuer, &preset->issuer, error))
        return FALSE;
      /* The mail sign-in's token only goes to services of the same issuer. */
      if (calendar != NULL && g_strcmp0 (calendar->issuer, mail->issuer) == 0
          && !copy_url (calendar->url, &preset->caldav_uri, error))
        return FALSE;
      if (contacts != NULL && g_strcmp0 (contacts->issuer, mail->issuer) == 0
          && !copy_url (contacts->url, &preset->carddav_uri, error))
        return FALSE;
      return TRUE;
    }

  /* Its servers are fixed. */
  if (g_str_equal (provider_type, "ms_graph"))
    return TRUE;

  g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
               _("A %s account cannot be added with others yet"), provider_type);
  return FALSE;
}

GoaAccountPreset *
goa_account_preset_new (const GoaDiscovery  *discovery,
                        const char          *provider_type,
                        const char          *group,
                        GError             **error)
{
  g_autoptr(GoaAccountPreset) preset = g_new0 (GoaAccountPreset, 1);

  preset->group = g_strdup (group);
  preset->address = g_strdup (discovery->address);
  if (!fill (preset, discovery, provider_type, error))
    return NULL;
  return g_steal_pointer (&preset);
}

void
goa_account_preset_free (GoaAccountPreset *preset)
{
  if (preset == NULL)
    return;

  g_free (preset->group);
  g_free (preset->address);
  g_free (preset->server);
  g_free (preset->user_id);
  g_free (preset->issuer);
  g_free (preset->imap_host);
  g_free (preset->smtp_host);
  g_free (preset->caldav_uri);
  g_free (preset->carddav_uri);
  g_free (preset);
}

void
goa_account_preset_add_details (const GoaAccountPreset *preset,
                                GVariantBuilder        *details)
{
  if (preset != NULL && preset->group != NULL)
    g_variant_builder_add (details, "{ss}", "Group", preset->group);
}

gboolean
goa_account_preset_check_issuer (const char  *expected,
                                 const char  *issuer,
                                 GError     **error)
{
  if (expected == NULL || g_strcmp0 (expected, issuer) == 0)
    return TRUE;

  g_set_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
               _("The server now names another sign-in service than %s"), expected);
  return FALSE;
}

void
goa_account_preset_offer (GObject          *provider,
                          GoaAccountPreset *preset)
{
  g_object_set_data_full (provider, PRESET_KEY, preset, (GDestroyNotify) goa_account_preset_free);
}

GoaAccountPreset *
goa_account_preset_take (GObject *provider)
{
  return g_object_steal_data (provider, PRESET_KEY);
}
