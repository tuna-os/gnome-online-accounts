/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */

/*
 * A mail account on a server that implements the OAuth profile for open
 * public clients (draft-ietf-mailmaint-oauth-public). The protocol is in
 * goamailoauth.c; this is the account: the dialog, the tokens in the
 * keyring, and org.gnome.OnlineAccounts.Mail, .Calendar, .Contacts and
 * .OAuth2Based.
 *
 * - The person types the address, the issuer and the mail hosts, and the
 *   CalDAV and CardDAV addresses if there are any. The profile has no way to
 *   ask who signed in, so the address is not verified.
 * - Tokens are only in the keyring. The account's key file has the endpoints
 *   they may be sent to, and those are checked again before each use.
 * - GetAccessToken refreshes; removing the account revokes. A refresh that
 *   takes longer than the removal can wait does the revocation itself.
 *
 * TunaOS addition (tuna-os/ohio#359); not in upstream GOA.
 */

#include "config.h"

#include <glib/gi18n-lib.h>

#include "goaaccountpreset.h"
#include "goamailoauth.h"
#include "goaobjectskeletonutils.h"
#include "goaprovider.h"
#include "goaproviderdialog.h"
#include "goautils.h"

#include "goamailoauthprovider.h"

/* Sign-in waits this long for the browser to come back. */
#define SIGN_IN_TIMEOUT_SECONDS (10 * 60)
/* Account.Remove waits for the revocation, and its caller gives up after
 * the 25 seconds of a D-Bus call.
 */
#define REVOKE_TIMEOUT_SECONDS 10
/* Of those, this long for a refresh that is under way. */
#define REVOKE_WAIT_SECONDS 5

struct _GoaMailOAuthProvider
{
  GoaProvider parent_instance;
};

G_DEFINE_TYPE_WITH_CODE (GoaMailOAuthProvider, goa_mail_oauth_provider, GOA_TYPE_PROVIDER,
                         goa_provider_ensure_extension_points_registered ();
                         g_io_extension_point_implement (GOA_PROVIDER_EXTENSION_POINT_NAME,
                                                         g_define_type_id,
                                                         GOA_MAIL_OAUTH_NAME,
                                                         0));

G_LOCK_DEFINE_STATIC (token_state_create);

/* ---------------------------------------------------------------------------------------------------- */

static const gchar *
get_provider_type (GoaProvider *provider)
{
  return GOA_MAIL_OAUTH_NAME;
}

static gchar *
get_provider_name (GoaProvider *provider,
                   GoaObject   *object)
{
  return g_strdup (_("Mail (OAuth)"));
}

static GoaProviderGroup
get_provider_group (GoaProvider *provider)
{
  return GOA_PROVIDER_GROUP_MAIL;
}

static GoaProviderFeatures
get_provider_features (GoaProvider *provider)
{
  return GOA_PROVIDER_FEATURE_MAIL |
         GOA_PROVIDER_FEATURE_CALENDAR |
         GOA_PROVIDER_FEATURE_CONTACTS;
}

static GIcon *
get_provider_icon (GoaProvider *provider,
                   GoaObject   *object)
{
  return g_themed_icon_new_with_default_fallbacks ("mail-unread-symbolic");
}

/* ---------------------------------------------------------------------------------------------------- */
/* Tokens: one refresh at a time per account, in goa-daemon.
 *
 * A server that rotates refresh tokens ends the old one when it answers a
 * refresh, so during a refresh nobody knows which token is the live one.
 * Whoever revokes has to come after it. The removal waits for a short while;
 * after that it leaves the revocation to the refresh.
 */

typedef struct
{
  GMutex lock;
  GCond changed;
  gboolean busy;            /* somebody uses the tokens */
  gboolean removed;         /* the account is going away: no new refresh */
  gboolean handed_over;     /* whoever is busy has to revoke */

  /* For the busy one, or the removal after it. A rotated refresh token that
   * the keyring did not take, and the one there that it replaces.
   */
  char *unsaved;
  char *superseded;
} TokenState;

static void
token_state_free (gpointer data)
{
  TokenState *state = data;

  g_mutex_clear (&state->lock);
  g_cond_clear (&state->changed);
  g_free (state->unsaved);
  g_free (state->superseded);
  g_free (state);
}

static TokenState *
token_state_for (GoaObject *object)
{
  TokenState *state;

  G_LOCK (token_state_create);
  state = g_object_get_data (G_OBJECT (object), "goa-mail-oauth-token-state");
  if (state == NULL)
    {
      state = g_new0 (TokenState, 1);
      g_mutex_init (&state->lock);
      g_cond_init (&state->changed);
      g_object_set_data_full (G_OBJECT (object), "goa-mail-oauth-token-state", state, token_state_free);
    }
  G_UNLOCK (token_state_create);

  return state;
}

/* FALSE when the account is being removed. */
static gboolean
token_state_begin (TokenState *state)
{
  g_autoptr(GMutexLocker) locker = g_mutex_locker_new (&state->lock);

  while (state->busy && !state->removed)
    g_cond_wait (&state->changed, &state->lock);
  if (state->removed)
    return FALSE;

  state->busy = TRUE;
  return TRUE;
}

static gboolean
token_state_is_handed_over (TokenState *state)
{
  g_autoptr(GMutexLocker) locker = g_mutex_locker_new (&state->lock);

  return state->handed_over;
}

/* FALSE when the removal did not wait, and the caller has to revoke. */
static gboolean
token_state_end (TokenState *state)
{
  g_autoptr(GMutexLocker) locker = g_mutex_locker_new (&state->lock);

  state->busy = FALSE;
  g_cond_broadcast (&state->changed);
  return !state->handed_over;
}

/* Stops new refreshes, for good. FALSE when one is still under way after
 * REVOKE_WAIT_SECONDS; that one revokes then.
 */
static gboolean
token_state_begin_removal (TokenState *state)
{
  g_autoptr(GMutexLocker) locker = g_mutex_locker_new (&state->lock);
  gint64 deadline = g_get_monotonic_time () + REVOKE_WAIT_SECONDS * G_TIME_SPAN_SECOND;

  state->removed = TRUE;
  g_cond_broadcast (&state->changed);
  while (state->busy)
    {
      if (!g_cond_wait_until (&state->changed, &state->lock, deadline) && state->busy)
        {
          state->handed_over = TRUE;
          return FALSE;
        }
    }
  return TRUE;
}

/* The live refresh token, or NULL. @credentials is NULL when the keyring
 * cannot be read.
 */
static char *
dup_refresh_token (TokenState *state,
                   GVariant   *credentials)
{
  g_autofree char *refresh_token = NULL;

  if (credentials != NULL)
    g_variant_lookup (credentials, "refresh_token", "s", &refresh_token);
  /* After a new sign-in the keyring has another one, and that is right. */
  if (state->unsaved != NULL
      && (credentials == NULL || g_strcmp0 (refresh_token, state->superseded) == 0))
    return g_strdup (state->unsaved);
  return g_steal_pointer (&refresh_token);
}

/* The account's part of the key file that says where tokens may go. */
typedef struct
{
  char *issuer;
  char *token_endpoint;
  char *revocation_endpoint;
  char *client_id;
} AccountServer;

static AccountServer *
account_server_new (GoaObject *object)
{
  AccountServer *server = g_new0 (AccountServer, 1);

  server->issuer = goa_util_lookup_keyfile_string (object, "Issuer");
  server->token_endpoint = goa_util_lookup_keyfile_string (object, "TokenEndpoint");
  server->revocation_endpoint = goa_util_lookup_keyfile_string (object, "RevocationEndpoint");
  server->client_id = goa_util_lookup_keyfile_string (object, "ClientId");
  return server;
}

static void
account_server_free (AccountServer *server)
{
  g_free (server->issuer);
  g_free (server->token_endpoint);
  g_free (server->revocation_endpoint);
  g_free (server->client_id);
  g_free (server);
}

G_DEFINE_AUTOPTR_CLEANUP_FUNC (AccountServer, account_server_free)

static GVariant *
build_credentials (const GoaMatrixTokens *tokens)
{
  GVariantBuilder builder;

  g_variant_builder_init (&builder, G_VARIANT_TYPE_VARDICT);
  g_variant_builder_add (&builder, "{sv}", "access_token", g_variant_new_string (tokens->access_token));
  if (tokens->expires_in > 0)
    {
      g_variant_builder_add (&builder, "{sv}", "access_token_expires_at",
                             g_variant_new_int64 (goa_utils_convert_duration_sec_to_abs_usec (tokens->expires_in)));
      g_variant_builder_add (&builder, "{sv}", "access_token_lifetime", g_variant_new_int64 (tokens->expires_in));
    }
  g_variant_builder_add (&builder, "{sv}", "refresh_token", g_variant_new_string (tokens->refresh_token));

  return g_variant_builder_end (&builder);
}

/* Settings asks for a new sign-in on this error, and on no other. */
static void
not_authorized (GError **error)
{
  if (error != NULL && *error != NULL)
    {
      (*error)->domain = GOA_ERROR;
      (*error)->code = GOA_ERROR_NOT_AUTHORIZED;
    }
}

static GoaMatrixTokens *
refresh_tokens (const AccountServer  *account,
                const char           *refresh_token,
                GCancellable         *cancellable,
                GError              **error)
{
  const GoaMailOAuthServer server = { .issuer = account->issuer, .token_endpoint = account->token_endpoint };
  GoaMatrixTokens *tokens;

  if (account->client_id == NULL || !goa_mail_oauth_endpoint_is_safe (account->issuer, account->token_endpoint))
    {
      g_set_error (error, GOA_ERROR, GOA_ERROR_FAILED,
                   _("The account has no secure address to refresh its access token"));
      return NULL;
    }

  tokens = goa_mail_oauth_refresh (&server, account->client_id, refresh_token, cancellable, error);
  /* The session is gone and the person must sign in. */
  if (tokens == NULL && error != NULL && g_error_matches (*error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED))
    not_authorized (error);
  return tokens;
}

static gboolean
revoke_token (const AccountServer  *account,
              const char           *refresh_token,
              GCancellable         *cancellable,
              GError              **error)
{
  const GoaMailOAuthServer server = { .issuer = account->issuer,
                                      .revocation_endpoint = account->revocation_endpoint };

  if (account->client_id == NULL || !goa_mail_oauth_endpoint_is_safe (account->issuer, account->revocation_endpoint))
    {
      g_set_error (error, GOA_ERROR, GOA_ERROR_FAILED,
                   _("The account has no secure address to revoke its sign-in"));
      return FALSE;
    }

  return goa_mail_oauth_revoke (&server, account->client_id, refresh_token, cancellable, error);
}

static gboolean
can_revoke (const AccountServer *account)
{
  if (account->revocation_endpoint != NULL && *account->revocation_endpoint != '\0')
    return TRUE;

  g_debug ("The mail account's server has no way to revoke a sign-in");
  return FALSE;
}

/* With the tokens to itself. @out_refresh_token is the live one at the end,
 * also when this fails.
 */
static char *
get_access_token_busy (GoaProvider          *provider,
                       GoaObject            *object,
                       TokenState           *state,
                       const AccountServer  *account,
                       char                **out_refresh_token,
                       gint                 *out_expires_in,
                       GCancellable         *cancellable,
                       GError              **error)
{
  g_autoptr(GVariant) credentials = NULL;
  g_autoptr(GoaMatrixTokens) tokens = NULL;
  g_autofree char *access_token = NULL;
  g_autofree char *stored_refresh_token = NULL;
  gint64 expires_at = 0;
  gint64 lifetime = 0;
  gint expires_in = 0;

  credentials = goa_utils_lookup_credentials_sync (provider, object, cancellable, error);
  *out_refresh_token = dup_refresh_token (state, credentials);
  if (credentials == NULL)
    {
      not_authorized (error);
      return NULL;
    }

  g_variant_lookup (credentials, "access_token", "s", &access_token);
  g_variant_lookup (credentials, "refresh_token", "s", &stored_refresh_token);
  if (g_variant_lookup (credentials, "access_token_expires_at", "x", &expires_at))
    expires_in = goa_utils_convert_abs_usec_to_duration_sec (expires_at);
  g_variant_lookup (credentials, "access_token_lifetime", "x", &lifetime);

  /* A token with no expiry, or with time left, is used as it is. */
  if (access_token != NULL && (expires_at == 0 || expires_in > goa_matrix_refresh_margin (lifetime)))
    {
      *out_expires_in = expires_in;
      return g_steal_pointer (&access_token);
    }

  if (*out_refresh_token == NULL)
    {
      g_set_error (error, GOA_ERROR, GOA_ERROR_NOT_AUTHORIZED,
                   _("The access token expired and cannot be refreshed"));
      return NULL;
    }

  tokens = refresh_tokens (account, *out_refresh_token, cancellable, error);
  if (tokens == NULL)
    return NULL;

  g_free (*out_refresh_token);
  *out_refresh_token = g_strdup (tokens->refresh_token);

  /* The keyring has nothing of a removed account any more. */
  if (token_state_is_handed_over (state))
    return NULL;

  /* The server may have ended the old refresh token, so the new one has to
   * be safe before anybody uses the access token that came with it. When it
   * is not, remember it: the next refresh or the removal needs it.
   */
  g_clear_pointer (&state->unsaved, g_free);
  g_clear_pointer (&state->superseded, g_free);
  if (!goa_utils_store_credentials_for_object_sync (provider, object, build_credentials (tokens),
                                                    cancellable, error))
    {
      state->unsaved = g_strdup (tokens->refresh_token);
      state->superseded = g_steal_pointer (&stored_refresh_token);
      return NULL;
    }

  *out_expires_in = (gint) CLAMP (tokens->expires_in, 0, G_MAXINT);
  return g_steal_pointer (&tokens->access_token);
}

/* The account was removed meanwhile, and the removal left this to us. */
static void
finish_removal (GoaProvider         *provider,
                GoaObject           *object,
                const AccountServer *account,
                const char          *refresh_token)
{
  g_autoptr(GError) delete_error = NULL;
  g_autoptr(GError) revoke_error = NULL;

  /* They may have been stored just after the removal deleted them. */
  if (!goa_utils_delete_credentials_for_account_sync (provider, goa_object_peek_account (object), NULL, &delete_error))
    g_warning ("Deleting the tokens of a removed mail account failed: %s", delete_error->message);

  if (refresh_token != NULL && can_revoke (account)
      && !revoke_token (account, refresh_token, NULL, &revoke_error))
    g_warning ("Revoking the sign-in of a removed mail account failed: %s", revoke_error->message);
}

static char *
get_access_token_sync (GoaProvider   *provider,
                       GoaObject     *object,
                       gint          *out_expires_in,
                       GCancellable  *cancellable,
                       GError       **error)
{
  TokenState *state = token_state_for (object);
  g_autoptr(AccountServer) account = NULL;
  g_autofree char *access_token = NULL;
  g_autofree char *refresh_token = NULL;

  if (token_state_begin (state))
    {
      /* First, because a removal that does not wait deletes it. */
      account = account_server_new (object);
      access_token = get_access_token_busy (provider, object, state, account, &refresh_token,
                                            out_expires_in, cancellable, error);
      if (token_state_end (state))
        return g_steal_pointer (&access_token);

      finish_removal (provider, object, account, refresh_token);
      g_clear_error (error);
    }

  /* Not GOA_ERROR_NOT_AUTHORIZED: there is nothing left to sign in to. */
  g_set_error (error, GOA_ERROR, GOA_ERROR_FAILED, _("The account was removed"));
  return NULL;
}

/* This does not ask the mail servers: a token they refuse early shows up
 * when a mail app connects.
 */
static gboolean
ensure_credentials_sync (GoaProvider   *provider,
                         GoaObject     *object,
                         gint          *out_expires_in,
                         GCancellable  *cancellable,
                         GError       **error)
{
  gint expires_in = 0;
  g_autofree char *access_token = get_access_token_sync (provider, object, &expires_in, cancellable, error);

  if (access_token == NULL)
    return FALSE;

  if (out_expires_in != NULL)
    *out_expires_in = expires_in;
  return TRUE;
}

/* Runs in a thread of its own, per D-Bus call. */
static gboolean
on_handle_get_access_token (GoaOAuth2Based        *interface,
                            GDBusMethodInvocation *invocation,
                            gpointer               user_data)
{
  /* A reference, because the account may be removed meanwhile. */
  g_autoptr(GDBusObject) object = g_dbus_interface_dup_object (G_DBUS_INTERFACE (interface));
  g_autoptr(GoaProvider) provider = goa_provider_get_for_provider_type (GOA_MAIL_OAUTH_NAME);
  g_autofree char *access_token = NULL;
  GError *error = NULL;
  gint expires_in = 0;

  if (object == NULL)
    {
      g_dbus_method_invocation_return_error (invocation, GOA_ERROR, GOA_ERROR_FAILED,
                                             _("The account was removed"));
      return TRUE;
    }

  access_token = get_access_token_sync (provider, GOA_OBJECT (object), &expires_in, NULL, &error);
  if (access_token == NULL)
    g_dbus_method_invocation_take_error (invocation, error);
  else
    goa_oauth2_based_complete_get_access_token (interface, invocation, access_token, expires_in);

  return TRUE;
}

/* ---------------------------------------------------------------------------------------------------- */

/* The address to export for @feature, or NULL when it is off. An account
 * without an address has none, whatever its switch says. The key file is
 * checked again, because consumers send the access token there.
 */
static char *
dup_enabled_dav_uri (GKeyFile            *goa_conf,
                     GKeyFile            *key_file,
                     const char          *group,
                     GoaProviderFeatures  feature,
                     const char          *enabled_key,
                     const char          *uri_key)
{
  g_autofree char *issuer = NULL;
  g_autofree char *stored = NULL;

  if (!goa_util_provider_feature_is_enabled (goa_conf, GOA_MAIL_OAUTH_NAME, feature)
      || !g_key_file_get_boolean (key_file, group, enabled_key, NULL))
    return NULL;

  issuer = g_key_file_get_string (key_file, group, "Issuer", NULL);
  stored = g_key_file_get_string (key_file, group, uri_key, NULL);
  return goa_mail_oauth_dav_uri_from_input (issuer, stored, NULL);
}

static gboolean
build_object (GoaProvider         *provider,
              GoaObjectSkeleton   *object,
              GKeyFile            *key_file,
              const gchar         *group,
              GDBusConnection     *connection,
              gboolean             just_added,
              GError             **error)
{
  g_autoptr(GoaAccount) account = NULL;
  g_autoptr(GoaOAuth2Based) oauth2_based = NULL;
  g_autoptr(GoaMail) mail = NULL;
  g_autoptr(GKeyFile) goa_conf = NULL;
  g_autofree char *client_id = NULL;
  g_autofree char *caldav_uri = NULL;
  g_autofree char *carddav_uri = NULL;
  gboolean mail_enabled;

  if (!GOA_PROVIDER_CLASS (goa_mail_oauth_provider_parent_class)->build_object (provider, object, key_file, group,
                                                                                connection, just_added, error))
    return FALSE;

  account = goa_object_get_account (GOA_OBJECT (object));

  /* org.gnome.OnlineAccounts.OAuth2Based: GetAccessToken refreshes. */
  client_id = g_key_file_get_string (key_file, group, "ClientId", NULL);
  oauth2_based = goa_object_get_oauth2_based (GOA_OBJECT (object));
  if (oauth2_based == NULL)
    {
      oauth2_based = goa_oauth2_based_skeleton_new ();
      g_dbus_interface_skeleton_set_flags (G_DBUS_INTERFACE_SKELETON (oauth2_based),
                                           G_DBUS_INTERFACE_SKELETON_FLAGS_HANDLE_METHOD_INVOCATIONS_IN_THREAD);
      g_signal_connect (oauth2_based, "handle-get-access-token",
                        G_CALLBACK (on_handle_get_access_token), NULL);
      goa_object_skeleton_set_oauth2_based (object, oauth2_based);
    }
  goa_oauth2_based_set_client_id (oauth2_based, client_id != NULL ? client_id : "");
  goa_oauth2_based_set_client_secret (oauth2_based, "");

  /* org.gnome.OnlineAccounts.Mail */
  goa_conf = goa_util_open_goa_conf ();
  mail_enabled = goa_util_provider_feature_is_enabled (goa_conf, GOA_MAIL_OAUTH_NAME, GOA_PROVIDER_FEATURE_MAIL)
                 && g_key_file_get_boolean (key_file, group, "MailEnabled", NULL);
  mail = goa_object_get_mail (GOA_OBJECT (object));
  if (mail_enabled && mail == NULL)
    {
      g_autofree char *imap_host = g_key_file_get_string (key_file, group, "ImapHost", NULL);
      g_autofree char *smtp_host = g_key_file_get_string (key_file, group, "SmtpHost", NULL);
      const char *address = goa_account_get_identity (account);

      /* TLS from the first byte, on ports 993 and 465. smtp-auth-xoauth2 is
       * how mail apps recognise an account that has a token and no
       * password; the servers of this profile want SASL OAUTHBEARER.
       */
      mail = goa_mail_skeleton_new ();
      g_object_set (mail,
                    "name",                   goa_account_get_presentation_identity (account),
                    "email-address",          address,
                    "imap-supported",         TRUE,
                    "imap-host",              imap_host != NULL ? imap_host : "",
                    "imap-user-name",         address,
                    "imap-use-ssl",           TRUE,
                    "imap-use-tls",           FALSE,
                    "imap-accept-ssl-errors", FALSE,
                    "smtp-supported",         TRUE,
                    "smtp-host",              smtp_host != NULL ? smtp_host : "",
                    "smtp-user-name",         address,
                    "smtp-use-auth",          TRUE,
                    "smtp-auth-xoauth2",      TRUE,
                    "smtp-use-ssl",           TRUE,
                    "smtp-use-tls",           FALSE,
                    "smtp-accept-ssl-errors", FALSE,
                    NULL);
      goa_object_skeleton_set_mail (object, mail);
    }
  else if (!mail_enabled && mail != NULL)
    goa_object_skeleton_set_mail (object, NULL);

  /* org.gnome.OnlineAccounts.Calendar and .Contacts */
  caldav_uri = dup_enabled_dav_uri (goa_conf, key_file, group, GOA_PROVIDER_FEATURE_CALENDAR,
                                    "CalendarEnabled", "CalDavUri");
  goa_object_skeleton_attach_calendar (object, caldav_uri, caldav_uri != NULL, FALSE);
  carddav_uri = dup_enabled_dav_uri (goa_conf, key_file, group, GOA_PROVIDER_FEATURE_CONTACTS,
                                     "ContactsEnabled", "CardDavUri");
  goa_object_skeleton_attach_contacts (object, carddav_uri, carddav_uri != NULL, FALSE);

  if (just_added)
    {
      goa_account_set_mail_disabled (account, !mail_enabled);
      goa_account_set_calendar_disabled (account, caldav_uri == NULL);
      goa_account_set_contacts_disabled (account, carddav_uri == NULL);
      g_signal_connect (account, "notify::mail-disabled",
                        G_CALLBACK (goa_util_account_notify_property_cb),
                        (gpointer) "MailEnabled");
      g_signal_connect (account, "notify::calendar-disabled",
                        G_CALLBACK (goa_util_account_notify_property_cb),
                        (gpointer) "CalendarEnabled");
      g_signal_connect (account, "notify::contacts-disabled",
                        G_CALLBACK (goa_util_account_notify_property_cb),
                        (gpointer) "ContactsEnabled");
    }

  return TRUE;
}

/* ---------------------------------------------------------------------------------------------------- */
/* Sign-in, in a worker thread */

typedef struct
{
  char *address;
  char *issuer;
  char *imap_host;
  char *smtp_host;
  char *caldav_uri;         /* NULL for no calendar */
  char *carddav_uri;        /* NULL for no contacts */

  /* results */
  GoaMailOAuthServer *server;
  GoaMatrixTokens *tokens;
  char *client_id;
  char *scope;
} SignIn;

static void
sign_in_free (gpointer data)
{
  SignIn *self = data;

  g_free (self->address);
  g_free (self->issuer);
  g_free (self->imap_host);
  g_free (self->smtp_host);
  g_free (self->caldav_uri);
  g_free (self->carddav_uri);
  goa_mail_oauth_server_free (self->server);
  goa_matrix_tokens_free (self->tokens);
  g_free (self->client_id);
  g_free (self->scope);
  g_free (self);
}

static gboolean
launch_uri_in_main (gpointer data)
{
  g_autofree char *uri = data;

  g_app_info_launch_default_for_uri_async (uri, NULL, NULL, NULL, NULL);
  return G_SOURCE_REMOVE;
}

static void
sign_in_thread (GTask        *task,
                gpointer      source_object,
                gpointer      task_data,
                GCancellable *cancellable)
{
  SignIn *data = task_data;
  const char *hosts[] = { data->imap_host, data->smtp_host, NULL };
  g_autoptr(GoaMailOAuthSignIn) flow = NULL;
  GError *error = NULL;

  data->server = goa_mail_oauth_discover (data->issuer, cancellable, &error);
  if (data->server == NULL)
    goto fail;

  /* This refuses hosts and addresses that do not belong to the server, and
   * a server without the scopes for them, before anything is registered or
   * shown.
   */
  flow = goa_mail_oauth_sign_in_new (data->server, hosts, data->caldav_uri, data->carddav_uri,
                                     data->address, cancellable, &error);
  if (flow == NULL)
    goto fail;

  g_main_context_invoke (NULL, launch_uri_in_main,
                         g_strdup (goa_mail_oauth_sign_in_get_authorization_uri (flow)));

  data->tokens = goa_mail_oauth_sign_in_finish (flow, SIGN_IN_TIMEOUT_SECONDS, cancellable, &error);
  if (data->tokens == NULL)
    goto fail;

  data->client_id = g_strdup (goa_mail_oauth_sign_in_get_client_id (flow));
  data->scope = g_strdup (goa_mail_oauth_sign_in_get_scope (flow));
  g_task_return_boolean (task, TRUE);
  return;

 fail:
  g_task_return_error (task, error);
}

/* ---------------------------------------------------------------------------------------------------- */
/* The dialog */

typedef struct
{
  GoaProviderDialog *dialog;
  GoaClient *client;
  GoaObject *object;        /* re-authentication only */
  GCancellable *cancellable;
  GtkWidget *address;
  GtkWidget *issuer;
  GtkWidget *imap_host;
  GtkWidget *smtp_host;
  GtkWidget *caldav_uri;
  GtkWidget *carddav_uri;
  GoaAccountPreset *preset; /* an account group's, else NULL */
} AccountData;

static void
account_data_free (gpointer user_data)
{
  AccountData *data = user_data;

  g_cancellable_cancel (data->cancellable);
  g_clear_object (&data->cancellable);
  g_clear_object (&data->dialog);
  g_clear_object (&data->client);
  g_clear_object (&data->object);
  goa_account_preset_free (data->preset);
  g_free (data);
}

/* FALSE when there is text and it is not an address to use. No text is no
 * address.
 */
static gboolean
read_dav (const char  *input,
          const char  *issuer,
          char       **out_uri)
{
  g_autofree char *text = g_strstrip (g_strdup (input != NULL ? input : ""));

  if (*text == '\0')
    return TRUE;

  *out_uri = goa_mail_oauth_dav_uri_from_input (issuer, text, NULL);
  return *out_uri != NULL;
}

/* The sign-in for these values, or NULL when they cannot be right. */
static SignIn *
sign_in_new (const char *address_input,
             const char *issuer_input,
             const char *imap_input,
             const char *smtp_input,
             const char *caldav_input,
             const char *carddav_input)
{
  g_autofree char *address = g_strstrip (g_strdup (address_input != NULL ? address_input : ""));
  g_autofree char *issuer = g_strstrip (g_strdup (issuer_input != NULL ? issuer_input : ""));
  g_autofree char *imap_host = goa_mail_oauth_host_from_input (imap_input, NULL);
  g_autofree char *smtp_host = goa_mail_oauth_host_from_input (smtp_input, NULL);
  g_autofree char *caldav_uri = NULL;
  g_autofree char *carddav_uri = NULL;
  SignIn *sign_in;

  if (!goa_utils_parse_email_address (address, NULL, NULL)
      || !goa_mail_oauth_endpoint_is_safe (issuer, issuer)
      || imap_host == NULL || smtp_host == NULL
      || !read_dav (caldav_input, issuer, &caldav_uri)
      || !read_dav (carddav_input, issuer, &carddav_uri))
    return NULL;

  sign_in = g_new0 (SignIn, 1);
  sign_in->address = g_steal_pointer (&address);
  sign_in->issuer = g_steal_pointer (&issuer);
  sign_in->imap_host = g_steal_pointer (&imap_host);
  sign_in->smtp_host = g_steal_pointer (&smtp_host);
  sign_in->caldav_uri = g_steal_pointer (&caldav_uri);
  sign_in->carddav_uri = g_steal_pointer (&carddav_uri);
  return sign_in;
}

static SignIn *
sign_in_new_from_entries (AccountData *data)
{
  return sign_in_new (gtk_editable_get_text (GTK_EDITABLE (data->address)),
                      gtk_editable_get_text (GTK_EDITABLE (data->issuer)),
                      gtk_editable_get_text (GTK_EDITABLE (data->imap_host)),
                      gtk_editable_get_text (GTK_EDITABLE (data->smtp_host)),
                      gtk_editable_get_text (GTK_EDITABLE (data->caldav_uri)),
                      gtk_editable_get_text (GTK_EDITABLE (data->carddav_uri)));
}

static void
on_entry_changed (GtkEditable *editable,
                  AccountData *data)
{
  SignIn *sign_in = sign_in_new_from_entries (data);

  goa_provider_dialog_set_state (data->dialog, sign_in != NULL ? GOA_DIALOG_READY : GOA_DIALOG_IDLE);
  g_clear_pointer (&sign_in, sign_in_free);
}

static void
fill_entry (GtkWidget  *entry,
            const char *text)
{
  gtk_editable_set_text (GTK_EDITABLE (entry), text != NULL ? text : "");
  gtk_editable_set_editable (GTK_EDITABLE (entry), FALSE);
}

static void
create_account_details_ui (AccountData *data)
{
  GoaProviderDialog *dialog = data->dialog;
  GtkWidget *group;

  goa_provider_dialog_add_page (dialog,
                                _("Mail (OAuth)"),
                                _("Sign in to a mail server that supports open sign-in. Its sign-in page "
                                  "opens in your web browser."));

  group = goa_provider_dialog_add_group (dialog, NULL);
  data->address = goa_provider_dialog_add_entry (dialog, group, _("_Email Address"));
  data->issuer = goa_provider_dialog_add_entry (dialog, group, _("Sign-in _Service"));
  goa_provider_dialog_add_description (dialog, data->issuer,
                                       _("The address your mail provider gives, for example https://auth.example.org"));

  group = goa_provider_dialog_add_group (dialog, NULL);
  data->imap_host = goa_provider_dialog_add_entry (dialog, group, _("_IMAP Server"));
  data->smtp_host = goa_provider_dialog_add_entry (dialog, group, _("S_MTP Server"));

  group = goa_provider_dialog_add_group (dialog, NULL);
  data->caldav_uri = goa_provider_dialog_add_entry (dialog, group, _("Calendar (CalDAV)"));
  data->carddav_uri = goa_provider_dialog_add_entry (dialog, group, _("Contacts (CardDAV)"));
  goa_provider_dialog_add_description (dialog, data->carddav_uri,
                                       _("Optional addresses, for example https://dav.example.org"));

  if (data->object != NULL)
    {
      /* The same account, so none of this can change. */
      g_autofree char *issuer = goa_util_lookup_keyfile_string (data->object, "Issuer");
      g_autofree char *imap_host = goa_util_lookup_keyfile_string (data->object, "ImapHost");
      g_autofree char *smtp_host = goa_util_lookup_keyfile_string (data->object, "SmtpHost");
      g_autofree char *caldav_uri = goa_util_lookup_keyfile_string (data->object, "CalDavUri");
      g_autofree char *carddav_uri = goa_util_lookup_keyfile_string (data->object, "CardDavUri");

      fill_entry (data->address, goa_account_get_identity (goa_object_peek_account (data->object)));
      fill_entry (data->issuer, issuer);
      fill_entry (data->imap_host, imap_host);
      fill_entry (data->smtp_host, smtp_host);
      fill_entry (data->caldav_uri, caldav_uri);
      fill_entry (data->carddav_uri, carddav_uri);
      on_entry_changed (NULL, data);
      return;
    }

  if (data->preset != NULL)
    {
      /* The hosts the person confirmed. */
      fill_entry (data->address, data->preset->address);
      fill_entry (data->issuer, data->preset->issuer);
      fill_entry (data->imap_host, data->preset->imap_host);
      fill_entry (data->smtp_host, data->preset->smtp_host);
      fill_entry (data->caldav_uri, data->preset->caldav_uri);
      fill_entry (data->carddav_uri, data->preset->carddav_uri);
      on_entry_changed (NULL, data);
      return;
    }

  g_signal_connect (data->address, "changed", G_CALLBACK (on_entry_changed), data);
  g_signal_connect (data->issuer, "changed", G_CALLBACK (on_entry_changed), data);
  g_signal_connect (data->imap_host, "changed", G_CALLBACK (on_entry_changed), data);
  g_signal_connect (data->smtp_host, "changed", G_CALLBACK (on_entry_changed), data);
  g_signal_connect (data->caldav_uri, "changed", G_CALLBACK (on_entry_changed), data);
  g_signal_connect (data->carddav_uri, "changed", G_CALLBACK (on_entry_changed), data);
}

static const char *
revocation_endpoint_or_empty (const GoaMailOAuthServer *server)
{
  return server->revocation_endpoint != NULL ? server->revocation_endpoint : "";
}

static GVariant *
build_details (SignIn                 *sign_in,
               const GoaAccountPreset *preset)
{
  GVariantBuilder details;

  g_variant_builder_init (&details, G_VARIANT_TYPE ("a{ss}"));
  g_variant_builder_add (&details, "{ss}", "Issuer", sign_in->server->issuer);
  g_variant_builder_add (&details, "{ss}", "TokenEndpoint", sign_in->server->token_endpoint);
  g_variant_builder_add (&details, "{ss}", "RevocationEndpoint", revocation_endpoint_or_empty (sign_in->server));
  g_variant_builder_add (&details, "{ss}", "Scope", sign_in->scope);
  g_variant_builder_add (&details, "{ss}", "ClientId", sign_in->client_id);
  g_variant_builder_add (&details, "{ss}", "ImapHost", sign_in->imap_host);
  g_variant_builder_add (&details, "{ss}", "SmtpHost", sign_in->smtp_host);
  g_variant_builder_add (&details, "{ss}", "MailEnabled", "true");
  if (sign_in->caldav_uri != NULL)
    g_variant_builder_add (&details, "{ss}", "CalDavUri", sign_in->caldav_uri);
  g_variant_builder_add (&details, "{ss}", "CalendarEnabled", sign_in->caldav_uri != NULL ? "true" : "false");
  if (sign_in->carddav_uri != NULL)
    g_variant_builder_add (&details, "{ss}", "CardDavUri", sign_in->carddav_uri);
  g_variant_builder_add (&details, "{ss}", "ContactsEnabled", sign_in->carddav_uri != NULL ? "true" : "false");
  goa_account_preset_add_details (preset, &details);
  return g_variant_builder_end (&details);
}

static void
start_sign_in (GTask               *task,
               SignIn              *sign_in,
               GAsyncReadyCallback  callback)
{
  AccountData *data = g_task_get_task_data (task);
  g_autoptr(GTask) worker = NULL;

  worker = g_task_new (g_task_get_source_object (task), data->cancellable, callback, g_object_ref (task));
  g_task_set_task_data (worker, sign_in, sign_in_free);
  g_task_run_in_thread (worker, sign_in_thread);
}

static void
add_account_credentials_cb (GoaManager   *manager,
                            GAsyncResult *res,
                            gpointer      user_data)
{
  g_autoptr(GTask) task = G_TASK (user_data);
  AccountData *data = g_task_get_task_data (task);
  g_autofree char *object_path = NULL;
  GDBusObject *object;
  GError *error = NULL;

  if (!goa_manager_call_add_account_finish (manager, &object_path, res, &error))
    {
      goa_provider_task_return_error (task, error);
      return;
    }

  object = g_dbus_object_manager_get_object (goa_client_get_object_manager (data->client), object_path);
  goa_provider_task_return_account (task, GOA_OBJECT (object));
}

static void
add_account_sign_in_cb (GObject      *source,
                        GAsyncResult *result,
                        gpointer      user_data)
{
  g_autoptr(GTask) task = G_TASK (user_data);
  GoaProvider *provider = g_task_get_source_object (task);
  AccountData *data = g_task_get_task_data (task);
  SignIn *sign_in = g_task_get_task_data (G_TASK (result));
  g_autoptr(GError) error = NULL;

  if (!g_task_propagate_boolean (G_TASK (result), &error))
    {
      if (goa_provider_dialog_get_state (data->dialog) == GOA_DIALOG_DONE)
        return;
      /* Nothing in a preset's dialog can be changed to try again. */
      if (data->preset != NULL)
        goa_provider_task_return_error (task, g_steal_pointer (&error));
      else
        goa_provider_dialog_report_error (data->dialog, error);
      return;
    }

  goa_manager_call_add_account (goa_client_get_manager (data->client),
                                goa_provider_get_provider_type (provider),
                                sign_in->address,
                                sign_in->address,
                                build_credentials (sign_in->tokens),
                                build_details (sign_in, data->preset),
                                data->cancellable,
                                (GAsyncReadyCallback) add_account_credentials_cb,
                                g_object_ref (task));
}

static void
add_account_action_cb (GoaProviderDialog *dialog,
                       GParamSpec        *pspec,
                       GTask             *task)
{
  AccountData *data = g_task_get_task_data (task);
  SignIn *sign_in;
  GError *error = NULL;

  if (goa_provider_dialog_get_state (dialog) == GOA_DIALOG_DONE)
    g_cancellable_cancel (data->cancellable);
  if (goa_provider_dialog_get_state (dialog) != GOA_DIALOG_BUSY)
    return;

  sign_in = sign_in_new_from_entries (data);
  g_return_if_fail (sign_in != NULL);

  if (!goa_utils_check_duplicate (data->client, sign_in->address, sign_in->address, GOA_MAIL_OAUTH_NAME,
                                  (GoaPeekInterfaceFunc) goa_object_peek_oauth2_based, &error))
    {
      sign_in_free (sign_in);
      goa_provider_task_return_error (task, error);
      return;
    }

  start_sign_in (task, sign_in, add_account_sign_in_cb);
}

static void
add_account (GoaProvider         *provider,
             GoaClient           *client,
             GtkWidget           *parent,
             GCancellable        *cancellable,
             GAsyncReadyCallback  callback,
             gpointer             user_data)
{
  g_autoptr(GTask) task = NULL;
  g_autoptr(GoaAccountPreset) preset = goa_account_preset_take (G_OBJECT (provider));
  AccountData *data;

  if (preset != NULL)
    {
      /* Values the dialog would refuse would leave it with nothing to do. */
      SignIn *sign_in = sign_in_new (preset->address, preset->issuer, preset->imap_host,
                                     preset->smtp_host, preset->caldav_uri, preset->carddav_uri);

      if (sign_in == NULL)
        {
          g_task_report_new_error (provider, callback, user_data, add_account,
                                   G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                                   _("The mail settings found for %s cannot be used"),
                                   preset->address);
          return;
        }
      sign_in_free (sign_in);
    }

  data = g_new0 (AccountData, 1);
  data->dialog = g_object_ref (goa_provider_dialog_new (provider, client, parent));
  data->client = g_object_ref (client);
  data->cancellable = g_cancellable_new ();
  data->preset = g_steal_pointer (&preset);

  task = g_task_new (provider, cancellable, callback, user_data);
  g_task_set_check_cancellable (task, FALSE);
  g_task_set_source_tag (task, add_account);
  g_task_set_task_data (task, data, account_data_free);

  create_account_details_ui (data);
  g_signal_connect_object (data->dialog, "notify::state",
                           G_CALLBACK (add_account_action_cb), task, G_CONNECT_DEFAULT);
  goa_provider_task_run_in_dialog (task, data->dialog);
}

/* ---------------------------------------------------------------------------------------------------- */
/* Re-authentication: the same address, issuer, hosts, and CalDAV and CardDAV
 * addresses, with a new client registration and new tokens.
 */

static void
refresh_account_ensure_cb (GoaAccount   *account,
                           GAsyncResult *result,
                           gpointer      user_data)
{
  g_autoptr(GTask) task = G_TASK (user_data);
  GError *error = NULL;

  if (!goa_account_call_ensure_credentials_finish (account, NULL, result, &error))
    {
      goa_provider_task_return_error (task, error);
      return;
    }

  g_task_return_boolean (task, TRUE);
}

static void
refresh_account_sign_in_cb (GObject      *source,
                            GAsyncResult *result,
                            gpointer      user_data)
{
  g_autoptr(GTask) task = G_TASK (user_data);
  GoaProvider *provider = g_task_get_source_object (task);
  AccountData *data = g_task_get_task_data (task);
  SignIn *sign_in = g_task_get_task_data (G_TASK (result));
  GoaAccount *account = goa_object_peek_account (data->object);
  g_autoptr(GError) error = NULL;

  if (!g_task_propagate_boolean (G_TASK (result), &error))
    {
      if (goa_provider_dialog_get_state (data->dialog) != GOA_DIALOG_DONE)
        goa_provider_dialog_report_error (data->dialog, error);
      return;
    }

  /* The tokens first: when that fails, the account is as it was. Until the
   * client id follows, nothing refreshes, because the access token is new.
   */
  if (!goa_utils_store_credentials_for_object_sync (provider, data->object, build_credentials (sign_in->tokens),
                                                    data->cancellable, &error))
    {
      goa_provider_task_return_error (task, g_steal_pointer (&error));
      return;
    }

  goa_utils_keyfile_set_string (account, "TokenEndpoint", sign_in->server->token_endpoint);
  goa_utils_keyfile_set_string (account, "RevocationEndpoint", revocation_endpoint_or_empty (sign_in->server));
  goa_utils_keyfile_set_string (account, "Scope", sign_in->scope);
  goa_utils_keyfile_set_string (account, "ClientId", sign_in->client_id);

  goa_account_call_ensure_credentials (account, data->cancellable,
                                       (GAsyncReadyCallback) refresh_account_ensure_cb,
                                       g_steal_pointer (&task));
}

static void
refresh_account_action_cb (GoaProviderDialog *dialog,
                           GParamSpec        *pspec,
                           GTask             *task)
{
  AccountData *data = g_task_get_task_data (task);
  SignIn *sign_in;

  if (goa_provider_dialog_get_state (dialog) == GOA_DIALOG_DONE)
    g_cancellable_cancel (data->cancellable);
  if (goa_provider_dialog_get_state (dialog) != GOA_DIALOG_BUSY)
    return;

  sign_in = sign_in_new_from_entries (data);
  g_return_if_fail (sign_in != NULL);
  start_sign_in (task, sign_in, refresh_account_sign_in_cb);
}

static void
refresh_account (GoaProvider         *provider,
                 GoaClient           *client,
                 GoaObject           *object,
                 GtkWidget           *parent,
                 GCancellable        *cancellable,
                 GAsyncReadyCallback  callback,
                 gpointer             user_data)
{
  g_autoptr(GTask) task = NULL;
  AccountData *data = g_new0 (AccountData, 1);

  data->dialog = g_object_ref (goa_provider_dialog_new (provider, client, parent));
  data->client = g_object_ref (client);
  data->object = g_object_ref (object);
  data->cancellable = g_cancellable_new ();

  task = g_task_new (provider, cancellable, callback, user_data);
  g_task_set_check_cancellable (task, FALSE);
  g_task_set_source_tag (task, refresh_account);
  g_task_set_task_data (task, data, account_data_free);

  create_account_details_ui (data);
  g_signal_connect_object (data->dialog, "notify::state",
                           G_CALLBACK (refresh_account_action_cb), task, G_CONNECT_DEFAULT);
  goa_provider_task_run_in_dialog (task, data->dialog);
}

/* ---------------------------------------------------------------------------------------------------- */
/* Removal revokes the refresh token, and with it the access tokens. It never
 * fails: an unreachable server must not keep an account the person removed.
 */

static gboolean
revoke_timeout_cb (gpointer user_data)
{
  g_cancellable_cancel (user_data);
  return G_SOURCE_REMOVE;
}

static gboolean
revoke_sync (GoaProvider   *provider,
             GoaObject     *object,
             TokenState    *state,
             GCancellable  *cancellable,
             GError       **error)
{
  g_autoptr(AccountServer) account = account_server_new (object);
  g_autoptr(GVariant) credentials = NULL;
  g_autofree char *refresh_token = NULL;
  g_autoptr(GError) lookup_error = NULL;

  if (!can_revoke (account))
    return TRUE;

  credentials = goa_utils_lookup_credentials_sync (provider, object, cancellable, &lookup_error);
  refresh_token = dup_refresh_token (state, credentials);
  if (refresh_token == NULL)
    {
      if (credentials != NULL)
        return TRUE;
      g_propagate_error (error, g_steal_pointer (&lookup_error));
      return FALSE;
    }

  return revoke_token (account, refresh_token, cancellable, error);
}

static void
remove_account_thread (GTask        *task,
                       gpointer      source_object,
                       gpointer      task_data,
                       GCancellable *cancellable)
{
  GoaObject *object = task_data;
  TokenState *state = token_state_for (object);
  g_autoptr(GError) error = NULL;

  if (!token_state_begin_removal (state))
    g_debug ("A refresh is under way and will revoke the sign-in of the removed mail account");
  else if (!revoke_sync (source_object, object, state, cancellable, &error))
    g_warning ("Revoking the sign-in of a removed mail account failed: %s", error->message);

  g_task_return_boolean (task, TRUE);
}

static void
remove_account (GoaProvider          *provider,
                GoaObject            *object,
                GCancellable         *cancellable,
                GAsyncReadyCallback   callback,
                gpointer              user_data)
{
  /* For the whole of it, the keyring too. @cancellable would add nothing
   * to a wait this short.
   */
  g_autoptr(GCancellable) timeout = g_cancellable_new ();
  g_autoptr(GTask) task = g_task_new (provider, timeout, callback, user_data);

  g_task_set_check_cancellable (task, FALSE);
  g_task_set_source_tag (task, remove_account);
  g_task_set_task_data (task, g_object_ref (object), g_object_unref);
  /* Harmless when the revocation is done before. */
  g_timeout_add_seconds_full (G_PRIORITY_DEFAULT, REVOKE_TIMEOUT_SECONDS, revoke_timeout_cb,
                              g_object_ref (timeout), g_object_unref);
  g_task_run_in_thread (task, remove_account_thread);
}

static gboolean
remove_account_finish (GoaProvider   *provider,
                       GAsyncResult  *result,
                       GError       **error)
{
  return g_task_propagate_boolean (G_TASK (result), error);
}

/* ---------------------------------------------------------------------------------------------------- */

static void
goa_mail_oauth_provider_init (GoaMailOAuthProvider *self)
{
}

static void
goa_mail_oauth_provider_class_init (GoaMailOAuthProviderClass *klass)
{
  GoaProviderClass *provider_class = GOA_PROVIDER_CLASS (klass);

  provider_class->get_provider_type       = get_provider_type;
  provider_class->get_provider_name       = get_provider_name;
  provider_class->get_provider_group      = get_provider_group;
  provider_class->get_provider_features   = get_provider_features;
  provider_class->get_provider_icon       = get_provider_icon;
  provider_class->build_object            = build_object;
  provider_class->ensure_credentials_sync = ensure_credentials_sync;
  provider_class->add_account             = add_account;
  provider_class->refresh_account         = refresh_account;
  provider_class->remove_account          = remove_account;
  provider_class->remove_account_finish   = remove_account_finish;
}
