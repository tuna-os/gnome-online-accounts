/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */

/*
 * A Matrix account, signed in through the Matrix OAuth 2.0 API (spec v1.15
 * and later: MSC3861, MSC2964-2967, MSC4254). Works with the Matrix
 * Authentication Service and with Spindle's built-in provider.
 *
 * - Sign-in: discovery, dynamic registration as a native client, the
 *   authorization-code grant with PKCE S256 in the system browser, and an
 *   RFC 8252 loopback redirect (goamatrixauth.c). Upstream's goa-oauth2://
 *   redirect cannot be used: MAS accepts a private-use scheme only when it
 *   is the reverse DNS of the client_uri host.
 * - The account owns one Matrix device with a client-chosen id; its token
 *   is never meant to be a chat client's device (one Olm identity per
 *   device). GetAccessToken refreshes it; removing the account revokes it.
 * - org.gnome.OnlineAccounts.Matrix publishes UserId, HomeserverUrl,
 *   DeviceId and AccountManagementUrl.
 *
 * TunaOS addition (tuna-os/tuna-desktop#1546); not in upstream GOA.
 */

#include "config.h"

#include <glib/gi18n-lib.h>

#include "goaaccountpreset.h"
#include "goamatrixauth.h"
#include "goaprovider.h"
#include "goaproviderdialog.h"
#include "goautils.h"

#include "goamatrixprovider.h"

/* Sign-in waits this long for the browser to come back. */
#define SIGN_IN_TIMEOUT_SECONDS (10 * 60)
/* Refresh when the token has less than this left. */

struct _GoaMatrixProvider
{
  GoaProvider parent_instance;
};

G_DEFINE_TYPE_WITH_CODE (GoaMatrixProvider, goa_matrix_provider, GOA_TYPE_PROVIDER,
                         goa_provider_ensure_extension_points_registered ();
                         g_io_extension_point_implement (GOA_PROVIDER_EXTENSION_POINT_NAME,
                                                         g_define_type_id,
                                                         GOA_MATRIX_NAME,
                                                         0));

G_LOCK_DEFINE_STATIC (token_lock_create);

/* ---------------------------------------------------------------------------------------------------- */

static const gchar *
get_provider_type (GoaProvider *provider)
{
  return GOA_MATRIX_NAME;
}

static gchar *
get_provider_name (GoaProvider *provider,
                   GoaObject   *object)
{
  return g_strdup (_("Matrix"));
}

static GoaProviderGroup
get_provider_group (GoaProvider *provider)
{
  return GOA_PROVIDER_GROUP_BRANDED;
}

static GoaProviderFeatures
get_provider_features (GoaProvider *provider)
{
  return GOA_PROVIDER_FEATURE_BRANDED | GOA_PROVIDER_FEATURE_CHAT;
}

static GIcon *
get_provider_icon (GoaProvider *provider,
                   GoaObject   *object)
{
  /* No icon theme has goa-account-matrix or goa-account: without a name
   * that exists, Settings shows an empty space for the provider and the
   * account. Fall back to a chat glyph Adwaita has.
   */
  const char *names[] = { "goa-account-matrix", "chat-message-new-symbolic", NULL };

  return g_themed_icon_new_from_names ((char **) names, -1);
}

/* ---------------------------------------------------------------------------------------------------- */
/* Tokens: one refresh at a time per account, in goa-daemon. */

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
  if (tokens->refresh_token != NULL)
    g_variant_builder_add (&builder, "{sv}", "refresh_token", g_variant_new_string (tokens->refresh_token));

  return g_variant_builder_end (&builder);
}

static GMutex *
token_lock_for (GoaObject *object)
{
  GMutex *lock;

  G_LOCK (token_lock_create);
  lock = g_object_get_data (G_OBJECT (object), "goa-matrix-token-lock");
  if (lock == NULL)
    {
      lock = g_new0 (GMutex, 1);
      g_mutex_init (lock);
      g_object_set_data_full (G_OBJECT (object), "goa-matrix-token-lock", lock, g_free);
    }
  G_UNLOCK (token_lock_create);

  return lock;
}

static void
not_authorized (GError **error)
{
  if (error != NULL && *error != NULL)
    {
      (*error)->domain = GOA_ERROR;
      (*error)->code = GOA_ERROR_NOT_AUTHORIZED;
    }
}

static char *
get_access_token_sync (GoaProvider   *provider,
                       GoaObject     *object,
                       gboolean       force_refresh,
                       gint          *out_expires_in,
                       GCancellable  *cancellable,
                       GError       **error)
{
  GMutex *lock = token_lock_for (object);
  g_autoptr(GVariant) credentials = NULL;
  g_autoptr(SoupSession) session = NULL;
  g_autoptr(GoaMatrixTokens) tokens = NULL;
  g_autofree char *access_token = NULL;
  g_autofree char *refresh_token = NULL;
  g_autofree char *token_endpoint = NULL;
  g_autofree char *client_id = NULL;
  gint64 expires_at = 0;
  gint64 lifetime = 0;
  gint expires_in = 0;
  char *ret = NULL;

  g_mutex_lock (lock);

  credentials = goa_utils_lookup_credentials_sync (provider, object, cancellable, error);
  if (credentials == NULL)
    {
      not_authorized (error);
      goto out;
    }

  g_variant_lookup (credentials, "access_token", "s", &access_token);
  g_variant_lookup (credentials, "refresh_token", "s", &refresh_token);
  if (g_variant_lookup (credentials, "access_token_expires_at", "x", &expires_at))
    expires_in = goa_utils_convert_abs_usec_to_duration_sec (expires_at);
  g_variant_lookup (credentials, "access_token_lifetime", "x", &lifetime);

  if (access_token == NULL)
    {
      g_set_error (error, GOA_ERROR, GOA_ERROR_NOT_AUTHORIZED,
                   _("Credentials do not contain access_token"));
      goto out;
    }

  /* A token with no expiry, or with time left, is used as it is. */
  if (!force_refresh && (expires_at == 0 || expires_in > goa_matrix_refresh_margin (lifetime)))
    {
      ret = g_steal_pointer (&access_token);
      goto out;
    }

  if (refresh_token == NULL)
    {
      g_set_error (error, GOA_ERROR, GOA_ERROR_NOT_AUTHORIZED,
                   _("The access token expired and cannot be refreshed"));
      goto out;
    }

  token_endpoint = goa_util_lookup_keyfile_string (object, "TokenEndpoint");
  client_id = goa_util_lookup_keyfile_string (object, "ClientId");
  session = goa_matrix_session_new ();
  tokens = goa_matrix_refresh (session, token_endpoint, client_id, refresh_token, cancellable, error);
  if (tokens == NULL)
    {
      /* invalid_grant: the session is gone and the person must sign in. */
      if (error != NULL && g_error_matches (*error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED))
        not_authorized (error);
      goto out;
    }

  /* Servers SHOULD rotate; keep the old one only if no new one came. */
  if (tokens->refresh_token == NULL)
    tokens->refresh_token = g_steal_pointer (&refresh_token);

  if (!goa_utils_store_credentials_for_object_sync (provider, object, build_credentials (tokens),
                                                    cancellable, error))
    {
      not_authorized (error);
      goto out;
    }

  expires_in = (gint) tokens->expires_in;
  ret = g_strdup (tokens->access_token);

 out:
  if (ret != NULL && out_expires_in != NULL)
    *out_expires_in = expires_in;
  g_mutex_unlock (lock);
  return ret;
}

static gboolean
ensure_credentials_sync (GoaProvider   *provider,
                         GoaObject     *object,
                         gint          *out_expires_in,
                         GCancellable  *cancellable,
                         GError       **error)
{
  g_autofree char *access_token = NULL;
  g_autofree char *homeserver_url = NULL;
  g_autofree char *user_id = NULL;
  g_autoptr(SoupSession) session = NULL;
  g_autoptr(GError) local_error = NULL;
  gint expires_in = 0;

  access_token = get_access_token_sync (provider, object, FALSE, &expires_in, cancellable, error);
  if (access_token == NULL)
    return FALSE;

  /* Ask the server: a token can be revoked long before it expires. */
  homeserver_url = goa_util_lookup_keyfile_string (object, "HomeserverUrl");
  session = goa_matrix_session_new ();
  if (!goa_matrix_whoami (session, homeserver_url, access_token, &user_id, NULL, cancellable, &local_error))
    {
      if (!g_error_matches (local_error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED))
        {
          g_propagate_error (error, g_steal_pointer (&local_error));
          return FALSE;
        }

      /* 401: one forced refresh, then give up and ask for sign-in. */
      g_clear_error (&local_error);
      g_clear_pointer (&access_token, g_free);
      access_token = get_access_token_sync (provider, object, TRUE, &expires_in, cancellable, error);
      if (access_token == NULL
          || !goa_matrix_whoami (session, homeserver_url, access_token, &user_id, NULL, cancellable, error))
        {
          not_authorized (error);
          return FALSE;
        }
    }

  if (g_strcmp0 (user_id, goa_account_get_identity (goa_object_peek_account (object))) != 0)
    {
      g_set_error (error, GOA_ERROR, GOA_ERROR_NOT_AUTHORIZED,
                   _("The token belongs to %s, not to this account"), user_id);
      return FALSE;
    }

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
  GoaObject *object = GOA_OBJECT (g_dbus_interface_get_object (G_DBUS_INTERFACE (interface)));
  g_autoptr(GoaProvider) provider = goa_provider_get_for_provider_type (GOA_MATRIX_NAME);
  g_autofree char *access_token = NULL;
  GError *error = NULL;
  gint expires_in = 0;

  access_token = get_access_token_sync (provider, object, FALSE, &expires_in, NULL, &error);
  if (access_token == NULL)
    g_dbus_method_invocation_take_error (invocation, error);
  else
    goa_oauth2_based_complete_get_access_token (interface, invocation, access_token, expires_in);

  return TRUE;
}

/* ---------------------------------------------------------------------------------------------------- */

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
  g_autoptr(GoaMatrix) matrix = NULL;
  g_autoptr(GoaChat) chat = NULL;
  g_autoptr(GKeyFile) goa_conf = NULL;
  g_autofree char *homeserver_url = NULL;
  g_autofree char *device_id = NULL;
  g_autofree char *client_id = NULL;
  g_autofree char *management = NULL;
  gboolean chat_enabled;

  if (!GOA_PROVIDER_CLASS (goa_matrix_provider_parent_class)->build_object (provider, object, key_file, group,
                                                                            connection, just_added, error))
    return FALSE;

  account = goa_object_get_account (GOA_OBJECT (object));
  homeserver_url = g_key_file_get_string (key_file, group, "HomeserverUrl", NULL);
  device_id = g_key_file_get_string (key_file, group, "DeviceId", NULL);
  client_id = g_key_file_get_string (key_file, group, "ClientId", NULL);
  management = g_key_file_get_string (key_file, group, "AccountManagementUrl", NULL);

  /* org.gnome.OnlineAccounts.Matrix */
  matrix = goa_object_get_matrix (GOA_OBJECT (object));
  if (matrix == NULL)
    {
      matrix = goa_matrix_skeleton_new ();
      goa_object_skeleton_set_matrix (object, matrix);
    }
  g_object_set (matrix,
                "user-id", goa_account_get_identity (account),
                "homeserver-url", homeserver_url != NULL ? homeserver_url : "",
                "device-id", device_id != NULL ? device_id : "",
                "account-management-url", management != NULL ? management : "",
                NULL);

  /* org.gnome.OnlineAccounts.OAuth2Based: GetAccessToken refreshes. */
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

  /* Chat */
  goa_conf = goa_util_open_goa_conf ();
  chat_enabled = goa_util_provider_feature_is_enabled (goa_conf, GOA_MATRIX_NAME, GOA_PROVIDER_FEATURE_CHAT)
                 && g_key_file_get_boolean (key_file, group, "ChatEnabled", NULL);
  chat = goa_object_get_chat (GOA_OBJECT (object));
  if (chat_enabled && chat == NULL)
    {
      chat = goa_chat_skeleton_new ();
      goa_object_skeleton_set_chat (object, chat);
    }
  else if (!chat_enabled && chat != NULL)
    goa_object_skeleton_set_chat (object, NULL);

  if (just_added)
    {
      goa_account_set_chat_disabled (account, !chat_enabled);
      g_signal_connect (account, "notify::chat-disabled",
                        G_CALLBACK (goa_util_account_notify_property_cb),
                        (gpointer) "ChatEnabled");
    }

  return TRUE;
}

/* ---------------------------------------------------------------------------------------------------- */
/* Sign-in, in a worker thread */

typedef struct
{
  char *input;            /* what the person typed */
  char *device_id;        /* reused on re-authentication, else NULL */
  char *expected_user;    /* on re-authentication, else NULL */
  char *login_hint;       /* from a preset, else NULL */
  char *expected_issuer;  /* from a preset, else NULL */

  /* results */
  GoaMatrixServer *server;
  GoaMatrixTokens *tokens;
  char *client_id;
  char *device;
  char *user_id;
} SignIn;

static void
sign_in_free (gpointer data)
{
  SignIn *self = data;

  g_free (self->input);
  g_free (self->device_id);
  g_free (self->expected_user);
  g_free (self->login_hint);
  g_free (self->expected_issuer);
  goa_matrix_server_free (self->server);
  goa_matrix_tokens_free (self->tokens);
  g_free (self->client_id);
  g_free (self->device);
  g_free (self->user_id);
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
  g_autoptr(SoupSession) session = goa_matrix_session_new ();
  g_autoptr(GoaMatrixLoopback) loopback = NULL;
  g_autofree char *state = goa_matrix_generate_state ();
  g_autofree char *verifier = NULL;
  g_autofree char *challenge = NULL;
  g_autofree char *code = NULL;
  g_autofree char *whoami_device = NULL;
  GError *error = NULL;

  data->server = goa_matrix_discover (session, data->input, cancellable, &error);
  if (data->server == NULL)
    goto fail;

  if (!goa_account_preset_check_issuer (data->expected_issuer, data->server->issuer, &error))
    goto fail;

  /* Register the loopback redirect without a port, as the spec requires,
   * and sign in on the port the listener got (RFC 8252 §7.3).
   */
  loopback = goa_matrix_loopback_new (&error);
  if (loopback == NULL)
    goto fail;

  data->client_id = goa_matrix_register_client (session, data->server,
                                                goa_matrix_loopback_get_registered_uri (loopback),
                                                cancellable, &error);
  if (data->client_id == NULL)
    goto fail;

  data->device = data->device_id != NULL ? g_strdup (data->device_id) : goa_matrix_generate_device_id ();
  goa_matrix_generate_pkce (&verifier, &challenge);
  g_main_context_invoke (NULL, launch_uri_in_main,
                         goa_matrix_build_authorization_uri (data->server, data->client_id,
                                                             goa_matrix_loopback_get_redirect_uri (loopback),
                                                             data->device, state, challenge,
                                                             data->expected_user != NULL ? data->expected_user
                                                             : data->login_hint != NULL ? data->login_hint
                                                             : data->input));

  code = goa_matrix_loopback_wait (loopback, state, SIGN_IN_TIMEOUT_SECONDS, cancellable, &error);
  if (code == NULL)
    goto fail;

  data->tokens = goa_matrix_exchange_code (session, data->server, data->client_id,
                                           goa_matrix_loopback_get_redirect_uri (loopback),
                                           code, verifier, cancellable, &error);
  if (data->tokens == NULL)
    goto fail;

  if (!goa_matrix_whoami (session, data->server->homeserver_url, data->tokens->access_token,
                          &data->user_id, &whoami_device, cancellable, &error))
    goto fail;

  if (g_strcmp0 (whoami_device, data->device) != 0)
    {
      g_set_error (&error, GOA_ERROR, GOA_ERROR_FAILED,
                   _("The server signed in device %s, not the requested %s"),
                   whoami_device, data->device);
      goto fail;
    }

  if (data->expected_user != NULL && g_strcmp0 (data->user_id, data->expected_user) != 0)
    {
      g_set_error (&error, GOA_ERROR, GOA_ERROR_FAILED,
                   _("Was asked to sign in as %s, but signed in as %s"),
                   data->expected_user, data->user_id);
      goto fail;
    }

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
  GtkWidget *entry;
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

static void
on_entry_changed (GtkEditable *editable,
                  AccountData *data)
{
  g_autofree char *name = goa_matrix_server_name_from_input (gtk_editable_get_text (editable), NULL);

  goa_provider_dialog_set_state (data->dialog, name != NULL ? GOA_DIALOG_READY : GOA_DIALOG_IDLE);
}

static void
create_account_details_ui (AccountData *data,
                           gboolean     new_account)
{
  GoaProviderDialog *dialog = data->dialog;
  GtkWidget *group;

  goa_provider_dialog_add_page (dialog,
                                _("Matrix"),
                                _("Sign in with your Matrix ID. Your homeserver’s sign-in page opens in "
                                  "your web browser."));

  group = goa_provider_dialog_add_group (dialog, NULL);
  data->entry = goa_provider_dialog_add_entry (dialog, group, _("_Matrix ID"));
  goa_provider_dialog_add_description (dialog, data->entry,
                                       _("For example @alice:example.org, or just the server name"));
  g_signal_connect (data->entry, "changed", G_CALLBACK (on_entry_changed), data);

  if (!new_account)
    {
      gtk_editable_set_text (GTK_EDITABLE (data->entry),
                             goa_account_get_identity (goa_object_peek_account (data->object)));
      gtk_editable_set_editable (GTK_EDITABLE (data->entry), FALSE);
    }
  else if (data->preset != NULL)
    {
      /* The homeserver the person confirmed. "changed" makes the dialog ready. */
      gtk_editable_set_text (GTK_EDITABLE (data->entry), data->preset->server);
      gtk_editable_set_editable (GTK_EDITABLE (data->entry), FALSE);
    }
}

static GVariant *
build_details (SignIn                 *sign_in,
               const GoaAccountPreset *preset)
{
  GVariantBuilder details;

  g_variant_builder_init (&details, G_VARIANT_TYPE ("a{ss}"));
  g_variant_builder_add (&details, "{ss}", "HomeserverUrl", sign_in->server->homeserver_url);
  g_variant_builder_add (&details, "{ss}", "Issuer", sign_in->server->issuer ? sign_in->server->issuer : "");
  g_variant_builder_add (&details, "{ss}", "TokenEndpoint", sign_in->server->token_endpoint);
  g_variant_builder_add (&details, "{ss}", "RevocationEndpoint",
                         sign_in->server->revocation_endpoint ? sign_in->server->revocation_endpoint : "");
  g_variant_builder_add (&details, "{ss}", "AccountManagementUrl",
                         sign_in->server->account_management_uri ? sign_in->server->account_management_uri : "");
  g_variant_builder_add (&details, "{ss}", "ClientId", sign_in->client_id);
  g_variant_builder_add (&details, "{ss}", "DeviceId", sign_in->device);
  g_variant_builder_add (&details, "{ss}", "ChatEnabled", "true");
  goa_account_preset_add_details (preset, &details);
  return g_variant_builder_end (&details);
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
                                sign_in->user_id,
                                sign_in->user_id,
                                build_credentials (sign_in->tokens),
                                build_details (sign_in, data->preset),
                                data->cancellable,
                                (GAsyncReadyCallback) add_account_credentials_cb,
                                g_object_ref (task));
}

static void
start_sign_in (GTask               *task,
               const char          *device_id,
               const char          *expected_user,
               GAsyncReadyCallback  callback)
{
  AccountData *data = g_task_get_task_data (task);
  g_autoptr(GTask) worker = NULL;
  SignIn *sign_in = g_new0 (SignIn, 1);

  sign_in->input = g_strdup (gtk_editable_get_text (GTK_EDITABLE (data->entry)));
  sign_in->device_id = g_strdup (device_id);
  sign_in->expected_user = g_strdup (expected_user);
  if (data->preset != NULL)
    {
      sign_in->login_hint = g_strdup (data->preset->user_id);
      sign_in->expected_issuer = g_strdup (data->preset->issuer);
    }

  worker = g_task_new (g_task_get_source_object (task), data->cancellable, callback, g_object_ref (task));
  g_task_set_task_data (worker, sign_in, sign_in_free);
  g_task_run_in_thread (worker, sign_in_thread);
}

static void
add_account_action_cb (GoaProviderDialog *dialog,
                       GParamSpec        *pspec,
                       GTask             *task)
{
  AccountData *data = g_task_get_task_data (task);

  if (goa_provider_dialog_get_state (dialog) == GOA_DIALOG_DONE)
    g_cancellable_cancel (data->cancellable);
  else if (goa_provider_dialog_get_state (dialog) == GOA_DIALOG_BUSY)
    start_sign_in (task, NULL, NULL, add_account_sign_in_cb);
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
      /* A value the dialog would refuse would leave it with nothing to do. */
      g_autofree char *server = NULL;
      GError *error = NULL;

      server = goa_matrix_server_name_from_input (preset->server, &error);
      if (server == NULL)
        {
          g_task_report_error (provider, callback, user_data, add_account, error);
          return;
        }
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

  create_account_details_ui (data, TRUE);
  g_signal_connect_object (data->dialog, "notify::state",
                           G_CALLBACK (add_account_action_cb), task, G_CONNECT_DEFAULT);
  goa_provider_task_run_in_dialog (task, data->dialog);
}

/* ---------------------------------------------------------------------------------------------------- */
/* Re-authentication: the same person and the same device id, new tokens. */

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

  /* Every sign-in registers afresh, so the client id changes. */
  goa_utils_keyfile_set_string (account, "ClientId", sign_in->client_id);
  goa_utils_keyfile_set_string (account, "TokenEndpoint", sign_in->server->token_endpoint);
  goa_utils_keyfile_set_string (account, "RevocationEndpoint",
                                sign_in->server->revocation_endpoint ? sign_in->server->revocation_endpoint : "");

  if (!goa_utils_store_credentials_for_object_sync (provider, data->object, build_credentials (sign_in->tokens),
                                                    data->cancellable, &error))
    {
      goa_provider_task_return_error (task, g_steal_pointer (&error));
      return;
    }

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
  g_autofree char *device_id = NULL;

  if (goa_provider_dialog_get_state (dialog) == GOA_DIALOG_DONE)
    {
      g_cancellable_cancel (data->cancellable);
      return;
    }

  if (goa_provider_dialog_get_state (dialog) != GOA_DIALOG_BUSY)
    return;

  /* Reusing the device id ends the old session's tokens (MSC2967) and
   * keeps the device and its keys in the person's device list.
   */
  device_id = goa_util_lookup_keyfile_string (data->object, "DeviceId");
  start_sign_in (task, device_id,
                 goa_account_get_identity (goa_object_peek_account (data->object)),
                 refresh_account_sign_in_cb);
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

  create_account_details_ui (data, FALSE);
  goa_provider_dialog_set_state (data->dialog, GOA_DIALOG_READY);
  g_signal_connect_object (data->dialog, "notify::state",
                           G_CALLBACK (refresh_account_action_cb), task, G_CONNECT_DEFAULT);
  goa_provider_task_run_in_dialog (task, data->dialog);
}

/* ---------------------------------------------------------------------------------------------------- */
/* Removal revokes the device's tokens (MSC4254). It never fails: an
 * unreachable server must not keep an account the person removed.
 */

static void
remove_account_thread (GTask        *task,
                       gpointer      source_object,
                       gpointer      task_data,
                       GCancellable *cancellable)
{
  GoaProvider *provider = source_object;
  GoaObject *object = task_data;
  g_autoptr(GVariant) credentials = NULL;
  g_autoptr(SoupSession) session = goa_matrix_session_new ();
  g_autofree char *endpoint = goa_util_lookup_keyfile_string (object, "RevocationEndpoint");
  g_autofree char *client_id = goa_util_lookup_keyfile_string (object, "ClientId");
  g_autoptr(GError) error = NULL;
  const char *hints[] = { "refresh_token", "access_token" };

  credentials = goa_utils_lookup_credentials_sync (provider, object, cancellable, &error);
  if (credentials == NULL || endpoint == NULL || endpoint[0] == '\0')
    {
      g_debug ("Matrix account removed without revoking: %s",
               error != NULL ? error->message : "no revocation endpoint");
      g_task_return_boolean (task, TRUE);
      return;
    }

  for (gsize i = 0; i < G_N_ELEMENTS (hints); i++)
    {
      g_autofree char *token = NULL;

      if (!g_variant_lookup (credentials, hints[i], "s", &token))
        continue;
      if (!goa_matrix_revoke (session, endpoint, client_id, token, hints[i], cancellable, &error))
        {
          g_warning ("Revoking the Matrix %s failed: %s", hints[i], error->message);
          g_clear_error (&error);
        }
    }

  g_task_return_boolean (task, TRUE);
}

static void
remove_account (GoaProvider          *provider,
                GoaObject            *object,
                GCancellable         *cancellable,
                GAsyncReadyCallback   callback,
                gpointer              user_data)
{
  g_autoptr(GTask) task = g_task_new (provider, cancellable, callback, user_data);

  g_task_set_source_tag (task, remove_account);
  g_task_set_task_data (task, g_object_ref (object), g_object_unref);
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
goa_matrix_provider_init (GoaMatrixProvider *self)
{
}

static void
goa_matrix_provider_class_init (GoaMatrixProviderClass *klass)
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
