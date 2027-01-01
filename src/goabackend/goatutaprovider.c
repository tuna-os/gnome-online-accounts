/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */

/*
 * A Tuta account, through the unofficial Tuta SDK's helper (goatutahelper.c).
 *
 * - The dialog signs in, with its own helper, and gives goa-daemon only the
 *   session. The password is not stored.
 * - The session is only in the keyring. goa-daemon keeps one helper per
 *   account, which checks the session on EnsureCredentials.
 * - Removing the account closes the session at Tuta. If that fails, goa-daemon
 *   keeps the account, so that removing it can be tried again.
 * - Apps use the account's mail through org.gnome.OnlineAccounts.TunaTuta,
 *   whose one method runs an allowed operation on that helper. There is no
 *   org.gnome.OnlineAccounts.Mail: no app can sign in to Tuta itself.
 *
 * TunaOS addition (tuna-os/ohio#399); not in upstream GOA.
 */

#include "config.h"

#include <glib/gi18n-lib.h>

#include "goaprovider.h"
#include "goaprovider-priv.h"
#include "goaproviderdialog.h"
#include "goautils.h"
#include "goatutahelper.h"

#include "goatutaprovider.h"

/* How long goa-daemon waits for each reply of the helper. Account.Remove
 * waits for the helper, and its caller gives up after the 25 seconds of a
 * D-Bus call.
 */
#define DAEMON_TIMEOUT_MS (10 * 1000)
/* An app's operation gets as long as tuta-helper gives it: 90 seconds, and
 * the time to start. Cutting off a send that then succeeds would send it twice.
 */
#define APP_TIMEOUT_MS (100 * 1000)
/* One call of an account's apps runs, and the others wait for it. */
#define MAX_APP_CALLS 4

struct _GoaTutaProvider
{
  GoaProvider parent_instance;
};

G_DEFINE_TYPE_WITH_CODE (GoaTutaProvider, goa_tuta_provider, GOA_TYPE_PROVIDER,
                         goa_provider_ensure_extension_points_registered ();
                         g_io_extension_point_implement (GOA_PROVIDER_EXTENSION_POINT_NAME,
                                                         g_define_type_id,
                                                         GOA_TUTA_NAME,
                                                         0));

/* ---------------------------------------------------------------------------------------------------- */

static const char *
get_provider_type (GoaProvider *provider)
{
  return GOA_TUTA_NAME;
}

static char *
get_provider_name (GoaProvider *provider,
                   GoaObject   *object)
{
  return g_strdup (_("Tuta (unofficial)"));
}

static GoaProviderGroup
get_provider_group (GoaProvider *provider)
{
  return GOA_PROVIDER_GROUP_BRANDED;
}

static GoaProviderFeatures
get_provider_features (GoaProvider *provider)
{
  return GOA_PROVIDER_FEATURE_BRANDED |
         GOA_PROVIDER_FEATURE_MAIL;
}

static GIcon *
get_provider_icon (GoaProvider *provider,
                   GoaObject   *object)
{
  return g_themed_icon_new_with_default_fallbacks ("mail-unread-symbolic");
}

/* ---------------------------------------------------------------------------------------------------- */
/* goa-daemon's side */

/* What goa-daemon keeps for one account. It is never freed, since another
 * thread may be using it; account ids are not used twice.
 */
typedef struct
{
  GoaTutaHelper *helper;        /* the one that stays running */
  GMutex use;                   /* held while using it */

  /* Under accounts_lock: */
  GCancellable *removal;        /* cancelled while the account is removed */
  guint n_removals;
  guint n_calls;                /* calls of apps, running or waiting */
} AccountState;

static GMutex accounts_lock;

static GoaTutaHelper *
new_daemon_helper (GoaObject *object)
{
  GoaAccount *account = goa_object_peek_account (object);
  GoaTutaHelper *helper = goa_tuta_helper_new (GOA_TUTA_HELPER, goa_account_get_identity (account));

  goa_tuta_helper_set_timeout (helper, DAEMON_TIMEOUT_MS);
  return helper;
}

static AccountState *
get_account_state (GoaObject *object)
{
  static GHashTable *states;
  const char *id = goa_account_get_id (goa_object_peek_account (object));
  AccountState *state;

  g_mutex_lock (&accounts_lock);
  if (states == NULL)
    states = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, NULL);
  state = g_hash_table_lookup (states, id);
  if (state == NULL)
    {
      state = g_new0 (AccountState, 1);
      state->helper = new_daemon_helper (object);
      g_mutex_init (&state->use);
      state->removal = g_cancellable_new ();
      g_hash_table_insert (states, g_strdup (id), state);
    }
  g_mutex_unlock (&accounts_lock);
  return state;
}

/* The session in the keyring, or NULL. */
static char *
lookup_session (GoaProvider   *provider,
                GoaObject     *object,
                GCancellable  *cancellable,
                GError       **error)
{
  char *session = NULL;

  goa_utils_get_credentials (provider, object, "session", NULL, &session, cancellable, error);
  return session;
}

/* Restores on helper the account's session in the keyring. */
static gboolean
restore_session (GoaProvider    *provider,
                 GoaObject      *object,
                 GoaTutaHelper  *helper,
                 GCancellable   *cancellable,
                 GError        **error)
{
  g_autofree char *session = NULL;
  g_autoptr(GError) local_error = NULL;

  session = lookup_session (provider, object, cancellable, &local_error);
  if (session == NULL)
    {
      g_set_error_literal (error, GOA_ERROR, GOA_ERROR_NOT_AUTHORIZED, local_error->message);
      return FALSE;
    }

  /* The keyring has the newest session: signing in again changes it. */
  return goa_tuta_helper_restore_session (helper, session, error);
}

/* Turns a GoaTutaHelper error into the one a D-Bus caller gets. */
static void
set_goa_error (GError **error,
               GError  *tuta_error)
{
  int code = g_error_matches (tuta_error, GOA_TUTA_ERROR, GOA_TUTA_ERROR_NOT_AUTHORIZED)
             || g_error_matches (tuta_error, GOA_ERROR, GOA_ERROR_NOT_AUTHORIZED)
             ? GOA_ERROR_NOT_AUTHORIZED : GOA_ERROR_FAILED;

  g_set_error_literal (error, GOA_ERROR, code, tuta_error->message);
}

static gboolean
ensure_credentials_sync (GoaProvider   *provider,
                         GoaObject     *object,
                         int           *out_expires_in,
                         GCancellable  *cancellable,
                         GError       **error)
{
  g_autoptr(GoaTutaHelper) second = NULL;
  g_autoptr(JsonObject) result = NULL;
  g_autoptr(GError) local_error = NULL;
  AccountState *state = get_account_state (object);
  GoaTutaHelper *helper = state->helper;
  gboolean shared;

  /* An app's call may take minutes, and goa-daemon checks one account at a
   * time: while the helper is in use, a second one checks the session, and
   * then goes.
   */
  shared = g_mutex_trylock (&state->use);
  if (shared)
    goa_tuta_helper_set_timeout (helper, DAEMON_TIMEOUT_MS);
  else
    helper = second = new_daemon_helper (object);

  if (restore_session (provider, object, helper, cancellable, &local_error))
    result = goa_tuta_helper_call (helper, "list_labels", NULL, cancellable, &local_error);
  if (shared)
    g_mutex_unlock (&state->use);

  if (result == NULL)
    {
      set_goa_error (error, local_error);
      return FALSE;
    }

  if (out_expires_in != NULL)
    *out_expires_in = 0;

  return TRUE;
}

static void
remove_account_thread (GTask        *task,
                       gpointer      source,
                       gpointer      task_data,
                       GCancellable *cancellable)
{
  g_autofree char *session = NULL;
  g_autoptr(GError) error = NULL;
  AccountState *state = get_account_state (task_data);
  gboolean signed_out;

  /* Without a session there is nothing to close. */
  session = lookup_session (source, task_data, cancellable, &error);
  if (session == NULL)
    {
      g_warning ("No Tuta session to close: %s", error->message);
      g_task_return_boolean (task, TRUE);
      return;
    }

  /* Do not wait for apps: cancel the running call, which frees the helper,
   * and refuse the waiting ones and new ones.
   */
  g_mutex_lock (&accounts_lock);
  state->n_removals++;
  g_cancellable_cancel (state->removal);
  g_mutex_unlock (&accounts_lock);

  g_mutex_lock (&state->use);
  goa_tuta_helper_set_timeout (state->helper, DAEMON_TIMEOUT_MS);
  if (!goa_tuta_helper_restore_session (state->helper, session, &error))
    {
      g_warning ("No Tuta session to close: %s", error->message);
      g_clear_error (&error);
      signed_out = TRUE;
    }
  else
    {
      signed_out = goa_tuta_helper_revoke (state->helper, cancellable, &error);
    }
  g_mutex_unlock (&state->use);

  if (signed_out)
    {
      g_task_return_boolean (task, TRUE);
      return;
    }

  /* The account stays, so apps may use it again. */
  g_mutex_lock (&accounts_lock);
  if (--state->n_removals == 0)
    {
      g_object_unref (state->removal);
      state->removal = g_cancellable_new ();
    }
  g_mutex_unlock (&accounts_lock);
  g_task_return_new_error (task, GOA_ERROR, GOA_ERROR_FAILED,
                           _("Could not sign out at Tuta, so the account was not removed: %s"),
                           error->message);
}

static void
remove_account (GoaProvider         *provider,
                GoaObject           *object,
                GCancellable        *cancellable,
                GAsyncReadyCallback  callback,
                gpointer             user_data)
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
/* What apps do with the account: org.gnome.OnlineAccounts.TunaTuta */

/* The mail operations of the helper. Every other one is refused: sign-in and
 * the session are goa-daemon's, and the rest is not offered yet.
 */
static const char * const mail_ops[] = {
  "sync", "search", "message", "messages", "get_mime", "list_labels",
  "mark_read", "move", "send", "save_draft", "delete_draft",
  "create_folder", "rename_folder", "delete_folder",
  "create_label", "update_label", "delete_label", "apply_labels",
  "delete", "empty_folder", "import",
  NULL
};

static gboolean
is_mail_enabled (GoaAccount *account)
{
  g_autoptr(GKeyFile) goa_conf = goa_util_open_goa_conf ();

  return !goa_account_get_mail_disabled (account)
         && goa_util_provider_feature_is_enabled (goa_conf, GOA_TUTA_NAME,
                                                  GOA_PROVIDER_FEATURE_MAIL);
}

static gboolean
check_mail_enabled (GoaAccount  *account,
                    GError     **error)
{
  if (is_mail_enabled (account))
    return TRUE;
  g_set_error_literal (error, GOA_ERROR, GOA_ERROR_NOT_SUPPORTED,
                       "Mail is switched off for this account");
  return FALSE;
}

/* Runs one operation on the account's helper, after the calls before it. */
static JsonObject *
run_in_turn (GoaObject   *object,
             const char  *op,
             JsonObject  *params,
             GError     **error)
{
  g_autoptr(GoaProvider) provider = goa_provider_get_for_provider_type (GOA_TUTA_NAME);
  g_autoptr(GCancellable) removal = NULL;
  g_autoptr(GError) local_error = NULL;
  AccountState *state = get_account_state (object);
  JsonObject *result = NULL;
  gboolean full;

  g_mutex_lock (&accounts_lock);
  removal = g_object_ref (state->removal);
  full = state->n_calls >= MAX_APP_CALLS;
  if (!full)
    state->n_calls++;
  g_mutex_unlock (&accounts_lock);
  if (full)
    {
      g_set_error_literal (error, GOA_ERROR, GOA_ERROR_FAILED,
                           "Too many calls are waiting for this account. Try again later");
      return NULL;
    }

  g_mutex_lock (&state->use);
  /* The switch may have changed while the call waited. */
  if (!g_cancellable_is_cancelled (removal)
      && check_mail_enabled (goa_object_peek_account (object), &local_error))
    {
      goa_tuta_helper_set_timeout (state->helper, APP_TIMEOUT_MS);
      if (restore_session (provider, object, state->helper, removal, &local_error))
        result = goa_tuta_helper_call (state->helper, op, params, removal, &local_error);
    }
  g_mutex_unlock (&state->use);

  g_mutex_lock (&accounts_lock);
  state->n_calls--;
  g_mutex_unlock (&accounts_lock);

  if (result != NULL)
    return result;
  if (g_cancellable_is_cancelled (removal))
    g_set_error_literal (error, GOA_ERROR, GOA_ERROR_FAILED,
                         "The account is being removed");
  else if (g_error_matches (local_error, GOA_ERROR, GOA_ERROR_NOT_SUPPORTED))
    g_propagate_error (error, g_steal_pointer (&local_error));
  else
    set_goa_error (error, local_error);
  return NULL;
}

/* The result of one operation, as JSON, or NULL. */
static char *
call_mail (GoaObject   *object,
           const char  *op,
           const char  *params,
           GError     **error)
{
  const char *secrets[] = { "session", "pending_session", "password" };
  g_autoptr(JsonNode) node = NULL;
  g_autoptr(JsonObject) result = NULL;
  g_autoptr(JsonNode) result_node = NULL;

  if (!check_mail_enabled (goa_object_peek_account (object), error))
    return NULL;
  if (!g_strv_contains (mail_ops, op))
    {
      g_set_error_literal (error, GOA_ERROR, GOA_ERROR_NOT_SUPPORTED,
                           "Not a mail operation of a Tuta account");
      return NULL;
    }
  node = json_from_string (params, NULL);
  if (node == NULL || !JSON_NODE_HOLDS_OBJECT (node))
    {
      g_set_error_literal (error, GOA_ERROR, GOA_ERROR_FAILED,
                           "The parameters are not a JSON object");
      return NULL;
    }

  result = run_in_turn (object, op, json_node_get_object (node), error);
  if (result == NULL)
    return NULL;

  /* No mail operation replies with these. Should one, the app gets none. */
  for (guint i = 0; i < G_N_ELEMENTS (secrets); i++)
    json_object_remove_member (result, secrets[i]);
  result_node = json_node_init_object (json_node_alloc (), result);
  return json_to_string (result_node, FALSE);
}

/* Runs in a worker thread: the helper takes its time. The caller filter has
 * let the caller through.
 */
static gboolean
on_handle_call (GoaTunaTuta           *iface,
                GDBusMethodInvocation *invocation,
                const char            *op,
                const char            *params,
                gpointer               user_data)
{
  g_autoptr(GDBusObject) object = g_dbus_interface_dup_object (G_DBUS_INTERFACE (iface));
  g_autofree char *result = NULL;
  GError *error = NULL;

  if (object == NULL)
    g_set_error_literal (&error, GOA_ERROR, GOA_ERROR_FAILED, "The account is gone");
  else
    result = call_mail (GOA_OBJECT (object), op, params, &error);

  if (result == NULL)
    g_dbus_method_invocation_take_error (invocation, error);
  else
    goa_tuna_tuta_complete_call (iface, invocation, result);
  return TRUE;
}

static gboolean
build_object (GoaProvider         *provider,
              GoaObjectSkeleton   *object,
              GKeyFile            *key_file,
              const char          *group,
              GDBusConnection     *connection,
              gboolean             just_added,
              GError             **error)
{
  g_autoptr(GoaAccount) account = NULL;
  g_autoptr(GDBusInterface) iface = NULL;
  g_autoptr(GKeyFile) goa_conf = NULL;
  gboolean mail_enabled;

  if (!GOA_PROVIDER_CLASS (goa_tuta_provider_parent_class)->build_object (provider, object, key_file, group,
                                                                          connection, just_added, error))
    return FALSE;

  iface = g_dbus_object_get_interface (G_DBUS_OBJECT (object), "org.gnome.OnlineAccounts.TunaTuta");
  if (iface == NULL)
    {
      g_autoptr(GoaTunaTuta) tuta = goa_tuna_tuta_skeleton_new ();

      g_dbus_interface_skeleton_set_flags (G_DBUS_INTERFACE_SKELETON (tuta),
                                           G_DBUS_INTERFACE_SKELETON_FLAGS_HANDLE_METHOD_INVOCATIONS_IN_THREAD);
      g_signal_connect (tuta, "handle-call", G_CALLBACK (on_handle_call), NULL);
      g_dbus_object_skeleton_add_interface (G_DBUS_OBJECT_SKELETON (object),
                                            G_DBUS_INTERFACE_SKELETON (tuta));
    }

  if (just_added)
    {
      account = goa_object_get_account (GOA_OBJECT (object));
      goa_conf = goa_util_open_goa_conf ();
      /* On unless it was switched off: AddAccount gives no MailEnabled key. */
      mail_enabled = goa_util_provider_feature_is_enabled (goa_conf, GOA_TUTA_NAME, GOA_PROVIDER_FEATURE_MAIL)
                     && (!g_key_file_has_key (key_file, group, "MailEnabled", NULL)
                         || g_key_file_get_boolean (key_file, group, "MailEnabled", NULL));
      goa_account_set_mail_disabled (account, !mail_enabled);
      g_signal_connect (account, "notify::mail-disabled",
                        G_CALLBACK (goa_util_account_notify_property_cb),
                        (gpointer) "MailEnabled");
    }

  return TRUE;
}

/* ---------------------------------------------------------------------------------------------------- */
/* The dialog */

typedef struct
{
  GoaProviderDialog *dialog;
  GoaClient *client;
  GoaObject *object;            /* set when the account asks again */

  GoaTutaHelper *helper;        /* this sign-in's, or NULL */
  char *helper_email;
  gboolean stored;              /* its session now belongs to the account */

  GtkWidget *address;           /* a new account only */
  GtkWidget *password;
  GtkWidget *code_group;        /* shown once Tuta asks for a code */
  GtkWidget *code;
} AccountData;

typedef struct
{
  GoaTutaHelper *helper;        /* the AccountData's */
  char *password;
  char *code;                   /* or NULL */
} SignIn;

static void
close_thread (GTask        *task,
              gpointer      source,
              gpointer      task_data,
              GCancellable *cancellable)
{
  g_autoptr(GError) error = NULL;

  if (!goa_tuta_helper_revoke (task_data, NULL, &error))
    g_warning ("Could not close a Tuta session: %s", error->message);
  g_task_return_boolean (task, TRUE);
}

/* Closes at Tuta what the helper signed in to, or is signing in to, and
 * frees it. Takes @helper.
 */
static void
close_helper (GoaTutaHelper *helper)
{
  g_autoptr(GTask) task = g_task_new (NULL, NULL, NULL, NULL);

  g_task_set_task_data (task, helper, (GDestroyNotify) goa_tuta_helper_free);
  g_task_run_in_thread (task, close_thread);
}

/* Runs once no sign-in is under way: its task holds a reference. */
static void
account_data_free (gpointer user_data)
{
  AccountData *data = user_data;

  if (data->stored)
    g_clear_pointer (&data->helper, goa_tuta_helper_free);
  else if (data->helper != NULL)
    close_helper (g_steal_pointer (&data->helper));
  g_free (data->helper_email);
  g_clear_object (&data->dialog);
  g_clear_object (&data->client);
  g_clear_object (&data->object);
  g_free (data);
}

static void
sign_in_free (gpointer user_data)
{
  SignIn *sign_in = user_data;

  g_free (sign_in->password);
  g_free (sign_in->code);
  g_free (sign_in);
}

static char *
dup_address (AccountData *data)
{
  if (data->object != NULL)
    return g_strdup (goa_account_get_identity (goa_object_peek_account (data->object)));
  return g_strstrip (g_strdup (gtk_editable_get_text (GTK_EDITABLE (data->address))));
}

static void
on_entry_changed (GtkEditable *editable,
                  AccountData *data)
{
  g_autofree char *address = dup_address (data);
  const char *at = strchr (address, '@');
  gboolean ready = at != NULL && at != address && at[1] != '\0'
                   && gtk_editable_get_text (GTK_EDITABLE (data->password))[0] != '\0';

  if (gtk_widget_get_visible (data->code_group))
    {
      /* The code was asked for another account: this one may want none. */
      if (g_strcmp0 (data->helper_email, address) != 0)
        {
          gtk_widget_set_visible (data->code_group, FALSE);
          gtk_editable_set_text (GTK_EDITABLE (data->code), "");
        }
      else
        {
          ready = ready && gtk_editable_get_text (GTK_EDITABLE (data->code))[0] != '\0';
        }
    }

  goa_provider_dialog_set_state (data->dialog, ready ? GOA_DIALOG_READY : GOA_DIALOG_IDLE);
}

static void
create_account_details_ui (AccountData *data)
{
  GoaProviderDialog *dialog = data->dialog;
  GtkWidget *group;

  goa_provider_dialog_add_page (dialog, _("Tuta (unofficial)"),
                                _("Not made or supported by Tuta"));

  group = goa_provider_dialog_add_group (dialog, NULL);
  if (data->object == NULL)
    {
      data->address = goa_provider_dialog_add_entry (dialog, group, _("Tuta _Address"));
      g_signal_connect (data->address, "changed", G_CALLBACK (on_entry_changed), data);
    }
  data->password = goa_provider_dialog_add_password_entry (dialog, group, _("_Password"));
  goa_provider_dialog_add_description (dialog, data->password,
                                       _("Security keys do not work yet. A second factor has to be "
                                         "a code from an authenticator app."));
  g_signal_connect (data->password, "changed", G_CALLBACK (on_entry_changed), data);

  data->code_group = goa_provider_dialog_add_group (dialog, NULL);
  data->code = goa_provider_dialog_add_entry (dialog, data->code_group, _("Authenticator _Code"));
  g_signal_connect (data->code, "changed", G_CALLBACK (on_entry_changed), data);
  gtk_widget_set_visible (data->code_group, FALSE);

  /* The dialog's button starts out clickable, and setting the state it is
   * already in does nothing: go through the other one to disable it.
   */
  goa_provider_dialog_set_state (dialog, GOA_DIALOG_READY);
  goa_provider_dialog_set_state (dialog, GOA_DIALOG_IDLE);
}

static void
sign_in_thread (GTask        *task,
                gpointer      source,
                gpointer      task_data,
                GCancellable *cancellable)
{
  SignIn *sign_in = task_data;
  GError *error = NULL;

  if (goa_tuta_helper_sign_in (sign_in->helper, sign_in->password, sign_in->code,
                               cancellable, &error))
    g_task_return_boolean (task, TRUE);
  else
    g_task_return_error (task, error);
}

/* A sign-in is not cancelled when the dialog closes: the session it may have
 * opened could then not be closed. Its callback keeps @task, and with it the
 * helper, until it has ended.
 */
static void
start_sign_in (GTask               *task,
               const char          *address,
               GAsyncReadyCallback  callback)
{
  AccountData *data = g_task_get_task_data (task);
  g_autoptr(GTask) sign_in_task = g_task_new (NULL, NULL, callback, g_object_ref (task));
  SignIn *sign_in = g_new0 (SignIn, 1);

  if (data->helper != NULL && g_strcmp0 (data->helper_email, address) != 0)
    close_helper (g_steal_pointer (&data->helper));
  if (data->helper == NULL)
    {
      data->helper = goa_tuta_helper_new (GOA_TUTA_HELPER, address);
      g_set_str (&data->helper_email, address);
    }

  sign_in->helper = data->helper;
  sign_in->password = g_strdup (gtk_editable_get_text (GTK_EDITABLE (data->password)));
  if (gtk_widget_get_visible (data->code_group))
    sign_in->code = g_strstrip (g_strdup (gtk_editable_get_text (GTK_EDITABLE (data->code))));

  g_task_set_task_data (sign_in_task, sign_in, sign_in_free);
  g_task_run_in_thread (sign_in_task, sign_in_thread);
}

/* The session of a sign-in that succeeded, as the account's credentials, or
 * NULL if the sign-in failed or the dialog was closed meanwhile.
 */
static GVariant *
finish_sign_in (AccountData  *data,
                GAsyncResult *result)
{
  g_autoptr(GError) error = NULL;
  g_autofree char *session = NULL;
  GVariantBuilder builder;
  gboolean signed_in = g_task_propagate_boolean (G_TASK (result), &error);

  if (goa_provider_dialog_get_state (data->dialog) == GOA_DIALOG_DONE)
    return NULL;

  if (!signed_in)
    {
      if (g_error_matches (error, GOA_TUTA_ERROR, GOA_TUTA_ERROR_SECOND_FACTOR_REQUIRED)
          && !gtk_widget_get_visible (data->code_group))
        {
          gtk_widget_set_visible (data->code_group, TRUE);
          goa_provider_dialog_set_state (data->dialog, GOA_DIALOG_IDLE);
          gtk_widget_grab_focus (data->code);
        }
      else
        {
          goa_provider_dialog_report_error (data->dialog, error);
        }
      return NULL;
    }

  session = goa_tuta_helper_dup_session (data->helper);
  g_variant_builder_init (&builder, G_VARIANT_TYPE_VARDICT);
  g_variant_builder_add (&builder, "{sv}", "session", g_variant_new_string (session));
  return g_variant_builder_end (&builder);
}

static void
add_account_credentials_cb (GoaManager   *manager,
                            GAsyncResult *res,
                            gpointer      user_data)
{
  g_autoptr(GTask) task = G_TASK (user_data);
  AccountData *data = g_task_get_task_data (task);
  g_autofree char *object_path = NULL;
  g_autoptr(GError) error = NULL;
  GDBusObject *object;

  if (goa_manager_call_add_account_finish (manager, &object_path, res, &error))
    data->stored = TRUE;

  if (goa_provider_dialog_get_state (data->dialog) == GOA_DIALOG_DONE)
    return;

  if (!data->stored)
    {
      goa_provider_task_return_error (task, g_steal_pointer (&error));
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
  AccountData *data = g_task_get_task_data (task);
  GVariant *credentials = finish_sign_in (data, result);

  if (credentials == NULL)
    return;

  /* Not cancellable: goa-daemon may add the account all the same, and its
   * session must then stay open.
   */
  goa_manager_call_add_account (goa_client_get_manager (data->client),
                                GOA_TUTA_NAME,
                                data->helper_email,
                                data->helper_email,
                                credentials,
                                g_variant_new_array (G_VARIANT_TYPE ("{ss}"), NULL, 0),
                                NULL,
                                (GAsyncReadyCallback) add_account_credentials_cb,
                                g_object_ref (task));
}

static void
add_account_action_cb (GoaProviderDialog *dialog,
                       GParamSpec        *pspec,
                       GTask             *task)
{
  AccountData *data = g_task_get_task_data (task);
  g_autofree char *address = NULL;
  GError *error = NULL;

  if (goa_provider_dialog_get_state (dialog) != GOA_DIALOG_BUSY)
    return;

  address = dup_address (data);
  if (!goa_utils_check_duplicate (data->client, address, address, GOA_TUTA_NAME, NULL, &error))
    {
      goa_provider_task_return_error (task, error);
      return;
    }

  start_sign_in (task, address, add_account_sign_in_cb);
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
  AccountData *data = g_new0 (AccountData, 1);

  data->dialog = g_object_ref (goa_provider_dialog_new (provider, client, parent));
  data->client = g_object_ref (client);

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
/* Signing in again, after the session ended */

static void
refresh_account_ensure_cb (GoaAccount   *account,
                           GAsyncResult *result,
                           gpointer      user_data)
{
  g_autoptr(GTask) task = G_TASK (user_data);
  AccountData *data = g_task_get_task_data (task);
  GError *error = NULL;
  gboolean valid = goa_account_call_ensure_credentials_finish (account, NULL, result, &error);

  if (goa_provider_dialog_get_state (data->dialog) == GOA_DIALOG_DONE)
    g_clear_error (&error);
  else if (!valid)
    goa_provider_task_return_error (task, error);
  else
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
  g_autofree char *old_session = NULL;
  GError *error = NULL;
  GVariant *credentials = finish_sign_in (data, result);

  if (credentials == NULL)
    return;

  old_session = lookup_session (provider, data->object, NULL, NULL);
  if (!goa_utils_store_credentials_for_object_sync (provider, data->object, credentials, NULL, &error))
    {
      goa_provider_task_return_error (task, error);
      return;
    }
  data->stored = TRUE;

  /* Close the session that the new one replaces, if it is still open. */
  if (old_session != NULL)
    {
      GoaTutaHelper *old = goa_tuta_helper_new (GOA_TUTA_HELPER, data->helper_email);

      if (goa_tuta_helper_restore_session (old, old_session, NULL))
        close_helper (old);
      else
        goa_tuta_helper_free (old);
    }

  goa_account_call_ensure_credentials (goa_object_peek_account (data->object), NULL,
                                       (GAsyncReadyCallback) refresh_account_ensure_cb,
                                       g_steal_pointer (&task));
}

static void
refresh_account_action_cb (GoaProviderDialog *dialog,
                           GParamSpec        *pspec,
                           GTask             *task)
{
  AccountData *data = g_task_get_task_data (task);
  g_autofree char *address = NULL;

  if (goa_provider_dialog_get_state (dialog) != GOA_DIALOG_BUSY)
    return;

  address = dup_address (data);
  start_sign_in (task, address, refresh_account_sign_in_cb);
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

static void
goa_tuta_provider_init (GoaTutaProvider *self)
{
}

static void
goa_tuta_provider_class_init (GoaTutaProviderClass *klass)
{
  GoaProviderClass *provider_class = GOA_PROVIDER_CLASS (klass);

  provider_class->get_provider_type       = get_provider_type;
  provider_class->get_provider_name       = get_provider_name;
  provider_class->get_provider_group      = get_provider_group;
  provider_class->get_provider_features   = get_provider_features;
  provider_class->get_provider_icon       = get_provider_icon;
  provider_class->build_object            = build_object;
  provider_class->add_account             = add_account;
  provider_class->refresh_account         = refresh_account;
  provider_class->remove_account          = remove_account;
  provider_class->remove_account_finish   = remove_account_finish;
  provider_class->ensure_credentials_sync = ensure_credentials_sync;
}
