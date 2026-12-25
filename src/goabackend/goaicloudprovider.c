/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */

/*
 * An iCloud account: mail, calendar and contacts with one app-specific
 * password. The person types the address and that password; the servers are
 * fixed. The password is only in the keyring. Apple has no way for another
 * program to revoke it, so removing the account only deletes it here.
 *
 * TunaOS addition (tuna-os/ohio#396); not in upstream GOA.
 */

#include "config.h"

#include <glib/gi18n-lib.h>

#include "goaicloud.h"
#include "goaobjectskeletonutils.h"
#include "goaprovider.h"
#include "goaproviderdialog.h"
#include "goautils.h"

#include "goaicloudprovider.h"

struct _GoaICloudProvider
{
  GoaProvider parent_instance;
};

G_DEFINE_TYPE_WITH_CODE (GoaICloudProvider, goa_icloud_provider, GOA_TYPE_PROVIDER,
                         goa_provider_ensure_extension_points_registered ();
                         g_io_extension_point_implement (GOA_PROVIDER_EXTENSION_POINT_NAME,
                                                         g_define_type_id,
                                                         GOA_ICLOUD_NAME,
                                                         0));

/* ---------------------------------------------------------------------------------------------------- */

static const char *
get_provider_type (GoaProvider *provider)
{
  return GOA_ICLOUD_NAME;
}

static char *
get_provider_name (GoaProvider *provider,
                   GoaObject   *object)
{
  return g_strdup (_("iCloud"));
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
         GOA_PROVIDER_FEATURE_MAIL |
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

static gboolean
check_password_sync (const char    *address,
                     const char    *password,
                     GCancellable  *cancellable,
                     GError       **error)
{
  g_autofree char *uri = goa_icloud_dup_check_uri (g_getenv ("GOA_ICLOUD_TEST_CHECK_URI"));

  return goa_icloud_check_sync (uri, address, password, cancellable, error);
}

static gboolean
ensure_credentials_sync (GoaProvider   *provider,
                         GoaObject     *object,
                         int           *out_expires_in,
                         GCancellable  *cancellable,
                         GError       **error)
{
  g_autofree char *address = NULL;
  g_autofree char *password = NULL;
  g_autoptr(GError) local_error = NULL;

  if (!goa_utils_get_credentials (provider, object, "password", &address, &password, cancellable, &local_error))
    {
      g_set_error_literal (error, GOA_ERROR, GOA_ERROR_NOT_AUTHORIZED, local_error->message);
      return FALSE;
    }

  if (!check_password_sync (address, password, cancellable, error))
    return FALSE;

  if (out_expires_in != NULL)
    *out_expires_in = 0;

  return TRUE;
}

/* ---------------------------------------------------------------------------------------------------- */

/* Mail apps ask for "imap-password" and "smtp-password", calendar and
 * contacts for any other id. There is one password for all of them.
 */
static gboolean
on_handle_get_password (GoaPasswordBased      *interface,
                        GDBusMethodInvocation *invocation,
                        const char            *id,
                        gpointer               user_data)
{
  GoaObject *object = GOA_OBJECT (g_dbus_interface_get_object (G_DBUS_INTERFACE (interface)));
  g_autoptr(GoaProvider) provider = goa_provider_get_for_provider_type (GOA_ICLOUD_NAME);
  g_autofree char *password = NULL;
  GError *error = NULL;

  if (!goa_utils_get_credentials (provider, object, "password", NULL, &password, NULL, &error))
    g_dbus_method_invocation_take_error (invocation, error);
  else
    goa_password_based_complete_get_password (interface, invocation, password);

  return TRUE;
}

static gboolean
feature_is_enabled (GKeyFile            *goa_conf,
                    GKeyFile            *key_file,
                    const char          *group,
                    GoaProviderFeatures  feature,
                    const char          *key)
{
  return goa_util_provider_feature_is_enabled (goa_conf, GOA_ICLOUD_NAME, feature)
         && g_key_file_get_boolean (key_file, group, key, NULL);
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
  g_autoptr(GoaPasswordBased) password_based = NULL;
  g_autoptr(GoaMail) mail = NULL;
  g_autoptr(GKeyFile) goa_conf = NULL;
  gboolean mail_enabled;
  gboolean calendar_enabled;
  gboolean contacts_enabled;

  if (!GOA_PROVIDER_CLASS (goa_icloud_provider_parent_class)->build_object (provider, object, key_file, group,
                                                                            connection, just_added, error))
    return FALSE;

  account = goa_object_get_account (GOA_OBJECT (object));

  password_based = goa_object_get_password_based (GOA_OBJECT (object));
  if (password_based == NULL)
    {
      password_based = goa_password_based_skeleton_new ();
      g_dbus_interface_skeleton_set_flags (G_DBUS_INTERFACE_SKELETON (password_based),
                                           G_DBUS_INTERFACE_SKELETON_FLAGS_HANDLE_METHOD_INVOCATIONS_IN_THREAD);
      g_signal_connect (password_based, "handle-get-password",
                        G_CALLBACK (on_handle_get_password), NULL);
      goa_object_skeleton_set_password_based (object, password_based);
    }

  goa_conf = goa_util_open_goa_conf ();
  mail_enabled = feature_is_enabled (goa_conf, key_file, group, GOA_PROVIDER_FEATURE_MAIL, "MailEnabled");
  calendar_enabled = feature_is_enabled (goa_conf, key_file, group,
                                         GOA_PROVIDER_FEATURE_CALENDAR, "CalendarEnabled");
  contacts_enabled = feature_is_enabled (goa_conf, key_file, group,
                                         GOA_PROVIDER_FEATURE_CONTACTS, "ContactsEnabled");

  mail = goa_object_get_mail (GOA_OBJECT (object));
  if (mail_enabled && mail == NULL)
    {
      const char *address = goa_account_get_identity (account);
      g_autofree char *imap_user_name = goa_icloud_dup_imap_user_name (address);

      mail = goa_mail_skeleton_new ();
      g_object_set (mail,
                    "name",                   goa_account_get_presentation_identity (account),
                    "email-address",          address,
                    "imap-supported",         TRUE,
                    "imap-host",              GOA_ICLOUD_IMAP_HOST,
                    "imap-user-name",         imap_user_name,
                    "imap-use-ssl",           TRUE,
                    "imap-use-tls",           FALSE,
                    "imap-accept-ssl-errors", FALSE,
                    "smtp-supported",         TRUE,
                    "smtp-host",              GOA_ICLOUD_SMTP_HOST,
                    "smtp-user-name",         address,
                    "smtp-use-auth",          TRUE,
                    "smtp-auth-plain",        TRUE,
                    "smtp-use-ssl",           FALSE,
                    "smtp-use-tls",           TRUE,
                    "smtp-accept-ssl-errors", FALSE,
                    NULL);
      goa_object_skeleton_set_mail (object, mail);
    }
  else if (!mail_enabled && mail != NULL)
    goa_object_skeleton_set_mail (object, NULL);

  goa_object_skeleton_attach_calendar (object, GOA_ICLOUD_CALDAV_URI, calendar_enabled, FALSE);
  goa_object_skeleton_attach_contacts (object, GOA_ICLOUD_CARDDAV_URI, contacts_enabled, FALSE);

  if (just_added)
    {
      goa_account_set_mail_disabled (account, !mail_enabled);
      goa_account_set_calendar_disabled (account, !calendar_enabled);
      goa_account_set_contacts_disabled (account, !contacts_enabled);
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

typedef struct
{
  GoaProviderDialog *dialog;
  GoaClient *client;
  GoaObject *object;            /* set when the account asks again */
  GCancellable *cancellable;

  GtkWidget *address;           /* a new account only */
  GtkWidget *password;
} AccountData;

typedef struct
{
  char *address;
  char *password;
} SignIn;

static void
account_data_free (gpointer user_data)
{
  AccountData *data = user_data;

  g_cancellable_cancel (data->cancellable);
  g_clear_object (&data->cancellable);
  g_clear_object (&data->dialog);
  g_clear_object (&data->client);
  g_clear_object (&data->object);
  g_free (data);
}

static void
sign_in_free (gpointer user_data)
{
  SignIn *sign_in = user_data;

  g_free (sign_in->address);
  g_free (sign_in->password);
  g_free (sign_in);
}

static char *
dup_entry_text (GtkWidget *entry)
{
  return g_strstrip (g_strdup (gtk_editable_get_text (GTK_EDITABLE (entry))));
}

static SignIn *
sign_in_new_from_entries (AccountData *data)
{
  SignIn *sign_in = g_new0 (SignIn, 1);

  if (data->object != NULL)
    sign_in->address = g_strdup (goa_account_get_identity (goa_object_peek_account (data->object)));
  else
    sign_in->address = dup_entry_text (data->address);
  sign_in->password = dup_entry_text (data->password);
  return sign_in;
}

static void
on_entry_changed (GtkEditable *editable,
                  AccountData *data)
{
  SignIn *sign_in = sign_in_new_from_entries (data);
  gboolean ready = goa_icloud_address_is_valid (sign_in->address) && sign_in->password[0] != '\0';

  goa_provider_dialog_set_state (data->dialog, ready ? GOA_DIALOG_READY : GOA_DIALOG_IDLE);
  sign_in_free (sign_in);
}

static void
create_account_details_ui (AccountData *data)
{
  GoaProviderDialog *dialog = data->dialog;
  GtkWidget *group;
  GtkWidget *link;
  g_autofree char *account = NULL;

  if (data->object != NULL)
    account = goa_icloud_dup_dialog_account (goa_account_get_identity (goa_object_peek_account (data->object)));

  goa_provider_dialog_add_page (dialog, _("iCloud"),
                                account != NULL ? account : _("Mail, calendar and contacts"));

  group = goa_provider_dialog_add_group (dialog, NULL);
  if (data->object == NULL)
    {
      data->address = goa_provider_dialog_add_entry (dialog, group, _("iCloud _Email"));
      goa_provider_dialog_add_description (dialog, data->address,
                                           _("An address ending in @icloud.com, @me.com or @mac.com"));
      g_signal_connect (data->address, "changed", G_CALLBACK (on_entry_changed), data);
    }

  group = goa_provider_dialog_add_group (dialog, NULL);
  data->password = goa_provider_dialog_add_password_entry (dialog, group, _("App-Specific _Password"));
  goa_provider_dialog_add_description (dialog, data->password,
                                       _("Do not use your normal Apple Account password. "
                                         "Make an app-specific password for this computer."));
  g_signal_connect (data->password, "changed", G_CALLBACK (on_entry_changed), data);

  link = gtk_link_button_new_with_label (GOA_ICLOUD_APP_PASSWORD_URI,
                                         _("How to make an app-specific password"));
  adw_preferences_group_add (ADW_PREFERENCES_GROUP (group), link);

  /* The dialog's button starts out clickable, and setting the state it is
   * already in does nothing: go through the other one to disable it.
   */
  goa_provider_dialog_set_state (dialog, GOA_DIALOG_READY);
  goa_provider_dialog_set_state (dialog, GOA_DIALOG_IDLE);
}

static void
check_thread (GTask        *task,
              gpointer      source,
              gpointer      task_data,
              GCancellable *cancellable)
{
  SignIn *sign_in = task_data;
  GError *error = NULL;

  if (check_password_sync (sign_in->address, sign_in->password, cancellable, &error))
    g_task_return_boolean (task, TRUE);
  else
    g_task_return_error (task, error);
}

/* Takes @sign_in. */
static void
start_check (GTask               *task,
             SignIn              *sign_in,
             GAsyncReadyCallback  callback)
{
  AccountData *data = g_task_get_task_data (task);
  g_autoptr(GTask) check = g_task_new (NULL, data->cancellable, callback, g_object_ref (task));

  g_task_set_task_data (check, sign_in, sign_in_free);
  g_task_run_in_thread (check, check_thread);
}

static GVariant *
build_credentials (const SignIn *sign_in)
{
  GVariantBuilder builder;

  g_variant_builder_init (&builder, G_VARIANT_TYPE_VARDICT);
  g_variant_builder_add (&builder, "{sv}", "password", g_variant_new_string (sign_in->password));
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
add_account_check_cb (GObject      *source,
                      GAsyncResult *result,
                      gpointer      user_data)
{
  g_autoptr(GTask) task = G_TASK (user_data);
  AccountData *data = g_task_get_task_data (task);
  SignIn *sign_in = g_task_get_task_data (G_TASK (result));
  g_autoptr(GError) error = NULL;
  GVariantBuilder details;

  if (!g_task_propagate_boolean (G_TASK (result), &error))
    {
      if (goa_provider_dialog_get_state (data->dialog) != GOA_DIALOG_DONE)
        goa_provider_dialog_report_error (data->dialog, error);
      return;
    }

  g_variant_builder_init (&details, G_VARIANT_TYPE ("a{ss}"));
  g_variant_builder_add (&details, "{ss}", "MailEnabled", "true");
  g_variant_builder_add (&details, "{ss}", "CalendarEnabled", "true");
  g_variant_builder_add (&details, "{ss}", "ContactsEnabled", "true");

  goa_manager_call_add_account (goa_client_get_manager (data->client),
                                GOA_ICLOUD_NAME,
                                sign_in->address,
                                sign_in->address,
                                build_credentials (sign_in),
                                g_variant_builder_end (&details),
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
  if (!goa_utils_check_duplicate (data->client, sign_in->address, sign_in->address, GOA_ICLOUD_NAME,
                                  (GoaPeekInterfaceFunc) goa_object_peek_password_based, &error))
    {
      sign_in_free (sign_in);
      goa_provider_task_return_error (task, error);
      return;
    }

  start_check (task, sign_in, add_account_check_cb);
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
  data->cancellable = g_cancellable_new ();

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
/* Asking again, after Apple revoked the password: a new one for the same
 * address.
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
refresh_account_check_cb (GObject      *source,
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
      if (goa_provider_dialog_get_state (data->dialog) != GOA_DIALOG_DONE)
        goa_provider_dialog_report_error (data->dialog, error);
      return;
    }

  if (!goa_utils_store_credentials_for_object_sync (provider, data->object, build_credentials (sign_in),
                                                    data->cancellable, &error))
    {
      goa_provider_task_return_error (task, g_steal_pointer (&error));
      return;
    }

  goa_account_call_ensure_credentials (goa_object_peek_account (data->object), data->cancellable,
                                       (GAsyncReadyCallback) refresh_account_ensure_cb,
                                       g_steal_pointer (&task));
}

static void
refresh_account_action_cb (GoaProviderDialog *dialog,
                           GParamSpec        *pspec,
                           GTask             *task)
{
  AccountData *data = g_task_get_task_data (task);

  if (goa_provider_dialog_get_state (dialog) == GOA_DIALOG_DONE)
    g_cancellable_cancel (data->cancellable);
  if (goa_provider_dialog_get_state (dialog) != GOA_DIALOG_BUSY)
    return;

  start_check (task, sign_in_new_from_entries (data), refresh_account_check_cb);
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

static void
goa_icloud_provider_init (GoaICloudProvider *self)
{
}

static void
goa_icloud_provider_class_init (GoaICloudProviderClass *klass)
{
  GoaProviderClass *provider_class = GOA_PROVIDER_CLASS (klass);

  provider_class->get_provider_type       = get_provider_type;
  provider_class->get_provider_name       = get_provider_name;
  provider_class->get_provider_group      = get_provider_group;
  provider_class->get_provider_features   = get_provider_features;
  provider_class->get_provider_icon       = get_provider_icon;
  provider_class->add_account             = add_account;
  provider_class->refresh_account         = refresh_account;
  provider_class->build_object            = build_object;
  provider_class->ensure_credentials_sync = ensure_credentials_sync;
}
