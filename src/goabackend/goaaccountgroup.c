/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 *
 * The design is tuna-desktop's docs/design/accounts-sso.md, "The group".
 */

#include "config.h"

#include "goaaccountgroup.h"
#include "goaicloud.h"

struct _GoaAccountGroup
{
  grefcount  ref_count;
  char      *name;
  GPtrArray *members;
  gboolean   confirmed;
  gboolean   adding;
};

static void
member_free (GoaAccountGroupMember *member)
{
  g_strfreev (member->hosts);
  g_free (member->account);
  g_clear_error (&member->error);
  g_free (member);
}

static void
add_host (GPtrArray *hosts, const char *host)
{
  if (host != NULL && !g_ptr_array_find_with_equal_func (hosts, host, g_str_equal, NULL))
    g_ptr_array_add (hosts, g_strdup (host));
}

static void
add_url_host (GPtrArray *hosts, const char *url)
{
  g_autoptr(GUri) uri = url != NULL ? g_uri_parse (url, G_URI_FLAGS_NONE, NULL) : NULL;

  if (uri != NULL)
    add_host (hosts, g_uri_get_host (uri));
}

/* Takes @hosts. */
static void
add_member (GoaAccountGroup *self, const char *provider_type, GPtrArray *hosts)
{
  GoaAccountGroupMember *member = g_new0 (GoaAccountGroupMember, 1);

  g_ptr_array_add (hosts, NULL);
  member->provider_type = provider_type;
  member->hosts = (GStrv) g_ptr_array_free (hosts, FALSE);
  member->enabled = TRUE;
  g_ptr_array_add (self->members, member);
}

GoaAccountGroup *
goa_account_group_new (const GoaDiscovery *discovery)
{
  GoaAccountGroup *self = g_new0 (GoaAccountGroup, 1);
  const GoaDiscoveryMail *mail = discovery->mail;

  g_ref_count_init (&self->ref_count);
  self->name = g_strdup (discovery->address);
  self->members = g_ptr_array_new_with_free_func ((GDestroyNotify) member_free);

  if (discovery->matrix != NULL)
    {
      GPtrArray *hosts = g_ptr_array_new ();

      add_url_host (hosts, discovery->matrix->homeserver_url);
      add_url_host (hosts, discovery->matrix->issuer);
      add_member (self, "matrix", hosts);
    }

  if (g_strcmp0 (discovery->provider, "ms_graph") == 0)
    {
      GPtrArray *hosts = g_ptr_array_new ();

      /* Fixed by the provider, whatever discovery found. */
      add_host (hosts, "login.microsoftonline.com");
      add_host (hosts, "graph.microsoft.com");
      add_member (self, "ms_graph", hosts);
    }
  else if (g_strcmp0 (discovery->provider, "icloud") == 0)
    {
      GPtrArray *hosts = g_ptr_array_new ();

      /* Fixed by the provider, whatever discovery found. */
      add_host (hosts, GOA_ICLOUD_IMAP_HOST);
      add_host (hosts, GOA_ICLOUD_SMTP_HOST);
      add_url_host (hosts, GOA_ICLOUD_CALDAV_URI);
      add_url_host (hosts, GOA_ICLOUD_CARDDAV_URI);
      add_member (self, "icloud", hosts);
    }
  else if (g_strcmp0 (discovery->provider, GOA_TUTA_NAME) == 0)
    {
      GPtrArray *hosts = g_ptr_array_new ();

      /* The only server a Tuta account signs in to: TUTA_URL of the SDK. */
      add_host (hosts, "app.tuta.com");
      add_member (self, GOA_TUTA_NAME, hosts);
    }
  else if (mail != NULL && mail->imap != NULL && mail->smtp != NULL && mail->issuer != NULL)
    {
      const GoaDiscoveryDav *davs[] = { discovery->calendar, discovery->contacts };
      GPtrArray *hosts = g_ptr_array_new ();

      add_host (hosts, mail->imap->host);
      add_host (hosts, mail->smtp->host);
      add_url_host (hosts, mail->issuer);
      /* The mail sign-in's token only goes to services of the same issuer. */
      for (gsize i = 0; i < G_N_ELEMENTS (davs); i++)
        {
          if (davs[i] != NULL && g_strcmp0 (davs[i]->issuer, mail->issuer) == 0)
            add_url_host (hosts, davs[i]->url);
        }
      add_member (self, "mail_oauth", hosts);
    }

  if (discovery->nextcloud_url != NULL)
    {
      GPtrArray *hosts = g_ptr_array_new ();

      add_url_host (hosts, discovery->nextcloud_url);
      add_member (self, "owncloud", hosts);
    }

  return self;
}

GoaAccountGroup *
goa_account_group_ref (GoaAccountGroup *self)
{
  g_ref_count_inc (&self->ref_count);
  return self;
}

void
goa_account_group_unref (GoaAccountGroup *self)
{
  if (!g_ref_count_dec (&self->ref_count))
    return;

  g_free (self->name);
  g_ptr_array_unref (self->members);
  g_free (self);
}

const char *
goa_account_group_get_name (GoaAccountGroup *self)
{
  return self->name;
}

guint
goa_account_group_get_n_members (GoaAccountGroup *self)
{
  return self->members->len;
}

const GoaAccountGroupMember *
goa_account_group_get_member (GoaAccountGroup *self, guint i)
{
  g_return_val_if_fail (i < self->members->len, NULL);

  return g_ptr_array_index (self->members, i);
}

void
goa_account_group_set_enabled (GoaAccountGroup *self, guint i, gboolean enabled)
{
  GoaAccountGroupMember *member;

  g_return_if_fail (!self->adding);
  g_return_if_fail (i < self->members->len);

  member = g_ptr_array_index (self->members, i);
  if (member->enabled != !!enabled)
    self->confirmed = FALSE;
  member->enabled = !!enabled;
}

void
goa_account_group_confirm (GoaAccountGroup *self)
{
  self->confirmed = TRUE;
}

/* ---------------------------------------------------------------------------------------------------- */

typedef struct
{
  GoaAccountGroup   *group;
  GoaAccountGroupOps ops;
  gpointer           user_data;
  guint              next;
} AddData;

static void
add_data_free (AddData *data)
{
  goa_account_group_unref (data->group);
  g_free (data);
}

static void add_next (GTask *task);

static void
on_member_added (GObject *source, GAsyncResult *result, gpointer user_data)
{
  GTask *task = user_data;
  AddData *data = g_task_get_task_data (task);
  GoaAccountGroupMember *member = g_ptr_array_index (data->group->members, data->next++);

  member->account = data->ops.add_finish (result, &member->error, data->user_data);
  if (member->account == NULL && member->error == NULL)
    g_set_error_literal (&member->error, G_IO_ERROR, G_IO_ERROR_FAILED, "No account was added");

  add_next (task);
}

/* Takes @task. */
static void
add_next (GTask *task)
{
  AddData *data = g_task_get_task_data (task);
  GoaAccountGroup *group = data->group;
  GCancellable *cancellable = g_task_get_cancellable (task);
  const GError *first_error = NULL;
  gboolean missing = FALSE;

  for (; data->next < group->members->len && !g_cancellable_is_cancelled (cancellable); data->next++)
    {
      GoaAccountGroupMember *member = g_ptr_array_index (group->members, data->next);

      if (!member->enabled || member->account != NULL)
        continue;

      g_clear_error (&member->error);
      data->ops.add (member->provider_type, group->name, cancellable,
                     on_member_added, task, data->user_data);
      return;
    }

  group->adding = FALSE;

  for (guint i = 0; i < group->members->len; i++)
    {
      const GoaAccountGroupMember *member = g_ptr_array_index (group->members, i);

      if (!member->enabled || member->account != NULL)
        continue;
      missing = TRUE;
      if (first_error == NULL)
        first_error = member->error;
    }

  if (!missing)
    g_task_return_boolean (task, TRUE);
  else if (!g_task_return_error_if_cancelled (task))
    g_task_return_error (task, g_error_copy (first_error));
  g_object_unref (task);
}

void
goa_account_group_add_async (GoaAccountGroup          *self,
                             const GoaAccountGroupOps *ops,
                             gpointer                  user_data,
                             GCancellable             *cancellable,
                             GAsyncReadyCallback       callback,
                             gpointer                  callback_data)
{
  GTask *task = g_task_new (NULL, cancellable, callback, callback_data);
  AddData *data;

  /* An account that was made is reported, even after a cancel. */
  g_task_set_check_cancellable (task, FALSE);

  if (!self->confirmed || self->adding)
    {
      g_task_return_new_error (task, G_IO_ERROR,
                               self->adding ? G_IO_ERROR_PENDING : G_IO_ERROR_PERMISSION_DENIED,
                               self->adding ? "The accounts are being added"
                                            : "The hosts have not been confirmed");
      g_object_unref (task);
      return;
    }

  data = g_new0 (AddData, 1);
  data->group = goa_account_group_ref (self);
  data->ops = *ops;
  data->user_data = user_data;
  g_task_set_task_data (task, data, (GDestroyNotify) add_data_free);

  self->adding = TRUE;
  add_next (task);
}

gboolean
goa_account_group_add_finish (GoaAccountGroup *self, GAsyncResult *result, GError **error)
{
  return g_task_propagate_boolean (G_TASK (result), error);
}

/* ---------------------------------------------------------------------------------------------------- */

GStrv
goa_account_group_list_accounts (GList *objects, const char *group)
{
  GPtrArray *accounts = g_ptr_array_new ();

  for (GList *l = objects; l != NULL && group != NULL && group[0] != '\0'; l = l->next)
    {
      GoaAccount *account = goa_object_peek_account (GOA_OBJECT (l->data));

      if (account != NULL && g_strcmp0 (goa_account_get_group (account), group) == 0)
        g_ptr_array_add (accounts, g_strdup (g_dbus_object_get_object_path (l->data)));
    }

  g_ptr_array_add (accounts, NULL);
  return (GStrv) g_ptr_array_free (accounts, FALSE);
}

typedef struct
{
  GStrv              accounts;
  GoaAccountGroupOps ops;
  gpointer           user_data;
  guint              next;
  GStrvBuilder      *failed;
  GStrv              still_there;
  GError            *error;   /* the first failure */
} RemoveData;

static void
remove_data_free (RemoveData *data)
{
  g_strfreev (data->accounts);
  g_strv_builder_unref (data->failed);
  g_strfreev (data->still_there);
  g_clear_error (&data->error);
  g_free (data);
}

static void remove_next (GTask *task);

/* Takes @error. */
static void
remove_failed (RemoveData *data, GError *error)
{
  g_strv_builder_add (data->failed, data->accounts[data->next]);
  if (data->error == NULL)
    data->error = error;
  else
    g_error_free (error);
}

static void
on_member_removed (GObject *source, GAsyncResult *result, gpointer user_data)
{
  GTask *task = user_data;
  RemoveData *data = g_task_get_task_data (task);
  GError *error = NULL;

  if (!data->ops.remove_finish (result, &error, data->user_data))
    {
      if (error == NULL)
        g_set_error_literal (&error, G_IO_ERROR, G_IO_ERROR_FAILED, "The account was not removed");
      remove_failed (data, error);
    }

  data->next++;
  remove_next (task);
}

/* Takes @task. */
static void
remove_next (GTask *task)
{
  RemoveData *data = g_task_get_task_data (task);
  GCancellable *cancellable = g_task_get_cancellable (task);

  for (; data->accounts[data->next] != NULL; data->next++)
    {
      GError *error = NULL;

      if (g_cancellable_set_error_if_cancelled (cancellable, &error))
        {
          remove_failed (data, error);
          continue;
        }

      data->ops.remove (data->accounts[data->next], cancellable,
                        on_member_removed, task, data->user_data);
      return;
    }

  data->still_there = g_strv_builder_end (data->failed);
  if (data->error != NULL)
    g_task_return_error (task, g_steal_pointer (&data->error));
  else
    g_task_return_boolean (task, TRUE);
  g_object_unref (task);
}

void
goa_account_group_remove_async (const char * const       *accounts,
                                const GoaAccountGroupOps *ops,
                                gpointer                  user_data,
                                GCancellable             *cancellable,
                                GAsyncReadyCallback       callback,
                                gpointer                  callback_data)
{
  GTask *task = g_task_new (NULL, cancellable, callback, callback_data);
  RemoveData *data = g_new0 (RemoveData, 1);

  g_task_set_check_cancellable (task, FALSE);
  data->accounts = g_strdupv ((GStrv) accounts);
  data->ops = *ops;
  data->user_data = user_data;
  data->failed = g_strv_builder_new ();
  g_task_set_task_data (task, data, (GDestroyNotify) remove_data_free);

  remove_next (task);
}

gboolean
goa_account_group_remove_finish (GAsyncResult *result, GStrv *failed, GError **error)
{
  RemoveData *data = g_task_get_task_data (G_TASK (result));

  if (failed != NULL)
    *failed = g_strdupv (data->still_there);
  return g_task_propagate_boolean (G_TASK (result), error);
}
