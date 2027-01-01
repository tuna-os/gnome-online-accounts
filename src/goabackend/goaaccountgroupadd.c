/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */

#include "config.h"

#include <glib/gi18n-lib.h>

#include "goaaccountgroupadd.h"
#include "goaaccountpreset.h"

static void
on_account_added (GObject      *source,
                  GAsyncResult *result,
                  gpointer      user_data)
{
  g_autoptr(GTask) task = G_TASK (user_data);
  g_autoptr(GoaObject) object = NULL;
  GError *error = NULL;

  object = goa_provider_add_account_finish ((GoaProvider *) source, result, &error);
  if (error != NULL)
    g_task_return_error (task, error);
  else
    g_task_return_pointer (task,
                           g_strdup (g_dbus_object_get_object_path (G_DBUS_OBJECT (object))),
                           g_free);
}

void
goa_account_group_add_member (const char          *provider_type,
                              const char          *group,
                              GCancellable        *cancellable,
                              GAsyncReadyCallback  callback,
                              gpointer             callback_data,
                              gpointer             user_data)
{
  const GoaAccountGroupFlow *flow = user_data;
  g_autoptr(GTask) task = g_task_new (NULL, cancellable, callback, callback_data);
  g_autoptr(GoaProvider) provider = NULL;
  GoaAccountPreset *preset;
  GError *error = NULL;

  /* An account that was made is reported, even after a cancel. */
  g_task_set_check_cancellable (task, FALSE);

  preset = goa_account_preset_new (flow->discovery, provider_type, group, &error);
  if (preset == NULL)
    {
      g_task_return_error (task, error);
      return;
    }

  provider = goa_provider_get_for_provider_type (provider_type);
  if (provider == NULL)
    {
      goa_account_preset_free (preset);
      g_task_return_new_error (task, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
                               _("This system cannot add a %s account"), provider_type);
      return;
    }

  goa_account_preset_offer (G_OBJECT (provider), preset);
  goa_provider_add_account (provider, flow->client, flow->parent, cancellable,
                            on_account_added, g_steal_pointer (&task));
}

char *
goa_account_group_add_member_finish (GAsyncResult  *result,
                                     GError       **error,
                                     gpointer       user_data)
{
  return g_task_propagate_pointer (G_TASK (result), error);
}
