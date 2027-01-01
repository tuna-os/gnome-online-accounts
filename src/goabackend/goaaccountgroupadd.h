/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */

#ifndef __GOA_ACCOUNT_GROUP_ADD_H__
#define __GOA_ACCOUNT_GROUP_ADD_H__

#include <gtk/gtk.h>

#include "goaaccountgroup.h"
#include "goaprovider.h"
#include "goaprovider-priv.h"

G_BEGIN_DECLS

/* The user_data of the functions below. All of it must outlive the adding. */
typedef struct
{
  GoaClient          *client;
  GtkWidget          *parent;    /* nullable */
  const GoaDiscovery *discovery; /* the one the group was planned from */
} GoaAccountGroupFlow;

/* GoaAccountGroupOps.add: runs @provider_type's own add flow with the
 * group's preset. A provider that is not built fails.
 */
void  goa_account_group_add_member        (const char          *provider_type,
                                           const char          *group,
                                           GCancellable        *cancellable,
                                           GAsyncReadyCallback  callback,
                                           gpointer             callback_data,
                                           gpointer             user_data);
/* GoaAccountGroupOps.add_finish. */
char *goa_account_group_add_member_finish (GAsyncResult        *result,
                                           GError             **error,
                                           gpointer             user_data);

G_END_DECLS

#endif /* __GOA_ACCOUNT_GROUP_ADD_H__ */
