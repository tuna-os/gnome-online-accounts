/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */

#ifndef __GOA_ACCOUNT_GROUP_H__
#define __GOA_ACCOUNT_GROUP_H__

#include <goa/goa.h>

#include "goadiscovery.h"

G_BEGIN_DECLS

/* The accounts of one address, added and removed together. The logic only:
 * the caller shows the plan and runs each provider's own add and remove.
 */

typedef struct _GoaAccountGroup GoaAccountGroup;

typedef struct
{
  const char *provider_type; /* static */
  GStrv       hosts;         /* show these before anything signs in */
  gboolean    enabled;       /* the person's switch */
  char       *account;       /* object path, or NULL: not added */
  GError     *error;         /* why the last try added nothing, or NULL */
} GoaAccountGroupMember;

/* How one account is added and removed. */
typedef struct
{
  /* Runs the provider's own sign-in, and nothing else: no other provider and
   * no password form in its place. @group goes into the account's "Group"
   * key. A person who closes the sign-in makes add_finish() fail.
   */
  void      (*add)           (const char          *provider_type,
                              const char          *group,
                              GCancellable        *cancellable,
                              GAsyncReadyCallback  callback,
                              gpointer             callback_data,
                              gpointer             user_data);
  /* The new account's object path. */
  char     *(*add_finish)    (GAsyncResult        *result,
                              GError             **error,
                              gpointer             user_data);
  /* Account.Remove, so that the provider revokes its own credentials. */
  void      (*remove)        (const char          *account,
                              GCancellable        *cancellable,
                              GAsyncReadyCallback  callback,
                              gpointer             callback_data,
                              gpointer             user_data);
  gboolean  (*remove_finish) (GAsyncResult        *result,
                              GError             **error,
                              gpointer             user_data);
} GoaAccountGroupOps;

GoaAccountGroup       *goa_account_group_new          (const GoaDiscovery   *discovery);
GoaAccountGroup       *goa_account_group_ref          (GoaAccountGroup      *self);
void                   goa_account_group_unref        (GoaAccountGroup      *self);
G_DEFINE_AUTOPTR_CLEANUP_FUNC (GoaAccountGroup, goa_account_group_unref)

const char            *goa_account_group_get_name     (GoaAccountGroup      *self);
guint                  goa_account_group_get_n_members (GoaAccountGroup     *self);
const GoaAccountGroupMember *
                       goa_account_group_get_member   (GoaAccountGroup      *self,
                                                       guint                 i);

/* Changing a switch takes the confirmation back. Not while adding. */
void                   goa_account_group_set_enabled  (GoaAccountGroup      *self,
                                                       guint                 i,
                                                       gboolean              enabled);
/* The person has seen the hosts and said yes. */
void                   goa_account_group_confirm      (GoaAccountGroup      *self);

/* Adds, one at a time, the enabled members that have no account yet; call
 * it again to offer the failed ones again. Fails without running anything
 * before goa_account_group_confirm(). Cancelling stops before the next
 * member. FALSE: at least one enabled member has no account.
 */
void                   goa_account_group_add_async    (GoaAccountGroup          *self,
                                                       const GoaAccountGroupOps *ops,
                                                       gpointer                  user_data,
                                                       GCancellable             *cancellable,
                                                       GAsyncReadyCallback       callback,
                                                       gpointer                  callback_data);
gboolean               goa_account_group_add_finish   (GoaAccountGroup      *self,
                                                       GAsyncResult         *result,
                                                       GError              **error);

/* The object paths of the accounts in @group, out of
 * goa_client_get_accounts(). An empty @group has none.
 */
GStrv                  goa_account_group_list_accounts (GList               *objects,
                                                        const char          *group);

/* Removes one account or a group's, one at a time, and goes on after one
 * fails. @failed gets those that are still there.
 */
void                   goa_account_group_remove_async  (const char * const       *accounts,
                                                        const GoaAccountGroupOps *ops,
                                                        gpointer                  user_data,
                                                        GCancellable             *cancellable,
                                                        GAsyncReadyCallback       callback,
                                                        gpointer                  callback_data);
gboolean               goa_account_group_remove_finish (GAsyncResult         *result,
                                                        GStrv                *failed,
                                                        GError              **error);

G_END_DECLS

#endif /* __GOA_ACCOUNT_GROUP_H__ */
