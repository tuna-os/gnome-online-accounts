/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */

#ifndef __GOA_CALLER_FILTER_H__
#define __GOA_CALLER_FILTER_H__

#include <gio/gio.h>
#include <gio/gunixfdlist.h>

G_BEGIN_DECLS

typedef struct _GoaCallerFilter GoaCallerFilter;

GoaCallerFilter *goa_caller_filter_new    (const char          *proc_root,
                                           const char          *admin_grants_dir,
                                           const char          *shipped_grants_dir);
GoaCallerFilter *goa_caller_filter_ref    (GoaCallerFilter     *self);
void             goa_caller_filter_unref  (GoaCallerFilter     *self);
void             goa_caller_filter_attach (GoaCallerFilter     *self,
                                           GDBusObjectSkeleton *object);

G_DEFINE_AUTOPTR_CLEANUP_FUNC (GoaCallerFilter, goa_caller_filter_unref)

/* Exposed for the tests only. */
gboolean         goa_caller_filter_get_process (GVariant     *credentials,
                                                GUnixFDList  *fd_list,
                                                int          *out_pid,
                                                int          *out_pidfd,
                                                GError      **error);

G_END_DECLS

#endif /* __GOA_CALLER_FILTER_H__ */
