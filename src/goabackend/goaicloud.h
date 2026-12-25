/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */

#ifndef __GOA_ICLOUD_H__
#define __GOA_ICLOUD_H__

#include <gio/gio.h>

G_BEGIN_DECLS

/* https://support.apple.com/en-us/102525 */
#define GOA_ICLOUD_IMAP_HOST   "imap.mail.me.com"    /* 993, TLS */
#define GOA_ICLOUD_SMTP_HOST   "smtp.mail.me.com"    /* 587, STARTTLS */
/* Apple publishes no names for these two; they are the ones in common use. */
#define GOA_ICLOUD_CALDAV_URI  "https://caldav.icloud.com/"
#define GOA_ICLOUD_CARDDAV_URI "https://contacts.icloud.com/"

/* Where a person makes an app-specific password. */
#define GOA_ICLOUD_APP_PASSWORD_URI "https://support.apple.com/en-us/121539"

gboolean  goa_icloud_address_is_valid   (const char    *address);
char     *goa_icloud_dup_imap_user_name (const char    *address);
char     *goa_icloud_dup_check_uri      (const char    *test_uri);
char     *goa_icloud_dup_dialog_account (const char    *address);
gboolean  goa_icloud_check_sync         (const char    *uri,
                                         const char    *address,
                                         const char    *password,
                                         GCancellable  *cancellable,
                                         GError       **error);

G_END_DECLS

#endif /* __GOA_ICLOUD_H__ */
