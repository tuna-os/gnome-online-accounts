/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */

#ifndef __GOA_TUTA_HELPER_H__
#define __GOA_TUTA_HELPER_H__

#include <gio/gio.h>
#include <json-glib/json-glib.h>

G_BEGIN_DECLS

/* The client of tuta-helper, the JSON-over-stdio program of the unofficial
 * Tuta SDK (https://github.com/tuna-os/tuta-unofficial-sdk). Tuta has no
 * IMAP, so everything about a Tuta account goes through it.
 *
 * One GoaTutaHelper is one account: it keeps one helper in serve mode and
 * owns the account's session, which it adds to each request itself. It
 * takes the password for a sign-in only and does not keep it.
 *
 * Calls block, and calls on one object run one after another.
 */

typedef enum
{
  GOA_TUTA_ERROR_FAILED,
  GOA_TUTA_ERROR_SECOND_FACTOR_REQUIRED,
  GOA_TUTA_ERROR_SECOND_FACTOR_UNSUPPORTED,
  GOA_TUTA_ERROR_NOT_AUTHORIZED,
  GOA_TUTA_ERROR_UPDATE_NEEDED,
  GOA_TUTA_ERROR_THROTTLED,
} GoaTutaError;

#define GOA_TUTA_ERROR (goa_tuta_error_quark ())
GQuark goa_tuta_error_quark (void);

typedef struct _GoaTutaHelper GoaTutaHelper;

GoaTutaHelper *goa_tuta_helper_new             (const char     *path,
                                                const char     *email);
void           goa_tuta_helper_free            (GoaTutaHelper  *self);
G_DEFINE_AUTOPTR_CLEANUP_FUNC (GoaTutaHelper, goa_tuta_helper_free)

/* How long one reply may take. */
void           goa_tuta_helper_set_timeout     (GoaTutaHelper  *self,
                                                guint           milliseconds);

/* totp is the authenticator code, or NULL. After
 * GOA_TUTA_ERROR_SECOND_FACTOR_REQUIRED, call again with the code. A call
 * without a code, or with another password, starts a new sign-in. A new
 * session closes the one it replaces.
 */
gboolean       goa_tuta_helper_sign_in         (GoaTutaHelper  *self,
                                                const char     *password,
                                                const char     *totp,
                                                GCancellable   *cancellable,
                                                GError        **error);

/* The session, to keep in the keyring. NULL when signed out. */
char          *goa_tuta_helper_dup_session     (GoaTutaHelper  *self);
gboolean       goa_tuta_helper_restore_session (GoaTutaHelper  *self,
                                                const char     *session,
                                                GError        **error);

/* One operation of the helper on the account's session. params holds the
 * operation's other members, or is NULL. Signing in and out are not
 * operations here, and params cannot carry a credential.
 */
JsonObject    *goa_tuta_helper_call            (GoaTutaHelper  *self,
                                                const char     *op,
                                                JsonObject     *params,
                                                GCancellable   *cancellable,
                                                GError        **error);

/* Drops the sign-in that waits for its code, and leaves the session. Call
 * it when the person gives up, and before goa_tuta_helper_free().
 */
gboolean       goa_tuta_helper_cancel_sign_in  (GoaTutaHelper  *self,
                                                GCancellable   *cancellable,
                                                GError        **error);

/* Closes the session at Tuta, and the sign-in that waits for its code. */
gboolean       goa_tuta_helper_revoke          (GoaTutaHelper  *self,
                                                GCancellable   *cancellable,
                                                GError        **error);

G_END_DECLS

#endif /* __GOA_TUTA_HELPER_H__ */
