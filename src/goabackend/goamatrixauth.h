/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */

/*
 * The Matrix OAuth 2.0 API (spec v1.15+, MSC3861 and its sub-proposals),
 * client side, with no GTK: server discovery, dynamic client registration,
 * the authorization-code grant with PKCE over an RFC 8252 loopback
 * redirect, refresh, whoami and revocation. The provider
 * (goamatrixprovider.c) drives it from a worker thread; the test
 * (test-matrix-auth.c) drives it against a real homeserver.
 */

#ifndef __GOA_MATRIX_AUTH_H__
#define __GOA_MATRIX_AUTH_H__

#include <gio/gio.h>
#include <libsoup/soup.h>

G_BEGIN_DECLS

#define GOA_MATRIX_CLIENT_NAME "GNOME Online Accounts"
#define GOA_MATRIX_CLIENT_URI  "https://tunaos.org/accounts"

typedef struct
{
  char *homeserver_url;          /* client-server API base, no trailing slash */
  char *issuer;
  char *authorization_endpoint;
  char *token_endpoint;
  char *registration_endpoint;
  char *revocation_endpoint;     /* nullable */
  char *account_management_uri;  /* nullable, MSC4191 */
} GoaMatrixServer;

void             goa_matrix_server_free         (GoaMatrixServer *server);
G_DEFINE_AUTOPTR_CLEANUP_FUNC (GoaMatrixServer, goa_matrix_server_free)

typedef struct
{
  char   *access_token;
  char   *refresh_token;         /* nullable */
  gint64  expires_in;            /* seconds, 0 when the server gave none */
  char   *token_type;            /* nullable */
  char   *scope;                 /* nullable */
} GoaMatrixTokens;

void             goa_matrix_tokens_free         (GoaMatrixTokens *tokens);
G_DEFINE_AUTOPTR_CLEANUP_FUNC (GoaMatrixTokens, goa_matrix_tokens_free)

SoupSession     *goa_matrix_session_new         (void);

gint64           goa_matrix_refresh_margin          (gint64       lifetime);
gboolean         goa_matrix_endpoint_is_safe        (const char  *uri,
                                                     gboolean     allow_loopback_http);
char            *goa_matrix_server_name_from_input (const char  *input,
                                                    GError     **error);

GoaMatrixServer *goa_matrix_discover            (SoupSession   *session,
                                                 const char    *input,
                                                 GCancellable  *cancellable,
                                                 GError       **error);

char            *goa_matrix_register_client     (SoupSession            *session,
                                                 const GoaMatrixServer  *server,
                                                 const char             *redirect_uri,
                                                 GCancellable           *cancellable,
                                                 GError                **error);

char            *goa_matrix_generate_device_id  (void);
char            *goa_matrix_generate_state      (void);
void             goa_matrix_generate_pkce       (char **out_verifier,
                                                 char **out_challenge);

char            *goa_matrix_build_authorization_uri (const GoaMatrixServer *server,
                                                     const char            *client_id,
                                                     const char            *redirect_uri,
                                                     const char            *device_id,
                                                     const char            *state,
                                                     const char            *code_challenge,
                                                     const char            *login_hint);

GoaMatrixTokens *goa_matrix_exchange_code       (SoupSession            *session,
                                                 const GoaMatrixServer  *server,
                                                 const char             *client_id,
                                                 const char             *redirect_uri,
                                                 const char             *code,
                                                 const char             *code_verifier,
                                                 GCancellable           *cancellable,
                                                 GError                **error);

GoaMatrixTokens *goa_matrix_refresh             (SoupSession   *session,
                                                 const char    *token_endpoint,
                                                 const char    *client_id,
                                                 const char    *refresh_token,
                                                 GCancellable  *cancellable,
                                                 GError       **error);

gboolean         goa_matrix_whoami              (SoupSession   *session,
                                                 const char    *homeserver_url,
                                                 const char    *access_token,
                                                 char         **out_user_id,
                                                 char         **out_device_id,
                                                 GCancellable  *cancellable,
                                                 GError       **error);

gboolean         goa_matrix_revoke              (SoupSession   *session,
                                                 const char    *revocation_endpoint,
                                                 const char    *client_id,
                                                 const char    *token,
                                                 const char    *token_type_hint,
                                                 GCancellable  *cancellable,
                                                 GError       **error);

/* The RFC 8252 loopback redirect: an HTTP listener on 127.0.0.1 with a
 * kernel-chosen port, served from a thread of its own, that accepts one
 * /callback carrying the expected state.
 */
typedef struct _GoaMatrixLoopback GoaMatrixLoopback;

GoaMatrixLoopback *goa_matrix_loopback_new          (GError            **error);
const char        *goa_matrix_loopback_get_redirect_uri (GoaMatrixLoopback *loopback);
const char        *goa_matrix_loopback_get_registered_uri (GoaMatrixLoopback *loopback);
void               goa_matrix_loopback_expect       (GoaMatrixLoopback  *loopback,
                                                     const char         *state,
                                                     const char         *issuer);
char              *goa_matrix_loopback_wait         (GoaMatrixLoopback  *loopback,
                                                     const char         *expected_state,
                                                     guint               timeout_seconds,
                                                     GCancellable       *cancellable,
                                                     GError            **error);
gboolean           goa_matrix_loopback_get_response_issuer (GoaMatrixLoopback *loopback,
                                                     char              **out_issuer);
void               goa_matrix_loopback_free         (GoaMatrixLoopback  *loopback);
G_DEFINE_AUTOPTR_CLEANUP_FUNC (GoaMatrixLoopback, goa_matrix_loopback_free)

G_END_DECLS

#endif /* __GOA_MATRIX_AUTH_H__ */
