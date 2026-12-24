/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */

/*
 * Sign-in to a mail server that implements the OAuth profile for open
 * public clients (draft-ietf-mailmaint-oauth-public), client side, with no
 * GTK: authorization server metadata, dynamic client registration, the
 * authorization-code grant with PKCE and the RFC 9207 issuer check over an
 * RFC 8252 loopback redirect, refresh with rotation, and revocation.
 *
 * All functions block, so call them from a worker thread. None of them
 * takes a SoupSession: each request gets one of the module's own, which
 * follows no redirect and logs nothing.
 */

#ifndef __GOA_MAIL_OAUTH_H__
#define __GOA_MAIL_OAUTH_H__

#include <gio/gio.h>
#include <json-glib/json-glib.h>

#include "goamatrixauth.h"

G_BEGIN_DECLS

/* What the server's sign-in page and its list of connected apps show. */
#define GOA_MAIL_OAUTH_CLIENT_NAME "Tuna Accounts"

#define GOA_MAIL_OAUTH_SCOPE           "urn:ietf:params:oauth:scope:mail"
#define GOA_MAIL_OAUTH_SCOPE_CALENDARS "urn:ietf:params:oauth:scope:calendars"
#define GOA_MAIL_OAUTH_SCOPE_CONTACTS  "urn:ietf:params:oauth:scope:contacts"

typedef struct
{
  char *issuer;                  /* exactly as the caller gave it */
  char *authorization_endpoint;
  char *token_endpoint;
  char *registration_endpoint;
  char *revocation_endpoint;     /* nullable */
  char **scopes_supported;
  char **protected_resources;    /* nullable: NULL when the metadata has none */
} GoaMailOAuthServer;

void                goa_mail_oauth_server_free     (GoaMailOAuthServer *server);
G_DEFINE_AUTOPTR_CLEANUP_FUNC (GoaMailOAuthServer, goa_mail_oauth_server_free)

GoaMailOAuthServer *goa_mail_oauth_server_new_from_metadata (const char    *issuer,
                                                             JsonObject    *metadata,
                                                             GError       **error);

GoaMailOAuthServer *goa_mail_oauth_discover        (const char               *issuer,
                                                    GCancellable             *cancellable,
                                                    GError                  **error);

/* Which hosts and URLs may see an access token (sections 5.2 and 7.1 of the
 * draft).
 */
char               *goa_mail_oauth_host_from_input (const char               *input,
                                                    GError                  **error);
char               *goa_mail_oauth_dav_uri_from_input (const char            *issuer,
                                                    const char               *input,
                                                    GError                  **error);
char              **goa_mail_oauth_server_dup_resources (const GoaMailOAuthServer *server,
                                                    const char * const       *mail_hosts,
                                                    const char * const       *dav_uris,
                                                    GError                  **error);

/* For an endpoint that comes from the caller's own storage. */
gboolean            goa_mail_oauth_endpoint_is_safe (const char              *issuer,
                                                    const char               *endpoint);

/* One sign-in: a fresh client registration, state, PKCE verifier and
 * loopback listener. Open the authorization URI in the browser, then finish.
 */
typedef struct _GoaMailOAuthSignIn GoaMailOAuthSignIn;

GoaMailOAuthSignIn *goa_mail_oauth_sign_in_new     (const GoaMailOAuthServer *server,
                                                    const char * const       *mail_hosts,
                                                    const char               *caldav_uri,
                                                    const char               *carddav_uri,
                                                    const char               *login_hint,
                                                    GCancellable             *cancellable,
                                                    GError                  **error);
const char         *goa_mail_oauth_sign_in_get_client_id (GoaMailOAuthSignIn *sign_in);
const char         *goa_mail_oauth_sign_in_get_scope (GoaMailOAuthSignIn    *sign_in);
const char         *goa_mail_oauth_sign_in_get_authorization_uri (GoaMailOAuthSignIn *sign_in);
GoaMatrixTokens    *goa_mail_oauth_sign_in_finish  (GoaMailOAuthSignIn       *sign_in,
                                                    guint                     timeout_seconds,
                                                    GCancellable             *cancellable,
                                                    GError                  **error);
void                goa_mail_oauth_sign_in_free    (GoaMailOAuthSignIn       *sign_in);
G_DEFINE_AUTOPTR_CLEANUP_FUNC (GoaMailOAuthSignIn, goa_mail_oauth_sign_in_free)

GoaMatrixTokens    *goa_mail_oauth_refresh         (const GoaMailOAuthServer *server,
                                                    const char               *client_id,
                                                    const char               *refresh_token,
                                                    GCancellable             *cancellable,
                                                    GError                  **error);

gboolean            goa_mail_oauth_revoke          (const GoaMailOAuthServer *server,
                                                    const char               *client_id,
                                                    const char               *refresh_token,
                                                    GCancellable             *cancellable,
                                                    GError                  **error);

G_END_DECLS

#endif /* __GOA_MAIL_OAUTH_H__ */
