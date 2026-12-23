/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */

#include "config.h"

#include <string.h>

#include <glib/gi18n-lib.h>

#include "goamailoauth.h"

#define OAUTH_METADATA_PATH  "/.well-known/oauth-authorization-server"
#define OPENID_METADATA_PATH "/.well-known/openid-configuration"
#define SCOPE_OFFLINE_ACCESS "offline_access"

struct _GoaMailOAuthSignIn
{
  char              *issuer;
  char              *token_endpoint;
  char              *client_id;
  char              *state;
  char              *code_verifier;
  char              *authorization_uri;
  GoaMatrixLoopback *loopback;
};

/* ---------------------------------------------------------------------------------------------------- */

void
goa_mail_oauth_server_free (GoaMailOAuthServer *server)
{
  if (server == NULL)
    return;

  g_free (server->issuer);
  g_free (server->authorization_endpoint);
  g_free (server->token_endpoint);
  g_free (server->registration_endpoint);
  g_free (server->revocation_endpoint);
  g_free (server->scope);
  g_free (server);
}

/* ---------------------------------------------------------------------------------------------------- */
/* HTTP and JSON helpers */

static void
got_headers (SoupMessage *msg,
             gpointer     user_data)
{
  /* libsoup looks for Location when the body is complete. Without it, a
   * redirect is an ordinary response with a status nobody here accepts.
   */
  soup_message_headers_remove (soup_message_get_response_headers (msg), "Location");
}

static void
request_queued (SoupSession *session,
                SoupMessage *msg,
                gpointer     user_data)
{
  g_signal_connect (msg, "got-headers", G_CALLBACK (got_headers), NULL);
}

/* A session that follows no redirect, for the goa_matrix_*() functions
 * too, which create their own messages: a redirect would send a code, a
 * verifier or a refresh token to an address nobody checked.
 */
static SoupSession *
session_new (void)
{
  SoupSession *session = goa_matrix_session_new ();

  g_signal_connect (session, "request-queued", G_CALLBACK (request_queued), NULL);
  return session;
}

/* Returns the JSON object of an application/json response, or NULL. An
 * error is set only when there was no HTTP response at all.
 */
static JsonObject *
send_for_json (SoupMessage   *msg,
               GCancellable  *cancellable,
               GError       **error)
{
  g_autoptr(SoupSession) session = session_new ();
  g_autoptr(GBytes) body = NULL;
  g_autoptr(JsonParser) parser = json_parser_new ();
  const char *content_type;
  JsonNode *root;

  soup_message_headers_replace (soup_message_get_request_headers (msg), "Accept", "application/json");
  body = soup_session_send_and_read (session, msg, cancellable, error);
  if (body == NULL)
    return NULL;

  content_type = soup_message_headers_get_content_type (soup_message_get_response_headers (msg), NULL);
  if (content_type == NULL || g_ascii_strcasecmp (content_type, "application/json") != 0
      || g_bytes_get_size (body) == 0
      || !json_parser_load_from_data (parser, g_bytes_get_data (body, NULL), g_bytes_get_size (body), NULL)
      || (root = json_parser_get_root (parser)) == NULL
      || !JSON_NODE_HOLDS_OBJECT (root))
    return NULL;

  return json_object_ref (json_node_get_object (root));
}

static const char *
get_string (JsonObject *object,
            const char *member)
{
  JsonNode *node = json_object_get_member (object, member);

  if (node == NULL || !JSON_NODE_HOLDS_VALUE (node) || json_node_get_value_type (node) != G_TYPE_STRING)
    return NULL;
  return json_node_get_string (node);
}

static gboolean
get_true (JsonObject *object,
          const char *member)
{
  JsonNode *node = json_object_get_member (object, member);

  return node != NULL && JSON_NODE_HOLDS_VALUE (node)
         && json_node_get_value_type (node) == G_TYPE_BOOLEAN
         && json_node_get_boolean (node);
}

static gboolean
array_has (JsonObject *object,
           const char *member,
           const char *value)
{
  JsonNode *node = json_object_get_member (object, member);
  JsonArray *array;

  if (node == NULL || !JSON_NODE_HOLDS_ARRAY (node))
    return FALSE;

  array = json_node_get_array (node);
  for (guint i = 0; i < json_array_get_length (array); i++)
    {
      JsonNode *element = json_array_get_element (array, i);

      if (JSON_NODE_HOLDS_VALUE (element)
          && json_node_get_value_type (element) == G_TYPE_STRING
          && g_strcmp0 (json_node_get_string (element), value) == 0)
        return TRUE;
    }
  return FALSE;
}

/* Whether the space-separated list @granted has every scope in @wanted. */
static gboolean
scope_covers (const char *granted,
              const char *wanted)
{
  g_auto(GStrv) have = g_strsplit (granted, " ", -1);
  g_auto(GStrv) want = g_strsplit (wanted, " ", -1);

  for (gsize i = 0; want[i] != NULL; i++)
    if (!g_strv_contains ((const char * const *) have, want[i]))
      return FALSE;
  return TRUE;
}

/* ---------------------------------------------------------------------------------------------------- */
/* Metadata (RFC 8414) */

/* The path of an issuer that has neither query nor fragment: "" or "/...". */
static const char *
issuer_path (const char *issuer)
{
  const char *authority = strstr (issuer, "://");
  const char *path;

  if (authority == NULL)
    return "";
  path = strchr (authority + 3, '/');
  return path != NULL ? path : "";
}

/* Section 3.1 of the draft: an https URL without userinfo, query or
 * fragment, whose path has no dot segment and no needless
 * percent-encoding. The caller may also name a loopback http address, for
 * a server under test.
 */
static gboolean
issuer_is_valid (const char *issuer)
{
  g_autoptr(GUri) parsed = NULL;
  g_auto(GStrv) segments = NULL;

  if (!goa_matrix_endpoint_is_safe (issuer, TRUE))
    return FALSE;

  parsed = g_uri_parse (issuer, G_URI_FLAGS_ENCODED, NULL);
  if (parsed == NULL || g_uri_get_userinfo (parsed) != NULL
      || strpbrk (issuer, "?#\\") != NULL)
    return FALSE;

  segments = g_strsplit (issuer_path (issuer), "/", -1);
  for (gsize i = 0; segments[i] != NULL; i++)
    {
      if (g_str_equal (segments[i], ".") || g_str_equal (segments[i], ".."))
        return FALSE;

      for (const char *p = strchr (segments[i], '%'); p != NULL; p = strchr (p + 1, '%'))
        {
          char c;

          if (!g_ascii_isxdigit (p[1]) || !g_ascii_isxdigit (p[2]))
            return FALSE;
          c = (char) (g_ascii_xdigit_value (p[1]) << 4 | g_ascii_xdigit_value (p[2]));
          if (g_ascii_isalnum (c) || (c != '\0' && strchr ("-._~", c) != NULL))
            return FALSE;
        }
    }

  return TRUE;
}

static gboolean
set_invalid_issuer (GError     **error,
                    const char  *issuer)
{
  g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
               _("“%s” is not the secure (https) address of a sign-in service"),
               issuer != NULL ? issuer : "");
  return FALSE;
}

static char *
dup_safe_endpoint (JsonObject *metadata,
                   const char *member,
                   gboolean    allow_loopback_http)
{
  const char *uri = get_string (metadata, member);

  return goa_matrix_endpoint_is_safe (uri, allow_loopback_http) ? g_strdup (uri) : NULL;
}

/* Checks what section 3.4 of the draft has a client check. */
GoaMailOAuthServer *
goa_mail_oauth_server_new_from_metadata (const char  *issuer,
                                         JsonObject  *metadata,
                                         GError     **error)
{
  const struct { const char *member; const char *value; } required[] = {
    { "scopes_supported", GOA_MAIL_OAUTH_SCOPE },
    { "response_types_supported", "code" },
    { "grant_types_supported", "authorization_code" },
    { "grant_types_supported", "refresh_token" },
    { "token_endpoint_auth_methods_supported", "none" },
    { "code_challenge_methods_supported", "S256" },
  };
  g_autoptr(GoaMailOAuthServer) server = g_new0 (GoaMailOAuthServer, 1);
  gboolean allow_loopback_http;

  if (!issuer_is_valid (issuer))
    {
      set_invalid_issuer (error, issuer);
      return NULL;
    }

  /* Plain http only when the caller itself named a loopback http issuer. */
  allow_loopback_http = !goa_matrix_endpoint_is_safe (issuer, FALSE);

  if (g_strcmp0 (get_string (metadata, "issuer"), issuer) != 0)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   _("The sign-in service at %s says it is a different one"), issuer);
      return NULL;
    }

  server->issuer = g_strdup (issuer);
  server->authorization_endpoint = dup_safe_endpoint (metadata, "authorization_endpoint", allow_loopback_http);
  server->token_endpoint = dup_safe_endpoint (metadata, "token_endpoint", allow_loopback_http);
  server->registration_endpoint = dup_safe_endpoint (metadata, "registration_endpoint", allow_loopback_http);
  server->revocation_endpoint = dup_safe_endpoint (metadata, "revocation_endpoint", allow_loopback_http);

  if (server->authorization_endpoint == NULL || server->token_endpoint == NULL
      || server->registration_endpoint == NULL)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
                   _("%s lacks a secure authorization, token or registration endpoint"), issuer);
      return NULL;
    }

  for (gsize i = 0; i < G_N_ELEMENTS (required); i++)
    if (!array_has (metadata, required[i].member, required[i].value))
      {
        g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
                     _("%s does not support open sign-in for mail: %s lacks “%s”"),
                     issuer, required[i].member, required[i].value);
        return NULL;
      }

  if (!get_true (metadata, "authorization_response_iss_parameter_supported"))
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
                   _("%s does not name itself in its sign-in responses (RFC 9207)"), issuer);
      return NULL;
    }

  /* Some OpenID Connect servers give no refresh token without this one. */
  server->scope = g_strdup (array_has (metadata, "scopes_supported", SCOPE_OFFLINE_ACCESS)
                            ? GOA_MAIL_OAUTH_SCOPE " " SCOPE_OFFLINE_ACCESS
                            : GOA_MAIL_OAUTH_SCOPE);

  return g_steal_pointer (&server);
}

GoaMailOAuthServer *
goa_mail_oauth_discover (const char    *issuer,
                         GCancellable  *cancellable,
                         GError       **error)
{
  g_autofree char *origin = NULL;
  g_autofree char *path = NULL;
  g_autofree char *oauth_uri = NULL;
  g_autofree char *openid_uri = NULL;
  const char *uris[2];

  if (!issuer_is_valid (issuer))
    {
      set_invalid_issuer (error, issuer);
      return NULL;
    }

  /* RFC 8414 puts the well-known part between host and path; OpenID
   * Connect Discovery, the draft's fallback, puts it at the end. Both drop
   * a trailing slash first.
   */
  path = g_strdup (issuer_path (issuer));
  origin = g_strndup (issuer, strlen (issuer) - strlen (path));
  if (g_str_has_suffix (path, "/"))
    path[strlen (path) - 1] = '\0';
  oauth_uri = g_strconcat (origin, OAUTH_METADATA_PATH, path, NULL);
  openid_uri = g_strconcat (origin, path, OPENID_METADATA_PATH, NULL);
  uris[0] = oauth_uri;
  uris[1] = openid_uri;

  for (gsize i = 0; i < G_N_ELEMENTS (uris); i++)
    {
      g_autoptr(SoupMessage) msg = soup_message_new (SOUP_METHOD_GET, uris[i]);
      g_autoptr(JsonObject) metadata = NULL;
      g_autoptr(GError) local_error = NULL;

      if (msg == NULL)
        break;

      metadata = send_for_json (msg, cancellable, &local_error);
      if (local_error != NULL)
        {
          g_propagate_error (error, g_steal_pointer (&local_error));
          return NULL;
        }
      if (metadata != NULL && soup_message_get_status (msg) == SOUP_STATUS_OK)
        return goa_mail_oauth_server_new_from_metadata (issuer, metadata, error);
    }

  g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
               _("%s does not offer open sign-in for mail"), issuer);
  return NULL;
}

/* ---------------------------------------------------------------------------------------------------- */
/* Registration (RFC 7591) */

static void
add_string (JsonBuilder *builder,
            const char  *name,
            const char  *value)
{
  json_builder_set_member_name (builder, name);
  json_builder_add_string_value (builder, value);
}

static void
add_array (JsonBuilder *builder,
           const char  *name,
           const char  *first,
           const char  *second)
{
  json_builder_set_member_name (builder, name);
  json_builder_begin_array (builder);
  json_builder_add_string_value (builder, first);
  if (second != NULL)
    json_builder_add_string_value (builder, second);
  json_builder_end_array (builder);
}

static char *
register_client (const GoaMailOAuthServer  *server,
                 const char                *redirect_uri,
                 GCancellable              *cancellable,
                 GError                   **error)
{
  g_autoptr(JsonBuilder) builder = json_builder_new ();
  g_autoptr(JsonNode) root = NULL;
  g_autoptr(SoupMessage) msg = NULL;
  g_autoptr(JsonObject) response = NULL;
  g_autoptr(GBytes) body = NULL;
  g_autoptr(GError) local_error = NULL;
  const char *client_id;
  const char *scope;
  char *json;
  guint status;

  json_builder_begin_object (builder);
  add_string (builder, "client_name", GOA_MATRIX_CLIENT_NAME);
  add_string (builder, "client_uri", GOA_MATRIX_CLIENT_URI);
  add_string (builder, "application_type", "native");
  add_string (builder, "token_endpoint_auth_method", "none");
  add_string (builder, "scope", server->scope);
  add_array (builder, "redirect_uris", redirect_uri, NULL);
  add_array (builder, "response_types", "code", NULL);
  add_array (builder, "grant_types", "authorization_code", "refresh_token");
  json_builder_end_object (builder);
  root = json_builder_get_root (builder);
  json = json_to_string (root, FALSE);
  body = g_bytes_new_take (json, strlen (json));

  msg = soup_message_new (SOUP_METHOD_POST, server->registration_endpoint);
  if (msg == NULL)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   _("The registration endpoint is not a valid URL"));
      return NULL;
    }
  soup_message_set_request_body_from_bytes (msg, "application/json", body);

  response = send_for_json (msg, cancellable, &local_error);
  if (local_error != NULL)
    {
      g_propagate_error (error, g_steal_pointer (&local_error));
      return NULL;
    }

  status = soup_message_get_status (msg);
  if (response == NULL || (status != SOUP_STATUS_CREATED && status != SOUP_STATUS_OK))
    {
      const char *code = response != NULL ? get_string (response, "error") : NULL;

      g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                   _("Client registration failed: HTTP %u %s"), status, code != NULL ? code : "");
      return NULL;
    }

  client_id = get_string (response, "client_id");
  if (client_id == NULL || *client_id == '\0')
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   _("Client registration returned no client_id"));
      return NULL;
    }

  /* The server may change what was asked for (section 4.4 of the draft). A
   * client_secret is ignored: this stays a public client.
   */
  scope = get_string (response, "scope");
  if ((scope != NULL && !scope_covers (scope, server->scope))
      || (json_object_has_member (response, "redirect_uris")
          && !array_has (response, "redirect_uris", redirect_uri)))
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
                   _("The server did not register this app for mail"));
      return NULL;
    }

  return g_strdup (client_id);
}

/* ---------------------------------------------------------------------------------------------------- */
/* Authorization */

static char *
build_authorization_uri (const GoaMailOAuthServer *server,
                         const char               *client_id,
                         const char               *redirect_uri,
                         const char               *state,
                         const char               *code_challenge,
                         const char               *login_hint)
{
  g_autoptr(GHashTable) query = g_hash_table_new (g_str_hash, g_str_equal);
  g_autofree char *encoded = NULL;

  g_hash_table_insert (query, (gpointer) "response_type", (gpointer) "code");
  g_hash_table_insert (query, (gpointer) "client_id", (gpointer) client_id);
  g_hash_table_insert (query, (gpointer) "redirect_uri", (gpointer) redirect_uri);
  g_hash_table_insert (query, (gpointer) "scope", server->scope);
  g_hash_table_insert (query, (gpointer) "state", (gpointer) state);
  g_hash_table_insert (query, (gpointer) "code_challenge", (gpointer) code_challenge);
  g_hash_table_insert (query, (gpointer) "code_challenge_method", (gpointer) "S256");
  if (scope_covers (server->scope, SCOPE_OFFLINE_ACCESS))
    g_hash_table_insert (query, (gpointer) "prompt", (gpointer) "consent");
  if (login_hint != NULL && *login_hint != '\0')
    g_hash_table_insert (query, (gpointer) "login_hint", (gpointer) login_hint);
  encoded = soup_form_encode_hash (query);

  return g_strconcat (server->authorization_endpoint,
                      strchr (server->authorization_endpoint, '?') ? "&" : "?",
                      encoded,
                      NULL);
}

GoaMailOAuthSignIn *
goa_mail_oauth_sign_in_new (const GoaMailOAuthServer  *server,
                            const char                *login_hint,
                            GCancellable              *cancellable,
                            GError                   **error)
{
  g_autoptr(GoaMailOAuthSignIn) self = g_new0 (GoaMailOAuthSignIn, 1);
  g_autofree char *code_challenge = NULL;

  self->issuer = g_strdup (server->issuer);
  self->token_endpoint = g_strdup (server->token_endpoint);
  self->state = goa_matrix_generate_state ();
  goa_matrix_generate_pkce (&self->code_verifier, &code_challenge);

  self->loopback = goa_matrix_loopback_new (error);
  if (self->loopback == NULL)
    return NULL;
  goa_matrix_loopback_expect (self->loopback, self->state, self->issuer);

  self->client_id = register_client (server,
                                     goa_matrix_loopback_get_registered_uri (self->loopback),
                                     cancellable, error);
  if (self->client_id == NULL)
    return NULL;

  self->authorization_uri = build_authorization_uri (server, self->client_id,
                                                     goa_matrix_loopback_get_redirect_uri (self->loopback),
                                                     self->state, code_challenge, login_hint);
  return g_steal_pointer (&self);
}

const char *
goa_mail_oauth_sign_in_get_client_id (GoaMailOAuthSignIn *self)
{
  return self->client_id;
}

const char *
goa_mail_oauth_sign_in_get_authorization_uri (GoaMailOAuthSignIn *self)
{
  return self->authorization_uri;
}

void
goa_mail_oauth_sign_in_free (GoaMailOAuthSignIn *self)
{
  if (self == NULL)
    return;

  g_free (self->issuer);
  g_free (self->token_endpoint);
  g_free (self->client_id);
  g_free (self->state);
  g_free (self->code_verifier);
  g_free (self->authorization_uri);
  goa_matrix_loopback_free (self->loopback);
  g_free (self);
}

/* Without DPoP, only a bearer token is of use (section 6.2 of the draft). */
static gboolean
check_token_type (const GoaMatrixTokens  *tokens,
                  GError                **error)
{
  if (tokens->token_type != NULL && g_ascii_strcasecmp (tokens->token_type, "Bearer") == 0)
    return TRUE;

  g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
               _("The server did not give a bearer token"));
  return FALSE;
}

GoaMatrixTokens *
goa_mail_oauth_sign_in_finish (GoaMailOAuthSignIn  *self,
                               guint                timeout_seconds,
                               GCancellable        *cancellable,
                               GError             **error)
{
  g_autoptr(SoupSession) session = session_new ();
  g_autoptr(GoaMatrixTokens) tokens = NULL;
  g_autoptr(GError) local_error = NULL;
  g_autofree char *code = NULL;
  g_autofree char *issuer = NULL;
  GoaMatrixServer server = { .token_endpoint = self->token_endpoint };

  code = goa_matrix_loopback_wait (self->loopback, self->state, timeout_seconds, cancellable, &local_error);

  /* RFC 9207, before the code goes anywhere, and for an error response
   * too. Discovery accepts only servers that send iss, so a response
   * without one is as wrong as one from another issuer.
   */
  if (goa_matrix_loopback_get_response_issuer (self->loopback, &issuer)
      && g_strcmp0 (issuer, self->issuer) != 0)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                   _("The sign-in response did not come from %s"), self->issuer);
      return NULL;
    }
  if (code == NULL)
    {
      g_propagate_error (error, g_steal_pointer (&local_error));
      return NULL;
    }

  tokens = goa_matrix_exchange_code (session, &server, self->client_id,
                                     goa_matrix_loopback_get_redirect_uri (self->loopback),
                                     code, self->code_verifier, cancellable, error);
  if (tokens == NULL || !check_token_type (tokens, error))
    return NULL;

  if (tokens->refresh_token == NULL || *tokens->refresh_token == '\0')
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   _("The server did not give a refresh token"));
      return NULL;
    }

  /* The person may have allowed less than was asked for. */
  if (tokens->scope != NULL && !scope_covers (tokens->scope, GOA_MAIL_OAUTH_SCOPE))
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                   _("The sign-in did not give access to mail"));
      return NULL;
    }

  return g_steal_pointer (&tokens);
}

/* ---------------------------------------------------------------------------------------------------- */
/* Refresh and revocation (RFC 7009) */

/* The returned refresh token is always the one to use next: the new one
 * when the server rotated it, else @refresh_token. Store it before using
 * the access token. G_IO_ERROR_PERMISSION_DENIED means "sign in again".
 */
GoaMatrixTokens *
goa_mail_oauth_refresh (const GoaMailOAuthServer  *server,
                        const char                *client_id,
                        const char                *refresh_token,
                        GCancellable              *cancellable,
                        GError                   **error)
{
  g_autoptr(SoupSession) session = session_new ();
  g_autoptr(GoaMatrixTokens) tokens = NULL;

  tokens = goa_matrix_refresh (session, server->token_endpoint, client_id, refresh_token,
                               cancellable, error);
  if (tokens == NULL || !check_token_type (tokens, error))
    return NULL;

  if (tokens->refresh_token == NULL || *tokens->refresh_token == '\0')
    {
      g_free (tokens->refresh_token);
      tokens->refresh_token = g_strdup (refresh_token);
    }

  return g_steal_pointer (&tokens);
}

gboolean
goa_mail_oauth_revoke (const GoaMailOAuthServer  *server,
                       const char                *client_id,
                       const char                *refresh_token,
                       GCancellable              *cancellable,
                       GError                   **error)
{
  g_autoptr(SoupSession) session = session_new ();

  if (server->revocation_endpoint == NULL)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
                   _("%s has no way to revoke a sign-in"), server->issuer);
      return FALSE;
    }

  return goa_matrix_revoke (session, server->revocation_endpoint, client_id,
                            refresh_token, "refresh_token", cancellable, error);
}
