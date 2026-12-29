/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */

#include "config.h"

#include <errno.h>
#include <string.h>
#include <sys/random.h>

#include <glib/gi18n-lib.h>
#include <json-glib/json-glib.h>

#include "goamatrixauth.h"

#define AUTH_METADATA_PATH          "/_matrix/client/v1/auth_metadata"
#define AUTH_METADATA_UNSTABLE_PATH "/_matrix/client/unstable/org.matrix.msc2965/auth_metadata"
#define WHOAMI_PATH                 "/_matrix/client/v3/account/whoami"
#define SCOPE_API                   "urn:matrix:client:api:*"
#define SCOPE_DEVICE_PREFIX         "urn:matrix:client:device:"

/* ---------------------------------------------------------------------------------------------------- */

void
goa_matrix_server_free (GoaMatrixServer *server)
{
  if (server == NULL)
    return;

  g_free (server->homeserver_url);
  g_free (server->issuer);
  g_free (server->authorization_endpoint);
  g_free (server->token_endpoint);
  g_free (server->registration_endpoint);
  g_free (server->revocation_endpoint);
  g_free (server->account_management_uri);
  g_free (server);
}

void
goa_matrix_tokens_free (GoaMatrixTokens *tokens)
{
  if (tokens == NULL)
    return;

  g_free (tokens->access_token);
  g_free (tokens->refresh_token);
  g_free (tokens->token_type);
  g_free (tokens->scope);
  g_free (tokens);
}

SoupSession *
goa_matrix_session_new (void)
{
  return soup_session_new_with_options ("user-agent", "gnome-online-accounts/" PACKAGE_VERSION " ",
                                        "timeout", 30,
                                        NULL);
}

/* ---------------------------------------------------------------------------------------------------- */
/* Randomness: everything here is a bearer of authority (PKCE verifier, state,
 * device id), so it all comes from getrandom(2).
 */

static void
fill_random (guchar *bytes,
             gsize   length)
{
  gsize filled = 0;

  while (filled < length)
    {
      ssize_t n = getrandom (bytes + filled, length - filled, 0);

      if (n < 0)
        {
          if (errno == EINTR)
            continue;
          g_error ("getrandom() failed: %s", g_strerror (errno));
        }
      filled += (gsize) n;
    }
}

static char *
base64url (const guchar *data,
           gsize         length)
{
  g_autofree char *b64 = g_base64_encode (data, length);
  GString *out = g_string_new (NULL);

  for (const char *p = b64; *p != '\0'; p++)
    {
      if (*p == '+')
        g_string_append_c (out, '-');
      else if (*p == '/')
        g_string_append_c (out, '_');
      else if (*p != '=')
        g_string_append_c (out, *p);
    }

  return g_string_free (out, FALSE);
}

char *
goa_matrix_generate_state (void)
{
  guchar bytes[24];

  fill_random (bytes, sizeof bytes);
  return base64url (bytes, sizeof bytes);
}

void
goa_matrix_generate_pkce (char **out_verifier,
                          char **out_challenge)
{
  guchar bytes[32];
  guint8 digest[32];
  gsize digest_len = sizeof digest;
  g_autoptr(GChecksum) checksum = g_checksum_new (G_CHECKSUM_SHA256);
  char *verifier;

  fill_random (bytes, sizeof bytes);
  verifier = base64url (bytes, sizeof bytes);

  g_checksum_update (checksum, (const guchar *) verifier, -1);
  g_checksum_get_digest (checksum, digest, &digest_len);

  *out_verifier = verifier;
  *out_challenge = base64url (digest, digest_len);
}

/* The client picks the device id (MSC2967): ten or more characters of the
 * RFC 3986 unreserved set. "TUNA" plus twelve from an unambiguous
 * alphabet keeps it readable in a device list.
 */
char *
goa_matrix_generate_device_id (void)
{
  static const char alphabet[] = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  guchar bytes[12];
  GString *id = g_string_new ("TUNA");

  fill_random (bytes, sizeof bytes);
  for (gsize i = 0; i < sizeof bytes; i++)
    g_string_append_c (id, alphabet[bytes[i] % (sizeof alphabet - 1)]);

  return g_string_free (id, FALSE);
}

/* ---------------------------------------------------------------------------------------------------- */
/* HTTP helpers */

static JsonObject *
send_for_json (SoupSession   *session,
               SoupMessage   *msg,
               guint         *out_status,
               GCancellable  *cancellable,
               GError       **error)
{
  g_autoptr(GBytes) body = NULL;
  g_autoptr(JsonParser) parser = NULL;
  JsonNode *root;
  guint status;

  body = soup_session_send_and_read (session, msg, cancellable, error);
  if (body == NULL)
    return NULL;

  status = soup_message_get_status (msg);
  if (out_status != NULL)
    *out_status = status;

  parser = json_parser_new ();
  if (g_bytes_get_size (body) == 0
      || !json_parser_load_from_data (parser,
                                      g_bytes_get_data (body, NULL),
                                      g_bytes_get_size (body),
                                      NULL)
      || (root = json_parser_get_root (parser)) == NULL
      || !JSON_NODE_HOLDS_OBJECT (root))
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   _("%s answered HTTP %u without a JSON object"),
                   g_uri_get_host (soup_message_get_uri (msg)), status);
      return NULL;
    }

  return json_object_ref (json_node_get_object (root));
}

static char *
dup_string_member (JsonObject *object,
                   const char *member)
{
  JsonNode *node = json_object_get_member (object, member);

  if (node == NULL || !JSON_NODE_HOLDS_VALUE (node)
      || json_node_get_value_type (node) != G_TYPE_STRING)
    return NULL;

  return g_strdup (json_node_get_string (node));
}

static void
set_oauth_error (GError     **error,
                 JsonObject  *object,
                 guint        status,
                 const char  *what)
{
  g_autofree char *code = object ? dup_string_member (object, "error") : NULL;
  g_autofree char *description = object ? dup_string_member (object, "error_description") : NULL;
  int domain_code = G_IO_ERROR_FAILED;

  /* These mean "sign in again": the grant is gone, or the server forgot the
   * client, which it may say with a 400 instead of a 401.
   */
  if (g_strcmp0 (code, "invalid_grant") == 0 || g_strcmp0 (code, "invalid_client") == 0 || status == 401)
    domain_code = G_IO_ERROR_PERMISSION_DENIED;

  g_set_error (error, G_IO_ERROR, domain_code,
               "%s: HTTP %u %s%s%s",
               what, status,
               code != NULL ? code : "",
               description != NULL ? ": " : "",
               description != NULL ? description : "");
}

static SoupMessage *
new_form_post (const char *uri,
               GHashTable *form)
{
  char *encoded = soup_form_encode_hash (form);
  gsize length = strlen (encoded);
  g_autoptr(GBytes) bytes = g_bytes_new_take (encoded, length);
  SoupMessage *msg = soup_message_new (SOUP_METHOD_POST, uri);

  if (msg == NULL)
    return NULL;

  soup_message_set_request_body_from_bytes (msg, SOUP_FORM_MIME_TYPE_URLENCODED, bytes);
  soup_message_headers_replace (soup_message_get_request_headers (msg), "Accept", "application/json");
  return msg;
}

/* ---------------------------------------------------------------------------------------------------- */
/* Refresh */

/* How long before an access token expires to refresh it. Five minutes, but
 * never more than a fifth of the token's lifetime: MAS issues tokens for
 * five minutes, and a five-minute margin refreshed them on every
 * GetAccessToken, rotating the refresh token each time. A lifetime of 0
 * (not known: credentials stored before it was recorded) keeps the five
 * minutes.
 */
gint64
goa_matrix_refresh_margin (gint64 lifetime)
{
  const gint64 margin = 5 * 60;

  if (lifetime <= 0)
    return margin;
  return MIN (margin, lifetime / 5);
}

/* ---------------------------------------------------------------------------------------------------- */
/* Discovery */

/* An endpoint taken from a server's answer, or typed by the person, must be
 * an https URL with a host. Plain http is only for a loopback host the
 * person typed themselves (a local test server).
 */
gboolean
goa_matrix_endpoint_is_safe (const char *uri,
                             gboolean    allow_loopback_http)
{
  g_autoptr(GUri) parsed = NULL;
  const char *scheme;
  const char *host;

  if (uri == NULL)
    return FALSE;

  parsed = g_uri_parse (uri, G_URI_FLAGS_NONE, NULL);
  if (parsed == NULL)
    return FALSE;

  scheme = g_uri_get_scheme (parsed);
  host = g_uri_get_host (parsed);
  if (host == NULL || host[0] == '\0')
    return FALSE;

  if (g_strcmp0 (scheme, "https") == 0)
    return TRUE;

  return allow_loopback_http
         && g_strcmp0 (scheme, "http") == 0
         && (g_strcmp0 (host, "localhost") == 0
             || g_strcmp0 (host, "127.0.0.1") == 0
             || g_strcmp0 (host, "::1") == 0);
}

static void
clear_unless_safe (char     **uri,
                   gboolean   allow_loopback_http)
{
  if (!goa_matrix_endpoint_is_safe (*uri, allow_loopback_http))
    g_clear_pointer (uri, g_free);
}

/* "@alice:example.org", "example.org", "example.org:8448" and URLs with a
 * scheme are accepted. Returns the part discovery starts from: a server
 * name, or the URL itself when one was given.
 */
char *
goa_matrix_server_name_from_input (const char  *input,
                                   GError     **error)
{
  g_autofree char *trimmed = g_strstrip (g_strdup (input != NULL ? input : ""));
  const char *colon;

  if (g_str_has_prefix (trimmed, "https://") || g_str_has_prefix (trimmed, "http://"))
    {
      gsize len = strlen (trimmed);

      if (!goa_matrix_endpoint_is_safe (trimmed, TRUE))
        goto invalid;

      while (len > 0 && trimmed[len - 1] == '/')
        trimmed[--len] = '\0';
      return g_steal_pointer (&trimmed);
    }

  if (trimmed[0] == '@')
    {
      colon = strchr (trimmed, ':');
      if (colon == NULL || colon[1] == '\0' || colon == trimmed + 1)
        goto invalid;
      return g_strdup (colon + 1);
    }

  if (trimmed[0] != '\0' && strchr (trimmed, '/') == NULL && strchr (trimmed, '@') == NULL)
    return g_steal_pointer (&trimmed);

 invalid:
  g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
               _("Enter a Matrix ID such as @alice:example.org, or a server name"));
  return NULL;
}

static void
propagate_discovery_error (GError **error,
                           GError  *local_error)
{
  if (g_error_matches (local_error, G_RESOLVER_ERROR, G_RESOLVER_ERROR_NOT_FOUND))
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_HOST_NOT_FOUND,
                           _("Couldn't find that server"));
      g_error_free (local_error);
      return;
    }

  g_propagate_error (error, local_error);
}

static char *
base_url_from_well_known (SoupSession   *session,
                          const char    *server_name,
                          GCancellable  *cancellable,
                          GError       **error)
{
  g_autofree char *uri = g_strdup_printf ("https://%s/.well-known/matrix/client", server_name);
  g_autoptr(SoupMessage) msg = soup_message_new (SOUP_METHOD_GET, uri);
  g_autoptr(JsonObject) object = NULL;
  g_autoptr(GError) local_error = NULL;
  JsonObject *homeserver;
  guint status = 0;
  char *base;
  gsize len;

  if (msg == NULL)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                   _("“%s” is not a valid server name"), server_name);
      return NULL;
    }

  object = send_for_json (session, msg, &status, cancellable, &local_error);

  /* No .well-known (or not JSON): the server name is the API host. */
  if (object == NULL || status != 200
      || !json_object_has_member (object, "m.homeserver")
      || (homeserver = json_object_get_object_member (object, "m.homeserver")) == NULL
      || (base = dup_string_member (homeserver, "base_url")) == NULL)
    {
      if (local_error != NULL
          && (g_error_matches (local_error, G_IO_ERROR, G_IO_ERROR_CANCELLED)
              || g_error_matches (local_error, G_RESOLVER_ERROR, G_RESOLVER_ERROR_NOT_FOUND)))
        {
          propagate_discovery_error (error, g_steal_pointer (&local_error));
          return NULL;
        }
      return g_strdup_printf ("https://%s", server_name);
    }

  len = strlen (base);
  while (len > 0 && base[len - 1] == '/')
    base[--len] = '\0';
  return base;
}

static JsonObject *
fetch_auth_metadata (SoupSession   *session,
                     const char    *base_url,
                     GCancellable  *cancellable,
                     GError       **error)
{
  const char *paths[] = { AUTH_METADATA_PATH, AUTH_METADATA_UNSTABLE_PATH };

  for (gsize i = 0; i < G_N_ELEMENTS (paths); i++)
    {
      g_autofree char *uri = g_strconcat (base_url, paths[i], NULL);
      g_autoptr(SoupMessage) msg = soup_message_new (SOUP_METHOD_GET, uri);
      g_autoptr(JsonObject) object = NULL;
      g_autoptr(GError) local_error = NULL;
      guint status = 0;

      if (msg == NULL)
        break;

      object = send_for_json (session, msg, &status, cancellable, &local_error);
      if (status == 200 && object != NULL)
        return g_steal_pointer (&object);

      if (local_error != NULL && status == 0)
        {
          /* A transport error: no point trying the unstable path. */
          propagate_discovery_error (error, g_steal_pointer (&local_error));
          return NULL;
        }
    }

  g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
               _("%s does not offer Matrix’s OAuth 2.0 sign-in (spec v1.15). "
                 "Ask its administrator to enable it, for example with the "
                 "Matrix Authentication Service."),
               base_url);
  return NULL;
}

static gboolean
supports_s256 (JsonObject *metadata)
{
  JsonArray *methods;

  if (!json_object_has_member (metadata, "code_challenge_methods_supported"))
    return FALSE;

  methods = json_object_get_array_member (metadata, "code_challenge_methods_supported");
  for (guint i = 0; methods != NULL && i < json_array_get_length (methods); i++)
    if (g_strcmp0 (json_array_get_string_element (methods, i), "S256") == 0)
      return TRUE;

  return FALSE;
}

GoaMatrixServer *
goa_matrix_discover (SoupSession   *session,
                     const char    *input,
                     GCancellable  *cancellable,
                     GError       **error)
{
  g_autoptr(GoaMatrixServer) server = g_new0 (GoaMatrixServer, 1);
  g_autoptr(JsonObject) metadata = NULL;
  g_autofree char *start = NULL;
  gboolean allow_loopback_http;

  start = goa_matrix_server_name_from_input (input, error);
  if (start == NULL)
    return NULL;

  allow_loopback_http = g_str_has_prefix (start, "http://");

  if (g_str_has_prefix (start, "https://") || g_str_has_prefix (start, "http://"))
    server->homeserver_url = g_steal_pointer (&start);
  else
    server->homeserver_url = base_url_from_well_known (session, start, cancellable, error);

  if (server->homeserver_url == NULL)
    return NULL;

  if (!goa_matrix_endpoint_is_safe (server->homeserver_url, allow_loopback_http))
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
                   _("%s is not a secure (https) address"),
                   server->homeserver_url);
      return NULL;
    }

  metadata = fetch_auth_metadata (session, server->homeserver_url, cancellable, error);
  if (metadata == NULL)
    return NULL;

  server->issuer = dup_string_member (metadata, "issuer");
  server->authorization_endpoint = dup_string_member (metadata, "authorization_endpoint");
  server->token_endpoint = dup_string_member (metadata, "token_endpoint");
  server->registration_endpoint = dup_string_member (metadata, "registration_endpoint");
  server->revocation_endpoint = dup_string_member (metadata, "revocation_endpoint");
  server->account_management_uri = dup_string_member (metadata, "account_management_uri");

  /* The server picks these; none may be anything but https. A bad optional
   * one is dropped, a bad required one fails the check below.
   */
  clear_unless_safe (&server->authorization_endpoint, allow_loopback_http);
  clear_unless_safe (&server->token_endpoint, allow_loopback_http);
  clear_unless_safe (&server->registration_endpoint, allow_loopback_http);
  clear_unless_safe (&server->revocation_endpoint, allow_loopback_http);
  clear_unless_safe (&server->account_management_uri, allow_loopback_http);

  if (server->authorization_endpoint == NULL || server->token_endpoint == NULL
      || server->registration_endpoint == NULL)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
                   _("%s’s sign-in service lacks an authorization, token or registration endpoint"),
                   server->homeserver_url);
      return NULL;
    }

  if (!supports_s256 (metadata))
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
                   _("%s’s sign-in service does not support PKCE (S256)"),
                   server->homeserver_url);
      return NULL;
    }

  return g_steal_pointer (&server);
}

/* ---------------------------------------------------------------------------------------------------- */
/* Registration (RFC 7591, MSC2966) */

char *
goa_matrix_register_client (SoupSession            *session,
                            const GoaMatrixServer  *server,
                            const char             *redirect_uri,
                            GCancellable           *cancellable,
                            GError                **error)
{
  g_autoptr(JsonBuilder) builder = json_builder_new ();
  g_autoptr(JsonGenerator) generator = json_generator_new ();
  g_autoptr(JsonNode) root = NULL;
  g_autoptr(SoupMessage) msg = NULL;
  g_autoptr(JsonObject) response = NULL;
  g_autoptr(GBytes) body = NULL;
  g_autofree char *json = NULL;
  char *client_id;
  guint status = 0;

  json_builder_begin_object (builder);
  json_builder_set_member_name (builder, "client_name");
  json_builder_add_string_value (builder, GOA_MATRIX_CLIENT_NAME);
  json_builder_set_member_name (builder, "client_uri");
  json_builder_add_string_value (builder, GOA_MATRIX_CLIENT_URI);
  json_builder_set_member_name (builder, "application_type");
  json_builder_add_string_value (builder, "native");
  json_builder_set_member_name (builder, "token_endpoint_auth_method");
  json_builder_add_string_value (builder, "none");
  json_builder_set_member_name (builder, "redirect_uris");
  json_builder_begin_array (builder);
  json_builder_add_string_value (builder, redirect_uri);
  json_builder_end_array (builder);
  json_builder_set_member_name (builder, "response_types");
  json_builder_begin_array (builder);
  json_builder_add_string_value (builder, "code");
  json_builder_end_array (builder);
  json_builder_set_member_name (builder, "grant_types");
  json_builder_begin_array (builder);
  json_builder_add_string_value (builder, "authorization_code");
  json_builder_add_string_value (builder, "refresh_token");
  json_builder_end_array (builder);
  json_builder_end_object (builder);

  root = json_builder_get_root (builder);
  json_generator_set_root (generator, root);
  json = json_generator_to_data (generator, NULL);

  msg = soup_message_new (SOUP_METHOD_POST, server->registration_endpoint);
  if (msg == NULL)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   _("The registration endpoint is not a valid URL"));
      return NULL;
    }
  body = g_bytes_new (json, strlen (json));
  soup_message_set_request_body_from_bytes (msg, "application/json", body);

  response = send_for_json (session, msg, &status, cancellable, error);
  if (response == NULL)
    return NULL;

  if (status != 200 && status != 201)
    {
      set_oauth_error (error, response, status, _("Client registration failed"));
      return NULL;
    }

  client_id = dup_string_member (response, "client_id");
  if (client_id == NULL)
    g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                 _("Client registration returned no client_id"));
  return client_id;
}

/* ---------------------------------------------------------------------------------------------------- */
/* Authorization (MSC2964, MSC2967) */

char *
goa_matrix_build_authorization_uri (const GoaMatrixServer *server,
                                    const char            *client_id,
                                    const char            *redirect_uri,
                                    const char            *device_id,
                                    const char            *state,
                                    const char            *code_challenge,
                                    const char            *login_hint)
{
  g_autofree char *scope = g_strconcat (SCOPE_API, " ", SCOPE_DEVICE_PREFIX, device_id, NULL);
  g_autoptr(GHashTable) query = g_hash_table_new (g_str_hash, g_str_equal);
  g_autofree char *encoded = NULL;

  g_hash_table_insert (query, (gpointer) "response_type", (gpointer) "code");
  g_hash_table_insert (query, (gpointer) "response_mode", (gpointer) "query");
  g_hash_table_insert (query, (gpointer) "client_id", (gpointer) client_id);
  g_hash_table_insert (query, (gpointer) "redirect_uri", (gpointer) redirect_uri);
  g_hash_table_insert (query, (gpointer) "scope", scope);
  g_hash_table_insert (query, (gpointer) "state", (gpointer) state);
  g_hash_table_insert (query, (gpointer) "code_challenge", (gpointer) code_challenge);
  g_hash_table_insert (query, (gpointer) "code_challenge_method", (gpointer) "S256");
  if (login_hint != NULL && login_hint[0] == '@')
    {
      /* MSC4198 spells a Matrix user as mxid:@alice:example.org. */
      g_autofree char *hint = g_strconcat ("mxid:", login_hint, NULL);
      g_hash_table_insert (query, (gpointer) "login_hint", g_steal_pointer (&hint));
      encoded = soup_form_encode_hash (query);
      g_free (g_hash_table_lookup (query, "login_hint"));
    }
  else
    encoded = soup_form_encode_hash (query);

  return g_strconcat (server->authorization_endpoint,
                      strchr (server->authorization_endpoint, '?') ? "&" : "?",
                      encoded,
                      NULL);
}

static GoaMatrixTokens *
token_request (SoupSession   *session,
               const char    *token_endpoint,
               GHashTable    *form,
               const char    *what,
               GCancellable  *cancellable,
               GError       **error)
{
  g_autoptr(SoupMessage) msg = new_form_post (token_endpoint, form);
  g_autoptr(JsonObject) response = NULL;
  g_autoptr(GoaMatrixTokens) tokens = NULL;
  guint status = 0;

  if (msg == NULL)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   _("The token endpoint is not a valid URL"));
      return NULL;
    }

  response = send_for_json (session, msg, &status, cancellable, error);
  if (response == NULL)
    return NULL;

  if (status != 200)
    {
      set_oauth_error (error, response, status, what);
      return NULL;
    }

  tokens = g_new0 (GoaMatrixTokens, 1);
  tokens->access_token = dup_string_member (response, "access_token");
  tokens->refresh_token = dup_string_member (response, "refresh_token");
  tokens->token_type = dup_string_member (response, "token_type");
  tokens->scope = dup_string_member (response, "scope");
  if (json_object_has_member (response, "expires_in"))
    tokens->expires_in = json_object_get_int_member (response, "expires_in");

  if (tokens->access_token == NULL)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   _("%s: the response has no access_token"), what);
      return NULL;
    }

  return g_steal_pointer (&tokens);
}

GoaMatrixTokens *
goa_matrix_exchange_code (SoupSession            *session,
                          const GoaMatrixServer  *server,
                          const char             *client_id,
                          const char             *redirect_uri,
                          const char             *code,
                          const char             *code_verifier,
                          GCancellable           *cancellable,
                          GError                **error)
{
  g_autoptr(GHashTable) form = g_hash_table_new (g_str_hash, g_str_equal);

  g_hash_table_insert (form, (gpointer) "grant_type", (gpointer) "authorization_code");
  g_hash_table_insert (form, (gpointer) "code", (gpointer) code);
  g_hash_table_insert (form, (gpointer) "redirect_uri", (gpointer) redirect_uri);
  g_hash_table_insert (form, (gpointer) "client_id", (gpointer) client_id);
  g_hash_table_insert (form, (gpointer) "code_verifier", (gpointer) code_verifier);

  return token_request (session, server->token_endpoint, form,
                        _("Exchanging the authorization code failed"),
                        cancellable, error);
}

GoaMatrixTokens *
goa_matrix_refresh (SoupSession   *session,
                    const char    *token_endpoint,
                    const char    *client_id,
                    const char    *refresh_token,
                    GCancellable  *cancellable,
                    GError       **error)
{
  g_autoptr(GHashTable) form = g_hash_table_new (g_str_hash, g_str_equal);

  g_hash_table_insert (form, (gpointer) "grant_type", (gpointer) "refresh_token");
  g_hash_table_insert (form, (gpointer) "refresh_token", (gpointer) refresh_token);
  g_hash_table_insert (form, (gpointer) "client_id", (gpointer) client_id);

  return token_request (session, token_endpoint, form,
                        _("Refreshing the access token failed"),
                        cancellable, error);
}

gboolean
goa_matrix_whoami (SoupSession   *session,
                   const char    *homeserver_url,
                   const char    *access_token,
                   char         **out_user_id,
                   char         **out_device_id,
                   GCancellable  *cancellable,
                   GError       **error)
{
  g_autofree char *uri = g_strconcat (homeserver_url, WHOAMI_PATH, NULL);
  g_autofree char *authorization = g_strconcat ("Bearer ", access_token, NULL);
  g_autoptr(SoupMessage) msg = soup_message_new (SOUP_METHOD_GET, uri);
  g_autoptr(JsonObject) response = NULL;
  g_autofree char *user_id = NULL;
  guint status = 0;

  if (msg == NULL)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   _("The homeserver URL is not valid"));
      return FALSE;
    }

  soup_message_headers_replace (soup_message_get_request_headers (msg), "Authorization", authorization);
  response = send_for_json (session, msg, &status, cancellable, error);
  if (response == NULL)
    return FALSE;

  if (status != 200)
    {
      g_autofree char *errcode = dup_string_member (response, "errcode");

      g_set_error (error, G_IO_ERROR,
                   status == 401 ? G_IO_ERROR_PERMISSION_DENIED : G_IO_ERROR_FAILED,
                   "whoami: HTTP %u %s", status, errcode != NULL ? errcode : "");
      return FALSE;
    }

  /* The user id is the account's identity: a reply without one is unusable. */
  user_id = dup_string_member (response, "user_id");
  if (user_id == NULL || *user_id == '\0')
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                           _("The homeserver did not say who this token belongs to"));
      return FALSE;
    }

  if (out_user_id != NULL)
    *out_user_id = g_steal_pointer (&user_id);
  if (out_device_id != NULL)
    *out_device_id = dup_string_member (response, "device_id");

  return TRUE;
}

gboolean
goa_matrix_revoke (SoupSession   *session,
                   const char    *revocation_endpoint,
                   const char    *client_id,
                   const char    *token,
                   const char    *token_type_hint,
                   GCancellable  *cancellable,
                   GError       **error)
{
  g_autoptr(GHashTable) form = g_hash_table_new (g_str_hash, g_str_equal);
  g_autoptr(SoupMessage) msg = NULL;
  g_autoptr(GBytes) body = NULL;
  guint status;

  g_hash_table_insert (form, (gpointer) "token", (gpointer) token);
  g_hash_table_insert (form, (gpointer) "client_id", (gpointer) client_id);
  if (token_type_hint != NULL)
    g_hash_table_insert (form, (gpointer) "token_type_hint", (gpointer) token_type_hint);

  msg = new_form_post (revocation_endpoint, form);
  if (msg == NULL)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   _("The revocation endpoint is not a valid URL"));
      return FALSE;
    }

  body = soup_session_send_and_read (session, msg, cancellable, error);
  if (body == NULL)
    return FALSE;

  /* RFC 7009: 200 for success, including for a token already invalid. */
  status = soup_message_get_status (msg);
  if (status != 200)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                   _("Revoking the token failed: HTTP %u"), status);
      return FALSE;
    }

  return TRUE;
}

/* ---------------------------------------------------------------------------------------------------- */
/* The loopback redirect (RFC 8252 §7.3) */

struct _GoaMatrixLoopback
{
  GThread      *thread;
  GMainContext *context;
  GMainLoop    *loop;
  SoupServer   *server;
  char         *redirect_uri;

  GMutex        lock;
  GCond         cond;
  char         *expected_state;   /* nullable: accept any */
  char         *expected_issuer;  /* nullable: do not check */
  gboolean      received;
  char         *code;
  char         *state;
  char         *issuer;
  char         *error;
  char         *error_description;
};

static const char RESPONSE_HTML[] =
  "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
  "<title>Signed in</title></head><body style=\"font-family:sans-serif\">"
  "<h1>%s</h1><p>%s</p>%s</body></html>";

static void
loopback_callback (SoupServer        *server,
                   SoupServerMessage *msg,
                   const char        *path,
                   GHashTable        *query,
                   gpointer           user_data)
{
  GoaMatrixLoopback *self = user_data;
  g_autofree char *html = NULL;
  const char *code = query ? g_hash_table_lookup (query, "code") : NULL;
  const char *state = query ? g_hash_table_lookup (query, "state") : NULL;
  const char *issuer = query ? g_hash_table_lookup (query, "iss") : NULL;
  const char *err = query ? g_hash_table_lookup (query, "error") : NULL;
  gboolean accepted;

  if (soup_server_message_get_method (msg) != SOUP_METHOD_GET)
    {
      soup_server_message_set_status (msg, SOUP_STATUS_METHOD_NOT_ALLOWED, NULL);
      return;
    }

  g_mutex_lock (&self->lock);
  accepted = code != NULL
             && (self->expected_state == NULL || g_strcmp0 (state, self->expected_state) == 0)
             && (self->expected_issuer == NULL || g_strcmp0 (issuer, self->expected_issuer) == 0);
  if (!self->received
      && (self->expected_state == NULL || g_strcmp0 (state, self->expected_state) == 0)
      && (code != NULL || err != NULL))
    {
      self->received = TRUE;
      self->code = g_strdup (code);
      self->state = g_strdup (state);
      self->issuer = g_strdup (issuer);
      self->error = g_strdup (err);
      self->error_description = g_strdup (query ? g_hash_table_lookup (query, "error_description") : NULL);
      g_cond_broadcast (&self->cond);
    }
  g_mutex_unlock (&self->lock);

  if (accepted)
    html = g_strdup_printf (RESPONSE_HTML, "You are signed in",
                            "You can close this window and return to Settings.",
                            "<script>window.close();</script>");
  else
    html = g_strdup_printf (RESPONSE_HTML, "Sign-in did not finish",
                            "Return to Settings to try again.",
                            "");

  soup_server_message_set_status (msg, SOUP_STATUS_OK, NULL);
  soup_server_message_set_response (msg, "text/html; charset=utf-8", SOUP_MEMORY_COPY,
                                    html, strlen (html));
}

static gpointer
loopback_thread (gpointer user_data)
{
  GoaMatrixLoopback *self = user_data;

  g_main_context_push_thread_default (self->context);
  g_main_loop_run (self->loop);
  g_main_context_pop_thread_default (self->context);
  return NULL;
}

GoaMatrixLoopback *
goa_matrix_loopback_new (GError **error)
{
  GoaMatrixLoopback *self = g_new0 (GoaMatrixLoopback, 1);
  g_autoptr(GInetAddress) loopback = g_inet_address_new_loopback (G_SOCKET_FAMILY_IPV4);
  g_autoptr(GSocketAddress) address = g_inet_socket_address_new (loopback, 0);
  GSList *uris;
  guint port;

  g_mutex_init (&self->lock);
  g_cond_init (&self->cond);
  self->context = g_main_context_new ();
  self->loop = g_main_loop_new (self->context, FALSE);

  /* The server's sources attach to the thread-default context when it
   * listens, so listen with ours pushed.
   */
  g_main_context_push_thread_default (self->context);
  self->server = soup_server_new ("server-header", "gnome-online-accounts", NULL);
  soup_server_add_handler (self->server, "/callback", loopback_callback, self, NULL);
  if (!soup_server_listen (self->server, address, 0, error))
    {
      g_main_context_pop_thread_default (self->context);
      goa_matrix_loopback_free (self);
      return NULL;
    }
  g_main_context_pop_thread_default (self->context);

  uris = soup_server_get_uris (self->server);
  port = g_uri_get_port (uris->data);
  g_slist_free_full (uris, (GDestroyNotify) g_uri_unref);

  self->redirect_uri = g_strdup_printf ("http://127.0.0.1:%u/callback", port);
  self->thread = g_thread_new ("goa-matrix-loopback", loopback_thread, self);
  return self;
}

/* The URI used in the authorization and token requests: with the port
 * the kernel gave the listener.
 */
const char *
goa_matrix_loopback_get_redirect_uri (GoaMatrixLoopback *self)
{
  return self->redirect_uri;
}

/* The URI to register: the Matrix spec's redirect URI validation lists
 * http://127.0.0.1/callback as valid and a loopback URI with a port as
 * invalid, and the server must then accept any port in the request
 * (RFC 8252 §7.3).
 */
const char *
goa_matrix_loopback_get_registered_uri (GoaMatrixLoopback *self)
{
  return "http://127.0.0.1/callback";
}

/* Optional, before the browser opens: ignore every response that does not
 * carry @state, and tell the person that sign-in did not finish when the
 * response names another issuer than @issuer. The caller must still check
 * goa_matrix_loopback_get_response_issuer().
 */
void
goa_matrix_loopback_expect (GoaMatrixLoopback *self,
                            const char        *state,
                            const char        *issuer)
{
  g_mutex_lock (&self->lock);
  g_free (self->expected_state);
  self->expected_state = g_strdup (state);
  g_free (self->expected_issuer);
  self->expected_issuer = g_strdup (issuer);
  g_mutex_unlock (&self->lock);
}

/* RFC 9207: whether a response arrived, and the iss it carried (NULL when
 * it had none). It applies to error responses too.
 */
gboolean
goa_matrix_loopback_get_response_issuer (GoaMatrixLoopback  *self,
                                         char              **out_issuer)
{
  gboolean received;

  g_mutex_lock (&self->lock);
  received = self->received;
  *out_issuer = g_strdup (self->issuer);
  g_mutex_unlock (&self->lock);

  return received;
}

char *
goa_matrix_loopback_wait (GoaMatrixLoopback  *self,
                          const char         *expected_state,
                          guint               timeout_seconds,
                          GCancellable       *cancellable,
                          GError            **error)
{
  gint64 deadline = g_get_monotonic_time () + (gint64) timeout_seconds * G_TIME_SPAN_SECOND;
  char *code = NULL;

  g_mutex_lock (&self->lock);
  while (!self->received)
    {
      /* Wake every 200 ms to notice cancellation. */
      gint64 wake = MIN (deadline, g_get_monotonic_time () + 200 * G_TIME_SPAN_MILLISECOND);

      if (g_cancellable_is_cancelled (cancellable) || g_get_monotonic_time () >= deadline)
        break;
      g_cond_wait_until (&self->cond, &self->lock, wake);
    }

  if (!self->received)
    {
      if (!g_cancellable_set_error_if_cancelled (cancellable, error))
        g_set_error (error, G_IO_ERROR, G_IO_ERROR_TIMED_OUT,
                     _("The sign-in page did not return in time"));
    }
  else if (self->error != NULL)
    g_set_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                 _("The server refused the sign-in: %s%s%s"), self->error,
                 self->error_description ? ": " : "",
                 self->error_description ? self->error_description : "");
  else if (g_strcmp0 (self->state, expected_state) != 0)
    /* A response for some other request (or a forged one): never use it. */
    g_set_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                 _("The sign-in response did not match this request"));
  else
    code = g_strdup (self->code);
  g_mutex_unlock (&self->lock);

  return code;
}

static gboolean
quit_loop (gpointer user_data)
{
  g_main_loop_quit (user_data);
  return G_SOURCE_REMOVE;
}

void
goa_matrix_loopback_free (GoaMatrixLoopback *self)
{
  if (self == NULL)
    return;

  if (self->thread != NULL)
    {
      g_autoptr(GSource) source = g_idle_source_new ();

      /* From inside the loop: g_main_loop_run() forgets a quit that came
       * before it, and the thread may not have got that far.
       */
      g_source_set_callback (source, quit_loop, self->loop, NULL);
      g_source_attach (source, self->context);
      g_thread_join (self->thread);
    }

  if (self->server != NULL)
    {
      soup_server_disconnect (self->server);
      g_object_unref (self->server);
    }
  g_clear_pointer (&self->loop, g_main_loop_unref);
  g_clear_pointer (&self->context, g_main_context_unref);
  g_free (self->redirect_uri);
  g_free (self->code);
  g_free (self->state);
  g_free (self->issuer);
  g_free (self->expected_state);
  g_free (self->expected_issuer);
  g_free (self->error);
  g_free (self->error_description);
  g_mutex_clear (&self->lock);
  g_cond_clear (&self->cond);
  g_free (self);
}
