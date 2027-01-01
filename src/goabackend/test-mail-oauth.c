/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 *
 * The mail provider's protocol half (goamailoauth.c) against a fake
 * authorization server on 127.0.0.1, which checks each request as a real
 * one would. No network is needed.
 */

#include "config.h"

#include <string.h>

#include "goamailoauth.h"

#define CLIENT_ID "client-1"
#define CODE      "c0de"

typedef enum { ISS_RIGHT, ISS_WRONG, ISS_MISSING } IssMode;

/* The server runs in a thread of its own, because the module blocks. The
 * test changes the settings only while no request is under way.
 */
typedef struct
{
  GThread      *thread;
  GMainContext *context;
  GMainLoop    *loop;
  GMutex        lock;
  GCond         ready;
  guint         port;
  char         *origin;
  char         *issuer;

  /* settings */
  const char   *metadata_path;      /* where the metadata is */
  const char   *override_member;    /* metadata to replace, or drop when */
  const char   *override_json;      /* this is NULL */
  const char   *registration_json;  /* extra members of the response */
  const char   *granted_scope;
  const char   *token_type;
  const char   *redirect_path;      /* answer 307 here */
  const char   *token_error;        /* the token endpoint's only answer */
  IssMode       iss_mode;
  gboolean      deny;
  gboolean      forge_first;        /* a foreign response arrives first */
  gboolean      rotate;
  gboolean      omit_refresh_token;

  /* state */
  char         *code_challenge;
  char         *redirect_uri;
  char         *registered_scope;
  char         *query_scope;
  char         *query_prompt;
  char         *query_login_hint;
  char         *query_resources;    /* in order, separated by spaces */
  char         *refresh_token;      /* the one valid now */
  guint         serial;
  guint         token_requests;
  guint         redirected_requests;
  guint         registrations;
} Fake;

/* ---------------------------------------------------------------------------------------------------- */
/* The fake authorization server */

static void
respond_json (SoupServerMessage *msg,
              guint              status,
              const char        *json)
{
  soup_server_message_set_status (msg, status, NULL);
  soup_server_message_set_response (msg, "application/json", SOUP_MEMORY_COPY, json, strlen (json));
}

static JsonObject *
parse_object (const char *json)
{
  g_autoptr(GError) error = NULL;
  g_autoptr(JsonNode) node = json_from_string (json, &error);

  g_assert_no_error (error);
  return json_object_ref (json_node_get_object (node));
}

static JsonObject *
build_metadata (Fake       *fake,
                const char *issuer,
                const char *origin)
{
  g_autofree char *json = g_strdup_printf (
    "{\"issuer\":\"%s\","
    "\"authorization_endpoint\":\"%s/authorize\","
    "\"token_endpoint\":\"%s/token\","
    "\"registration_endpoint\":\"%s/register\","
    "\"revocation_endpoint\":\"%s/revoke\","
    "\"revocation_endpoint_auth_methods_supported\":[\"none\"],"
    "\"scopes_supported\":[\"urn:ietf:params:oauth:scope:mail\"],"
    "\"response_types_supported\":[\"code\"],"
    "\"grant_types_supported\":[\"authorization_code\",\"refresh_token\"],"
    "\"token_endpoint_auth_methods_supported\":[\"none\"],"
    "\"code_challenge_methods_supported\":[\"S256\"],"
    "\"authorization_response_iss_parameter_supported\":true}",
    issuer, origin, origin, origin, origin);
  JsonObject *metadata = parse_object (json);

  if (fake->override_member != NULL)
    {
      json_object_remove_member (metadata, fake->override_member);
      if (fake->override_json != NULL)
        json_object_set_member (metadata, fake->override_member,
                                json_from_string (fake->override_json, NULL));
    }
  return metadata;
}

static char *
to_json (JsonObject *object)
{
  g_autoptr(JsonNode) node = json_node_new (JSON_NODE_OBJECT);

  json_node_set_object (node, object);
  return json_to_string (node, FALSE);
}

static void
handle_register (Fake              *fake,
                 SoupServerMessage *msg,
                 const char        *body)
{
  g_autoptr(JsonObject) request = parse_object (body);
  g_autofree char *seen = NULL;
  g_autofree char *response = NULL;

  fake->registrations++;
  g_assert_cmpstr (soup_message_headers_get_content_type (soup_server_message_get_request_headers (msg), NULL),
                   ==, "application/json");
  g_assert_cmpstr (json_object_get_string_member (request, "token_endpoint_auth_method"), ==, "none");
  g_assert_true (g_str_has_prefix (json_object_get_string_member (request, "scope"), GOA_MAIL_OAUTH_SCOPE));
  g_free (fake->registered_scope);
  fake->registered_scope = g_strdup (json_object_get_string_member (request, "scope"));
  g_assert_false (json_object_has_member (request, "client_secret"));
  g_assert_cmpstr (json_object_get_string_member (request, "client_name"), ==, "Tuna Accounts");

  seen = json_to_string (json_object_get_member (request, "redirect_uris"), FALSE);
  g_assert_cmpstr (seen, ==, "[\"http://127.0.0.1/callback\"]");
  g_free (seen);
  seen = json_to_string (json_object_get_member (request, "grant_types"), FALSE);
  g_assert_cmpstr (seen, ==, "[\"authorization_code\",\"refresh_token\"]");
  g_free (seen);
  seen = json_to_string (json_object_get_member (request, "response_types"), FALSE);
  g_assert_cmpstr (seen, ==, "[\"code\"]");

  response = g_strdup_printf ("{\"client_id\":\"" CLIENT_ID "\"%s}",
                              fake->registration_json != NULL ? fake->registration_json : "");
  respond_json (msg, 201, response);
}

/* Every value of @name in a query or form, in order, separated by spaces.
 * soup_form_decode() keeps only one.
 */
static char *
all_values (const char *encoded,
            const char *name)
{
  GString *values = g_string_new (NULL);
  GUriParamsIter iter;
  char *key, *value;

  g_uri_params_iter_init (&iter, encoded, -1, "&", G_URI_PARAMS_WWW_FORM);
  while (g_uri_params_iter_next (&iter, &key, &value, NULL))
    {
      if (g_str_equal (key, name))
        g_string_append_printf (values, "%s%s", values->len > 0 ? " " : "", value);
      g_free (key);
      g_free (value);
    }
  return g_string_free (values, FALSE);
}

static void
handle_authorize (Fake              *fake,
                  SoupServerMessage *msg,
                  GHashTable        *query)
{
  const char *state = g_hash_table_lookup (query, "state");
  GString *location;

  g_assert_cmpstr (g_hash_table_lookup (query, "response_type"), ==, "code");
  g_assert_cmpstr (g_hash_table_lookup (query, "client_id"), ==, CLIENT_ID);
  g_assert_cmpstr (g_hash_table_lookup (query, "code_challenge_method"), ==, "S256");
  g_assert_cmpuint (strlen (state), >=, 22);

  g_free (fake->code_challenge);
  fake->code_challenge = g_strdup (g_hash_table_lookup (query, "code_challenge"));
  g_free (fake->redirect_uri);
  fake->redirect_uri = g_strdup (g_hash_table_lookup (query, "redirect_uri"));
  g_free (fake->query_scope);
  fake->query_scope = g_strdup (g_hash_table_lookup (query, "scope"));
  g_free (fake->query_prompt);
  fake->query_prompt = g_strdup (g_hash_table_lookup (query, "prompt"));
  g_free (fake->query_login_hint);
  fake->query_login_hint = g_strdup (g_hash_table_lookup (query, "login_hint"));
  g_free (fake->query_resources);
  fake->query_resources = all_values (g_uri_get_query (soup_server_message_get_uri (msg)), "resource");

  location = g_string_new (fake->redirect_uri);
  g_string_append_printf (location, "?%s&state=%s",
                          fake->deny ? "error=access_denied" : "code=" CODE, state);
  if (fake->iss_mode != ISS_MISSING)
    {
      g_autofree char *iss = g_uri_escape_string (fake->iss_mode == ISS_RIGHT
                                                  ? fake->issuer : "https://evil.example.org",
                                                  NULL, FALSE);
      g_string_append_printf (location, "&iss=%s", iss);
    }
  soup_server_message_set_redirect (msg, 302, location->str);
  g_string_free (location, TRUE);
}

/* BASE64URL(SHA256(verifier)), as RFC 7636 has the server compute it. */
static char *
challenge_for (const char *verifier)
{
  guint8 digest[32];
  gsize length = sizeof digest;
  g_autoptr(GChecksum) checksum = g_checksum_new (G_CHECKSUM_SHA256);
  char *b64;

  g_checksum_update (checksum, (const guchar *) verifier, -1);
  g_checksum_get_digest (checksum, digest, &length);
  b64 = g_base64_encode (digest, length);
  g_strdelimit (b64, "+", '-');
  g_strdelimit (b64, "/", '_');
  *strchrnul (b64, '=') = '\0';
  return b64;
}

static gboolean
grant_is_valid (Fake       *fake,
                GHashTable *form)
{
  const char *grant_type = g_hash_table_lookup (form, "grant_type");

  if (g_strcmp0 (g_hash_table_lookup (form, "client_id"), CLIENT_ID) != 0)
    return FALSE;

  if (g_strcmp0 (grant_type, "authorization_code") == 0)
    {
      const char *verifier = g_hash_table_lookup (form, "code_verifier");
      g_autofree char *challenge = verifier != NULL ? challenge_for (verifier) : NULL;

      return g_strcmp0 (g_hash_table_lookup (form, "code"), CODE) == 0
             && g_strcmp0 (g_hash_table_lookup (form, "redirect_uri"), fake->redirect_uri) == 0
             && challenge != NULL && g_strcmp0 (challenge, fake->code_challenge) == 0;
    }

  return g_strcmp0 (grant_type, "refresh_token") == 0
         && fake->refresh_token != NULL
         && g_strcmp0 (g_hash_table_lookup (form, "refresh_token"), fake->refresh_token) == 0;
}

static void
handle_token (Fake              *fake,
              SoupServerMessage *msg,
              GHashTable        *form)
{
  gboolean first = g_strcmp0 (g_hash_table_lookup (form, "grant_type"), "authorization_code") == 0;
  g_autoptr(JsonObject) response = NULL;
  g_autofree char *access_token = NULL;
  g_autofree char *json = NULL;

  fake->token_requests++;
  /* Optional here (sections 6.1 and 6.3 of the draft): without it, the
   * token is for every resource that was authorized.
   */
  g_assert_false (g_hash_table_contains (form, "resource"));
  if (fake->token_error != NULL)
    {
      g_autofree char *refusal = g_strdup_printf ("{\"error\":\"%s\"}", fake->token_error);

      respond_json (msg, 400, refusal);
      return;
    }
  if (!grant_is_valid (fake, form))
    {
      respond_json (msg, 400, "{\"error\":\"invalid_grant\"}");
      return;
    }

  fake->serial++;
  access_token = g_strdup_printf ("access-%u", fake->serial);
  response = json_object_new ();
  json_object_set_string_member (response, "access_token", access_token);
  json_object_set_int_member (response, "expires_in", 3600);
  if (fake->token_type != NULL)
    json_object_set_string_member (response, "token_type", fake->token_type);
  if (fake->granted_scope != NULL)
    json_object_set_string_member (response, "scope", fake->granted_scope);
  if (first || fake->rotate)
    {
      g_free (fake->refresh_token);
      fake->refresh_token = g_strdup_printf ("refresh-%u", fake->serial);
      if (!fake->omit_refresh_token)
        json_object_set_string_member (response, "refresh_token", fake->refresh_token);
    }
  json = to_json (response);
  respond_json (msg, 200, json);
}

static void
handle_revoke (Fake              *fake,
               SoupServerMessage *msg,
               GHashTable        *form)
{
  g_assert_cmpstr (g_hash_table_lookup (form, "client_id"), ==, CLIENT_ID);
  g_assert_cmpstr (g_hash_table_lookup (form, "token_type_hint"), ==, "refresh_token");
  if (g_strcmp0 (g_hash_table_lookup (form, "token"), fake->refresh_token) == 0)
    g_clear_pointer (&fake->refresh_token, g_free);
  soup_server_message_set_status (msg, 200, NULL);
}

static void
handle (SoupServer        *server,
        SoupServerMessage *msg,
        const char        *path,
        GHashTable        *query,
        gpointer           user_data)
{
  Fake *fake = user_data;
  SoupMessageBody *request_body = soup_server_message_get_request_body (msg);
  g_autofree char *body = g_strndup (request_body->data != NULL ? request_body->data : "",
                                     request_body->length);
  g_autoptr(GHashTable) form = NULL;

  g_mutex_lock (&fake->lock);
  if (g_str_has_prefix (path, "/elsewhere"))
    {
      fake->redirected_requests++;
      path += strlen ("/elsewhere");
    }
  else if (g_strcmp0 (path, fake->redirect_path) == 0)
    {
      g_autofree char *location = g_strconcat (fake->origin, "/elsewhere", path, NULL);

      soup_server_message_set_redirect (msg, 307, location);
      g_mutex_unlock (&fake->lock);
      return;
    }

  if (g_str_equal (path, fake->metadata_path))
    {
      g_autoptr(JsonObject) metadata = build_metadata (fake, fake->issuer, fake->origin);
      g_autofree char *json = to_json (metadata);

      respond_json (msg, 200, json);
    }
  else if (g_str_equal (path, "/register"))
    handle_register (fake, msg, body);
  else if (g_str_equal (path, "/authorize"))
    handle_authorize (fake, msg, query);
  else if (g_str_equal (path, "/token"))
    {
      form = soup_form_decode (body);
      handle_token (fake, msg, form);
    }
  else if (g_str_equal (path, "/revoke"))
    {
      form = soup_form_decode (body);
      handle_revoke (fake, msg, form);
    }
  else
    soup_server_message_set_status (msg, 404, NULL);
  g_mutex_unlock (&fake->lock);
}

static gpointer
fake_thread (gpointer user_data)
{
  Fake *fake = user_data;
  g_autoptr(GError) error = NULL;
  g_autoptr(SoupServer) server = NULL;
  g_autoptr(GInetAddress) loopback = g_inet_address_new_loopback (G_SOCKET_FAMILY_IPV4);
  g_autoptr(GSocketAddress) address = g_inet_socket_address_new (loopback, 0);
  GSList *uris;

  g_main_context_push_thread_default (fake->context);
  server = soup_server_new (NULL, NULL);
  soup_server_add_handler (server, NULL, handle, fake, NULL);
  g_assert_true (soup_server_listen (server, address, 0, &error));
  g_assert_no_error (error);
  uris = soup_server_get_uris (server);

  g_mutex_lock (&fake->lock);
  fake->port = g_uri_get_port (uris->data);
  g_cond_signal (&fake->ready);
  g_mutex_unlock (&fake->lock);
  g_slist_free_full (uris, (GDestroyNotify) g_uri_unref);

  g_main_loop_run (fake->loop);
  soup_server_disconnect (server);
  g_main_context_pop_thread_default (fake->context);
  return NULL;
}

static Fake *
fake_new (const char *issuer_path)
{
  Fake *fake = g_new0 (Fake, 1);

  fake->metadata_path = "/.well-known/oauth-authorization-server";
  fake->granted_scope = GOA_MAIL_OAUTH_SCOPE;
  fake->token_type = "bearer";
  fake->rotate = TRUE;
  g_mutex_init (&fake->lock);
  g_cond_init (&fake->ready);
  fake->context = g_main_context_new ();
  fake->loop = g_main_loop_new (fake->context, FALSE);
  fake->thread = g_thread_new ("fake-server", fake_thread, fake);

  g_mutex_lock (&fake->lock);
  while (fake->port == 0)
    g_cond_wait (&fake->ready, &fake->lock);
  fake->origin = g_strdup_printf ("http://127.0.0.1:%u", fake->port);
  fake->issuer = g_strconcat (fake->origin, issuer_path, NULL);
  g_mutex_unlock (&fake->lock);
  return fake;
}

static gboolean
quit_loop (gpointer user_data)
{
  g_main_loop_quit (user_data);
  return G_SOURCE_REMOVE;
}

static void
fake_free (Fake *fake)
{
  g_main_context_invoke (fake->context, quit_loop, fake->loop);
  g_thread_join (fake->thread);
  g_main_loop_unref (fake->loop);
  g_main_context_unref (fake->context);
  g_cond_clear (&fake->ready);
  g_mutex_clear (&fake->lock);
  g_free (fake->origin);
  g_free (fake->issuer);
  g_free (fake->code_challenge);
  g_free (fake->redirect_uri);
  g_free (fake->registered_scope);
  g_free (fake->query_scope);
  g_free (fake->query_prompt);
  g_free (fake->query_login_hint);
  g_free (fake->query_resources);
  g_free (fake->refresh_token);
  g_free (fake);
}
G_DEFINE_AUTOPTR_CLEANUP_FUNC (Fake, fake_free)

/* ---------------------------------------------------------------------------------------------------- */
/* The person and their browser */

/* Fetches @uri, following redirects, and returns the page. */
static char *
browse (const char *uri)
{
  g_autoptr(SoupSession) session = soup_session_new ();
  g_autoptr(SoupMessage) msg = soup_message_new (SOUP_METHOD_GET, uri);
  g_autoptr(GError) error = NULL;
  g_autoptr(GBytes) body = soup_session_send_and_read (session, msg, NULL, &error);

  g_assert_no_error (error);
  g_assert_cmpuint (soup_message_get_status (msg), ==, 200);
  return g_strndup (g_bytes_get_data (body, NULL), g_bytes_get_size (body));
}

static GoaMailOAuthServer *
discover (Fake *fake)
{
  g_autoptr(GError) error = NULL;
  GoaMailOAuthServer *server = goa_mail_oauth_discover (fake->issuer, NULL, &error);

  g_assert_no_error (error);
  g_assert_nonnull (server);
  return server;
}

static GoaMatrixTokens *
sign_in_with (Fake               *fake,
              const char * const *hosts,
              const char         *caldav_uri,
              const char         *carddav_uri,
              GError            **error)
{
  g_autoptr(GoaMailOAuthServer) server = discover (fake);
  g_autoptr(GoaMailOAuthSignIn) flow = goa_mail_oauth_sign_in_new (server, hosts, caldav_uri, carddav_uri,
                                                                     "alice@example.org", NULL, error);
  g_autofree char *page = NULL;
  gboolean good = !fake->deny && fake->iss_mode == ISS_RIGHT;

  if (flow == NULL)
    return NULL;
  g_assert_cmpstr (goa_mail_oauth_sign_in_get_client_id (flow), ==, CLIENT_ID);
  /* What the account stores is what the server heard. */
  g_assert_cmpstr (goa_mail_oauth_sign_in_get_scope (flow), ==, fake->registered_scope);

  if (fake->forge_first)
    {
      g_autoptr(GUri) uri = g_uri_parse (goa_mail_oauth_sign_in_get_authorization_uri (flow),
                                         G_URI_FLAGS_ENCODED_QUERY, NULL);
      g_autoptr(GHashTable) query = soup_form_decode (g_uri_get_query (uri));
      g_autofree char *forged = g_strconcat (g_hash_table_lookup (query, "redirect_uri"),
                                             "?code=forged&state=forged", NULL);
      g_autofree char *forged_page = browse (forged);

      g_assert_nonnull (strstr (forged_page, "Sign-in did not finish"));
    }

  page = browse (goa_mail_oauth_sign_in_get_authorization_uri (flow));
  g_assert_nonnull (strstr (page, good ? "You are signed in" : "Sign-in did not finish"));
  g_assert_cmpstr (fake->query_scope, ==, fake->registered_scope);

  return goa_mail_oauth_sign_in_finish (flow, 10, NULL, error);
}

static GoaMatrixTokens *
sign_in_with_hosts (Fake               *fake,
                    const char * const *hosts,
                    GError            **error)
{
  return sign_in_with (fake, hosts, NULL, NULL, error);
}

static GoaMatrixTokens *
sign_in (Fake    *fake,
         GError **error)
{
  /* The fake issuer is an IP address, so the mail hosts are the same one. */
  const char *hosts[] = { "127.0.0.1", "127.0.0.1", NULL };

  return sign_in_with_hosts (fake, hosts, error);
}

static GoaMatrixTokens *
sign_in_ok (Fake *fake)
{
  g_autoptr(GError) error = NULL;
  GoaMatrixTokens *tokens = sign_in (fake, &error);

  g_assert_no_error (error);
  g_assert_nonnull (tokens);
  return tokens;
}

/* ---------------------------------------------------------------------------------------------------- */

static void
test_sign_in (void)
{
  g_autoptr(Fake) fake = fake_new ("");
  g_autoptr(GoaMatrixTokens) tokens = sign_in_ok (fake);

  g_assert_cmpstr (tokens->access_token, ==, "access-1");
  g_assert_cmpstr (tokens->refresh_token, ==, "refresh-1");
  g_assert_cmpint (tokens->expires_in, ==, 3600);
  g_assert_cmpstr (fake->query_scope, ==, GOA_MAIL_OAUTH_SCOPE);
  g_assert_cmpstr (fake->query_login_hint, ==, "alice@example.org");
  g_assert_null (fake->query_prompt);
  g_assert_cmpuint (fake->token_requests, ==, 1);
}

static void
test_foreign_state_is_ignored (void)
{
  g_autoptr(Fake) fake = fake_new ("");
  g_autoptr(GoaMatrixTokens) tokens = NULL;

  fake->forge_first = TRUE;
  tokens = sign_in_ok (fake);
  g_assert_cmpstr (tokens->access_token, ==, "access-1");
  g_assert_cmpuint (fake->token_requests, ==, 1);
}

static void
test_iss_is_checked (void)
{
  struct { IssMode mode; gboolean deny; const char *message; } cases[] = {
    { ISS_WRONG, FALSE, "did not come from" },
    { ISS_MISSING, FALSE, "did not come from" },
    { ISS_WRONG, TRUE, "did not come from" },
    { ISS_MISSING, TRUE, "did not come from" },
    { ISS_RIGHT, TRUE, "access_denied" },
  };

  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      g_autoptr(Fake) fake = fake_new ("");
      g_autoptr(GError) error = NULL;
      g_autoptr(GoaMatrixTokens) tokens = NULL;

      fake->iss_mode = cases[i].mode;
      fake->deny = cases[i].deny;
      tokens = sign_in (fake, &error);
      g_assert_null (tokens);
      g_assert_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED);
      g_assert_nonnull (strstr (error->message, cases[i].message));
      /* The code never left. */
      g_assert_cmpuint (fake->token_requests, ==, 0);
    }
}

static void
test_offline_access (void)
{
  g_autoptr(Fake) fake = fake_new ("");
  g_autoptr(GoaMatrixTokens) tokens = NULL;

  fake->override_member = "scopes_supported";
  fake->override_json = "[\"offline_access\",\"" GOA_MAIL_OAUTH_SCOPE "\"]";
  tokens = sign_in_ok (fake);
  g_assert_cmpstr (fake->query_scope, ==, GOA_MAIL_OAUTH_SCOPE " offline_access");
  g_assert_cmpstr (fake->query_prompt, ==, "consent");
}

static void
test_registration_response (void)
{
  const char *refused[] = { ",\"scope\":\"openid\"", ",\"redirect_uris\":[\"http://127.0.0.1/other\"]" };
  g_autoptr(Fake) fake = fake_new ("");
  g_autoptr(GoaMatrixTokens) tokens = NULL;

  for (gsize i = 0; i < G_N_ELEMENTS (refused); i++)
    {
      g_autoptr(GError) error = NULL;

      fake->registration_json = refused[i];
      g_assert_null (sign_in (fake, &error));
      g_assert_error (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED);
    }

  /* A secret is ignored, not fatal. */
  fake->registration_json = ",\"client_secret\":\"s\",\"scope\":\"" GOA_MAIL_OAUTH_SCOPE "\","
                            "\"redirect_uris\":[\"http://127.0.0.1/callback\"]";
  tokens = sign_in_ok (fake);
}

static void
test_token_response (void)
{
  g_autoptr(Fake) fake = fake_new ("");
  g_autoptr(GError) error = NULL;

  fake->granted_scope = "openid";
  g_assert_null (sign_in (fake, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED);
  g_clear_error (&error);
  fake->granted_scope = GOA_MAIL_OAUTH_SCOPE;

  fake->token_type = "DPoP";
  g_assert_null (sign_in (fake, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED);
  g_clear_error (&error);
  fake->token_type = "Bearer";

  fake->omit_refresh_token = TRUE;
  g_assert_null (sign_in (fake, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA);
}

/* ---------------------------------------------------------------------------------------------------- */
/* Metadata */

static void
test_metadata_location (void)
{
  struct { const char *issuer_path; const char *metadata_path; } cases[] = {
    { "/", "/.well-known/oauth-authorization-server" },
    { "/acme", "/.well-known/oauth-authorization-server/acme" },
    { "/a/b/", "/.well-known/oauth-authorization-server/a/b" },
    { "", "/.well-known/openid-configuration" },
    { "/acme/", "/acme/.well-known/openid-configuration" },
  };

  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      g_autoptr(Fake) fake = fake_new (cases[i].issuer_path);
      g_autoptr(GoaMailOAuthServer) server = NULL;

      fake->metadata_path = cases[i].metadata_path;
      server = discover (fake);
      g_assert_cmpstr (server->issuer, ==, fake->issuer);
    }
}

static void
test_invalid_issuers (void)
{
  const char *invalid[] = {
    NULL, "", "auth.example.org", "http://auth.example.org", "file:///etc/passwd",
    "https://user@auth.example.org", "https://auth.example.org?x=1", "https://auth.example.org/#x",
    "https://auth.example.org/a/../b", "https://auth.example.org/.", "https://auth.example.org/%61cme",
    "https://auth.example.org/%2e%2e/b", "https://auth.example.org/%zz",
  };

  for (gsize i = 0; i < G_N_ELEMENTS (invalid); i++)
    {
      g_autoptr(GError) error = NULL;

      g_assert_null (goa_mail_oauth_discover (invalid[i], NULL, &error));
      g_assert_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT);
    }
}

static void
test_metadata_issuer_mismatch (void)
{
  g_autoptr(Fake) fake = fake_new ("");
  g_autofree char *with_slash = g_strdup_printf ("\"%s/\"", fake->issuer);
  const char *wrong[] = { "\"https://evil.example.org\"", with_slash, "1", NULL };

  fake->override_member = "issuer";
  for (gsize i = 0; i < G_N_ELEMENTS (wrong); i++)
    {
      g_autoptr(GError) error = NULL;

      fake->override_json = wrong[i];
      g_assert_null (goa_mail_oauth_discover (fake->issuer, NULL, &error));
      g_assert_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA);
    }
}

static void
test_metadata_requirements (void)
{
  struct { const char *member; const char *json; } cases[] = {
    { "authorization_endpoint", NULL },
    { "token_endpoint", NULL },
    { "registration_endpoint", NULL },
    { "scopes_supported", "[\"openid\"]" },
    { "response_types_supported", "[\"token\"]" },
    { "grant_types_supported", "[\"authorization_code\"]" },
    { "token_endpoint_auth_methods_supported", "[\"client_secret_basic\"]" },
    { "code_challenge_methods_supported", NULL },
    { "code_challenge_methods_supported", "[\"plain\"]" },
    { "code_challenge_methods_supported", "\"S256\"" },
    { "code_challenge_methods_supported", "[1,null,[]]" },
    { "authorization_response_iss_parameter_supported", NULL },
    { "authorization_response_iss_parameter_supported", "false" },
    { "authorization_response_iss_parameter_supported", "\"true\"" },
  };
  g_autoptr(Fake) fake = fake_new ("");

  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      g_autoptr(GError) error = NULL;

      fake->override_member = cases[i].member;
      fake->override_json = cases[i].json;
      g_assert_null (goa_mail_oauth_discover (fake->issuer, NULL, &error));
      g_assert_error (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED);
    }
}

static void
test_unsafe_endpoints (void)
{
  const char *required[] = { "authorization_endpoint", "token_endpoint", "registration_endpoint" };
  const char *unsafe[] = { "\"http://auth.example.org/x\"", "\"file:///etc/passwd\"",
                           "\"javascript:alert(1)\"", "\"ftp://auth.example.org/x\"", "\"/x\"", "7" };
  g_autoptr(Fake) fake = fake_new ("");

  for (gsize j = 0; j < G_N_ELEMENTS (unsafe); j++)
    {
      g_autoptr(GoaMailOAuthServer) server = NULL;
      g_autoptr(GError) error = NULL;

      fake->override_json = unsafe[j];
      for (gsize i = 0; i < G_N_ELEMENTS (required); i++)
        {
          fake->override_member = required[i];
          g_assert_null (goa_mail_oauth_discover (fake->issuer, NULL, &error));
          g_assert_error (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED);
          g_clear_error (&error);
        }

      /* The optional one is dropped. */
      fake->override_member = "revocation_endpoint";
      server = discover (fake);
      g_assert_null (server->revocation_endpoint);
      g_assert_false (goa_mail_oauth_revoke (server, CLIENT_ID, "refresh-1", NULL, &error));
      g_assert_error (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED);
    }
}

/* Loopback http is for a loopback issuer only. */
static void
test_https_issuer_needs_https_endpoints (void)
{
  const char *issuer = "https://auth.example.org";
  Fake fake = { 0 };
  g_autoptr(GError) error = NULL;
  g_autoptr(JsonObject) good = build_metadata (&fake, issuer, issuer);
  g_autoptr(JsonObject) bad = build_metadata (&fake, issuer, "http://127.0.0.1:8080");
  g_autoptr(GoaMailOAuthServer) server = NULL;

  server = goa_mail_oauth_server_new_from_metadata (issuer, good, &error);
  g_assert_no_error (error);
  g_assert_cmpstr (server->token_endpoint, ==, "https://auth.example.org/token");
  g_assert_cmpstr (server->revocation_endpoint, ==, "https://auth.example.org/revoke");

  g_assert_null (goa_mail_oauth_server_new_from_metadata (issuer, bad, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED);
}

/* ---------------------------------------------------------------------------------------------------- */
/* Resource servers (sections 5.2 and 7.1 of the draft) */

static void
test_host_from_input (void)
{
  struct { const char *input; const char *host; } valid[] = {
    { "imap.example.org", "imap.example.org" },
    { " IMAP.Example.ORG ", "imap.example.org" },
    { "imap.b\303\274cher.org", "imap.xn--bcher-kva.org" },
    { "IMAP.XN--BCHER-KVA.org", "imap.xn--bcher-kva.org" },
    { "mail", "mail" },
    { "localhost", "localhost" },
    { "127.0.0.1", "127.0.0.1" },
    { "::1", "::1" },
    { "[2001:DB8:0::1]", "2001:db8::1" },
  };
  const char *invalid[] = {
    NULL, "", " ", "https://imap.example.org", "imap.example.org/", "imap.example.org/inbox",
    "alice@imap.example.org", "imap.example.org:993", "[::1]:993", "[imap.example.org]", "[::1",
    "imap example.org", "imap.example.org?x", "imap.example.org#x", "imap%2eexample.org",
    "imap..example.org", ".example.org", "example.org.", "-imap.example.org", "imap-.example.org",
    "imap.example.org\nevil", "imap\\example.org", "1.2.3", "0x7f.1", "imap.example.org,evil.org",
    "imap.\377.org", "fe80::1%eth0",
  };

  for (gsize i = 0; i < G_N_ELEMENTS (valid); i++)
    {
      g_autoptr(GError) error = NULL;
      g_autofree char *host = goa_mail_oauth_host_from_input (valid[i].input, &error);

      g_assert_no_error (error);
      g_assert_cmpstr (host, ==, valid[i].host);
    }
  for (gsize i = 0; i < G_N_ELEMENTS (invalid); i++)
    {
      g_autoptr(GError) error = NULL;

      g_assert_null (goa_mail_oauth_host_from_input (invalid[i], &error));
      g_assert_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT);
    }
}

static void
test_resources (void)
{
  const struct {
    const char *issuer;
    const char *protected_resources;    /* NULL when absent */
    const char *imap, *smtp;
    const char *resources;              /* NULL when refused */
  } cases[] = {
    /* Listed: the entry itself is the value. */
    { "https://auth.example.net", "[\"imap.example.org\",\"smtp.example.org\"]",
      "imap.example.org", "smtp.example.org", "imap.example.org smtp.example.org" },
    { "https://auth.example.net", "[\"https://dav.example.org\",7,null,\"Mail.B\303\274cher.org\"]",
      "mail.xn--bcher-kva.org", "MAIL.b\303\274cher.org", "Mail.B\303\274cher.org" },
    { "https://auth.example.net", "[\"192.0.2.1\"]", "192.0.2.1", "192.0.2.1", "192.0.2.1" },
    /* Not listed, also when the domain is the issuer's. */
    { "https://auth.example.org", "[\"imap.example.org\"]", "imap.example.org", "smtp.example.org", NULL },
    { "https://auth.example.org", "[]", "imap.example.org", "imap.example.org", NULL },
    { "https://auth.example.org", "\"imap.example.org\"", "imap.example.org", "imap.example.org", NULL },
    { "https://auth.example.org", "null", "imap.example.org", "imap.example.org", NULL },
    { "https://auth.example.org", "[\"example.org\",\"https://imap.example.org\",\"imap.example.org:993\"]",
      "imap.example.org", "imap.example.org", NULL },
    /* No list: the same registrable domain. */
    { "https://auth.example.org", NULL, "imap.example.org", "smtp.example.org",
      "imap.example.org smtp.example.org" },
    { "https://Auth.Example.org/acme", NULL, "mail.example.org", "MAIL.example.org", "mail.example.org" },
    { "https://example.co.uk", NULL, "mail.example.co.uk", "mail.example.co.uk", "mail.example.co.uk" },
    { "https://auth.b\303\274cher.org", NULL, "mail.xn--bcher-kva.org", "mail.b\303\274cher.org",
      "mail.xn--bcher-kva.org" },
    { "https://auth.example.org", NULL, "imap.example.org", "smtp.example.net", NULL },
    { "https://auth.example.org", NULL, "imap.evil-example.org", "imap.example.org", NULL },
    { "https://auth.example.org", NULL, "auth.example.org.evil.net", "imap.example.org", NULL },
    /* A public suffix is nobody's domain. */
    { "https://auth.co.uk", NULL, "mail.co.uk", "mail.co.uk", NULL },
    { "https://alice.github.io", NULL, "mallory.github.io", "mallory.github.io", NULL },
    { "https://co.uk", NULL, "co.uk", "co.uk", NULL },
    { "https://auth.corp.internal", NULL, "mail.corp.internal", "mail.corp.internal", NULL },
    { "https://auth", NULL, "auth", "auth", NULL },
    /* An address has no domain: only the same one will do. */
    { "https://192.0.2.1", NULL, "192.0.2.1", "192.0.2.1", "192.0.2.1" },
    { "https://192.0.2.1", NULL, "192.0.2.1", "192.0.2.2", NULL },
    { "https://192.0.2.1", NULL, "mail.example.org", "192.0.2.1", NULL },
    { "https://[2001:db8::1]", NULL, "2001:DB8::1", "[2001:db8:0::1]", "2001:db8::1" },
    { "http://localhost:8080", NULL, "localhost", "localhost", "localhost" },
    { "http://localhost:8080", NULL, "127.0.0.1", "localhost", NULL },
    { "https://auth.example.org", NULL, "imap.example.org:993", "imap.example.org", NULL },
  };

  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      Fake fake = { .override_member = cases[i].protected_resources != NULL ? "protected_resources" : NULL,
                    .override_json = cases[i].protected_resources };
      const char *hosts[] = { cases[i].imap, cases[i].smtp, NULL };
      g_autoptr(JsonObject) metadata = build_metadata (&fake, cases[i].issuer, cases[i].issuer);
      g_autoptr(GoaMailOAuthServer) server = NULL;
      g_auto(GStrv) resources = NULL;
      g_autofree char *joined = NULL;
      g_autoptr(GError) error = NULL;

      g_test_message ("%s %s: %s %s", cases[i].issuer, cases[i].protected_resources, hosts[0], hosts[1]);
      server = goa_mail_oauth_server_new_from_metadata (cases[i].issuer, metadata, &error);
      g_assert_no_error (error);

      resources = goa_mail_oauth_server_dup_resources (server, hosts, NULL, &error);
      if (cases[i].resources == NULL)
        {
          g_assert_null (resources);
          g_assert_nonnull (error);
          continue;
        }
      g_assert_no_error (error);
      joined = g_strjoinv (" ", resources);
      g_assert_cmpstr (joined, ==, cases[i].resources);
    }
}

static void
test_resources_are_sent (void)
{
  const char *two[] = { "imap.example.org", "SMTP.example.org", NULL };
  const char *same[] = { "imap.example.org", "IMAP.example.org", NULL };
  g_autoptr(Fake) fake = fake_new ("");
  g_autoptr(GError) error = NULL;
  g_autoptr(GoaMatrixTokens) first = NULL;
  g_autoptr(GoaMatrixTokens) second = NULL;

  fake->override_member = "protected_resources";
  fake->override_json = "[\"smtp.example.org\",\"imap.example.org\"]";
  first = sign_in_with_hosts (fake, two, &error);
  g_assert_no_error (error);
  g_assert_cmpstr (fake->query_resources, ==, "imap.example.org smtp.example.org");

  second = sign_in_with_hosts (fake, same, &error);
  g_assert_no_error (error);
  g_assert_cmpstr (fake->query_resources, ==, "imap.example.org");
}

/* A host the server has no say over ends the sign-in before the server or
 * the browser hears of it.
 */
static void
test_foreign_host_registers_nothing (void)
{
  const char *hosts[] = { "127.0.0.1", "smtp.example.org", NULL };
  const char *none[] = { NULL };
  g_autoptr(Fake) fake = fake_new ("");
  g_autoptr(GoaMailOAuthServer) server = discover (fake);
  g_autoptr(GError) error = NULL;

  g_assert_null (goa_mail_oauth_sign_in_new (server, hosts, NULL, NULL, NULL, NULL, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED);
  g_assert_nonnull (strstr (error->message, "smtp.example.org"));
  g_clear_error (&error);

  g_assert_null (goa_mail_oauth_sign_in_new (server, none, NULL, NULL, NULL, NULL, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT);
  g_assert_cmpuint (fake->registrations, ==, 0);
}

/* ---------------------------------------------------------------------------------------------------- */
/* Calendar and contacts */

#define CALENDARS GOA_MAIL_OAUTH_SCOPE_CALENDARS
#define CONTACTS  GOA_MAIL_OAUTH_SCOPE_CONTACTS
#define ALL_SCOPES "[\"" GOA_MAIL_OAUTH_SCOPE "\",\"" CALENDARS "\",\"" CONTACTS "\"]"

static void
test_dav_uri_from_input (void)
{
  const char *https = "https://auth.example.org";
  const char *loopback = "http://127.0.0.1:8080";
  const struct { const char *issuer; const char *input; const char *uri; } cases[] = {
    { https, "https://dav.example.org", "https://dav.example.org" },
    { https, " https://DAV.Example.org/Alice/ ", "https://dav.example.org/Alice/" },
    { https, "https://dav.example.org:443/a", "https://dav.example.org/a" },
    { https, "https://dav.example.org:8443/a", "https://dav.example.org:8443/a" },
    { https, "https://dav.example.org/a?b=c#d", "https://dav.example.org/a" },
    { https, "https://dav.b\303\274cher.org/", "https://dav.xn--bcher-kva.org/" },
    { https, "https://dav.example.org/alice%40example.org/", "https://dav.example.org/alice%40example.org/" },
    { https, "https://[2001:DB8::1]/a", "https://[2001:db8::1]/a" },
    { loopback, "http://127.0.0.1:9090/a", "http://127.0.0.1:9090/a" },
    { loopback, "https://dav.example.org/", "https://dav.example.org/" },
    { https, NULL, NULL },
    { https, "", NULL },
    { https, "dav.example.org", NULL },
    { https, "/dav", NULL },
    { https, "https://", NULL },
    { https, "https:///dav", NULL },
    { https, "ftp://dav.example.org/", NULL },
    { https, "http://dav.example.org/", NULL },
    { https, "http://127.0.0.1:9090/a", NULL },
    { loopback, "http://dav.example.org/", NULL },
    { NULL, "https://dav.example.org/", NULL },
    { https, "https://alice@dav.example.org/", NULL },
    { https, "https://alice:pw@dav.example.org/", NULL },
    { https, "https://@dav.example.org/", NULL },
    { https, "https://api.example.com@attacker.net/", NULL },
    { https, "https://dav.example.org\\@attacker.net/", NULL },
    { https, "https://dav.example.org/%zz", NULL },
    /* What is matched is what is stored. Where servers may read the path in
     * two ways, there is no address.
     */
    { https, "https://dav.example.org/dav/../admin", "https://dav.example.org/admin" },
    { https, "https://dav.example.org/./dav", "https://dav.example.org/dav" },
    { https, "https://dav.example.org/dav/%2e%2E/admin", "https://dav.example.org/admin" },
    { https, "https://dav.example.org/dav/..%2fadmin", NULL },
    { https, "https://dav.example.org/dav/..\\admin", NULL },
  };

  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      g_autoptr(GError) error = NULL;
      g_autofree char *uri = goa_mail_oauth_dav_uri_from_input (cases[i].issuer, cases[i].input, &error);

      g_test_message ("%s: %s", cases[i].issuer, cases[i].input);
      g_assert_cmpstr (uri, ==, cases[i].uri);
      if (uri == NULL)
        g_assert_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT);
      else
        g_assert_no_error (error);
    }
}

static void
test_dav_resources (void)
{
  const char *issuer = "https://auth.example.com";
  const struct {
    const char *issuer;
    const char *protected_resources;    /* NULL when absent */
    const char *uri;
    const char *resource;               /* NULL when refused */
  } cases[] = {
    /* Listed: the entry itself is the value. */
    { issuer, "[\"https://caldav.example.net\",\"https://carddav.example.net\"]",
      "https://caldav.example.net/.well-known/caldav", "https://caldav.example.net" },
    { issuer, "[\"https://API.B\303\274cher.org/\"]", "https://api.xn--bcher-kva.org/dav",
      "https://API.B\303\274cher.org/" },
    { issuer, "[\"https://api.example.com/\"]", "https://api.example.com", "https://api.example.com/" },
    { issuer, "[\"https://api.example.com:443\"]", "https://api.example.com/a", "https://api.example.com:443" },
    { issuer, "[\"https://api.example.com\"]", "https://api.example.com:443/a", "https://api.example.com" },
    { issuer, "[\"https://api.example.com:8443\"]", "https://api.example.com:8443/a",
      "https://api.example.com:8443" },
    /* The draft's counterexamples. */
    { issuer, "[\"https://api.example.com\"]", "https://api.example.com.attacker.net/", NULL },
    { issuer, "[\"https://api.example.com\"]", "https://api.example.com:8443/", NULL },
    { issuer, "[\"https://api.example.com\"]", "https://api.example.com@attacker.net/", NULL },
    { issuer, "[\"https://example.com/dav\"]", "https://example.com/davenport", NULL },
    /* Paths, at a segment boundary. */
    { issuer, "[\"https://example.com/dav\"]", "https://example.com/dav", "https://example.com/dav" },
    { issuer, "[\"https://example.com/dav\"]", "https://example.com/dav/", "https://example.com/dav" },
    { issuer, "[\"https://example.com/dav/\"]", "https://example.com/dav", "https://example.com/dav/" },
    { issuer, "[\"https://example.com/dav/\"]", "https://example.com/dav/alice", "https://example.com/dav/" },
    { issuer, "[\"https://example.com/dav/\"]", "https://example.com/davenport", NULL },
    { issuer, "[\"https://example.com/dav\"]", "https://example.com/DAV", NULL },
    { issuer, "[\"https://example.com/dav\"]", "https://example.com/", NULL },
    { issuer, "[\"https://example.com/dav\"]", "https://example.com/dav%2Falice", NULL },
    { issuer, "[\"https://example.com/dav\"]", "https://example.com/dav/../admin", NULL },
    { issuer, "[\"https://example.com/dav\"]", "https://example.com/dav/..%2fadmin", NULL },
    { issuer, "[\"https://example.com/d%61v\"]", "https://example.com/dav", "https://example.com/d%61v" },
    { issuer, "[\"https://example.com/dav\"]", "https://example.com/dav?x=/#y", "https://example.com/dav" },
    /* The longest path, in any order. */
    { issuer, "[\"https://example.com\",\"https://example.com/dav/alice\",\"https://example.com/dav/\"]",
      "https://example.com/dav/alice/work", "https://example.com/dav/alice" },
    { issuer, "[\"https://example.com/dav/alice\",\"https://example.com/dav/\",\"https://example.com\"]",
      "https://example.com/dav/bob", "https://example.com/dav/" },
    /* Not an entry for this, also when the domain is the issuer's. */
    { issuer, "[\"http://example.com/dav\"]", "https://example.com/dav", NULL },
    { issuer, "[\"https://example.com/dav\"]", "http://example.com/dav", NULL },
    { issuer, "[\"example.com\",7,null,\"https://\",\"https://u@example.com\",\"https://example.com?x\","
              "\"https://example.com#x\"]", "https://example.com/dav", NULL },
    { issuer, "[]", "https://example.com/dav", NULL },
    { issuer, "null", "https://example.com/dav", NULL },
    { "http://127.0.0.1:8080", "[\"http://127.0.0.1:9090\"]", "http://127.0.0.1:9090/dav",
      "http://127.0.0.1:9090" },
    { "http://127.0.0.1:8080", "[\"https://127.0.0.1:9090\"]", "http://127.0.0.1:9090/dav", NULL },
    /* No list: the URL, in the same registrable domain. */
    { issuer, NULL, "https://dav.example.com/alice/?x#y", "https://dav.example.com/alice/" },
    { issuer, NULL, "https://DAV.example.com:8443/a", "https://dav.example.com:8443/a" },
    { issuer, NULL, "https://dav.example.net/alice/", NULL },
    { issuer, NULL, "https://api.example.com.attacker.net/", NULL },
    { issuer, NULL, "http://dav.example.com/", NULL },
    { issuer, NULL, "http://127.0.0.1/", NULL },
    { "https://alice.github.io", NULL, "https://mallory.github.io/", NULL },
    { "https://192.0.2.1", NULL, "https://192.0.2.1:8443/", "https://192.0.2.1:8443/" },
    { "https://192.0.2.1", NULL, "https://192.0.2.2/", NULL },
    { "http://127.0.0.1:8080", NULL, "http://127.0.0.1:9090/", "http://127.0.0.1:9090/" },
    { "http://127.0.0.1:8080", NULL, "http://localhost:9090/", NULL },
  };

  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      Fake fake = { 0 };
      const char *uris[] = { cases[i].uri, NULL };
      g_autoptr(GUri) parsed_issuer = g_uri_parse (cases[i].issuer, G_URI_FLAGS_NONE, NULL);
      const char *hosts[] = { "imap.example.com", NULL };
      g_autoptr(JsonObject) metadata = NULL;
      g_autoptr(GoaMailOAuthServer) server = NULL;
      g_auto(GStrv) resources = NULL;
      g_autoptr(GError) error = NULL;

      g_test_message ("%s %s: %s", cases[i].issuer, cases[i].protected_resources, cases[i].uri);
      metadata = build_metadata (&fake, cases[i].issuer, cases[i].issuer);
      if (cases[i].protected_resources != NULL)
        {
          /* The mail host is always a good one. */
          g_autofree char *json = NULL;

          if (g_str_equal (cases[i].protected_resources, "null"))
            json = g_strdup ("[\"imap.example.com\",null]");
          else if (g_str_equal (cases[i].protected_resources, "[]"))
            json = g_strdup ("[\"imap.example.com\"]");
          else
            json = g_strdup_printf ("[\"imap.example.com\",%s", cases[i].protected_resources + 1);
          json_object_set_member (metadata, "protected_resources", json_from_string (json, NULL));
        }
      else
        hosts[0] = g_uri_get_host (parsed_issuer);
      server = goa_mail_oauth_server_new_from_metadata (cases[i].issuer, metadata, &error);
      g_assert_no_error (error);

      resources = goa_mail_oauth_server_dup_resources (server, hosts, uris, &error);
      if (cases[i].resource == NULL)
        {
          g_assert_null (resources);
          g_assert_nonnull (error);
          continue;
        }
      g_assert_no_error (error);
      g_assert_cmpuint (g_strv_length (resources), ==, 2);
      g_assert_cmpstr (resources[1], ==, cases[i].resource);
    }
}

static void
test_dav_is_asked_for (void)
{
  const struct {
    const char *scopes_supported;
    const char *caldav, *carddav;
    const char *scope;
    const char *resources;
  } cases[] = {
    /* Only what the account will use, however much the server has. */
    { ALL_SCOPES, NULL, NULL, GOA_MAIL_OAUTH_SCOPE, "127.0.0.1" },
    { ALL_SCOPES, "https://127.0.0.1/cal?x#y", NULL, GOA_MAIL_OAUTH_SCOPE " " CALENDARS,
      "127.0.0.1 https://127.0.0.1/cal" },
    { ALL_SCOPES, NULL, "https://127.0.0.1/card", GOA_MAIL_OAUTH_SCOPE " " CONTACTS,
      "127.0.0.1 https://127.0.0.1/card" },
    { ALL_SCOPES, "https://127.0.0.1/cal", "https://127.0.0.1/card",
      GOA_MAIL_OAUTH_SCOPE " " CALENDARS " " CONTACTS,
      "127.0.0.1 https://127.0.0.1/cal https://127.0.0.1/card" },
    /* Each distinct value once. */
    { ALL_SCOPES, "https://127.0.0.1/dav", "https://127.0.0.1:443/dav",
      GOA_MAIL_OAUTH_SCOPE " " CALENDARS " " CONTACTS, "127.0.0.1 https://127.0.0.1/dav" },
    { "[\"offline_access\",\"" CALENDARS "\",\"" GOA_MAIL_OAUTH_SCOPE "\"]", "https://127.0.0.1/cal", NULL,
      GOA_MAIL_OAUTH_SCOPE " " CALENDARS " offline_access", "127.0.0.1 https://127.0.0.1/cal" },
  };
  const char *hosts[] = { "127.0.0.1", NULL };

  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      g_autoptr(Fake) fake = fake_new ("");
      g_autoptr(GoaMatrixTokens) tokens = NULL;
      g_autoptr(GError) error = NULL;

      fake->override_member = "scopes_supported";
      fake->override_json = cases[i].scopes_supported;
      fake->granted_scope = cases[i].scope;
      tokens = sign_in_with (fake, hosts, cases[i].caldav, cases[i].carddav, &error);
      g_assert_no_error (error);
      g_assert_nonnull (tokens);
      g_assert_cmpstr (fake->registered_scope, ==, cases[i].scope);
      g_assert_cmpstr (fake->query_scope, ==, cases[i].scope);
      g_assert_cmpstr (fake->query_resources, ==, cases[i].resources);
    }
}

/* Refused before the server or the browser hears of it. */
static void
test_dav_refused_registers_nothing (void)
{
  const struct {
    const char *scopes_supported;
    const char *caldav, *carddav;
    int code;
    const char *message;
  } cases[] = {
    { "[\"" GOA_MAIL_OAUTH_SCOPE "\",\"" CONTACTS "\"]", "https://127.0.0.1/", NULL,
      G_IO_ERROR_NOT_SUPPORTED, CALENDARS },
    { "[\"" GOA_MAIL_OAUTH_SCOPE "\",\"" CALENDARS "\"]", "https://127.0.0.1/", "https://127.0.0.1/",
      G_IO_ERROR_NOT_SUPPORTED, CONTACTS },
    { ALL_SCOPES, "https://dav.example.org/", NULL, G_IO_ERROR_PERMISSION_DENIED, "dav.example.org" },
    { ALL_SCOPES, "https://127.0.0.1/", "https://dav.example.org/", G_IO_ERROR_PERMISSION_DENIED,
      "dav.example.org" },
    { ALL_SCOPES, "http://dav.example.org/", NULL, G_IO_ERROR_INVALID_ARGUMENT, "dav.example.org" },
    { ALL_SCOPES, NULL, "", G_IO_ERROR_INVALID_ARGUMENT, "" },
  };
  const char *hosts[] = { "127.0.0.1", NULL };

  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      g_autoptr(Fake) fake = fake_new ("");
      g_autoptr(GoaMailOAuthServer) server = NULL;
      g_autoptr(GError) error = NULL;

      fake->override_member = "scopes_supported";
      fake->override_json = cases[i].scopes_supported;
      server = discover (fake);
      g_assert_null (goa_mail_oauth_sign_in_new (server, hosts, cases[i].caldav, cases[i].carddav,
                                                 NULL, NULL, &error));
      g_assert_error (error, G_IO_ERROR, cases[i].code);
      g_assert_nonnull (strstr (error->message, cases[i].message));
      g_assert_cmpuint (fake->registrations, ==, 0);
    }
}

static void
test_dav_scope_not_granted (void)
{
  const struct { const char *granted; const char *message; } cases[] = {
    { CALENDARS " " CONTACTS, "mail" },
    { GOA_MAIL_OAUTH_SCOPE " " CONTACTS, "calendars" },
    { GOA_MAIL_OAUTH_SCOPE " " CALENDARS, "contacts" },
    { GOA_MAIL_OAUTH_SCOPE " " CALENDARS " " CONTACTS, NULL },
    { NULL, NULL },     /* unsaid means all of it */
  };
  const char *hosts[] = { "127.0.0.1", NULL };
  g_autoptr(Fake) fake = fake_new ("");

  fake->override_member = "scopes_supported";
  fake->override_json = ALL_SCOPES;
  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      g_autoptr(GoaMatrixTokens) tokens = NULL;
      g_autoptr(GError) error = NULL;

      fake->granted_scope = cases[i].granted;
      tokens = sign_in_with (fake, hosts, "https://127.0.0.1/", "https://127.0.0.1/", &error);
      if (cases[i].message == NULL)
        {
          g_assert_no_error (error);
          g_assert_nonnull (tokens);
          continue;
        }
      g_assert_null (tokens);
      g_assert_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED);
      g_assert_nonnull (strstr (error->message, cases[i].message));
    }
}

/* What a provider asks before it uses an endpoint from its own storage. */
static void
test_stored_endpoints (void)
{
  const struct { const char *issuer; const char *endpoint; gboolean safe; } cases[] = {
    { "https://auth.example.org", "https://auth.example.org/token", TRUE },
    { "https://auth.example.org", "http://auth.example.org/token", FALSE },
    { "https://auth.example.org", "http://127.0.0.1:8080/token", FALSE },
    { "http://127.0.0.1:8080", "http://127.0.0.1:8080/token", TRUE },
    { "http://127.0.0.1:8080", "http://auth.example.org/token", FALSE },
    { "http://auth.example.org", "https://auth.example.org/token", FALSE },
    { "https://auth.example.org", "", FALSE },
    { "https://auth.example.org", NULL, FALSE },
    { NULL, "https://auth.example.org/token", FALSE },
    { NULL, "http://127.0.0.1:8080/token", FALSE },
  };

  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++)
    g_assert_cmpint (goa_mail_oauth_endpoint_is_safe (cases[i].issuer, cases[i].endpoint), ==, cases[i].safe);
}

/* ---------------------------------------------------------------------------------------------------- */

static void
test_redirects_are_not_followed (void)
{
  g_autoptr(Fake) fake = fake_new ("");
  g_autoptr(GoaMailOAuthServer) server = NULL;
  g_autoptr(GoaMatrixTokens) tokens = NULL;
  g_autoptr(GError) error = NULL;

  fake->redirect_path = "/.well-known/oauth-authorization-server";
  g_assert_null (goa_mail_oauth_discover (fake->issuer, NULL, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED);
  g_clear_error (&error);

  fake->redirect_path = "/register";
  g_assert_null (sign_in (fake, &error));
  g_assert_nonnull (error);
  g_clear_error (&error);

  fake->redirect_path = "/token";
  g_assert_null (sign_in (fake, &error));
  g_assert_nonnull (error);
  g_clear_error (&error);

  fake->redirect_path = NULL;
  tokens = sign_in_ok (fake);
  server = discover (fake);

  fake->redirect_path = "/token";
  g_assert_null (goa_mail_oauth_refresh (server, CLIENT_ID, tokens->refresh_token, NULL, &error));
  g_assert_nonnull (error);
  g_clear_error (&error);

  fake->redirect_path = "/revoke";
  g_assert_false (goa_mail_oauth_revoke (server, CLIENT_ID, tokens->refresh_token, NULL, &error));
  g_assert_nonnull (error);

  g_assert_cmpuint (fake->redirected_requests, ==, 0);
}

static void
test_refresh_rotates (void)
{
  g_autoptr(Fake) fake = fake_new ("");
  g_autoptr(GoaMatrixTokens) first = sign_in_ok (fake);
  g_autoptr(GoaMailOAuthServer) server = discover (fake);
  g_autoptr(GoaMatrixTokens) second = NULL;
  g_autoptr(GoaMatrixTokens) third = NULL;
  g_autoptr(GError) error = NULL;

  second = goa_mail_oauth_refresh (server, CLIENT_ID, first->refresh_token, NULL, &error);
  g_assert_no_error (error);
  g_assert_cmpstr (second->access_token, ==, "access-2");
  g_assert_cmpstr (second->refresh_token, ==, "refresh-2");

  g_assert_null (goa_mail_oauth_refresh (server, CLIENT_ID, first->refresh_token, NULL, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED);
  g_clear_error (&error);

  third = goa_mail_oauth_refresh (server, CLIENT_ID, second->refresh_token, NULL, &error);
  g_assert_no_error (error);
  g_assert_cmpstr (third->refresh_token, ==, "refresh-3");
}

static void
test_refresh_keeps_the_old_token (void)
{
  g_autoptr(Fake) fake = fake_new ("");
  g_autoptr(GoaMatrixTokens) first = sign_in_ok (fake);
  g_autoptr(GoaMailOAuthServer) server = discover (fake);
  g_autoptr(GoaMatrixTokens) second = NULL;
  g_autoptr(GError) error = NULL;

  fake->rotate = FALSE;
  second = goa_mail_oauth_refresh (server, CLIENT_ID, first->refresh_token, NULL, &error);
  g_assert_no_error (error);
  g_assert_cmpstr (second->access_token, ==, "access-2");
  g_assert_cmpstr (second->refresh_token, ==, "refresh-1");
}

/* Section 4.5 of the draft: a client id the server no longer knows needs a
 * new registration, so a new sign-in.
 */
static void
test_refresh_with_a_forgotten_client (void)
{
  g_autoptr(Fake) fake = fake_new ("");
  g_autoptr(GoaMailOAuthServer) server = discover (fake);
  g_autoptr(GError) error = NULL;

  fake->token_error = "invalid_client";
  g_assert_null (goa_mail_oauth_refresh (server, CLIENT_ID, "refresh-1", NULL, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED);
  g_clear_error (&error);

  fake->token_error = "temporarily_unavailable";
  g_assert_null (goa_mail_oauth_refresh (server, CLIENT_ID, "refresh-1", NULL, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_FAILED);
}

static void
test_revoke (void)
{
  g_autoptr(Fake) fake = fake_new ("");
  g_autoptr(GoaMatrixTokens) tokens = sign_in_ok (fake);
  g_autoptr(GoaMailOAuthServer) server = discover (fake);
  g_autoptr(GError) error = NULL;

  g_assert_true (goa_mail_oauth_revoke (server, CLIENT_ID, tokens->refresh_token, NULL, &error));
  g_assert_no_error (error);

  g_assert_null (goa_mail_oauth_refresh (server, CLIENT_ID, tokens->refresh_token, NULL, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED);
}

int
main (int   argc,
      char *argv[])
{
  g_test_init (&argc, &argv, NULL);

  g_test_add_func ("/mail-oauth/sign-in", test_sign_in);
  g_test_add_func ("/mail-oauth/foreign-state-is-ignored", test_foreign_state_is_ignored);
  g_test_add_func ("/mail-oauth/iss-is-checked", test_iss_is_checked);
  g_test_add_func ("/mail-oauth/offline-access", test_offline_access);
  g_test_add_func ("/mail-oauth/registration-response", test_registration_response);
  g_test_add_func ("/mail-oauth/token-response", test_token_response);
  g_test_add_func ("/mail-oauth/metadata/location", test_metadata_location);
  g_test_add_func ("/mail-oauth/metadata/invalid-issuers", test_invalid_issuers);
  g_test_add_func ("/mail-oauth/metadata/issuer-mismatch", test_metadata_issuer_mismatch);
  g_test_add_func ("/mail-oauth/metadata/requirements", test_metadata_requirements);
  g_test_add_func ("/mail-oauth/metadata/unsafe-endpoints", test_unsafe_endpoints);
  g_test_add_func ("/mail-oauth/metadata/https-issuer", test_https_issuer_needs_https_endpoints);
  g_test_add_func ("/mail-oauth/resources/host-from-input", test_host_from_input);
  g_test_add_func ("/mail-oauth/resources/values", test_resources);
  g_test_add_func ("/mail-oauth/resources/sent", test_resources_are_sent);
  g_test_add_func ("/mail-oauth/resources/foreign-host", test_foreign_host_registers_nothing);
  g_test_add_func ("/mail-oauth/dav/uri-from-input", test_dav_uri_from_input);
  g_test_add_func ("/mail-oauth/dav/resources", test_dav_resources);
  g_test_add_func ("/mail-oauth/dav/asked-for", test_dav_is_asked_for);
  g_test_add_func ("/mail-oauth/dav/refused", test_dav_refused_registers_nothing);
  g_test_add_func ("/mail-oauth/dav/scope-not-granted", test_dav_scope_not_granted);
  g_test_add_func ("/mail-oauth/stored-endpoints", test_stored_endpoints);
  g_test_add_func ("/mail-oauth/redirects-are-not-followed", test_redirects_are_not_followed);
  g_test_add_func ("/mail-oauth/refresh/rotates", test_refresh_rotates);
  g_test_add_func ("/mail-oauth/refresh/keeps-the-old-token", test_refresh_keeps_the_old_token);
  g_test_add_func ("/mail-oauth/refresh/forgotten-client", test_refresh_with_a_forgotten_client);
  g_test_add_func ("/mail-oauth/revoke", test_revoke);

  return g_test_run ();
}
