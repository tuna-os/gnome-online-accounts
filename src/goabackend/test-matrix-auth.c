/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 *
 * The Matrix provider's protocol half (goamatrixauth.c) against a real
 * homeserver: discovery, dynamic registration, the authorization-code grant
 * with PKCE through the real loopback listener, whoami, refresh and
 * revocation. The test plays the browser by posting the sign-in form of
 * Spindle's built-in provider (tuna-os/spindle, crates/spindle-server/src/
 * oidc.rs); everything else is what the provider does.
 *
 * Without GOA_MATRIX_TEST_SERVER only the offline cases run.
 *
 *   GOA_MATRIX_TEST_SERVER=http://127.0.0.1:18008 \
 *   GOA_MATRIX_TEST_USER=alice GOA_MATRIX_TEST_PASSWORD=... \
 *   ./test-matrix-auth
 */

#include "config.h"

#include <string.h>

#include "goamatrixauth.h"

/* ---------------------------------------------------------------------------------------------------- */
/* Offline resolver stub */

#define MATRIX_TYPE_FAKE_RESOLVER (matrix_fake_resolver_get_type ())
G_DECLARE_FINAL_TYPE (MatrixFakeResolver, matrix_fake_resolver, MATRIX, FAKE_RESOLVER, GResolver)

struct _MatrixFakeResolver
{
  GResolver parent_instance;
  gint error_code;
};

G_DEFINE_FINAL_TYPE (MatrixFakeResolver, matrix_fake_resolver, G_TYPE_RESOLVER)

static GList *
matrix_fake_resolver_lookup_by_name (GResolver     *resolver,
                                     const char    *hostname,
                                     GCancellable  *cancellable,
                                     GError       **error)
{
  MatrixFakeResolver *self = MATRIX_FAKE_RESOLVER (resolver);

  g_set_error (error, G_RESOLVER_ERROR, self->error_code,
               "Error resolving \"%s\": %s", hostname,
               self->error_code == G_RESOLVER_ERROR_NOT_FOUND
                 ? "Name or service not known"
                 : self->error_code == G_RESOLVER_ERROR_TEMPORARY_FAILURE
                   ? "Temporary failure in name resolution"
                   : "Resolver internal error");
  return NULL;
}

static GList *
matrix_fake_resolver_lookup_by_name_with_flags (GResolver                 *resolver,
                                                const char                *hostname,
                                                GResolverNameLookupFlags   flags,
                                                GCancellable              *cancellable,
                                                GError                   **error)
{
  return matrix_fake_resolver_lookup_by_name (resolver, hostname, cancellable, error);
}

static void
matrix_fake_resolver_lookup_by_name_async (GResolver           *resolver,
                                           const char          *hostname,
                                           GCancellable        *cancellable,
                                           GAsyncReadyCallback  callback,
                                           gpointer             user_data)
{
  g_autoptr(GTask) task = g_task_new (resolver, cancellable, callback, user_data);
  GError *error = NULL;

  matrix_fake_resolver_lookup_by_name (resolver, hostname, cancellable, &error);
  g_task_return_error (task, error);
}

static void
matrix_fake_resolver_lookup_by_name_with_flags_async (GResolver                *resolver,
                                                      const char               *hostname,
                                                      GResolverNameLookupFlags  flags,
                                                      GCancellable             *cancellable,
                                                      GAsyncReadyCallback       callback,
                                                      gpointer                  user_data)
{
  matrix_fake_resolver_lookup_by_name_async (resolver, hostname, cancellable, callback, user_data);
}

static GList *
matrix_fake_resolver_lookup_by_name_finish (GResolver     *resolver,
                                            GAsyncResult  *result,
                                            GError       **error)
{
  return g_task_propagate_pointer (G_TASK (result), error);
}

static void
matrix_fake_resolver_class_init (MatrixFakeResolverClass *klass)
{
  GResolverClass *resolver_class = G_RESOLVER_CLASS (klass);

  resolver_class->lookup_by_name = matrix_fake_resolver_lookup_by_name;
  resolver_class->lookup_by_name_async = matrix_fake_resolver_lookup_by_name_async;
  resolver_class->lookup_by_name_finish = matrix_fake_resolver_lookup_by_name_finish;
  resolver_class->lookup_by_name_with_flags = matrix_fake_resolver_lookup_by_name_with_flags;
  resolver_class->lookup_by_name_with_flags_async = matrix_fake_resolver_lookup_by_name_with_flags_async;
  resolver_class->lookup_by_name_with_flags_finish = matrix_fake_resolver_lookup_by_name_finish;
}

static void
matrix_fake_resolver_init (MatrixFakeResolver *self)
{
  self->error_code = G_RESOLVER_ERROR_NOT_FOUND;
}

typedef struct
{
  const char *server;
  const char *user;
  const char *password;
} Live;

static Live live;

/* ---------------------------------------------------------------------------------------------------- */
/* Offline */

static void
test_input_parsing (void)
{
  struct { const char *input; const char *expected; } cases[] = {
    { "@alice:example.org", "example.org" },
    { "  @alice:example.org:8448 ", "example.org:8448" },
    { "example.org", "example.org" },
    { "https://matrix.example.org/", "https://matrix.example.org" },
    { "http://127.0.0.1:8008", "http://127.0.0.1:8008" },
  };
  const char *invalid[] = { "", "@alice", "@:example.org", "alice@example.org", "example.org/path",
                           "https://", "http://example.org", "http://localhost.evil.org" };

  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      g_autoptr(GError) error = NULL;
      g_autofree char *name = goa_matrix_server_name_from_input (cases[i].input, &error);

      g_assert_no_error (error);
      g_assert_cmpstr (name, ==, cases[i].expected);
    }

  for (gsize i = 0; i < G_N_ELEMENTS (invalid); i++)
    {
      g_autoptr(GError) error = NULL;
      g_autofree char *name = goa_matrix_server_name_from_input (invalid[i], &error);

      g_assert_null (name);
      g_assert_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT);
    }
}

static void
test_refresh_margin (void)
{
  /* MAS: five-minute tokens are refreshed in their last minute, not on every call */
  g_assert_cmpint (goa_matrix_refresh_margin (300), ==, 60);
  g_assert_cmpint (goa_matrix_refresh_margin (300), <, 300);
  /* Spindle: an hour */
  g_assert_cmpint (goa_matrix_refresh_margin (3600), ==, 300);
  /* lifetime not recorded */
  g_assert_cmpint (goa_matrix_refresh_margin (0), ==, 300);
  g_assert_cmpint (goa_matrix_refresh_margin (-1), ==, 300);
}

static void
test_endpoint_is_safe (void)
{
  const char *safe[] = { "https://auth.example.org/authorize", "https://example.org:8448/token" };
  const char *unsafe[] = {
    "file:///etc/passwd", "smb://host/share", "sftp://host/path", "javascript:alert(1)",
    "appstream://org.example.App", "http://auth.example.org/token", "http://127.0.0.1:8008/token",
    "https://", "https:///path", "not a uri", ""
  };

  for (gsize i = 0; i < G_N_ELEMENTS (safe); i++)
    g_assert_true (goa_matrix_endpoint_is_safe (safe[i], FALSE));

  for (gsize i = 0; i < G_N_ELEMENTS (unsafe); i++)
    g_assert_false (goa_matrix_endpoint_is_safe (unsafe[i], FALSE));

  g_assert_false (goa_matrix_endpoint_is_safe (NULL, FALSE));

  /* Plain http is for a loopback host the person typed, nothing else. */
  g_assert_true (goa_matrix_endpoint_is_safe ("http://127.0.0.1:18008/token", TRUE));
  g_assert_true (goa_matrix_endpoint_is_safe ("http://localhost:18008/token", TRUE));
  g_assert_true (goa_matrix_endpoint_is_safe ("http://[::1]:18008/token", TRUE));
  g_assert_false (goa_matrix_endpoint_is_safe ("http://auth.example.org/token", TRUE));
  g_assert_false (goa_matrix_endpoint_is_safe ("file:///etc/passwd", TRUE));
}

static void
test_randomness (void)
{
  g_autofree char *verifier = NULL;
  g_autofree char *challenge = NULL;
  g_autofree char *verifier2 = NULL;
  g_autofree char *challenge2 = NULL;
  g_autofree char *device = goa_matrix_generate_device_id ();
  g_autofree char *device2 = goa_matrix_generate_device_id ();
  g_autofree char *state = goa_matrix_generate_state ();
  g_autofree char *state2 = goa_matrix_generate_state ();

  goa_matrix_generate_pkce (&verifier, &challenge);
  goa_matrix_generate_pkce (&verifier2, &challenge2);

  /* RFC 7636 §4.1: 43 to 128 characters of [A-Za-z0-9-._~]. */
  g_assert_cmpuint (strlen (verifier), ==, 43);
  g_assert_cmpuint (strlen (challenge), ==, 43);
  for (const char *p = verifier; *p; p++)
    g_assert_true (g_ascii_isalnum (*p) || *p == '-' || *p == '_');
  g_assert_cmpstr (verifier, !=, verifier2);
  g_assert_cmpstr (challenge, !=, challenge2);

  /* Two calls in the same second differ: the defect of GOA #468, where
   * the verifier was a PRNG seeded with time(NULL), cannot recur here.
   */
  g_assert_cmpstr (state, !=, state2);
  g_assert_true (g_str_has_prefix (device, "TUNA"));
  g_assert_cmpuint (strlen (device), ==, 16);
  g_assert_cmpstr (device, !=, device2);
}

static void
test_rfc7636_appendix_b (void)
{
  /* The challenge is BASE64URL(SHA256(verifier)); check the encoding with
   * RFC 7636 Appendix B's vector by hashing it the way the module does.
   */
  const char *verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
  guint8 digest[32];
  gsize len = sizeof digest;
  g_autoptr(GChecksum) checksum = g_checksum_new (G_CHECKSUM_SHA256);
  g_autofree char *b64 = NULL;
  GString *url = g_string_new (NULL);
  g_autofree char *challenge = NULL;

  g_checksum_update (checksum, (const guchar *) verifier, -1);
  g_checksum_get_digest (checksum, digest, &len);
  b64 = g_base64_encode (digest, len);
  for (const char *p = b64; *p; p++)
    if (*p != '=')
      g_string_append_c (url, *p == '+' ? '-' : *p == '/' ? '_' : *p);
  challenge = g_string_free (url, FALSE);
  g_assert_cmpstr (challenge, ==, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
}

static void
test_loopback_refuses_a_foreign_state (void)
{
  g_autoptr(GError) error = NULL;
  g_autoptr(GoaMatrixLoopback) loopback = goa_matrix_loopback_new (&error);
  g_autoptr(SoupSession) session = goa_matrix_session_new ();
  g_autofree char *uri = NULL;
  g_autoptr(SoupMessage) msg = NULL;
  g_autoptr(GBytes) body = NULL;
  g_autofree char *code = NULL;

  g_assert_no_error (error);
  g_assert_true (g_str_has_prefix (goa_matrix_loopback_get_redirect_uri (loopback), "http://127.0.0.1:"));

  uri = g_strconcat (goa_matrix_loopback_get_redirect_uri (loopback), "?code=c0de&state=forged", NULL);
  msg = soup_message_new (SOUP_METHOD_GET, uri);
  body = soup_session_send_and_read (session, msg, NULL, &error);
  g_assert_no_error (error);
  g_assert_cmpuint (soup_message_get_status (msg), ==, 200);

  code = goa_matrix_loopback_wait (loopback, "expected", 5, NULL, &error);
  g_assert_null (code);
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED);
}

static void
whoami_without_user_id_handler (SoupServer        *server,
                                SoupServerMessage *msg,
                                const char        *path,
                                GHashTable        *query,
                                gpointer           user_data)
{
  static const char body[] = "{\"device_id\":\"DEVICE\"}";

  soup_server_message_set_status (msg, SOUP_STATUS_OK, NULL);
  soup_server_message_set_response (msg, "application/json", SOUP_MEMORY_STATIC,
                                    body, strlen (body));
}

/* The fake homeserver runs in a thread of its own: goa_matrix_whoami() is
 * synchronous and would otherwise wait on a server whose main context
 * nobody iterates.
 */
typedef struct
{
  GMutex lock;
  GCond ready;
  guint port;
  GMainContext *context;
  GMainLoop *loop;
} FakeServer;

static gpointer
fake_server_thread (gpointer user_data)
{
  FakeServer *fake = user_data;
  g_autoptr(GError) error = NULL;
  g_autoptr(SoupServer) server = NULL;
  g_autoptr(GInetAddress) loopback = g_inet_address_new_loopback (G_SOCKET_FAMILY_IPV4);
  g_autoptr(GSocketAddress) address = g_inet_socket_address_new (loopback, 0);
  GSList *uris;

  g_main_context_push_thread_default (fake->context);
  server = soup_server_new (NULL, NULL);
  soup_server_add_handler (server, "/_matrix/client/v3/account/whoami",
                           whoami_without_user_id_handler, NULL, NULL);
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

static gboolean
quit_loop (gpointer user_data)
{
  g_main_loop_quit (user_data);
  return G_SOURCE_REMOVE;
}

static void
test_whoami_requires_user_id (void)
{
  g_autoptr(GError) error = NULL;
  g_autoptr(SoupSession) session = goa_matrix_session_new ();
  g_autofree char *url = NULL;
  g_autofree char *user_id = NULL;
  FakeServer fake = { 0 };
  GThread *thread;

  g_mutex_init (&fake.lock);
  g_cond_init (&fake.ready);
  fake.context = g_main_context_new ();
  fake.loop = g_main_loop_new (fake.context, FALSE);
  thread = g_thread_new ("fake-homeserver", fake_server_thread, &fake);

  g_mutex_lock (&fake.lock);
  while (fake.port == 0)
    g_cond_wait (&fake.ready, &fake.lock);
  g_mutex_unlock (&fake.lock);
  url = g_strdup_printf ("http://127.0.0.1:%u", fake.port);

  g_assert_false (goa_matrix_whoami (session, url, "token", &user_id, NULL, NULL, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA);
  g_assert_null (user_id);

  g_main_context_invoke (fake.context, quit_loop, fake.loop);
  g_thread_join (thread);
  g_main_loop_unref (fake.loop);
  g_main_context_unref (fake.context);
  g_cond_clear (&fake.ready);
  g_mutex_clear (&fake.lock);
}

static void
test_loopback_times_out_and_cancels (void)
{
  g_autoptr(GError) error = NULL;
  g_autoptr(GoaMatrixLoopback) loopback = goa_matrix_loopback_new (&error);
  g_autoptr(GCancellable) cancellable = g_cancellable_new ();
  g_autofree char *code = NULL;

  g_assert_no_error (error);
  code = goa_matrix_loopback_wait (loopback, "s", 1, NULL, &error);
  g_assert_null (code);
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_TIMED_OUT);
  g_clear_error (&error);

  g_cancellable_cancel (cancellable);
  code = goa_matrix_loopback_wait (loopback, "s", 30, cancellable, &error);
  g_assert_null (code);
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_CANCELLED);
}

static void
test_discover_resolver_error (void)
{
  g_autoptr(GResolver) previous = g_resolver_get_default ();
  g_autoptr(MatrixFakeResolver) resolver = g_object_new (MATRIX_TYPE_FAKE_RESOLVER, NULL);
  g_autoptr(SoupSession) session = goa_matrix_session_new ();
  const char *inputs[] = { "missing.example", "https://missing.example", "@alice:missing.example" };
  const gint passthrough_codes[] = { G_RESOLVER_ERROR_TEMPORARY_FAILURE, G_RESOLVER_ERROR_INTERNAL };

  g_resolver_set_default (G_RESOLVER (resolver));

  resolver->error_code = G_RESOLVER_ERROR_NOT_FOUND;
  for (gsize i = 0; i < G_N_ELEMENTS (inputs); i++)
    {
      g_autoptr(GError) error = NULL;
      g_autoptr(GoaMatrixServer) server = goa_matrix_discover (session, inputs[i], NULL, &error);

      g_assert_null (server);
      g_assert_error (error, G_IO_ERROR, G_IO_ERROR_HOST_NOT_FOUND);
      g_assert_cmpstr (error->message, ==, "Couldn't find that server");
    }

  for (gsize c = 0; c < G_N_ELEMENTS (passthrough_codes); c++)
    {
      resolver->error_code = passthrough_codes[c];
      for (gsize i = 0; i < G_N_ELEMENTS (inputs); i++)
        {
          g_autoptr(GError) error = NULL;
          g_autoptr(GoaMatrixServer) server = goa_matrix_discover (session, inputs[i], NULL, &error);

          g_assert_null (server);
          g_assert_error (error, G_RESOLVER_ERROR, passthrough_codes[c]);
          g_assert_cmpstr (error->message, !=, "Couldn't find that server");
        }
    }

  g_resolver_set_default (previous);
}

static void
test_loopback_closes_window_after_sign_in (void)
{
  g_autoptr(SoupSession) session = goa_matrix_session_new ();

  {
    g_autoptr(GError) error = NULL;
    g_autoptr(GoaMatrixLoopback) loopback = goa_matrix_loopback_new (&error);
    g_autofree char *uri = NULL;
    g_autoptr(SoupMessage) msg = NULL;
    g_autoptr(GBytes) body = NULL;
    g_autofree char *html = NULL;

    g_assert_no_error (error);
    goa_matrix_loopback_expect (loopback, "expected", NULL);
    uri = g_strconcat (goa_matrix_loopback_get_redirect_uri (loopback), "?code=c0de&state=expected", NULL);
    msg = soup_message_new (SOUP_METHOD_GET, uri);
    body = soup_session_send_and_read (session, msg, NULL, &error);
    g_assert_no_error (error);
    g_assert_cmpuint (soup_message_get_status (msg), ==, 200);
    html = g_strndup (g_bytes_get_data (body, NULL), g_bytes_get_size (body));
    g_assert_nonnull (strstr (html, "You are signed in"));
    g_assert_nonnull (strstr (html, "window.close()"));
  }

  {
    g_autoptr(GError) error = NULL;
    g_autoptr(GoaMatrixLoopback) loopback = goa_matrix_loopback_new (&error);
    g_autofree char *uri = NULL;
    g_autoptr(SoupMessage) msg = NULL;
    g_autoptr(GBytes) body = NULL;
    g_autofree char *html = NULL;

    g_assert_no_error (error);
    goa_matrix_loopback_expect (loopback, "expected", NULL);
    uri = g_strconcat (goa_matrix_loopback_get_redirect_uri (loopback), "?error=access_denied&state=expected", NULL);
    msg = soup_message_new (SOUP_METHOD_GET, uri);
    body = soup_session_send_and_read (session, msg, NULL, &error);
    g_assert_no_error (error);
    g_assert_cmpuint (soup_message_get_status (msg), ==, 200);
    html = g_strndup (g_bytes_get_data (body, NULL), g_bytes_get_size (body));
    g_assert_nonnull (strstr (html, "Sign-in did not finish"));
    g_assert_null (strstr (html, "window.close()"));
  }
}

/* ---------------------------------------------------------------------------------------------------- */
/* Live, against a homeserver */

/* The browser's part: the sign-in page, the form post, then following the
 * redirect to the loopback listener exactly as a browser would.
 */
static void
play_browser (SoupSession *session,
              const char  *authorize_uri,
              const char  *authorization_endpoint)
{
  g_autoptr(SoupMessage) page = soup_message_new (SOUP_METHOD_GET, authorize_uri);
  g_autoptr(GBytes) html = NULL;
  g_autoptr(GUri) parsed = g_uri_parse (authorize_uri, G_URI_FLAGS_ENCODED_QUERY, NULL);
  g_autoptr(GHashTable) params = soup_form_decode (g_uri_get_query (parsed));
  g_autoptr(SoupMessage) post = NULL;
  g_autoptr(GBytes) post_body = NULL;
  g_autoptr(SoupMessage) back = NULL;
  g_autoptr(GBytes) back_body = NULL;
  g_autoptr(GError) error = NULL;
  const char *location;
  char *form;

  html = soup_session_send_and_read (session, page, NULL, &error);
  g_assert_no_error (error);
  g_assert_cmpuint (soup_message_get_status (page), ==, 200);
  /* The page names the client the person is authorizing. */
  g_assert_nonnull (g_strstr_len (g_bytes_get_data (html, NULL), g_bytes_get_size (html),
                                  GOA_MATRIX_CLIENT_NAME));

  g_hash_table_insert (params, g_strdup ("username"), g_strdup (live.user));
  g_hash_table_insert (params, g_strdup ("password"), g_strdup (live.password));
  form = soup_form_encode_hash (params);
  post = soup_message_new_from_encoded_form (SOUP_METHOD_POST, authorization_endpoint, form);
  soup_message_add_flags (post, SOUP_MESSAGE_NO_REDIRECT);
  post_body = soup_session_send_and_read (session, post, NULL, &error);
  g_assert_no_error (error);
  g_assert_true (SOUP_STATUS_IS_REDIRECTION (soup_message_get_status (post)));

  location = soup_message_headers_get_one (soup_message_get_response_headers (post), "Location");
  g_assert_nonnull (location);
  g_test_message ("redirected to %s", location);
  g_assert_true (g_str_has_prefix (location, "http://127.0.0.1:"));

  back = soup_message_new (SOUP_METHOD_GET, location);
  back_body = soup_session_send_and_read (session, back, NULL, &error);
  g_assert_no_error (error);
  g_assert_cmpuint (soup_message_get_status (back), ==, 200);
}

static void
test_live_sign_in_refresh_revoke (void)
{
  g_autoptr(SoupSession) session = goa_matrix_session_new ();
  g_autoptr(SoupSession) browser = goa_matrix_session_new ();
  g_autoptr(GError) error = NULL;
  g_autoptr(GoaMatrixServer) server = NULL;
  g_autoptr(GoaMatrixLoopback) loopback = NULL;
  g_autoptr(GoaMatrixTokens) tokens = NULL;
  g_autoptr(GoaMatrixTokens) refreshed = NULL;
  g_autoptr(GoaMatrixTokens) replayed = NULL;
  g_autoptr(GoaMatrixTokens) again = NULL;
  g_autofree char *client_id = NULL;
  g_autofree char *device_id = goa_matrix_generate_device_id ();
  g_autofree char *state = goa_matrix_generate_state ();
  g_autofree char *verifier = NULL;
  g_autofree char *challenge = NULL;
  g_autofree char *authorize = NULL;
  g_autofree char *code = NULL;
  g_autofree char *user_id = NULL;
  g_autofree char *whoami_device = NULL;
  g_autofree char *expected_user = NULL;
  g_autofree char *server_name = NULL;

  if (live.server == NULL)
    {
      g_test_skip ("GOA_MATRIX_TEST_SERVER is not set");
      return;
    }

  /* Discovery from the URL the person would type. */
  server = goa_matrix_discover (session, live.server, NULL, &error);
  g_assert_no_error (error);
  g_test_message ("issuer %s, token %s, revocation %s, account %s",
                  server->issuer, server->token_endpoint,
                  server->revocation_endpoint, server->account_management_uri);
  g_assert_nonnull (server->revocation_endpoint);

  /* Registration with the port-less loopback URI the spec requires. */
  loopback = goa_matrix_loopback_new (&error);
  g_assert_no_error (error);
  client_id = goa_matrix_register_client (session, server,
                                          goa_matrix_loopback_get_registered_uri (loopback),
                                          NULL, &error);
  g_assert_no_error (error);
  g_assert_nonnull (client_id);

  goa_matrix_generate_pkce (&verifier, &challenge);
  authorize = goa_matrix_build_authorization_uri (server, client_id,
                                                  goa_matrix_loopback_get_redirect_uri (loopback),
                                                  device_id, state, challenge, NULL);
  play_browser (browser, authorize, server->authorization_endpoint);

  code = goa_matrix_loopback_wait (loopback, state, 10, NULL, &error);
  g_assert_no_error (error);
  g_assert_nonnull (code);

  /* A wrong verifier is refused; PKCE is enforced, not decorative. */
  {
    g_autoptr(GError) wrong = NULL;
    g_autoptr(GoaMatrixTokens) none = goa_matrix_exchange_code (session, server, client_id,
                                                                goa_matrix_loopback_get_redirect_uri (loopback),
                                                                code, "A-verifier-that-is-not-the-one-that-was-hashed",
                                                                NULL, &wrong);
    g_assert_null (none);
    g_assert_nonnull (wrong);
    g_test_message ("wrong verifier: %s", wrong->message);
  }

  tokens = goa_matrix_exchange_code (session, server, client_id,
                                     goa_matrix_loopback_get_redirect_uri (loopback),
                                     code, verifier, NULL, &error);
  /* Spindle burns a code on any redemption attempt, as RFC 6749 §4.1.2
   * allows; if it did, sign in again for the real exchange.
   */
  if (tokens == NULL)
    {
      g_test_message ("code burnt by the wrong-verifier attempt (%s); signing in again", error->message);
      g_clear_error (&error);
      g_clear_pointer (&loopback, goa_matrix_loopback_free);
      g_clear_pointer (&code, g_free);
      g_clear_pointer (&authorize, g_free);
      g_clear_pointer (&verifier, g_free);
      g_clear_pointer (&challenge, g_free);
      g_clear_pointer (&client_id, g_free);
      g_clear_pointer (&state, g_free);

      loopback = goa_matrix_loopback_new (&error);
      g_assert_no_error (error);
      client_id = goa_matrix_register_client (session, server,
                                              goa_matrix_loopback_get_registered_uri (loopback),
                                              NULL, &error);
      g_assert_no_error (error);
      state = goa_matrix_generate_state ();
      goa_matrix_generate_pkce (&verifier, &challenge);
      authorize = goa_matrix_build_authorization_uri (server, client_id,
                                                      goa_matrix_loopback_get_redirect_uri (loopback),
                                                      device_id, state, challenge, NULL);
      play_browser (browser, authorize, server->authorization_endpoint);
      code = goa_matrix_loopback_wait (loopback, state, 10, NULL, &error);
      g_assert_no_error (error);
      tokens = goa_matrix_exchange_code (session, server, client_id,
                                         goa_matrix_loopback_get_redirect_uri (loopback),
                                         code, verifier, NULL, &error);
    }
  g_assert_no_error (error);
  g_assert_nonnull (tokens->refresh_token);
  g_test_message ("access token expires in %" G_GINT64_FORMAT " s", tokens->expires_in);

  /* A code is single use. */
  again = goa_matrix_exchange_code (session, server, client_id,
                                    goa_matrix_loopback_get_redirect_uri (loopback),
                                    code, verifier, NULL, &error);
  g_assert_null (again);
  g_assert_nonnull (error);
  g_clear_error (&error);

  /* The token is for the device the client chose, and the person who signed in. */
  g_assert_true (goa_matrix_whoami (session, server->homeserver_url, tokens->access_token,
                                    &user_id, &whoami_device, NULL, &error));
  g_assert_no_error (error);
  server_name = g_strdup (strstr (server->homeserver_url, "://") + 3);
  expected_user = g_strdup_printf ("@%s:%s", live.user, server_name);
  g_assert_cmpstr (whoami_device, ==, device_id);
  g_assert_cmpstr (user_id, ==, expected_user);

  /* Refresh. */
  refreshed = goa_matrix_refresh (session, server->token_endpoint, client_id,
                                  tokens->refresh_token, NULL, &error);
  g_assert_no_error (error);
  g_assert_cmpstr (refreshed->access_token, !=, tokens->access_token);
  g_clear_pointer (&user_id, g_free);
  g_clear_pointer (&whoami_device, g_free);
  g_assert_true (goa_matrix_whoami (session, server->homeserver_url, refreshed->access_token,
                                    &user_id, &whoami_device, NULL, &error));
  g_assert_no_error (error);
  g_assert_cmpstr (whoami_device, ==, device_id);

  /* Rotation: whether the old refresh token still works is the server's
   * policy (the spec says SHOULD rotate); record it.
   */
  if (refreshed->refresh_token != NULL
      && g_strcmp0 (refreshed->refresh_token, tokens->refresh_token) != 0)
    {
      replayed = goa_matrix_refresh (session, server->token_endpoint, client_id,
                                     tokens->refresh_token, NULL, &error);
      g_test_message ("replaying the rotated-out refresh token: %s",
                      replayed == NULL ? error->message : "accepted");
      g_clear_error (&error);
      if (replayed != NULL)
        {
          /* Keep the newest pair if the server allowed the replay. */
          g_clear_pointer (&refreshed, goa_matrix_tokens_free);
          refreshed = g_steal_pointer (&replayed);
        }
    }

  /* Removing the account revokes; afterwards the token is dead. */
  g_assert_true (goa_matrix_revoke (session, server->revocation_endpoint, client_id,
                                    refreshed->access_token, "access_token", NULL, &error));
  g_assert_no_error (error);
  g_assert_false (goa_matrix_whoami (session, server->homeserver_url, refreshed->access_token,
                                     NULL, NULL, NULL, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED);
}

int
main (int    argc,
      char **argv)
{
  g_test_init (&argc, &argv, NULL);

  live.server = g_getenv ("GOA_MATRIX_TEST_SERVER");
  live.user = g_getenv ("GOA_MATRIX_TEST_USER");
  live.password = g_getenv ("GOA_MATRIX_TEST_PASSWORD");
  if (live.server != NULL && (live.user == NULL || live.password == NULL))
    g_error ("GOA_MATRIX_TEST_SERVER needs GOA_MATRIX_TEST_USER and GOA_MATRIX_TEST_PASSWORD");

  g_test_add_func ("/matrix/input-parsing", test_input_parsing);
  g_test_add_func ("/matrix/endpoint-is-safe", test_endpoint_is_safe);
  g_test_add_func ("/matrix/refresh-margin", test_refresh_margin);
  g_test_add_func ("/matrix/randomness", test_randomness);
  g_test_add_func ("/matrix/rfc7636-appendix-b", test_rfc7636_appendix_b);
  g_test_add_func ("/matrix/whoami/requires-user-id", test_whoami_requires_user_id);
  g_test_add_func ("/matrix/loopback/foreign-state", test_loopback_refuses_a_foreign_state);
  g_test_add_func ("/matrix/loopback/timeout-and-cancel", test_loopback_times_out_and_cancels);
  g_test_add_func ("/matrix/discover/resolver-error", test_discover_resolver_error);
  g_test_add_func ("/matrix/loopback/closes-window-after-sign-in", test_loopback_closes_window_after_sign_in);
  g_test_add_func ("/matrix/live/sign-in-refresh-revoke", test_live_sign_in_refresh_revoke);

  return g_test_run ();
}
