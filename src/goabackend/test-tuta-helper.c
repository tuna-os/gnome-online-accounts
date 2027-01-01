/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Tests of the tuta-helper client against test-tuta-helper.py.
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */

#include "config.h"

#include <string.h>
#include <gio/gnetworking.h>
#include <glib/gstdio.h>

#include "goatutahelper.h"

#define PASSWORD "right password"

static const char *fake_helper;
static char *log_path;

/* The requests the fake helpers have had, oldest first. */
static GPtrArray *
requests (void)
{
  g_autofree char *contents = NULL;
  g_auto(GStrv) lines = NULL;
  GPtrArray *ret = g_ptr_array_new_with_free_func ((GDestroyNotify) json_object_unref);

  if (!g_file_get_contents (log_path, &contents, NULL, NULL))
    return ret;
  lines = g_strsplit (contents, "\n", -1);
  for (guint i = 0; lines[i] != NULL && lines[i][0] != '\0'; i++)
    {
      g_autoptr(JsonNode) node = json_from_string (lines[i], NULL);

      g_assert_nonnull (node);
      g_ptr_array_add (ret, json_object_ref (json_node_get_object (node)));
    }
  return ret;
}

static JsonObject *
request_at (GPtrArray *log, guint i)
{
  g_assert_cmpuint (i, <, log->len);
  return json_object_get_object_member (g_ptr_array_index (log, i), "request");
}

static gint64
pid_at (GPtrArray *log, guint i)
{
  return json_object_get_int_member (g_ptr_array_index (log, i), "pid");
}

static GoaTutaHelper *
new_helper (const char *email)
{
  g_unlink (log_path);
  return goa_tuta_helper_new (fake_helper, email);
}

static GoaTutaHelper *
signed_in (const char *email)
{
  GoaTutaHelper *helper = new_helper (email);
  g_autoptr(GError) error = NULL;

  goa_tuta_helper_sign_in (helper, PASSWORD, NULL, NULL, &error);
  g_assert_no_error (error);
  return helper;
}

/* Lists labels, with folder telling the fake what to do. */
static gboolean
call (GoaTutaHelper *helper, const char *folder, GError **error)
{
  g_autoptr(JsonObject) params = json_object_new ();
  g_autoptr(JsonObject) result = NULL;

  if (folder != NULL)
    json_object_set_string_member (params, "folder", folder);
  result = goa_tuta_helper_call (helper, "list_labels", params, NULL, error);
  return result != NULL && json_object_has_member (result, "labels");
}

static void
test_one_helper_owns_the_session (void)
{
  g_autoptr(GoaTutaHelper) helper = signed_in ("ada@tuta.example");
  g_autoptr(GError) error = NULL;
  g_autoptr(GPtrArray) log = NULL;
  g_autofree char *session = NULL;

  g_assert_true (call (helper, NULL, &error));
  g_assert_true (call (helper, NULL, &error));
  g_assert_no_error (error);

  log = requests ();
  g_assert_cmpuint (log->len, ==, 3);
  g_assert_cmpint (pid_at (log, 0), ==, pid_at (log, 2));
  for (guint i = 1; i < log->len; i++)
    {
      g_assert_false (json_object_has_member (request_at (log, i), "password"));
      g_assert_true (json_object_has_member (request_at (log, i), "session"));
    }

  session = goa_tuta_helper_dup_session (helper);
  g_assert_nonnull (strstr (session, "\"token-1\""));
  g_assert_null (strstr (session, PASSWORD));
}

static void
test_a_kept_session_needs_no_password (void)
{
  g_autoptr(GoaTutaHelper) helper = new_helper ("ada@tuta.example");
  g_autoptr(GError) error = NULL;
  g_autoptr(GPtrArray) log = NULL;

  g_assert_false (call (helper, NULL, &error));
  g_assert_error (error, GOA_TUTA_ERROR, GOA_TUTA_ERROR_NOT_AUTHORIZED);
  g_clear_error (&error);
  g_assert_false (goa_tuta_helper_restore_session (helper, "[]", &error));
  g_assert_error (error, GOA_TUTA_ERROR, GOA_TUTA_ERROR_NOT_AUTHORIZED);
  g_clear_error (&error);

  goa_tuta_helper_restore_session (helper,
                                   "{\"login\":\"ada@tuta.example\",\"access_token\":\"token\"}",
                                   &error);
  g_assert_true (call (helper, NULL, &error));
  g_assert_no_error (error);
  log = requests ();
  g_assert_cmpuint (log->len, ==, 1);
}

static void
test_second_factor (void)
{
  g_autoptr(GoaTutaHelper) helper = new_helper ("2fa@tuta.example");
  g_autoptr(GError) error = NULL;
  g_autoptr(GPtrArray) log = NULL;

  g_assert_false (goa_tuta_helper_sign_in (helper, PASSWORD, NULL, NULL, &error));
  g_assert_error (error, GOA_TUTA_ERROR, GOA_TUTA_ERROR_SECOND_FACTOR_REQUIRED);
  g_assert_null (goa_tuta_helper_dup_session (helper));
  g_clear_error (&error);

  g_assert_false (goa_tuta_helper_sign_in (helper, PASSWORD, "000000", NULL, &error));
  g_assert_error (error, GOA_TUTA_ERROR, GOA_TUTA_ERROR_SECOND_FACTOR_REQUIRED);
  g_clear_error (&error);

  g_assert_true (goa_tuta_helper_sign_in (helper, PASSWORD, "123456", NULL, &error));
  g_assert_no_error (error);

  log = requests ();
  g_assert_false (json_object_has_member (request_at (log, 0), "pending_session"));
  g_assert_true (json_object_has_member (request_at (log, 2), "pending_session"));
}

static void
test_cancelled_second_factor (void)
{
  g_autoptr(GoaTutaHelper) helper = new_helper ("2fa@tuta.example");
  g_autoptr(GError) error = NULL;
  g_autoptr(GPtrArray) log = NULL;

  g_assert_false (goa_tuta_helper_sign_in (helper, PASSWORD, NULL, NULL, &error));
  g_clear_error (&error);
  g_assert_true (goa_tuta_helper_revoke (helper, NULL, &error));
  g_assert_no_error (error);

  log = requests ();
  g_assert_cmpstr (json_object_get_string_member (request_at (log, 1), "op"), ==,
                   "cancel_sign_in");
}

static void
test_refused_sign_ins (void)
{
  const struct
  {
    const char *email;
    const char *password;
    int code;
    const char *says;
  } cases[] = {
    { "ada@tuta.example", "wrong", GOA_TUTA_ERROR_NOT_AUTHORIZED, "password" },
    { "key@tuta.example", PASSWORD, GOA_TUTA_ERROR_SECOND_FACTOR_UNSUPPORTED, "Security keys" },
    { "old@tuta.example", PASSWORD, GOA_TUTA_ERROR_UPDATE_NEEDED, "Update" },
  };

  for (guint i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      g_autoptr(GoaTutaHelper) helper = new_helper (cases[i].email);
      g_autoptr(GError) error = NULL;

      g_assert_false (goa_tuta_helper_sign_in (helper, cases[i].password, NULL, NULL, &error));
      g_assert_error (error, GOA_TUTA_ERROR, cases[i].code);
      g_assert_nonnull (strstr (error->message, cases[i].says));
      g_assert_null (strstr (error->message, cases[i].password));
      g_assert_null (goa_tuta_helper_dup_session (helper));
    }
}

static void
test_callers_cannot_touch_credentials (void)
{
  g_autoptr(GoaTutaHelper) helper = signed_in ("ada@tuta.example");
  const char *ops[] = { "login", "cancel_sign_in", "revoke", "serve", "watch" };
  const char *members[] = { "session", "pending_session", "password", "op", "version" };
  g_autoptr(GPtrArray) log = NULL;

  for (guint i = 0; i < G_N_ELEMENTS (ops); i++)
    {
      g_autoptr(GError) error = NULL;

      g_assert_null (goa_tuta_helper_call (helper, ops[i], NULL, NULL, &error));
      g_assert_error (error, GOA_TUTA_ERROR, GOA_TUTA_ERROR_FAILED);
    }
  for (guint i = 0; i < G_N_ELEMENTS (members); i++)
    {
      g_autoptr(JsonObject) params = json_object_new ();
      g_autoptr(GError) error = NULL;

      json_object_set_string_member (params, members[i], "x");
      g_assert_null (goa_tuta_helper_call (helper, "list_labels", params, NULL, &error));
      g_assert_error (error, GOA_TUTA_ERROR, GOA_TUTA_ERROR_FAILED);
    }

  log = requests ();
  g_assert_cmpuint (log->len, ==, 1);
}

static void
test_revoke (void)
{
  const struct
  {
    const char *email;
    gboolean closes;
  } cases[] = {
    { "ada@tuta.example", TRUE },
    { "gone@tuta.example", TRUE },  /* already closed by another client */
    { "stuck@tuta.example", FALSE },
  };

  for (guint i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      g_autoptr(GoaTutaHelper) helper = signed_in (cases[i].email);
      g_autoptr(GError) error = NULL;
      g_autoptr(GPtrArray) log = NULL;
      g_autofree char *session = NULL;

      g_assert_cmpint (goa_tuta_helper_revoke (helper, NULL, &error), ==, cases[i].closes);
      log = requests ();
      g_assert_cmpstr (json_object_get_string_member (request_at (log, 1), "op"), ==, "revoke");
      session = goa_tuta_helper_dup_session (helper);
      /* A session Tuta did not close is kept, to try again. */
      g_assert_true ((session == NULL) == cases[i].closes);
    }
}

static void
test_errors_on_a_session (void)
{
  g_autoptr(GoaTutaHelper) helper = signed_in ("ada@tuta.example");
  g_autoptr(GError) error = NULL;

  g_assert_false (call (helper, "revoked", &error));
  g_assert_error (error, GOA_TUTA_ERROR, GOA_TUTA_ERROR_NOT_AUTHORIZED);
  g_clear_error (&error);
  g_assert_false (call (helper, "throttled", &error));
  g_assert_error (error, GOA_TUTA_ERROR, GOA_TUTA_ERROR_THROTTLED);
}

static void
test_a_broken_helper_is_replaced (void)
{
  const char *failures[] = { "crash", "hang", "garbage" };

  for (guint i = 0; i < G_N_ELEMENTS (failures); i++)
    {
      g_autoptr(GoaTutaHelper) helper = signed_in ("ada@tuta.example");
      g_autoptr(GError) error = NULL;
      g_autoptr(GPtrArray) log = NULL;

      goa_tuta_helper_set_timeout (helper, 2000);
      g_assert_false (call (helper, failures[i], &error));
      g_assert_nonnull (error);
      g_clear_error (&error);
      g_assert_true (call (helper, NULL, &error));
      g_assert_no_error (error);

      /* The failed request is not sent again: it may have been done. */
      log = requests ();
      g_assert_cmpuint (log->len, ==, 3);
      g_assert_cmpint (pid_at (log, 1), !=, pid_at (log, 2));
    }
}

static void
test_no_helper (void)
{
  g_autoptr(GoaTutaHelper) helper = goa_tuta_helper_new ("/nonexistent/tuta-helper",
                                                        "ada@tuta.example");
  g_autoptr(GError) error = NULL;

  g_assert_false (goa_tuta_helper_sign_in (helper, PASSWORD, NULL, NULL, &error));
  g_assert_nonnull (error);
}

/* "op" or, for a sign-in that carries a waiting one, "login+pending". */
static char *
ops_of (GPtrArray *log)
{
  GString *ops = g_string_new (NULL);

  for (guint i = 0; i < log->len; i++)
    {
      JsonObject *request = request_at (log, i);
      const char *op = json_object_get_string_member (request, "op");

      g_string_append_printf (ops, "%s%s%s", i > 0 ? " " : "", op,
                              g_str_equal (op, "login")
                              && json_object_has_member (request, "pending_session")
                              ? "+pending" : "");
    }
  return g_string_free (ops, FALSE);
}

static void
assert_ops (const char *expected)
{
  g_autoptr(GPtrArray) log = requests ();
  g_autofree char *ops = ops_of (log);

  g_assert_cmpstr (ops, ==, expected);
}

/* A new helper whose sign-in waits for its code. */
static GoaTutaHelper *
waiting (const char *email)
{
  GoaTutaHelper *helper = new_helper (email);
  g_autoptr(GError) error = NULL;

  g_assert_false (goa_tuta_helper_sign_in (helper, PASSWORD, NULL, NULL, &error));
  g_assert_error (error, GOA_TUTA_ERROR, GOA_TUTA_ERROR_SECOND_FACTOR_REQUIRED);
  return helper;
}

static void
test_a_dead_waiting_sign_in_is_dropped (void)
{
  const struct
  {
    const char *email;
    int code;
    const char *says;
    gboolean kept;
    gboolean cancelled;
  } cases[] = {
    { "2fa+login_failed@tuta.example", GOA_TUTA_ERROR_NOT_AUTHORIZED, "password", FALSE, TRUE },
    { "2fa+session_invalid@tuta.example", GOA_TUTA_ERROR_NOT_AUTHORIZED, "Sign in again", FALSE, TRUE },
    { "2fa+pending_session_expired@tuta.example", GOA_TUTA_ERROR_NOT_AUTHORIZED, "Sign in again", FALSE, FALSE },
    { "2fa+rate_limited@tuta.example", GOA_TUTA_ERROR_THROTTLED, "wait", FALSE, TRUE },
    { "2fa+timeout@tuta.example", GOA_TUTA_ERROR_FAILED, "timeout", TRUE, FALSE },
    { "2fa+transport_failed@tuta.example", GOA_TUTA_ERROR_FAILED, "transport_failed", TRUE, FALSE },
  };

  for (guint i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      g_autoptr(GoaTutaHelper) helper = waiting (cases[i].email);
      g_autoptr(GError) error = NULL;
      g_autofree char *expected = NULL;

      g_assert_false (goa_tuta_helper_sign_in (helper, PASSWORD, "123456", NULL, &error));
      g_assert_error (error, GOA_TUTA_ERROR, cases[i].code);
      g_assert_nonnull (strstr (error->message, cases[i].says));
      g_clear_error (&error);
      g_assert_false (goa_tuta_helper_sign_in (helper, PASSWORD, "123456", NULL, &error));

      /* The second code goes to the waiting sign-in only if it is kept;
       * otherwise the request opens a new one. */
      expected = g_strconcat ("login login+pending",
                              cases[i].kept ? " login+pending" :
                              cases[i].cancelled ? " cancel_sign_in login" : " login",
                              NULL);
      assert_ops (expected);
    }
}

static void
test_a_fresh_sign_in_drops_the_waiting_one (void)
{
  g_autoptr(GoaTutaHelper) helper = waiting ("2fa@tuta.example");
  g_autoptr(GError) error = NULL;

  /* Another password is checked, not taken for the waiting sign-in's. */
  g_assert_false (goa_tuta_helper_sign_in (helper, "wrong", "123456", NULL, &error));
  g_assert_error (error, GOA_TUTA_ERROR, GOA_TUTA_ERROR_NOT_AUTHORIZED);
  g_clear_error (&error);
  assert_ops ("login cancel_sign_in login");

  /* So is a sign-in without a code. */
  g_clear_pointer (&helper, goa_tuta_helper_free);
  helper = waiting ("2fa@tuta.example");
  g_assert_false (goa_tuta_helper_sign_in (helper, PASSWORD, NULL, NULL, &error));
  g_assert_error (error, GOA_TUTA_ERROR, GOA_TUTA_ERROR_SECOND_FACTOR_REQUIRED);
  assert_ops ("login cancel_sign_in login");
}

static void
test_a_waiting_sign_in_is_cancelled_alone (void)
{
  g_autoptr(GoaTutaHelper) helper = waiting ("2fa@tuta.example");
  g_autoptr(GError) error = NULL;
  g_autofree char *session = NULL;

  g_assert_true (goa_tuta_helper_sign_in (helper, PASSWORD, "123456", NULL, &error));
  g_assert_false (goa_tuta_helper_sign_in (helper, PASSWORD, NULL, NULL, &error));
  g_clear_error (&error);

  g_assert_true (goa_tuta_helper_cancel_sign_in (helper, NULL, &error));
  g_assert_true (goa_tuta_helper_cancel_sign_in (helper, NULL, &error));
  g_assert_no_error (error);
  session = goa_tuta_helper_dup_session (helper);
  g_assert_nonnull (session);
  assert_ops ("login login+pending login cancel_sign_in");
}

static void
test_revoke_closes_the_waiting_sign_in_too (void)
{
  const struct
  {
    const char *email;
    gboolean succeeds;
    gboolean keeps_session;
  } cases[] = {
    { "2fa@tuta.example", TRUE, FALSE },
    { "2fa-stuck@tuta.example", FALSE, TRUE },
    { "2fa-uncancellable@tuta.example", FALSE, FALSE },
  };

  for (guint i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      g_autoptr(GoaTutaHelper) helper = waiting (cases[i].email);
      g_autoptr(GError) error = NULL;
      g_autofree char *session = NULL;

      g_assert_true (goa_tuta_helper_sign_in (helper, PASSWORD, "123456", NULL, &error));
      g_assert_false (goa_tuta_helper_sign_in (helper, PASSWORD, NULL, NULL, &error));
      g_clear_error (&error);

      g_assert_cmpint (goa_tuta_helper_revoke (helper, NULL, &error), ==, cases[i].succeeds);
      g_assert_true ((error == NULL) == cases[i].succeeds);
      session = goa_tuta_helper_dup_session (helper);
      g_assert_true ((session != NULL) == cases[i].keeps_session);
      assert_ops ("login login+pending login cancel_sign_in revoke");
    }
}

static void
test_signing_in_again_closes_the_old_session (void)
{
  /* A sign-in succeeds whether or not the old session could be closed. */
  const char *emails[] = { "ada@tuta.example", "gone@tuta.example", "stuck@tuta.example" };

  for (guint i = 0; i < G_N_ELEMENTS (emails); i++)
    {
      g_autoptr(GoaTutaHelper) helper = signed_in (emails[i]);
      g_autoptr(GError) error = NULL;
      g_autoptr(GPtrArray) log = NULL;
      g_autofree char *session = NULL;
      JsonObject *revoked;

      g_assert_true (goa_tuta_helper_sign_in (helper, PASSWORD, NULL, NULL, &error));
      g_assert_no_error (error);
      assert_ops ("login login revoke");

      log = requests ();
      revoked = json_object_get_object_member (request_at (log, 2), "session");
      g_assert_cmpstr (json_object_get_string_member (revoked, "access_token"), ==, "token-1");
      session = goa_tuta_helper_dup_session (helper);
      g_assert_nonnull (strstr (session, "token-2"));
    }
}

static void
test_only_sign_ins_end_the_waiting_one (void)
{
  g_autoptr(GoaTutaHelper) helper = waiting ("2fa@tuta.example");
  g_autoptr(GError) error = NULL;

  /* Another operation's refusal says nothing about the waiting sign-in. */
  goa_tuta_helper_restore_session (helper,
                                   "{\"login\":\"2fa@tuta.example\",\"access_token\":\"token\"}",
                                   &error);
  g_assert_false (call (helper, "throttled", &error));
  g_assert_error (error, GOA_TUTA_ERROR, GOA_TUTA_ERROR_THROTTLED);
  g_clear_error (&error);
  g_assert_true (goa_tuta_helper_sign_in (helper, PASSWORD, "123456", NULL, &error));
  g_assert_no_error (error);
  assert_ops ("login list_labels login+pending revoke");

  /* A sign-in that answers without a session is closed. */
  g_clear_pointer (&helper, goa_tuta_helper_free);
  helper = waiting ("2fa+no_session@tuta.example");
  g_assert_false (goa_tuta_helper_sign_in (helper, PASSWORD, "123456", NULL, &error));
  g_assert_error (error, GOA_TUTA_ERROR, GOA_TUTA_ERROR_FAILED);
  assert_ops ("login login+pending cancel_sign_in");
}

static gpointer
cancel_soon (gpointer cancellable)
{
  g_usleep (500 * 1000);
  g_cancellable_cancel (cancellable);
  return NULL;
}

static void
test_a_cancelled_caller_is_told_so (void)
{
  g_autoptr(GoaTutaHelper) helper = waiting ("2fa@tuta.example");
  g_autoptr(GCancellable) cancelled = g_cancellable_new ();
  g_autoptr(GCancellable) later = g_cancellable_new ();
  g_autoptr(JsonObject) params = json_object_new ();
  g_autoptr(GError) error = NULL;
  g_autoptr(GPtrArray) log = NULL;
  GThread *thread;

  /* Nothing is sent, and a waiting sign-in is kept, to cancel it later. */
  g_cancellable_cancel (cancelled);
  g_assert_false (goa_tuta_helper_cancel_sign_in (helper, cancelled, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_CANCELLED);
  g_clear_error (&error);
  g_assert_false (goa_tuta_helper_revoke (helper, cancelled, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_CANCELLED);
  g_clear_error (&error);
  g_assert_false (goa_tuta_helper_sign_in (helper, PASSWORD, NULL, cancelled, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_CANCELLED);
  g_clear_error (&error);
  assert_ops ("login");

  g_assert_true (goa_tuta_helper_sign_in (helper, PASSWORD, "123456", NULL, &error));
  g_assert_null (goa_tuta_helper_call (helper, "list_labels", NULL, cancelled, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_CANCELLED);
  g_clear_error (&error);
  g_assert_false (goa_tuta_helper_revoke (helper, cancelled, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_CANCELLED);
  g_clear_error (&error);
  assert_ops ("login login+pending");

  /* While the helper has the request. */
  json_object_set_string_member (params, "folder", "hang");
  thread = g_thread_new ("cancel", cancel_soon, later);
  g_assert_null (goa_tuta_helper_call (helper, "list_labels", params, later, &error));
  g_thread_join (thread);
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_CANCELLED);
  g_clear_error (&error);
  g_assert_true (call (helper, NULL, &error));
  g_assert_no_error (error);
}

int
main (int argc, char **argv)
{
  g_autofree char *dir = NULL;
  int ret;

  /* Ignores SIGPIPE, as it is in goa-daemon. */
  g_networking_init ();
  g_test_init (&argc, &argv, NULL);
  g_assert_cmpint (argc, ==, 2);
  fake_helper = argv[1];
  dir = g_dir_make_tmp ("test-tuta-XXXXXX", NULL);
  log_path = g_build_filename (dir, "requests", NULL);
  g_setenv ("FAKE_TUTA_LOG", log_path, TRUE);

  g_test_add_func ("/tuta/one-helper-owns-the-session", test_one_helper_owns_the_session);
  g_test_add_func ("/tuta/a-kept-session-needs-no-password", test_a_kept_session_needs_no_password);
  g_test_add_func ("/tuta/second-factor", test_second_factor);
  g_test_add_func ("/tuta/cancelled-second-factor", test_cancelled_second_factor);
  g_test_add_func ("/tuta/refused-sign-ins", test_refused_sign_ins);
  g_test_add_func ("/tuta/callers-cannot-touch-credentials", test_callers_cannot_touch_credentials);
  g_test_add_func ("/tuta/revoke", test_revoke);
  g_test_add_func ("/tuta/errors-on-a-session", test_errors_on_a_session);
  g_test_add_func ("/tuta/a-broken-helper-is-replaced", test_a_broken_helper_is_replaced);
  g_test_add_func ("/tuta/no-helper", test_no_helper);
  g_test_add_func ("/tuta/a-dead-waiting-sign-in-is-dropped", test_a_dead_waiting_sign_in_is_dropped);
  g_test_add_func ("/tuta/a-fresh-sign-in-drops-the-waiting-one", test_a_fresh_sign_in_drops_the_waiting_one);
  g_test_add_func ("/tuta/a-waiting-sign-in-is-cancelled-alone", test_a_waiting_sign_in_is_cancelled_alone);
  g_test_add_func ("/tuta/revoke-closes-the-waiting-sign-in-too", test_revoke_closes_the_waiting_sign_in_too);
  g_test_add_func ("/tuta/signing-in-again-closes-the-old-session", test_signing_in_again_closes_the_old_session);
  g_test_add_func ("/tuta/a-cancelled-caller-is-told-so", test_a_cancelled_caller_is_told_so);
  g_test_add_func ("/tuta/only-sign-ins-end-the-waiting-one", test_only_sign_ins_end_the_waiting_one);

  ret = g_test_run ();
  g_unlink (log_path);
  g_rmdir (dir);
  return ret;
}
