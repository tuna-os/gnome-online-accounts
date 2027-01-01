/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */

/* goaicloud.c: which addresses are iCloud's, and what a fake CalDAV server's
 * answers to the password check mean.
 */

#include "config.h"

#include <goa/goa.h>
#include <libsoup/soup.h>

#include "goaicloud.h"

#define ADDRESS "johnappleseed@icloud.com"
#define PASSWORD "abcd-efgh-ijkl-mnop"

static void
test_addresses (void)
{
  const char *good[] = { ADDRESS, "a@me.com", "a@mac.com", "A.b+c@ICloud.COM" };
  const char *bad[] = { "", "a", "a@", "@icloud.com", "a@example.org", "a@icloud.com.example.org",
                        "a@xicloud.com", "a@b@icloud.com", "a b@icloud.com", "a:b@icloud.com",
                        "a\r\n@icloud.com" };
  g_autofree char *user = NULL;

  for (size_t i = 0; i < G_N_ELEMENTS (good); i++)
    g_assert_true (goa_icloud_address_is_valid (good[i]));
  for (size_t i = 0; i < G_N_ELEMENTS (bad); i++)
    g_assert_false (goa_icloud_address_is_valid (bad[i]));
  g_assert_false (goa_icloud_address_is_valid (NULL));

  /* Apple: IMAP takes the name part, SMTP the whole address. */
  user = goa_icloud_dup_imap_user_name (ADDRESS);
  g_assert_cmpstr (user, ==, "johnappleseed");
}

/* The dialog that asks again says for which account: there may be two. It
 * reads the description as markup.
 */
static void
test_dialog_account (void)
{
  g_autofree char *plain = goa_icloud_dup_dialog_account (ADDRESS);
  g_autofree char *escaped = goa_icloud_dup_dialog_account ("a&<b@icloud.com");

  g_assert_cmpstr (plain, ==, ADDRESS);
  g_assert_cmpstr (escaped, ==, "a&amp;&lt;b@icloud.com");
  /* A new account has no address yet. */
  g_assert_null (goa_icloud_dup_dialog_account (NULL));
}

typedef struct
{
  guint status;
  guint requests;
  char *method;
  char *authorization;
  char *depth;
  char *uri;
  GMainLoop *loop;
  gboolean ok;
  GError *error;
} Check;

static void
server_cb (SoupServer *server, SoupServerMessage *msg, const char *path, GHashTable *query, gpointer user_data)
{
  Check *check = user_data;
  SoupMessageHeaders *headers = soup_server_message_get_request_headers (msg);

  check->requests++;
  g_set_str (&check->method, soup_server_message_get_method (msg));
  g_set_str (&check->authorization, soup_message_headers_get_one (headers, "Authorization"));
  g_set_str (&check->depth, soup_message_headers_get_one (headers, "Depth"));
  if (check->status == SOUP_STATUS_FOUND)
    soup_message_headers_append (soup_server_message_get_response_headers (msg), "Location", "/elsewhere");
  soup_server_message_set_status (msg, check->status, NULL);
}

static void
check_thread (GTask *task, gpointer source, gpointer task_data, GCancellable *cancellable)
{
  Check *check = task_data;

  check->ok = goa_icloud_check_sync (check->uri, ADDRESS, PASSWORD, cancellable, &check->error);
  g_task_return_boolean (task, TRUE);
}

static void
check_done (GObject *source, GAsyncResult *result, gpointer user_data)
{
  g_main_loop_quit (user_data);
}

/* The answer of a server that gives @status to the check. */
static void
run_check (Check *check, guint status)
{
  g_autoptr(SoupServer) server = soup_server_new (NULL, NULL);
  g_autoptr(GTask) task = NULL;
  GError *error = NULL;
  GSList *uris;

  check->status = status;
  check->loop = g_main_loop_new (NULL, FALSE);
  soup_server_add_handler (server, NULL, server_cb, check, NULL);
  soup_server_listen_local (server, 0, SOUP_SERVER_LISTEN_IPV4_ONLY, &error);
  g_assert_no_error (error);
  uris = soup_server_get_uris (server);
  check->uri = g_uri_to_string (uris->data);
  g_slist_free_full (uris, (GDestroyNotify) g_uri_unref);

  task = g_task_new (NULL, NULL, check_done, check->loop);
  g_task_set_task_data (task, check, NULL);
  g_task_run_in_thread (task, check_thread);
  g_main_loop_run (check->loop);
}

static void
check_clear (Check *check)
{
  g_clear_pointer (&check->method, g_free);
  g_clear_pointer (&check->authorization, g_free);
  g_clear_pointer (&check->depth, g_free);
  g_clear_pointer (&check->uri, g_free);
  g_clear_pointer (&check->loop, g_main_loop_unref);
  g_clear_error (&check->error);
}

static void
test_accepted (void)
{
  Check check = { 0 };
  g_autofree char *basic = g_base64_encode ((const guchar *) ADDRESS ":" PASSWORD,
                                            strlen (ADDRESS ":" PASSWORD));
  g_autofree char *expected = g_strconcat ("Basic ", basic, NULL);

  run_check (&check, 207);
  g_assert_no_error (check.error);
  g_assert_true (check.ok);
  g_assert_cmpstr (check.method, ==, "PROPFIND");
  g_assert_cmpstr (check.depth, ==, "0");
  g_assert_cmpstr (check.authorization, ==, expected);
  check_clear (&check);
}

static void
test_refused (void)
{
  Check check = { 0 };

  run_check (&check, 401);
  g_assert_false (check.ok);
  g_assert_error (check.error, GOA_ERROR, GOA_ERROR_NOT_AUTHORIZED);
  g_assert_null (strstr (check.error->message, PASSWORD));
  check_clear (&check);
}

/* Anything else says nothing about the password: no new sign-in. Nor is a
 * redirect followed, which would take the password elsewhere.
 */
static void
test_other_answers (void)
{
  const guint statuses[] = { 200, 302, 403, 500, 503 };

  for (size_t i = 0; i < G_N_ELEMENTS (statuses); i++)
    {
      Check check = { 0 };

      run_check (&check, statuses[i]);
      g_assert_false (check.ok);
      g_assert_error (check.error, GOA_ERROR, GOA_ERROR_FAILED);
      g_assert_cmpuint (check.requests, ==, 1);
      check_clear (&check);
    }
}

/* The password goes to Apple, or to a test server on this computer. */
static void
test_check_uri (void)
{
  const char *refused[] = { "http://example.org/", "https://example.org/", "http://localhost:1/",
                            "http://127.0.0.1.example.org/", "http://a@127.0.0.1:1/", "nonsense", "" };
  g_autofree char *test = goa_icloud_dup_check_uri ("http://127.0.0.1:8080/");

  g_assert_cmpstr (test, ==, "http://127.0.0.1:8080/");
  for (size_t i = 0; i <= G_N_ELEMENTS (refused); i++)
    {
      g_autofree char *uri = goa_icloud_dup_check_uri (i < G_N_ELEMENTS (refused) ? refused[i] : NULL);

      g_assert_cmpstr (uri, ==, GOA_ICLOUD_CALDAV_URI);
    }
}

int
main (int argc, char **argv)
{
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/icloud/addresses", test_addresses);
  g_test_add_func ("/icloud/dialog-account", test_dialog_account);
  g_test_add_func ("/icloud/check/accepted", test_accepted);
  g_test_add_func ("/icloud/check/refused", test_refused);
  g_test_add_func ("/icloud/check/other-answers", test_other_answers);
  g_test_add_func ("/icloud/check/uri", test_check_uri);
  return g_test_run ();
}
