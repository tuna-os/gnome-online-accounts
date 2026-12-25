/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 *
 * goaaccountgroup.c against made-up discovery results and fake add and
 * remove functions. Nothing leaves the computer.
 */

#include "config.h"

#include "goaaccountgroup.h"

#define ADDRESS "alice@example.org"

static GoaDiscoveryMatrix matrix = {
  .homeserver_url = "https://matrix.example.org",
  .issuer = "https://auth.example.org/",
};
static GoaDiscoveryServer imap = { .host = "imap.example.org", .port = 993 };
static GoaDiscoveryServer smtp = { .host = "smtp.example.org", .port = 465 };
static GoaDiscoveryMail mail = {
  .imap = &imap,
  .smtp = &smtp,
  .issuer = "https://auth.example.org/",
};
static GoaDiscoveryDav calendar = {
  .url = "https://dav.example.org/cal/",
  .issuer = "https://auth.example.org/",
};
/* Another sign-in server: the mail token must not go there. */
static GoaDiscoveryDav contacts = {
  .url = "https://cards.example.org/card/",
  .issuer = "https://other.example.org/",
};
static GoaDiscovery everything = {
  .address = ADDRESS,
  .matrix = &matrix,
  .mail = &mail,
  .calendar = &calendar,
  .contacts = &contacts,
  .nextcloud_url = "https://cloud.example.org/nc",
};

typedef struct
{
  GString    *calls;      /* "add matrix alice@example.org;remove /a;" */
  const char *fail;       /* a provider type or account that fails */
  int         fail_code;
  GCancellable *cancel_in_add;
  guint       running;
} Fake;

static gboolean
fake_complete (gpointer user_data)
{
  GTask *task = user_data;
  Fake *fake = g_object_get_data (G_OBJECT (task), "fake");
  const char *what = g_task_get_task_data (task);

  fake->running--;
  if (g_strcmp0 (what, fake->fail) == 0)
    g_task_return_new_error (task, G_IO_ERROR, fake->fail_code, "no %s", what);
  else
    g_task_return_pointer (task, g_strdup_printf ("/account/%s", what), g_free);
  g_object_unref (task);
  return G_SOURCE_REMOVE;
}

static void
fake_start (Fake *fake, const char *what, GAsyncReadyCallback callback, gpointer callback_data)
{
  GTask *task = g_task_new (NULL, NULL, callback, callback_data);

  /* One at a time. */
  g_assert_cmpuint (fake->running++, ==, 0);
  g_task_set_task_data (task, g_strdup (what), g_free);
  g_object_set_data (G_OBJECT (task), "fake", fake);
  g_idle_add (fake_complete, task);
}

static void
fake_add (const char *provider_type, const char *group, GCancellable *cancellable,
          GAsyncReadyCallback callback, gpointer callback_data, gpointer user_data)
{
  Fake *fake = user_data;

  g_string_append_printf (fake->calls, "add %s %s;", provider_type, group);
  if (fake->cancel_in_add != NULL)
    g_cancellable_cancel (fake->cancel_in_add);
  fake_start (fake, provider_type, callback, callback_data);
}

static char *
fake_add_finish (GAsyncResult *result, GError **error, gpointer user_data)
{
  return g_task_propagate_pointer (G_TASK (result), error);
}

static void
fake_remove (const char *account, GCancellable *cancellable,
             GAsyncReadyCallback callback, gpointer callback_data, gpointer user_data)
{
  Fake *fake = user_data;

  g_string_append_printf (fake->calls, "remove %s;", account);
  fake_start (fake, account, callback, callback_data);
}

static gboolean
fake_remove_finish (GAsyncResult *result, GError **error, gpointer user_data)
{
  g_autofree char *path = g_task_propagate_pointer (G_TASK (result), error);

  return path != NULL;
}

static const GoaAccountGroupOps ops = {
  fake_add, fake_add_finish, fake_remove, fake_remove_finish
};

static void
store_result (GObject *source, GAsyncResult *result, gpointer user_data)
{
  *(GAsyncResult **) user_data = g_object_ref (result);
}

static void
wait_for (GAsyncResult **result)
{
  while (*result == NULL)
    g_main_context_iteration (NULL, TRUE);
}

static gboolean
add (GoaAccountGroup *group, Fake *fake, GCancellable *cancellable, GError **error)
{
  g_autoptr(GAsyncResult) result = NULL;

  goa_account_group_add_async (group, &ops, fake, cancellable, store_result, &result);
  wait_for (&result);
  return goa_account_group_add_finish (group, result, error);
}

static gboolean
remove_accounts (const char * const *accounts, Fake *fake, GCancellable *cancellable,
                 GStrv *failed, GError **error)
{
  g_autoptr(GAsyncResult) result = NULL;

  goa_account_group_remove_async (accounts, &ops, fake, cancellable, store_result, &result);
  wait_for (&result);
  return goa_account_group_remove_finish (result, failed, error);
}

static char *
describe (GoaAccountGroup *group)
{
  GString *text = g_string_new (NULL);

  for (guint i = 0; i < goa_account_group_get_n_members (group); i++)
    {
      const GoaAccountGroupMember *member = goa_account_group_get_member (group, i);
      g_autofree char *hosts = g_strjoinv (",", member->hosts);

      g_string_append_printf (text, "%s=%s;", member->provider_type, hosts);
    }
  return g_string_free (text, FALSE);
}

static void
assert_plan (const GoaDiscovery *discovery, const char *expected)
{
  g_autoptr(GoaAccountGroup) group = goa_account_group_new (discovery);
  g_autofree char *plan = describe (group);

  g_assert_cmpstr (plan, ==, expected);
}

static void
test_plan (void)
{
  GoaDiscovery found = everything;
  GoaDiscoveryMail no_issuer = mail;
  GoaDiscoveryMail jmap_only = { .jmap_url = "https://jmap.example.org/", .issuer = "https://auth.example.org/" };
  GoaDiscovery nothing = { .address = ADDRESS };

  assert_plan (&everything,
               "matrix=matrix.example.org,auth.example.org;"
               "mail_oauth=imap.example.org,smtp.example.org,auth.example.org,dav.example.org;"
               "owncloud=cloud.example.org;");
  assert_plan (&nothing, "");

  /* The mail provider signs in with OAuth to IMAP and SMTP only. */
  no_issuer.issuer = NULL;
  found = (GoaDiscovery) { .address = ADDRESS, .mail = &no_issuer, .calendar = &calendar };
  assert_plan (&found, "");
  found.mail = &jmap_only;
  assert_plan (&found, "");

  /* Microsoft takes the mail services, found or not. */
  found = everything;
  found.provider = "ms_graph";
  assert_plan (&found,
               "matrix=matrix.example.org,auth.example.org;"
               "ms_graph=login.microsoftonline.com,graph.microsoft.com;"
               "owncloud=cloud.example.org;");
  found = (GoaDiscovery) { .address = ADDRESS, .provider = "ms_graph" };
  assert_plan (&found, "ms_graph=login.microsoftonline.com,graph.microsoft.com;");
}

static void
test_plan_icloud (void)
{
  GoaDiscovery found = everything;

  /* iCloud takes the mail services, found or not. */
  found.provider = "icloud";
  assert_plan (&found,
               "matrix=matrix.example.org,auth.example.org;"
               "icloud=imap.mail.me.com,smtp.mail.me.com,caldav.icloud.com,contacts.icloud.com;"
               "owncloud=cloud.example.org;");
  found = (GoaDiscovery) { .address = ADDRESS, .provider = "icloud" };
  assert_plan (&found, "icloud=imap.mail.me.com,smtp.mail.me.com,caldav.icloud.com,contacts.icloud.com;");
}

static void
test_plan_tuta (void)
{
  GoaDiscovery found = everything;

  /* Tuta takes the mail services, found or not. */
  found.provider = "tuta";
  assert_plan (&found,
               "matrix=matrix.example.org,auth.example.org;"
               "tuta=app.tuta.com;"
               "owncloud=cloud.example.org;");
  found = (GoaDiscovery) { .address = ADDRESS, .provider = "tuta" };
  assert_plan (&found, "tuta=app.tuta.com;");
}

static void
test_nothing_before_confirmation (void)
{
  g_autoptr(GoaAccountGroup) group = goa_account_group_new (&everything);
  g_autoptr(GString) calls = g_string_new (NULL);
  Fake fake = { .calls = calls };
  g_autoptr(GError) error = NULL;

  g_assert_false (add (group, &fake, NULL, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED);

  /* What was confirmed was another set of switches. */
  goa_account_group_confirm (group);
  goa_account_group_set_enabled (group, 0, FALSE);
  g_clear_error (&error);
  g_assert_false (add (group, &fake, NULL, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED);
  g_assert_cmpstr (calls->str, ==, "");
}

static void
test_create (void)
{
  g_autoptr(GoaAccountGroup) group = goa_account_group_new (&everything);
  g_autoptr(GString) calls = g_string_new (NULL);
  Fake fake = { .calls = calls };
  g_autoptr(GError) error = NULL;

  goa_account_group_set_enabled (group, 0, FALSE);
  goa_account_group_confirm (group);
  g_assert_true (add (group, &fake, NULL, &error));
  g_assert_no_error (error);
  g_assert_cmpstr (calls->str, ==, "add mail_oauth " ADDRESS ";add owncloud " ADDRESS ";");
  g_assert_null (goa_account_group_get_member (group, 0)->account);
  g_assert_cmpstr (goa_account_group_get_member (group, 1)->account, ==, "/account/mail_oauth");
  g_assert_cmpstr (goa_account_group_get_member (group, 2)->account, ==, "/account/owncloud");

  /* Nothing is added twice. */
  g_assert_true (add (group, &fake, NULL, &error));
  g_assert_cmpstr (calls->str, ==, "add mail_oauth " ADDRESS ";add owncloud " ADDRESS ";");
}

static void
test_failed_member_is_offered_again (gconstpointer data)
{
  g_autoptr(GoaAccountGroup) group = goa_account_group_new (&everything);
  g_autoptr(GString) calls = g_string_new (NULL);
  Fake fake = { .calls = calls, .fail = "mail_oauth", .fail_code = GPOINTER_TO_INT (data) };
  g_autoptr(GError) error = NULL;
  const GoaAccountGroupMember *failed;

  goa_account_group_confirm (group);
  g_assert_false (add (group, &fake, NULL, &error));
  g_assert_error (error, G_IO_ERROR, GPOINTER_TO_INT (data));
  /* The others went on, and nothing else was tried in its place. */
  g_assert_cmpstr (calls->str, ==,
                   "add matrix " ADDRESS ";add mail_oauth " ADDRESS ";add owncloud " ADDRESS ";");
  g_assert_cmpuint (goa_account_group_get_n_members (group), ==, 3);
  failed = goa_account_group_get_member (group, 1);
  g_assert_null (failed->account);
  g_assert_error (failed->error, G_IO_ERROR, GPOINTER_TO_INT (data));
  g_assert_true (failed->enabled);

  g_string_truncate (calls, 0);
  g_clear_error (&error);
  fake.fail = NULL;
  g_assert_true (add (group, &fake, NULL, &error));
  g_assert_cmpstr (calls->str, ==, "add mail_oauth " ADDRESS ";");
  g_assert_cmpstr (failed->account, ==, "/account/mail_oauth");
  g_assert_null (failed->error);
}

static void
test_cancel_stops_before_the_next_member (void)
{
  g_autoptr(GoaAccountGroup) group = goa_account_group_new (&everything);
  g_autoptr(GString) calls = g_string_new (NULL);
  g_autoptr(GCancellable) cancellable = g_cancellable_new ();
  Fake fake = { .calls = calls, .cancel_in_add = cancellable };
  g_autoptr(GError) error = NULL;

  goa_account_group_confirm (group);
  g_assert_false (add (group, &fake, cancellable, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_CANCELLED);
  g_assert_cmpstr (calls->str, ==, "add matrix " ADDRESS ";");
  /* The account it had already made is not forgotten. */
  g_assert_cmpstr (goa_account_group_get_member (group, 0)->account, ==, "/account/matrix");
  g_assert_null (goa_account_group_get_member (group, 1)->account);
}

static void
test_one_run_at_a_time (void)
{
  g_autoptr(GoaAccountGroup) group = goa_account_group_new (&everything);
  g_autoptr(GString) calls = g_string_new (NULL);
  Fake fake = { .calls = calls };
  g_autoptr(GAsyncResult) first = NULL;
  g_autoptr(GError) error = NULL;

  goa_account_group_confirm (group);
  goa_account_group_add_async (group, &ops, &fake, NULL, store_result, &first);
  g_assert_false (add (group, &fake, NULL, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_PENDING);
  wait_for (&first);
  g_clear_error (&error);
  g_assert_true (goa_account_group_add_finish (group, first, &error));
}

static GoaObject *
account_object (const char *path, const char *group)
{
  GoaObjectSkeleton *object = goa_object_skeleton_new (path);
  g_autoptr(GoaAccount) account = goa_account_skeleton_new ();

  goa_account_set_group (account, group);
  goa_object_skeleton_set_account (object, account);
  return GOA_OBJECT (object);
}

static void
test_list_accounts (void)
{
  GList *objects = NULL;
  g_auto(GStrv) members = NULL;
  g_auto(GStrv) none = NULL;

  objects = g_list_append (objects, account_object ("/a", ADDRESS));
  objects = g_list_append (objects, account_object ("/b", ""));
  objects = g_list_append (objects, account_object ("/c", "bob@example.org"));
  objects = g_list_append (objects, account_object ("/d", ADDRESS));

  members = goa_account_group_list_accounts (objects, ADDRESS);
  g_assert_cmpstrv (members, ((const char *[]) { "/a", "/d", NULL }));
  none = goa_account_group_list_accounts (objects, "");
  g_assert_cmpuint (g_strv_length (none), ==, 0);
  g_list_free_full (objects, g_object_unref);
}

static void
test_remove (void)
{
  const char *one[] = { "/a", NULL };
  const char *all[] = { "/a", "/b", "/c", NULL };
  g_autoptr(GString) calls = g_string_new (NULL);
  Fake fake = { .calls = calls };
  g_auto(GStrv) failed = NULL;
  g_autoptr(GError) error = NULL;

  g_assert_true (remove_accounts (one, &fake, NULL, &failed, &error));
  g_assert_cmpstr (calls->str, ==, "remove /a;");
  g_assert_cmpuint (g_strv_length (failed), ==, 0);

  g_string_truncate (calls, 0);
  g_clear_pointer (&failed, g_strfreev);
  g_assert_true (remove_accounts (all, &fake, NULL, &failed, &error));
  g_assert_cmpstr (calls->str, ==, "remove /a;remove /b;remove /c;");
  g_assert_cmpuint (g_strv_length (failed), ==, 0);
}

static void
test_remove_that_fails (void)
{
  const char *all[] = { "/a", "/b", "/c", NULL };
  g_autoptr(GString) calls = g_string_new (NULL);
  g_autoptr(GCancellable) cancellable = g_cancellable_new ();
  Fake fake = { .calls = calls, .fail = "/b", .fail_code = G_IO_ERROR_FAILED };
  g_auto(GStrv) failed = NULL;
  g_autoptr(GError) error = NULL;

  g_assert_false (remove_accounts (all, &fake, NULL, &failed, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_FAILED);
  g_assert_cmpstr (calls->str, ==, "remove /a;remove /b;remove /c;");
  g_assert_cmpstrv (failed, ((const char *[]) { "/b", NULL }));

  /* Cancelled: what was not tried is reported as still there. */
  g_string_truncate (calls, 0);
  g_clear_pointer (&failed, g_strfreev);
  g_clear_error (&error);
  g_cancellable_cancel (cancellable);
  g_assert_false (remove_accounts (all, &fake, cancellable, &failed, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_CANCELLED);
  g_assert_cmpstr (calls->str, ==, "");
  g_assert_cmpstrv (failed, all);
}

int
main (int argc, char **argv)
{
  g_test_init (&argc, &argv, NULL);

  g_test_add_func ("/account-group/plan", test_plan);
  g_test_add_func ("/account-group/plan-icloud", test_plan_icloud);
  g_test_add_func ("/account-group/plan-tuta", test_plan_tuta);
  g_test_add_func ("/account-group/nothing-before-confirmation", test_nothing_before_confirmation);
  g_test_add_func ("/account-group/create", test_create);
  g_test_add_data_func ("/account-group/failed-member", GINT_TO_POINTER (G_IO_ERROR_FAILED),
                        test_failed_member_is_offered_again);
  g_test_add_data_func ("/account-group/cancelled-member", GINT_TO_POINTER (G_IO_ERROR_CANCELLED),
                        test_failed_member_is_offered_again);
  g_test_add_func ("/account-group/cancel-run", test_cancel_stops_before_the_next_member);
  g_test_add_func ("/account-group/one-run", test_one_run_at_a_time);
  g_test_add_func ("/account-group/list-accounts", test_list_accounts);
  g_test_add_func ("/account-group/remove", test_remove);
  g_test_add_func ("/account-group/remove-fails", test_remove_that_fails);
  return g_test_run ();
}
