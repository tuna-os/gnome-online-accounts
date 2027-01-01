/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 *
 * The presets of an account group's add flows, and the function that starts
 * them, with fake providers in place of the real ones: no dialog and no
 * display. Nothing leaves the computer.
 */

#include "config.h"

#include "goaaccountgroupadd.h"
#include "goaaccountpreset.h"

#define ADDRESS "alice@example.org"
#define ISSUER "https://auth.example.org/"

static GoaDiscoveryMatrix matrix = {
  .homeserver_url = "https://matrix.example.org",
  .issuer = ISSUER,
  .user_id = "@alice:example.org",
};
static GoaDiscoveryServer imap = { .host = "imap.example.org", .port = 993 };
static GoaDiscoveryServer smtp = { .host = "smtp.example.org", .port = 465 };
static GoaDiscoveryMail mail = { .imap = &imap, .smtp = &smtp, .issuer = ISSUER };
static GoaDiscoveryDav calendar = { .url = "https://dav.example.org/cal/", .issuer = ISSUER };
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

static const char *
lookup (GVariant *details, const char *key)
{
  const char *value = NULL;

  g_variant_lookup (details, key, "&s", &value);
  return value;
}

static GVariant *
details_of (const GoaAccountPreset *preset)
{
  GVariantBuilder builder;

  g_variant_builder_init (&builder, G_VARIANT_TYPE ("a{ss}"));
  goa_account_preset_add_details (preset, &builder);
  return g_variant_ref_sink (g_variant_builder_end (&builder));
}

static GoaAccountPreset *
preset_of (const GoaDiscovery *discovery, const char *provider_type)
{
  g_autoptr(GError) error = NULL;
  GoaAccountPreset *preset = goa_account_preset_new (discovery, provider_type, ADDRESS, &error);

  g_assert_no_error (error);
  g_assert_nonnull (preset);
  return preset;
}

static void
test_server_values (void)
{
  g_autoptr(GoaAccountPreset) chat = preset_of (&everything, "matrix");
  g_autoptr(GoaAccountPreset) post = preset_of (&everything, "mail_oauth");
  g_autoptr(GoaAccountPreset) cloud = preset_of (&everything, "owncloud");
  g_autoptr(GoaAccountPreset) graph = preset_of (&everything, "ms_graph");

  g_assert_cmpstr (chat->server, ==, "https://matrix.example.org");
  g_assert_cmpstr (chat->issuer, ==, ISSUER);
  g_assert_cmpstr (chat->user_id, ==, "@alice:example.org");

  g_assert_cmpstr (post->address, ==, ADDRESS);
  g_assert_cmpstr (post->issuer, ==, ISSUER);
  g_assert_cmpstr (post->imap_host, ==, "imap.example.org");
  g_assert_cmpstr (post->smtp_host, ==, "smtp.example.org");
  g_assert_cmpstr (post->caldav_uri, ==, "https://dav.example.org/cal/");
  g_assert_null (post->carddav_uri);

  g_assert_cmpstr (cloud->server, ==, "https://cloud.example.org/nc");
  g_assert_cmpstr (graph->address, ==, ADDRESS);
  g_assert_null (graph->server);
}

static void
test_group_detail (void)
{
  g_autoptr(GoaAccountPreset) preset = preset_of (&everything, "matrix");
  g_autoptr(GVariant) with = details_of (preset);
  g_autoptr(GVariant) without = details_of (NULL);

  g_assert_cmpstr (lookup (with, "Group"), ==, ADDRESS);
  g_assert_cmpuint (g_variant_n_children (without), ==, 0);
}

static void
test_provider_holds_preset_once (void)
{
  g_autoptr(GObject) provider = g_object_new (G_TYPE_OBJECT, NULL);
  g_autoptr(GoaAccountPreset) taken = NULL;

  g_assert_null (goa_account_preset_take (provider));
  goa_account_preset_offer (provider, preset_of (&everything, "owncloud"));
  taken = goa_account_preset_take (provider);
  g_assert_nonnull (taken);
  g_assert_null (goa_account_preset_take (provider));
}

static void
test_issuer (void)
{
  g_autoptr(GoaAccountPreset) preset = preset_of (&everything, "matrix");
  g_autoptr(GError) error = NULL;

  g_assert_true (goa_account_preset_check_issuer (NULL, "https://any.example.net/", &error));
  g_assert_true (goa_account_preset_check_issuer (preset->issuer, ISSUER, &error));
  g_assert_false (goa_account_preset_check_issuer (preset->issuer, "https://evil.example.net/", &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED);
  g_clear_error (&error);
  g_assert_false (goa_account_preset_check_issuer (preset->issuer, NULL, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED);
}

static void
assert_refused (const GoaDiscovery *discovery, const char *provider_type, int code)
{
  g_autoptr(GError) error = NULL;

  g_assert_null (goa_account_preset_new (discovery, provider_type, ADDRESS, &error));
  g_assert_error (error, G_IO_ERROR, code);
}

static void
test_insecure_server (void)
{
  /* Not even on loopback: the person typed none of these. */
  const char *bad[] = { "http://cloud.example.org", "http://127.0.0.1:8080", "cloud.example.org" };

  for (gsize i = 0; i < G_N_ELEMENTS (bad); i++)
    {
      GoaDiscoveryMatrix bad_matrix = matrix;
      GoaDiscoveryMail bad_mail = mail;
      GoaDiscoveryDav bad_calendar = calendar;
      GoaDiscovery discovery = everything;

      discovery.nextcloud_url = (char *) bad[i];
      assert_refused (&discovery, "owncloud", G_IO_ERROR_PERMISSION_DENIED);

      bad_matrix.homeserver_url = (char *) bad[i];
      discovery.matrix = &bad_matrix;
      assert_refused (&discovery, "matrix", G_IO_ERROR_PERMISSION_DENIED);

      bad_mail.issuer = (char *) bad[i];
      discovery.mail = &bad_mail;
      assert_refused (&discovery, "mail_oauth", G_IO_ERROR_PERMISSION_DENIED);

      discovery.mail = &mail;
      bad_calendar.url = (char *) bad[i];
      discovery.calendar = &bad_calendar;
      assert_refused (&discovery, "mail_oauth", G_IO_ERROR_PERMISSION_DENIED);
    }
}

/* The OAuth mail provider only does TLS on ports 993 and 465, with the
 * address as the user name. An account with anything else could not connect.
 */
static void
test_mail_settings (void)
{
  const GoaDiscoveryServer bad_imap[] = {
    { .host = "imap.example.org", .port = 143, .starttls = TRUE },
    { .host = "imap.example.org", .port = 993, .starttls = TRUE },
    { .host = "imap.example.org", .port = 1993 },
    { .host = "imap.example.org", .port = 993, .username = "alice" },
  };
  const GoaDiscoveryServer bad_smtp[] = {
    { .host = "smtp.example.org", .port = 587, .starttls = TRUE },
    { .host = "smtp.example.org", .port = 465, .starttls = TRUE },
    { .host = "smtp.example.org", .port = 2465 },
    { .host = "smtp.example.org", .port = 465, .username = "alice" },
  };
  GoaDiscoveryServer named_imap = imap;
  GoaDiscoveryMail named_mail = mail;
  GoaDiscovery discovery = everything;
  g_autoptr(GoaAccountPreset) preset = NULL;

  discovery.mail = &named_mail;
  for (gsize i = 0; i < G_N_ELEMENTS (bad_imap); i++)
    {
      named_mail = mail;
      named_mail.imap = (GoaDiscoveryServer *) &bad_imap[i];
      assert_refused (&discovery, "mail_oauth", G_IO_ERROR_NOT_SUPPORTED);
      named_mail = mail;
      named_mail.smtp = (GoaDiscoveryServer *) &bad_smtp[i];
      assert_refused (&discovery, "mail_oauth", G_IO_ERROR_NOT_SUPPORTED);
    }

  /* The address, however it is spelt, is what the provider uses. */
  named_mail = mail;
  named_imap.username = "Alice@Example.org";
  named_mail.imap = &named_imap;
  preset = preset_of (&discovery, "mail_oauth");
}

static void
test_nothing_found (void)
{
  GoaDiscovery nothing = { .address = ADDRESS };

  assert_refused (&nothing, "matrix", G_IO_ERROR_NOT_FOUND);
  assert_refused (&nothing, "mail_oauth", G_IO_ERROR_NOT_FOUND);
  assert_refused (&nothing, "owncloud", G_IO_ERROR_NOT_FOUND);
  assert_refused (&everything, "icloud", G_IO_ERROR_NOT_SUPPORTED);
}

/* ---------------------------------------------------------------------------------------------------- */
/* Fake providers: only "matrix" is built. Its sign-in is closed or fails. */

static GString *started;

GoaProvider *
goa_provider_get_for_provider_type (const char *provider_type)
{
  if (!g_str_equal (provider_type, "matrix"))
    return NULL;
  return (GoaProvider *) g_object_new (G_TYPE_OBJECT, NULL);
}

void
goa_provider_add_account (GoaProvider         *provider,
                          GoaClient           *client,
                          GtkWidget           *parent,
                          GCancellable        *cancellable,
                          GAsyncReadyCallback  callback,
                          gpointer             user_data)
{
  g_autoptr(GoaAccountPreset) preset = goa_account_preset_take (G_OBJECT (provider));
  g_autoptr(GTask) task = g_task_new (provider, cancellable, callback, user_data);

  g_assert_nonnull (preset);
  g_string_append_printf (started, "%s %s;", preset->server, preset->group);
  g_task_return_new_error (task, G_IO_ERROR, G_IO_ERROR_CANCELLED, "closed");
}

GoaObject *
goa_provider_add_account_finish (GoaProvider *provider, GAsyncResult *result, GError **error)
{
  return g_task_propagate_pointer (G_TASK (result), error);
}

static void
on_added (GObject *source, GAsyncResult *result, gpointer user_data)
{
  GAsyncResult **out = user_data;

  *out = g_object_ref (result);
}

static void
test_add (void)
{
  const GoaAccountGroupOps ops = {
    .add = goa_account_group_add_member,
    .add_finish = goa_account_group_add_member_finish,
  };
  GoaAccountGroupFlow flow = { .discovery = &everything };
  g_autoptr(GoaAccountGroup) group = goa_account_group_new (&everything);
  g_autoptr(GAsyncResult) result = NULL;
  g_autoptr(GError) error = NULL;

  started = g_string_new (NULL);
  goa_account_group_confirm (group);
  goa_account_group_add_async (group, &ops, &flow, NULL, on_added, &result);
  while (result == NULL)
    g_main_context_iteration (NULL, TRUE);

  g_assert_false (goa_account_group_add_finish (group, result, &error));
  g_assert_cmpstr (started->str, ==, "https://matrix.example.org " ADDRESS ";");
  g_assert_cmpuint (goa_account_group_get_n_members (group), ==, 3);
  for (guint i = 0; i < 3; i++)
    {
      const GoaAccountGroupMember *member = goa_account_group_get_member (group, i);
      int code = g_str_equal (member->provider_type, "matrix") ? G_IO_ERROR_CANCELLED
                                                               : G_IO_ERROR_NOT_SUPPORTED;

      g_assert_null (member->account);
      g_assert_error (member->error, G_IO_ERROR, code);
    }
  g_string_free (started, TRUE);
}

int
main (int argc, char **argv)
{
  g_test_init (&argc, &argv, NULL);
  g_test_add_func ("/account-preset/server-values", test_server_values);
  g_test_add_func ("/account-preset/group-detail", test_group_detail);
  g_test_add_func ("/account-preset/offered-once", test_provider_holds_preset_once);
  g_test_add_func ("/account-preset/issuer", test_issuer);
  g_test_add_func ("/account-preset/insecure-server", test_insecure_server);
  g_test_add_func ("/account-preset/mail-settings", test_mail_settings);
  g_test_add_func ("/account-preset/nothing-found", test_nothing_found);
  g_test_add_func ("/account-preset/add", test_add);
  return g_test_run ();
}
