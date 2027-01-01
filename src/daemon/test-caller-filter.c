/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 *
 * The caller filter (goacallerfilter.c) on real account objects, exported on
 * a private bus and called over a second connection. The calls go through
 * GDBus's own authorize-method hook. The caller is this process, so a fake
 * /proc says what it is, and a fake Flatpak installation has the package it
 * says it runs from. Two publishers sign with keys made by gpg for this run.
 */

#include "config.h"

#include <errno.h>
#include <signal.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <gio/gio.h>
#include <gio/gunixfdlist.h>
#include <glib/gstdio.h>

#include "goa/goa.h"
#include "goacallerfilter.h"
#include "test-caller-filter-packages.h"

#define ACCOUNTS_PATH "/org/gnome/OnlineAccounts/Accounts"
#define IFACE         "org.gnome.OnlineAccounts."

/* The publisher that the grants name, and somebody else. */
#define PUBLISHER "publisher@example.org"
#define IMPOSTOR  "impostor@example.org"

static char *gnupg_home;
static char *publisher_key;

typedef struct
{
  GTestDBus *bus;
  GDBusConnection *server;
  GDBusConnection *client;
  GDBusObjectManagerServer *manager;

  char *tmp;
  char *proc;
  char *root;           /* the caller's root directory, below proc */
  char *admin;
  char *shipped;
  char *installation;
  GoaCallerFilter *filter;

  int n_accounts;
  int handled;          /* calls that reached a method handler; atomic */
} Fixture;

/* ---------------------------------------------------------------------------------------------------- */

static void
write_file (const char *dir, const char *name, const char *contents)
{
  g_autofree char *path = g_build_filename (dir, name, NULL);
  g_autoptr(GError) error = NULL;

  g_file_set_contents (path, contents, -1, &error);
  g_assert_no_error (error);
}

/* A grant to the apps of the publisher. */
static void
grant (const char *dir, const char *app_id, const char *contents)
{
  g_autofree char *name = g_strconcat (app_id, ".conf", NULL);
  g_autofree char *with_key = g_strdup_printf ("%sGPGKey=%s\n", contents, publisher_key);

  write_file (dir, name, with_key);
}

static void
run_gpg (const char * const *args)
{
  g_autoptr(GStrvBuilder) argv = g_strv_builder_new ();
  g_auto(GStrv) strv = NULL;
  g_autoptr(GError) error = NULL;
  int status;

  g_strv_builder_add_many (argv, "gpg", "--homedir", gnupg_home, "--batch", "--quiet", "--yes",
                           "--pinentry-mode", "loopback", "--passphrase", "", NULL);
  g_strv_builder_addv (argv, (const char **) args);
  strv = g_strv_builder_end (argv);
  g_spawn_sync (NULL, strv, NULL, G_SPAWN_SEARCH_PATH, NULL, NULL, NULL, NULL, &status, &error);
  g_assert_no_error (error);
  g_spawn_check_wait_status (status, &error);
  g_assert_no_error (error);
}

#define gpg(...) run_gpg ((const char * const []) { __VA_ARGS__, NULL })

/* A detached signature of data, as OSTree has it. */
static GVariant *
sign (const char *signer, GBytes *data)
{
  g_autofree char *in = g_build_filename (gnupg_home, "in", NULL);
  g_autofree char *out = g_build_filename (gnupg_home, "out", NULL);
  g_autoptr(GError) error = NULL;
  char *signature;
  gsize len;

  g_file_set_contents (in, g_bytes_get_data (data, NULL), g_bytes_get_size (data), &error);
  g_assert_no_error (error);
  gpg ("--local-user", signer, "--output", out, "--detach-sign", in);
  g_file_get_contents (out, &signature, &len, &error);
  g_assert_no_error (error);
  return g_variant_new_from_data (G_VARIANT_TYPE_BYTESTRING, signature, len, TRUE, g_free, signature);
}

/* The commit of an app, as flatpak build-export makes it. */
static GBytes *
make_commit (const char *app_id)
{
  g_autofree char *ref = g_strdup_printf ("app/%s/x86_64/stable", app_id);
  const char *refs[] = { ref, NULL };
  g_autoptr(GVariant) checksum = g_variant_ref_sink (g_variant_new_from_data (G_VARIANT_TYPE_BYTESTRING, "", 0, TRUE, NULL, NULL));
  g_autoptr(GVariant) commit = NULL;
  GVariantDict metadata;

  g_variant_dict_init (&metadata, NULL);
  g_variant_dict_insert (&metadata, "ostree.ref-binding", "^as", refs);
  commit = g_variant_ref_sink (g_variant_new ("(@a{sv}@ay@a(say)sst@ay@ay)", g_variant_dict_end (&metadata), checksum,
                                              g_variant_new_array (G_VARIANT_TYPE ("(say)"), NULL, 0),
                                              "Export", "", (guint64) 0, checksum, checksum));
  return g_variant_get_data_as_bytes (commit);
}

/* The detached metadata of a commit with this signature. */
static GBytes *
make_metadata (GVariant *signature)
{
  g_autoptr(GVariant) metadata = NULL;
  GVariantDict dict;

  g_variant_dict_init (&dict, NULL);
  g_variant_dict_insert_value (&dict, "ostree.gpgsigs", g_variant_new_array (NULL, &signature, 1));
  metadata = g_variant_ref_sink (g_variant_dict_end (&dict));
  return g_variant_get_data_as_bytes (metadata);
}

static void
write_object (const char *installation, const char *id, const char *type, GBytes *contents)
{
  g_autofree char *dir = g_strdup_printf ("%s/repo/objects/%.2s", installation, id);
  g_autofree char *path = g_strdup_printf ("%s/%s.%s", dir, id + 2, type);
  g_autoptr(GError) error = NULL;

  g_assert_cmpint (g_mkdir_with_parents (dir, 0700), ==, 0);
  g_file_set_contents (path, g_bytes_get_data (contents, NULL), g_bytes_get_size (contents), &error);
  g_assert_no_error (error);
}

/* What /.flatpak-info of the caller says. */
static void
set_flatpak_info (Fixture *f, const char *contents)
{
  write_file (f->root, ".flatpak-info", contents);
}

/* The caller is the app of this id, and runs from this commit. */
static void
set_package (Fixture *f, const char *app_id, GBytes *commit, GBytes *metadata)
{
  g_autofree char *id = g_compute_checksum_for_bytes (G_CHECKSUM_SHA256, commit);
  g_autofree char *info = g_strdup_printf ("[Application]\nname=%s\nruntime=runtime/org.gnome.Platform/x86_64/51\n\n"
                                           "[Instance]\ninstance-id=1\n"
                                           "app-path=%s/app/%s/x86_64/stable/%s/files\napp-commit=%s\n",
                                           app_id, f->installation, app_id, id, id);

  write_object (f->installation, id, "commit", commit);
  if (metadata != NULL)
    write_object (f->installation, id, "commitmeta", metadata);
  set_flatpak_info (f, info);
}

/* The caller says it is app_id. It is a package that signer made of ref_id. */
static void
set_signed_app (Fixture *f, const char *app_id, const char *ref_id, const char *signer)
{
  g_autoptr(GBytes) commit = make_commit (ref_id);
  g_autoptr(GBytes) metadata = make_metadata (sign (signer, commit));

  set_package (f, app_id, commit, metadata);
}

static void
set_app (Fixture *f, const char *app_id)
{
  set_signed_app (f, app_id, app_id, PUBLISHER);
}

static void
remove_tree (const char *path)
{
  g_autoptr(GDir) dir = NULL;

  if (!g_file_test (path, G_FILE_TEST_IS_SYMLINK) && (dir = g_dir_open (path, 0, NULL)) != NULL)
    {
      const char *name;

      while ((name = g_dir_read_name (dir)) != NULL)
        {
          g_autofree char *child = g_build_filename (path, name, NULL);
          remove_tree (child);
        }
    }
  /* gpg-agent removes its socket as it stops. */
  if (g_remove (path) != 0)
    g_assert_cmpint (errno, ==, ENOENT);
}

static GDBusConnection *
connect_to (GTestDBus *bus)
{
  g_autoptr(GError) error = NULL;
  GDBusConnection *connection;

  connection = g_dbus_connection_new_for_address_sync (g_test_dbus_get_bus_address (bus),
                                                       G_DBUS_CONNECTION_FLAGS_AUTHENTICATION_CLIENT |
                                                       G_DBUS_CONNECTION_FLAGS_MESSAGE_BUS_CONNECTION,
                                                       NULL, NULL, &error);
  g_assert_no_error (error);
  return connection;
}

static void
setup_with_shipped (Fixture *f, const char *shipped)
{
  g_autoptr(GError) error = NULL;
  g_autofree char *pid = g_strdup_printf ("%d", (int) getpid ());

  f->bus = g_test_dbus_new (G_TEST_DBUS_NONE);
  g_test_dbus_up (f->bus);
  f->server = connect_to (f->bus);
  f->client = connect_to (f->bus);

  f->tmp = g_dir_make_tmp ("goa-caller-filter-XXXXXX", &error);
  g_assert_no_error (error);
  f->proc = g_build_filename (f->tmp, "proc", NULL);
  f->root = g_build_filename (f->proc, pid, "root", NULL);
  f->admin = g_build_filename (f->tmp, "etc", NULL);
  f->shipped = shipped != NULL ? g_strdup (shipped) : g_build_filename (f->tmp, "usr", NULL);
  f->installation = g_build_filename (f->tmp, "flatpak", NULL);
  g_assert_cmpint (g_mkdir_with_parents (f->root, 0700), ==, 0);
  g_assert_cmpint (g_mkdir_with_parents (f->admin, 0700), ==, 0);
  g_assert_cmpint (g_mkdir_with_parents (f->shipped, 0700), ==, 0);
  f->filter = goa_caller_filter_new (f->proc, f->admin, f->shipped);

  f->manager = g_dbus_object_manager_server_new ("/org/gnome/OnlineAccounts");
  g_dbus_object_manager_server_set_connection (f->manager, f->server);
}

static void
setup (Fixture *f, gconstpointer unused)
{
  setup_with_shipped (f, NULL);
}

/* With the grants that GOA installs. */
static void
setup_installed (Fixture *f, gconstpointer unused)
{
  setup_with_shipped (f, SHIPPED_GRANTS_DIR);
}

static void
teardown (Fixture *f, gconstpointer unused)
{
  g_clear_object (&f->manager);
  g_clear_pointer (&f->filter, goa_caller_filter_unref);
  g_dbus_connection_close_sync (f->client, NULL, NULL);
  g_dbus_connection_close_sync (f->server, NULL, NULL);
  g_clear_object (&f->client);
  g_clear_object (&f->server);
  g_test_dbus_down (f->bus);
  g_clear_object (&f->bus);

  remove_tree (f->tmp);
  g_free (f->tmp);
  g_free (f->proc);
  g_free (f->root);
  g_free (f->admin);
  g_free (f->shipped);
  g_free (f->installation);
}

/* ---------------------------------------------------------------------------------------------------- */

/* The credential handlers a provider would have. */

static gboolean
handle_oauth2_get_access_token (GoaOAuth2Based *iface, GDBusMethodInvocation *invocation, Fixture *f)
{
  g_atomic_int_inc (&f->handled);
  goa_oauth2_based_complete_get_access_token (iface, invocation, "secret", 3600);
  return TRUE;
}

static gboolean
handle_oauth_get_access_token (GoaOAuthBased *iface, GDBusMethodInvocation *invocation, Fixture *f)
{
  g_atomic_int_inc (&f->handled);
  goa_oauth_based_complete_get_access_token (iface, invocation, "secret", "secret", 3600);
  return TRUE;
}

static gboolean
handle_get_password (GoaPasswordBased *iface, GDBusMethodInvocation *invocation, const char *id, Fixture *f)
{
  g_atomic_int_inc (&f->handled);
  goa_password_based_complete_get_password (iface, invocation, "secret");
  return TRUE;
}

static gboolean
handle_get_ticket (GoaTicketing *iface, GDBusMethodInvocation *invocation, Fixture *f)
{
  g_atomic_int_inc (&f->handled);
  goa_ticketing_complete_get_ticket (iface, invocation);
  return TRUE;
}

static gboolean
handle_ensure_credentials (GoaAccount *iface, GDBusMethodInvocation *invocation, Fixture *f)
{
  g_atomic_int_inc (&f->handled);
  goa_account_complete_ensure_credentials (iface, invocation, 3600);
  return TRUE;
}

#ifdef GOA_TUTA_ENABLED
static gboolean
handle_tuta_call (GoaTunaTuta *iface, GDBusMethodInvocation *invocation,
                  const char *op, const char *params, Fixture *f)
{
  g_atomic_int_inc (&f->handled);
  goa_tuna_tuta_complete_call (iface, invocation, "{}");
  return TRUE;
}
#endif

/* The interfaces of an account, by their short names. The filter is attached
 * first, as goa-daemon does, so it covers interfaces that come later.
 */
static char *
add_account (Fixture *f, gboolean threaded, const char *first, ...)
{
  g_autofree char *path = g_strdup_printf (ACCOUNTS_PATH "/account_%d", ++f->n_accounts);
  g_autoptr(GoaObjectSkeleton) object = goa_object_skeleton_new (path);
  const char *name;
  va_list args;

  goa_caller_filter_attach (f->filter, G_DBUS_OBJECT_SKELETON (object));

  va_start (args, first);
  for (name = first; name != NULL; name = va_arg (args, const char *))
    {
      g_autoptr(GDBusInterfaceSkeleton) iface = NULL;

      if (g_str_equal (name, "Account"))
        {
          iface = G_DBUS_INTERFACE_SKELETON (goa_account_skeleton_new ());
          goa_account_set_id (GOA_ACCOUNT (iface), strrchr (path, '/') + 1);
          g_signal_connect (iface, "handle-ensure-credentials", G_CALLBACK (handle_ensure_credentials), f);
        }
      else if (g_str_equal (name, "OAuth2Based"))
        {
          iface = G_DBUS_INTERFACE_SKELETON (goa_oauth2_based_skeleton_new ());
          g_signal_connect (iface, "handle-get-access-token", G_CALLBACK (handle_oauth2_get_access_token), f);
        }
      else if (g_str_equal (name, "OAuthBased"))
        {
          iface = G_DBUS_INTERFACE_SKELETON (goa_oauth_based_skeleton_new ());
          g_signal_connect (iface, "handle-get-access-token", G_CALLBACK (handle_oauth_get_access_token), f);
        }
      else if (g_str_equal (name, "PasswordBased"))
        {
          iface = G_DBUS_INTERFACE_SKELETON (goa_password_based_skeleton_new ());
          g_signal_connect (iface, "handle-get-password", G_CALLBACK (handle_get_password), f);
        }
      else if (g_str_equal (name, "Ticketing"))
        {
          iface = G_DBUS_INTERFACE_SKELETON (goa_ticketing_skeleton_new ());
          g_signal_connect (iface, "handle-get-ticket", G_CALLBACK (handle_get_ticket), f);
        }
#ifdef GOA_TUTA_ENABLED
      else if (g_str_equal (name, "TunaTuta"))
        {
          iface = G_DBUS_INTERFACE_SKELETON (goa_tuna_tuta_skeleton_new ());
          g_signal_connect (iface, "handle-call", G_CALLBACK (handle_tuta_call), f);
        }
#endif
      else if (g_str_equal (name, "Mail"))
        iface = G_DBUS_INTERFACE_SKELETON (goa_mail_skeleton_new ());
      else if (g_str_equal (name, "Calendar"))
        iface = G_DBUS_INTERFACE_SKELETON (goa_calendar_skeleton_new ());
      else if (g_str_equal (name, "Contacts"))
        iface = G_DBUS_INTERFACE_SKELETON (goa_contacts_skeleton_new ());
      else if (g_str_equal (name, "Chat"))
        iface = G_DBUS_INTERFACE_SKELETON (goa_chat_skeleton_new ());
      else if (g_str_equal (name, "Files"))
        iface = G_DBUS_INTERFACE_SKELETON (goa_files_skeleton_new ());
      else
        g_assert_not_reached ();

      if (threaded)
        g_dbus_interface_skeleton_set_flags (iface, G_DBUS_INTERFACE_SKELETON_FLAGS_HANDLE_METHOD_INVOCATIONS_IN_THREAD);
      g_dbus_object_skeleton_add_interface (G_DBUS_OBJECT_SKELETON (object), iface);
    }
  va_end (args);

  g_dbus_object_manager_server_export (f->manager, G_DBUS_OBJECT_SKELETON (object));
  return g_steal_pointer (&path);
}

static void
on_called (GObject *source, GAsyncResult *result, gpointer user_data)
{
  GAsyncResult **out = user_data;

  *out = g_object_ref (result);
  g_main_context_wakeup (NULL);
}

static GVariant *
call (Fixture *f, const char *path, const char *iface, const char *method, GVariant *args, GError **error)
{
  g_autoptr(GAsyncResult) result = NULL;

  g_dbus_connection_call (f->client, g_dbus_connection_get_unique_name (f->server), path,
                          iface, method, args, NULL, G_DBUS_CALL_FLAGS_NONE, 20000, NULL, on_called, &result);
  while (result == NULL)
    g_main_context_iteration (NULL, TRUE);
  return g_dbus_connection_call_finish (f->client, result, error);
}

#define assert_allowed(f, path, iface, method, args) \
  G_STMT_START { \
    g_autoptr(GError) _error = NULL; \
    g_autoptr(GVariant) _reply = NULL; \
    int _before = g_atomic_int_get (&(f)->handled); \
    _reply = call (f, path, IFACE iface, method, args, &_error); \
    g_assert_no_error (_error); \
    g_assert_nonnull (_reply); \
    g_assert_cmpint (g_atomic_int_get (&(f)->handled), ==, _before + 1); \
  } G_STMT_END

/* Refused with AccessDenied, and the handler that has the secret never ran. */
#define assert_refused(f, path, iface, method, args) \
  G_STMT_START { \
    g_autoptr(GError) _error = NULL; \
    g_autoptr(GVariant) _reply = NULL; \
    int _before = g_atomic_int_get (&(f)->handled); \
    _reply = call (f, path, IFACE iface, method, args, &_error); \
    g_assert_error (_error, G_DBUS_ERROR, G_DBUS_ERROR_ACCESS_DENIED); \
    g_assert_null (_reply); \
    g_assert_cmpint (g_atomic_int_get (&(f)->handled), ==, _before); \
  } G_STMT_END

#define PASSWORD_ID g_variant_new ("(s)", "password")

/* ---------------------------------------------------------------------------------------------------- */

static void
test_host (Fixture *f, gconstpointer unused)
{
  g_autofree char *mail = add_account (f, FALSE, "Account", "PasswordBased", "Mail", NULL);
  g_autofree char *matrix = add_account (f, TRUE, "Account", "OAuth2Based", "Chat", NULL);

  assert_allowed (f, mail, "PasswordBased", "GetPassword", PASSWORD_ID);
  assert_allowed (f, matrix, "OAuth2Based", "GetAccessToken", NULL);
}

static void
test_granted (Fixture *f, gconstpointer unused)
{
  g_autofree char *mail = add_account (f, FALSE, "Account", "PasswordBased", "Mail", NULL);
  g_autofree char *files = add_account (f, FALSE, "Account", "PasswordBased", "Files", NULL);
  g_autofree char *bare = add_account (f, FALSE, "Account", "PasswordBased", NULL);

  grant (f->shipped, "org.example.App", "[Grant]\nFeatures=mail\n");
  set_app (f, "org.example.App");
  assert_allowed (f, mail, "PasswordBased", "GetPassword", PASSWORD_ID);
  assert_refused (f, files, "PasswordBased", "GetPassword", PASSWORD_ID);
  /* Every feature switched off: nothing the app can have a grant for. */
  assert_refused (f, bare, "PasswordBased", "GetPassword", PASSWORD_ID);
}

#ifdef GOA_TUTA_ENABLED
#define TUTA_CALL g_variant_new ("(ss)", "sync", "{}")

/* A Tuta account has no Mail interface: its calls need the mail grant. */
static void
test_tuta (Fixture *f, gconstpointer unused)
{
  g_autofree char *path = add_account (f, TRUE, "Account", "TunaTuta", NULL);
  g_autofree char *granted = g_build_filename (f->shipped, "org.example.App.conf", NULL);

  /* A host process. */
  assert_allowed (f, path, "TunaTuta", "Call", TUTA_CALL);

  /* The id of a granted app, from anybody else. */
  grant (f->shipped, "org.example.App", "[Grant]\nFeatures=mail\n");
  set_signed_app (f, "org.example.App", "org.example.App", IMPOSTOR);
  assert_refused (f, path, "TunaTuta", "Call", TUTA_CALL);
  g_assert_cmpint (g_remove (granted), ==, 0);

  set_app (f, "org.example.App");
  assert_refused (f, path, "TunaTuta", "Call", TUTA_CALL);
  grant (f->shipped, "org.example.App", "[Grant]\nFeatures=calendar;contacts;files\n");
  assert_refused (f, path, "TunaTuta", "Call", TUTA_CALL);
  grant (f->shipped, "org.example.App", "[Grant]\nFeatures=mail\n");
  assert_allowed (f, path, "TunaTuta", "Call", TUTA_CALL);
  /* A caller that cannot be identified. */
  set_flatpak_info (f, "garbage");
  assert_refused (f, path, "TunaTuta", "Call", TUTA_CALL);
}
#endif

/* Every method that returns a credential, with both ways GDBus dispatches. */
static void
test_no_grant (Fixture *f, gconstpointer unused)
{
  int threaded;

  grant (f->shipped, "org.example.Other", "[Grant]\nFeatures=mail\n");
  set_app (f, "org.example.App");
  for (threaded = 0; threaded <= 1; threaded++)
    {
      g_autofree char *path = add_account (f, threaded, "Account", "OAuth2Based", "OAuthBased",
                                           "PasswordBased", "Ticketing", "Mail", NULL);

      assert_refused (f, path, "OAuth2Based", "GetAccessToken", NULL);
      assert_refused (f, path, "OAuthBased", "GetAccessToken", NULL);
      assert_refused (f, path, "PasswordBased", "GetPassword", PASSWORD_ID);
      assert_refused (f, path, "Ticketing", "GetTicket", NULL);
    }
  g_assert_cmpint (f->handled, ==, 0);

  /* The same calls work once the app has a grant. */
  set_app (f, "org.example.Other");
  for (threaded = 1; threaded <= 2; threaded++)
    {
      g_autofree char *path = g_strdup_printf (ACCOUNTS_PATH "/account_%d", threaded);

      assert_allowed (f, path, "OAuth2Based", "GetAccessToken", NULL);
      assert_allowed (f, path, "OAuthBased", "GetAccessToken", NULL);
      assert_allowed (f, path, "PasswordBased", "GetPassword", PASSWORD_ID);
      assert_allowed (f, path, "Ticketing", "GetTicket", NULL);
    }
}

static void
test_unfiltered (Fixture *f, gconstpointer unused)
{
  g_autofree char *path = add_account (f, FALSE, "Account", "PasswordBased", "Mail", NULL);
  g_autoptr(GError) error = NULL;
  g_autoptr(GVariant) reply = NULL;

  set_app (f, "org.example.App");
  assert_allowed (f, path, "Account", "EnsureCredentials", NULL);
  reply = call (f, path, "org.freedesktop.DBus.Properties", "Get",
                g_variant_new ("(ss)", IFACE "Account", "Id"), &error);
  g_assert_no_error (error);
  g_assert_nonnull (reply);
}

static void
test_unidentified (Fixture *f, gconstpointer unused)
{
  g_autofree char *path = add_account (f, FALSE, "Account", "PasswordBased", "Mail", NULL);
  g_autofree char *info = g_build_filename (f->root, ".flatpak-info", NULL);
  g_autofree char *away = g_build_filename (f->tmp, "away", NULL);
  g_autofree char *process = g_path_get_dirname (f->root);
  g_autofree char *huge = NULL;
  gsize i;
  const char *malformed[] = {
    "",
    "garbage",
    "[Application]\n",
    "[Application]\nname=\n",
    "[Application]\nname=noperiod\n",
    "[Application]\nname=org.example/../App\n",
    "[Application]\nname=org.example.App\xff\n",
    "[Application]\nname=org.example.App\n\xff\n",
    "[Instance]\nname=org.example.App\n",
    "[Application]\nname=a/b\nname=org.example.App\n",
  };

  /* The grant would let the app through, were it identified. */
  grant (f->shipped, "org.example.App", "[Grant]\nFeatures=mail\n");

  for (i = 0; i < G_N_ELEMENTS (malformed); i++)
    {
      set_flatpak_info (f, malformed[i]);
      assert_refused (f, path, "PasswordBased", "GetPassword", PASSWORD_ID);
    }

  /* Too long to be real. */
  huge = g_strnfill (2 * 1024 * 1024, '#');
  memcpy (huge, "[Application]\nname=org.example.App\n", strlen ("[Application]\nname=org.example.App\n"));
  set_flatpak_info (f, huge);
  assert_refused (f, path, "PasswordBased", "GetPassword", PASSWORD_ID);

  /* Unreadable. Permissions do not stop root. */
  set_app (f, "org.example.App");
  assert_allowed (f, path, "PasswordBased", "GetPassword", PASSWORD_ID);
  if (geteuid () != 0)
    {
      g_assert_cmpint (g_chmod (info, 0), ==, 0);
      assert_refused (f, path, "PasswordBased", "GetPassword", PASSWORD_ID);
    }
  g_assert_cmpint (g_remove (info), ==, 0);
  g_assert_cmpint (g_mkdir (info, 0700), ==, 0);
  assert_refused (f, path, "PasswordBased", "GetPassword", PASSWORD_ID);
  g_assert_cmpint (g_remove (info), ==, 0);
  g_assert_cmpint (symlink ("/nonexistent", info), ==, 0);
  assert_refused (f, path, "PasswordBased", "GetPassword", PASSWORD_ID);
  g_assert_cmpint (g_remove (info), ==, 0);

  /* A process that is gone, or going, has no .flatpak-info either. */
  assert_allowed (f, path, "PasswordBased", "GetPassword", PASSWORD_ID);
  g_assert_cmpint (g_rename (f->root, away), ==, 0);
  assert_refused (f, path, "PasswordBased", "GetPassword", PASSWORD_ID);
  g_assert_cmpint (g_rmdir (process), ==, 0);
  assert_refused (f, path, "PasswordBased", "GetPassword", PASSWORD_ID);
}

/* Runs func as each package that a publisher really signed for app_id. */
static guint
for_each_published (Fixture *f, const char *app_id, void (*func) (Fixture *f))
{
  guint n = 0;
  gsize i;

  for (i = 0; i < G_N_ELEMENTS (published); i++)
    {
      g_autoptr(GBytes) commit = NULL;
      g_autoptr(GBytes) metadata = NULL;
      guchar *data;
      gsize len;

      if (!g_str_equal (published[i].app_id, app_id))
        continue;
      data = g_base64_decode (published[i].commit, &len);
      commit = g_bytes_new_take (data, len);
      data = g_base64_decode (published[i].metadata, &len);
      metadata = g_bytes_new_take (data, len);
      set_package (f, app_id, commit, metadata);
      func (f);
      n++;
    }
  return n;
}

static void
check_mail_calendar_contacts (Fixture *f)
{
  g_autofree char *imap = add_account (f, TRUE, "Account", "PasswordBased", "Mail", NULL);
  g_autofree char *google = add_account (f, FALSE, "Account", "OAuth2Based", "Mail", "Calendar", "Contacts", "Files", NULL);
  g_autofree char *nextcloud = add_account (f, TRUE, "Account", "PasswordBased", "Calendar", "Contacts", NULL);
  g_autofree char *matrix = add_account (f, TRUE, "Account", "OAuth2Based", "Chat", NULL);

  assert_allowed (f, imap, "PasswordBased", "GetPassword", PASSWORD_ID);
  assert_allowed (f, google, "OAuth2Based", "GetAccessToken", NULL);
  assert_allowed (f, nextcloud, "PasswordBased", "GetPassword", PASSWORD_ID);
  assert_refused (f, matrix, "OAuth2Based", "GetAccessToken", NULL);
  assert_allowed (f, matrix, "Account", "EnsureCredentials", NULL);
}

static void
check_mail_only (Fixture *f)
{
  g_autofree char *imap = add_account (f, TRUE, "Account", "PasswordBased", "Mail", NULL);
  g_autofree char *nextcloud = add_account (f, TRUE, "Account", "PasswordBased", "Calendar", "Contacts", NULL);

  assert_allowed (f, imap, "PasswordBased", "GetPassword", PASSWORD_ID);
  assert_refused (f, nextcloud, "PasswordBased", "GetPassword", PASSWORD_ID);
}

/* The shipped grants, with the packages their publishers ship. */
static void
test_shipped (Fixture *f, gconstpointer app_id)
{
  g_autofree char *mail = add_account (f, FALSE, "Account", "PasswordBased", "Mail", NULL);
  gboolean geary = g_str_equal (app_id, "org.gnome.Geary");

  /* The same id from anybody else. */
  set_signed_app (f, app_id, app_id, IMPOSTOR);
  assert_refused (f, mail, "PasswordBased", "GetPassword", PASSWORD_ID);

  /* Hylki comes from its own repository and from FlatPark. */
  g_assert_cmpuint (for_each_published (f, app_id, geary ? check_mail_only : check_mail_calendar_contacts), ==,
                    g_str_equal (app_id, "co.hyprlab.Hylki") ? 2 : 1);
}

/* Any Flatpak can say it is an app that has a grant. */
static void
test_impostor (Fixture *f, gconstpointer unused)
{
  g_autofree char *path = add_account (f, FALSE, "Account", "PasswordBased", "Mail", NULL);
  g_autofree char *info = g_build_filename (f->root, ".flatpak-info", NULL);
  g_autofree char *genuine = NULL;
  g_autofree char *replaced = NULL;
  g_autoptr(GBytes) commit = make_commit ("org.example.App");
  g_autoptr(GBytes) other = make_commit ("org.example.Other");
  g_autoptr(GBytes) signature = NULL;
  g_autoptr(GBytes) twice = NULL;
  g_autoptr(GBytes) wrapped = NULL;
  g_autoptr(GVariant) good = NULL;
  g_autoptr(GString) two = NULL;
  g_autofree char *in = g_build_filename (gnupg_home, "in", NULL);
  g_autofree char *out = g_build_filename (gnupg_home, "out", NULL);
  g_autofree char *id = NULL;
  g_autofree char *objects = g_build_filename (f->installation, "repo", NULL);
  char *data;
  gsize len, i;

  grant (f->shipped, "org.example.App", "[Grant]\nFeatures=mail\n");

  /* Signed by another key. */
  set_signed_app (f, "org.example.App", "org.example.App", IMPOSTOR);
  assert_refused (f, path, "PasswordBased", "GetPassword", PASSWORD_ID);
  /* Another app of the same publisher, under this id. */
  set_signed_app (f, "org.example.App", "org.example.Other", PUBLISHER);
  assert_refused (f, path, "PasswordBased", "GetPassword", PASSWORD_ID);
  /* No signature, and the one of another commit. */
  g_clear_pointer (&signature, g_bytes_unref);
  signature = g_bytes_new_static ("", 0);
  set_package (f, "org.example.App", commit, signature);
  assert_refused (f, path, "PasswordBased", "GetPassword", PASSWORD_ID);
  g_clear_pointer (&signature, g_bytes_unref);
  signature = make_metadata (sign (PUBLISHER, other));
  set_package (f, "org.example.App", commit, signature);
  assert_refused (f, path, "PasswordBased", "GetPassword", PASSWORD_ID);

  /* A message that carries its own signed text is not a signature of this
   * commit, and a signature with something behind it is not one signature.
   */
  g_assert_true (g_file_set_contents (in, "hello", -1, NULL));
  gpg ("--local-user", PUBLISHER, "--output", out, "--compress-algo", "none", "--sign", in);
  g_assert_true (g_file_get_contents (out, &data, &len, NULL));
  wrapped = make_metadata (g_variant_new_from_data (G_VARIANT_TYPE_BYTESTRING, data, len, TRUE, g_free, data));
  set_package (f, "org.example.App", commit, wrapped);
  assert_refused (f, path, "PasswordBased", "GetPassword", PASSWORD_ID);
  good = g_variant_ref_sink (sign (PUBLISHER, commit));
  two = g_string_new_len (g_variant_get_data (good), g_variant_get_size (good));
  g_string_append_len (two, g_variant_get_data (good), g_variant_get_size (good));
  twice = make_metadata (g_variant_new_from_data (G_VARIANT_TYPE_BYTESTRING, two->str, two->len, TRUE, NULL, NULL));
  set_package (f, "org.example.App", commit, twice);
  assert_refused (f, path, "PasswordBased", "GetPassword", PASSWORD_ID);

  /* The commit under this name is another one, with a good signature. */
  id = g_compute_checksum_for_bytes (G_CHECKSUM_SHA256, other);
  g_clear_pointer (&signature, g_bytes_unref);
  signature = make_metadata (good);
  write_object (f->installation, id, "commit", commit);
  write_object (f->installation, id, "commitmeta", signature);
  genuine = g_strdup_printf ("[Application]\nname=org.example.App\n[Instance]\n"
                             "app-path=%s/app/org.example.App/x86_64/stable/%s/files\napp-commit=%s\n",
                             f->installation, id, id);
  set_flatpak_info (f, genuine);
  assert_refused (f, path, "PasswordBased", "GetPassword", PASSWORD_ID);

  /* The genuine one, which stays good after an update deleted its commit. */
  set_package (f, "org.example.App", commit, signature);
  assert_allowed (f, path, "PasswordBased", "GetPassword", PASSWORD_ID);
  remove_tree (objects);
  assert_allowed (f, path, "PasswordBased", "GetPassword", PASSWORD_ID);

  /* The genuine one, but it does not run from its own files. */
  g_clear_pointer (&genuine, g_free);
  g_assert_true (g_file_get_contents (info, &genuine, NULL, NULL));
  replaced = g_strconcat (genuine, "original-app-path=/somewhere\n", NULL);
  set_flatpak_info (f, replaced);
  assert_refused (f, path, "PasswordBased", "GetPassword", PASSWORD_ID);
  {
    const struct { const char *from, *to; } changes[] = {
      { "app-path=", "path=" },
      { "app-commit=", "commit=" },
      { "app-path=/", "app-path=" },
      { "/files", "/build" },
      { "/app/org.example.App/", "/app/org.example.Other/" },
      { "/app/org.example.App/", "/runtime/org.example.App/" },
      { "/stable/", "/stable/0" },
      { "/stable/", "/beta/" },
      { "app-commit=", "app-commit=../" },
    };

    for (i = 0; i < G_N_ELEMENTS (changes); i++)
      {
        g_autoptr(GString) changed = g_string_new (genuine);

        g_assert_cmpuint (g_string_replace (changed, changes[i].from, changes[i].to, 0), ==, 1);
        set_flatpak_info (f, changed->str);
        assert_refused (f, path, "PasswordBased", "GetPassword", PASSWORD_ID);
      }
  }
  set_flatpak_info (f, genuine);
  assert_allowed (f, path, "PasswordBased", "GetPassword", PASSWORD_ID);
}

static void
test_admin_grants (Fixture *f, gconstpointer unused)
{
  g_autofree char *mail = add_account (f, FALSE, "Account", "PasswordBased", "Mail", NULL);
  g_autofree char *files = add_account (f, FALSE, "Account", "PasswordBased", "Files", NULL);
  g_autofree char *path = g_build_filename (f->admin, "org.example.App.conf", NULL);

  grant (f->shipped, "org.example.App", "[Grant]\nFeatures=mail\n");
  set_app (f, "org.example.App");
  assert_allowed (f, mail, "PasswordBased", "GetPassword", PASSWORD_ID);

  /* It replaces the shipped file, and does not add to it. */
  grant (f->admin, "org.example.App", "[Grant]\nFeatures=files\n");
  assert_refused (f, mail, "PasswordBased", "GetPassword", PASSWORD_ID);
  assert_allowed (f, files, "PasswordBased", "GetPassword", PASSWORD_ID);

  /* An empty or unreadable one takes the grant away. */
  grant (f->admin, "org.example.App", "");
  assert_refused (f, mail, "PasswordBased", "GetPassword", PASSWORD_ID);
  g_assert_cmpint (g_remove (path), ==, 0);
  g_assert_cmpint (symlink ("/dev/null", path), ==, 0);
  assert_refused (f, mail, "PasswordBased", "GetPassword", PASSWORD_ID);
  g_assert_cmpint (g_remove (path), ==, 0);
  g_assert_cmpint (symlink ("/nonexistent", path), ==, 0);
  assert_refused (f, mail, "PasswordBased", "GetPassword", PASSWORD_ID);

  g_assert_cmpint (g_remove (path), ==, 0);
  assert_allowed (f, mail, "PasswordBased", "GetPassword", PASSWORD_ID);
}

static void
test_malformed_grant (Fixture *f, gconstpointer unused)
{
  g_autofree char *path = add_account (f, FALSE, "Account", "PasswordBased", "Mail", NULL);
  gsize i;
  const char *malformed[] = {
    "",
    "Features=mail\n",
    "[Grant]\n",
    "[Grant]\nFeatures=\n",
    "[Grant]\nmail\nFeatures=mail\n",
    "[Other]\nFeatures=mail\n",
    "[Grant]\nFeatures=everything\n",
    "[Grant]\nFeatures=*\n",
    "[Grant]\nFeatures=Mail\n",
  };

  set_app (f, "org.example.App");
  for (i = 0; i < G_N_ELEMENTS (malformed); i++)
    {
      grant (f->shipped, "org.example.App", malformed[i]);
      assert_refused (f, path, "PasswordBased", "GetPassword", PASSWORD_ID);
    }

  /* Without the key of its publisher, a grant is for anybody. */
  write_file (f->shipped, "org.example.App.conf", "[Grant]\nFeatures=mail\n");
  assert_refused (f, path, "PasswordBased", "GetPassword", PASSWORD_ID);
  write_file (f->shipped, "org.example.App.conf", "[Grant]\nFeatures=mail\nGPGKey=\n");
  assert_refused (f, path, "PasswordBased", "GetPassword", PASSWORD_ID);
  write_file (f->shipped, "org.example.App.conf", "[Grant]\nFeatures=mail\nGPGKey=bm90IGEga2V5\n");
  assert_refused (f, path, "PasswordBased", "GetPassword", PASSWORD_ID);

  /* An unknown name grants nothing, and leaves the known ones alone. */
  grant (f->shipped, "org.example.App", "[Grant]\nFeatures=everything;mail\n");
  assert_allowed (f, path, "PasswordBased", "GetPassword", PASSWORD_ID);
}

/* ---------------------------------------------------------------------------------------------------- */

/* The process behind a GetConnectionCredentials reply. */
static void
test_process (void)
{
#ifdef SYS_pidfd_open
  g_autoptr(GUnixFDList) fds = g_unix_fd_list_new ();
#endif
  g_autoptr(GVariant) by_id = NULL;
  g_autoptr(GVariant) neither = NULL;
  g_autoptr(GError) error = NULL;
  int pid = -1;
  int pidfd = -1;

  by_id = g_variant_ref_sink (g_variant_new_parsed ("{'ProcessID': <uint32 42>}"));
  g_assert_true (goa_caller_filter_get_process (by_id, NULL, &pid, &pidfd, &error));
  g_assert_no_error (error);
  g_assert_cmpint (pid, ==, 42);
  g_assert_cmpint (pidfd, ==, -1);

  neither = g_variant_ref_sink (g_variant_new_parsed ("{'UnixUserID': <uint32 1000>}"));
  g_assert_false (goa_caller_filter_get_process (neither, NULL, &pid, &pidfd, &error));
  g_assert_nonnull (error);
  g_clear_error (&error);

#ifdef SYS_pidfd_open
  {
    g_autoptr(GVariant) by_fd = NULL;
    g_autoptr(GVariant) no_fd = NULL;
    int fd;
    pid_t child;

    child = fork ();
    g_assert_cmpint (child, >=, 0);
    if (child == 0)
      {
        pause ();
        _exit (0);
      }
    fd = syscall (SYS_pidfd_open, child, 0);
    if (fd < 0)
      {
        kill (child, SIGKILL);
        waitpid (child, NULL, 0);
        g_test_skip ("no pidfd_open()");
        return;
      }
    g_assert_cmpint (g_unix_fd_list_append (fds, fd, &error), ==, 0);
    g_assert_no_error (error);
    close (fd);

    /* The pidfd wins over a process id that disagrees. */
    by_fd = g_variant_ref_sink (g_variant_new_parsed ("{'ProcessID': <uint32 42>, 'ProcessFD': <handle 0>}"));
    g_assert_true (goa_caller_filter_get_process (by_fd, fds, &pid, &pidfd, &error));
    g_assert_no_error (error);
    g_assert_cmpint (pid, ==, child);
    g_assert_cmpint (pidfd, >=, 0);
    close (pidfd);

    /* A pidfd that cannot be used is not a reason to trust the id. */
    no_fd = g_variant_ref_sink (g_variant_new_parsed ("{'ProcessID': <uint32 42>, 'ProcessFD': <handle 7>}"));
    g_assert_false (goa_caller_filter_get_process (no_fd, fds, &pid, &pidfd, &error));
    g_assert_nonnull (error);
    g_clear_error (&error);

    kill (child, SIGKILL);
    g_assert_cmpint (waitpid (child, NULL, 0), ==, child);
    g_assert_false (goa_caller_filter_get_process (by_fd, fds, &pid, &pidfd, &error));
    g_assert_nonnull (error);
  }
#endif
}

static void
make_keys (void)
{
  g_autoptr(GError) error = NULL;
  g_autofree char *out = NULL;
  g_autofree char *key = NULL;
  gsize len;

  /* Short, because the socket of gpg-agent goes there. */
  gnupg_home = g_dir_make_tmp ("goa-gpg-XXXXXX", &error);
  g_assert_no_error (error);
  gpg ("--quick-generate-key", PUBLISHER, "ed25519", "sign", "never");
  gpg ("--quick-generate-key", IMPOSTOR, "ed25519", "sign", "never");
  out = g_build_filename (gnupg_home, "out", NULL);
  gpg ("--output", out, "--export", PUBLISHER);
  g_file_get_contents (out, &key, &len, &error);
  g_assert_no_error (error);
  publisher_key = g_base64_encode ((const guchar *) key, len);
}

static void
remove_keys (void)
{
  const char *argv[] = { "gpgconf", "--homedir", gnupg_home, "--kill", "all", NULL };

  g_spawn_sync (NULL, (char **) argv, NULL, G_SPAWN_SEARCH_PATH, NULL, NULL, NULL, NULL, NULL, NULL);
  remove_tree (gnupg_home);
  g_free (gnupg_home);
  g_free (publisher_key);
}

int
main (int argc, char *argv[])
{
  int status;

  g_test_init (&argc, &argv, G_TEST_OPTION_ISOLATE_DIRS, NULL);
  g_test_dbus_unset ();
  make_keys ();

#define ADD(name, data, setup, func) g_test_add ("/caller-filter/" name, Fixture, data, setup, func, teardown)
  ADD ("host", NULL, setup, test_host);
  ADD ("granted", NULL, setup, test_granted);
  ADD ("no-grant", NULL, setup, test_no_grant);
#ifdef GOA_TUTA_ENABLED
  ADD ("tuta", NULL, setup, test_tuta);
#endif
  ADD ("unfiltered", NULL, setup, test_unfiltered);
  ADD ("unidentified", NULL, setup, test_unidentified);
  ADD ("impostor", NULL, setup, test_impostor);
  ADD ("lifafa", "org.tunaos.lifafa", setup_installed, test_shipped);
  ADD ("hylki", "co.hyprlab.Hylki", setup_installed, test_shipped);
  ADD ("evolution", "org.gnome.Evolution", setup_installed, test_shipped);
  ADD ("geary", "org.gnome.Geary", setup_installed, test_shipped);
  ADD ("admin-grants", NULL, setup, test_admin_grants);
  ADD ("malformed-grant", NULL, setup, test_malformed_grant);
#undef ADD
  g_test_add_func ("/caller-filter/process", test_process);

  status = g_test_run ();
  remove_keys ();
  return status;
}
