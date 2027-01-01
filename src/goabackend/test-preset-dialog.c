/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 *
 * Runs the add flows of the real providers with an account group's preset, and
 * uses their dialogs as a person would. goa-daemon is a fake on a private bus
 * that records what AddAccount is given; the Matrix, mail, Nextcloud and
 * Microsoft servers are a fake on the loopback interface, where the presets,
 * made by hand, may use http; and opening the web browser only records the
 * address. Skipped (77) without a display or dbus-daemon.
 */

#include "config.h"

#include <string.h>

#include <adwaita.h>
#include <libsoup/soup.h>

#include "goaaccountpreset.h"
#include "goamailoauth.h"
#include "goaoauth2provider-priv.h"
#include "goaprovider-priv.h"
#include "goaproviderdialog.h"

#define GROUP "alice@example.org"

/* GoaDialogState is not public: these are its values. */
enum { DIALOG_IDLE, DIALOG_READY, DIALOG_BUSY, DIALOG_ERROR, DIALOG_DONE };

static GoaClient *client;
static GtkWidget *window;
static char *base;           /* the fake server, without a trailing slash */
static char *issuer;         /* the same, as an issuer */
static char *browser_uri;    /* the last address the browser was given */
static SoupSession *browser;

/* What AddAccount was last given, and how often it was called. */
static GVariant *added_details;
static guint n_add_calls;

/* What the provider answered. */
static gboolean finished;
static GoaObject *added;
static GError *failure;

static gboolean nextcloud_broken;
/* The Matrix device that the sign-in page was asked for. */
static char *device;

static gboolean
on_tick (gpointer user_data)
{
  return G_SOURCE_CONTINUE;
}

#define wait_until(condition)                                           \
  G_STMT_START {                                                        \
    gint64 deadline = g_get_monotonic_time () + 30 * G_USEC_PER_SEC;    \
    while (!(condition))                                                \
      {                                                                 \
        if (g_get_monotonic_time () > deadline)                         \
          g_error ("Timed out waiting for: %s", #condition);            \
        g_main_context_iteration (NULL, TRUE);                          \
      }                                                                 \
  } G_STMT_END

static void
settle (void)
{
  gint64 deadline = g_get_monotonic_time () + G_USEC_PER_SEC / 2;

  while (g_get_monotonic_time () < deadline)
    g_main_context_iteration (NULL, TRUE);
}

/* ---------------------------------------------------------------------------------------------------- */
/* The web browser: these take the place of GIO's. */

void
g_app_info_launch_default_for_uri_async (const char          *uri,
                                         GAppLaunchContext   *context,
                                         GCancellable        *cancellable,
                                         GAsyncReadyCallback  callback,
                                         gpointer             user_data)
{
  g_set_str (&browser_uri, uri);
  if (callback != NULL)
    {
      g_autoptr(GTask) task = g_task_new (NULL, cancellable, callback, user_data);

      g_task_return_boolean (task, TRUE);
    }
}

gboolean
g_app_info_launch_default_for_uri_finish (GAsyncResult  *result,
                                          GError       **error)
{
  return g_task_propagate_boolean (G_TASK (result), error);
}

static char *
dup_query_value (const char *uri, const char *key)
{
  g_autoptr(GUri) parsed = g_uri_parse (uri, G_URI_FLAGS_ENCODED, NULL);
  g_autoptr(GHashTable) query = NULL;

  g_assert_nonnull (parsed);
  query = g_uri_parse_params (g_uri_get_query (parsed), -1, "&", G_URI_PARAMS_WWW_FORM, NULL);
  g_assert_nonnull (query);
  return g_strdup (g_hash_table_lookup (query, key));
}

static void
on_redirected (GObject *source, GAsyncResult *result, gpointer user_data)
{
  g_autoptr(GBytes) body = soup_session_send_and_read_finish (SOUP_SESSION (source), result, NULL);
}

/* The sign-in page sends the person back to the loopback listener. */
static void
browser_returns (const char *answer)
{
  g_autofree char *scope = NULL;
  g_autofree char *redirect = NULL;
  g_autofree char *state = NULL;
  g_autofree char *escaped_state = NULL;
  g_autofree char *escaped_issuer = NULL;
  g_autofree char *uri = NULL;
  g_autoptr(SoupMessage) message = NULL;

  wait_until (browser_uri != NULL);
  scope = dup_query_value (browser_uri, "scope");
  if (strstr (scope, ":device:") != NULL)
    g_set_str (&device, strstr (scope, ":device:") + strlen (":device:"));
  redirect = dup_query_value (browser_uri, "redirect_uri");
  state = dup_query_value (browser_uri, "state");
  escaped_state = g_uri_escape_string (state, NULL, FALSE);
  escaped_issuer = g_uri_escape_string (issuer, NULL, FALSE);
  uri = g_strdup_printf ("%s?%s&state=%s&iss=%s", redirect, answer, escaped_state, escaped_issuer);
  message = soup_message_new (SOUP_METHOD_GET, uri);
  soup_session_send_and_read_async (browser, message, G_PRIORITY_DEFAULT, NULL, on_redirected, NULL);
}

/* ---------------------------------------------------------------------------------------------------- */
/* The fake server, in a thread of its own: some requests are synchronous. */

static void
answer (SoupServerMessage *message, guint status, const char *json)
{
  soup_server_message_set_status (message, status, NULL);
  soup_server_message_set_response (message, "application/json", SOUP_MEMORY_COPY, json, strlen (json));
}

static void
on_request (SoupServer        *server,
            SoupServerMessage *message,
            const char        *path,
            GHashTable        *query,
            gpointer           user_data)
{
  g_autofree char *json = NULL;

  if (g_str_equal (path, "/_matrix/client/v1/auth_metadata")
      || g_str_equal (path, "/.well-known/oauth-authorization-server"))
    {
      json = g_strdup_printf ("{\"issuer\": \"%s\","
                              " \"authorization_endpoint\": \"%sauthorize\","
                              " \"token_endpoint\": \"%stoken\","
                              " \"registration_endpoint\": \"%sregister\","
                              " \"scopes_supported\": [\"" GOA_MAIL_OAUTH_SCOPE "\"],"
                              " \"response_types_supported\": [\"code\"],"
                              " \"grant_types_supported\": [\"authorization_code\", \"refresh_token\"],"
                              " \"token_endpoint_auth_methods_supported\": [\"none\"],"
                              " \"code_challenge_methods_supported\": [\"S256\"],"
                              " \"authorization_response_iss_parameter_supported\": true}",
                              issuer, issuer, issuer, issuer);
      answer (message, 200, json);
    }
  else if (g_str_equal (path, "/register"))
    answer (message, 201, "{\"client_id\": \"client\"}");
  else if (g_str_equal (path, "/token"))
    answer (message, 200, "{\"access_token\": \"access\", \"refresh_token\": \"refresh\","
                          " \"token_type\": \"Bearer\", \"expires_in\": 3600}");
  else if (g_str_equal (path, "/_matrix/client/v3/account/whoami"))
    {
      /* Set before the redirect, which this request follows. */
      json = g_strdup_printf ("{\"user_id\": \"@alice:example.org\", \"device_id\": \"%s\"}", device);
      answer (message, 200, json);
    }
  else if (g_str_equal (path, "/nc/index.php/login/v2") && !g_atomic_int_get (&nextcloud_broken))
    {
      json = g_strdup_printf ("{\"login\": \"%s/nc/login\","
                              " \"poll\": {\"endpoint\": \"%s/nc/poll\", \"token\": \"t\"}}",
                              base, base);
      answer (message, 200, json);
    }
  else if (g_str_equal (path, "/nc/poll"))
    {
      json = g_strdup_printf ("{\"server\": \"%s/nc\", \"loginName\": \"alice\","
                              " \"appPassword\": \"secret\"}", base);
      answer (message, 200, json);
    }
  else
    answer (message, 500, "{}");
}

static gpointer
serve (gpointer user_data)
{
  GAsyncQueue *ready = user_data;
  g_autoptr(GMainContext) context = g_main_context_new ();
  g_autoptr(GMainLoop) loop = g_main_loop_new (context, FALSE);
  g_autoptr(GError) error = NULL;
  SoupServer *server;
  GSList *uris;

  g_main_context_push_thread_default (context);
  server = soup_server_new (NULL, NULL);
  soup_server_add_handler (server, NULL, on_request, NULL, NULL);
  soup_server_listen_local (server, 0, SOUP_SERVER_LISTEN_IPV4_ONLY, &error);
  g_assert_no_error (error);
  uris = soup_server_get_uris (server);
  g_async_queue_push (ready, g_strdup_printf ("http://127.0.0.1:%d", g_uri_get_port (uris->data)));
  g_slist_free_full (uris, (GDestroyNotify) g_uri_unref);
  g_main_loop_run (loop);
  return NULL;
}

/* ---------------------------------------------------------------------------------------------------- */
/* The fake goa-daemon */

static GDBusObjectManagerServer *objects;

static gboolean
on_add_account (GoaManager            *manager,
                GDBusMethodInvocation *invocation,
                const char            *provider,
                const char            *identity,
                const char            *presentation_identity,
                GVariant              *credentials,
                GVariant              *details,
                gpointer               user_data)
{
  g_autofree char *path = g_strdup_printf ("/org/gnome/OnlineAccounts/Accounts/account_%u", ++n_add_calls);
  g_autoptr(GoaObjectSkeleton) object = goa_object_skeleton_new (path);
  g_autoptr(GoaAccount) account = goa_account_skeleton_new ();

  g_clear_pointer (&added_details, g_variant_unref);
  added_details = g_variant_ref (details);
  goa_account_set_provider_type (account, provider);
  goa_account_set_identity (account, identity);
  goa_object_skeleton_set_account (object, account);
  g_dbus_object_manager_server_export (objects, G_DBUS_OBJECT_SKELETON (object));
  goa_manager_complete_add_account (manager, invocation, path);
  return TRUE;
}

static void
on_name_acquired (GDBusConnection *connection, const char *name, gpointer user_data)
{
  *(gboolean *) user_data = TRUE;
}

static void
on_client (GObject *source, GAsyncResult *result, gpointer user_data)
{
  g_autoptr(GError) error = NULL;

  client = goa_client_new_finish (result, &error);
  g_assert_no_error (error);
}

static void
start_daemon (void)
{
  g_autoptr(GError) error = NULL;
  GDBusConnection *bus = g_bus_get_sync (G_BUS_TYPE_SESSION, NULL, &error);
  GoaObjectSkeleton *object = goa_object_skeleton_new ("/org/gnome/OnlineAccounts/Manager");
  GoaManager *manager = goa_manager_skeleton_new ();
  gboolean owned = FALSE;

  g_assert_no_error (error);
  g_signal_connect (manager, "handle-add-account", G_CALLBACK (on_add_account), NULL);
  goa_object_skeleton_set_manager (object, manager);
  objects = g_dbus_object_manager_server_new ("/org/gnome/OnlineAccounts");
  g_dbus_object_manager_server_export (objects, G_DBUS_OBJECT_SKELETON (object));
  g_dbus_object_manager_server_set_connection (objects, bus);
  g_bus_own_name_on_connection (bus, "org.gnome.OnlineAccounts", G_BUS_NAME_OWNER_FLAGS_NONE,
                                on_name_acquired, NULL, &owned, NULL);
  wait_until (owned);
  goa_client_new (NULL, on_client, NULL);
  wait_until (client != NULL);
}

/* ---------------------------------------------------------------------------------------------------- */
/* The widgets */

typedef gboolean (*Match) (GtkWidget *widget, const char *text);

static gboolean
is_row (GtkWidget *widget, const char *title)
{
  return ADW_IS_ENTRY_ROW (widget)
         && g_str_equal (adw_preferences_row_get_title (ADW_PREFERENCES_ROW (widget)), title);
}

static gboolean
is_type (GtkWidget *widget, const char *type_name)
{
  return g_str_equal (G_OBJECT_TYPE_NAME (widget), type_name);
}

static GtkWidget *
find_in (GtkWidget *widget, Match match, const char *text)
{
  if (match (widget, text))
    return widget;
  for (GtkWidget *child = gtk_widget_get_first_child (widget);
       child != NULL;
       child = gtk_widget_get_next_sibling (child))
    {
      GtkWidget *found = find_in (child, match, text);

      if (found != NULL)
        return found;
    }
  return NULL;
}

static GtkWidget *
find (Match match, const char *text)
{
  return find_in (window, match, text);
}

static GtkWidget *
dialog (void)
{
  return find (is_type, "GoaProviderDialog");
}

static int
state (void)
{
  int value;

  g_object_get (dialog (), "state", &value, NULL);
  return value;
}

static GtkWidget *
sign_in_button (void)
{
  return adw_dialog_get_default_widget (ADW_DIALOG (dialog ()));
}

static gboolean
can_sign_in (void)
{
  return dialog () != NULL && sign_in_button () != NULL
         && gtk_widget_get_sensitive (sign_in_button ());
}

/* Matrix and mail have a button, Nextcloud and Microsoft 365 an
 * authentication button.
 */
static void
sign_in (void)
{
  GtkWidget *button = sign_in_button ();

  g_assert_true (gtk_widget_get_sensitive (button));
  if (is_type (button, "GoaAuthflowButton"))
    g_signal_emit_by_name (button, "link-activated");
  else if (ADW_IS_BUTTON_ROW (button))
    g_signal_emit_by_name (button, "activated");
  else
    g_signal_emit_by_name (button, "clicked");
}

static void
assert_field (const char *title, const char *value, gboolean editable)
{
  GtkWidget *row = find (is_row, title);

  g_assert_nonnull (row);
  g_assert_cmpstr (gtk_editable_get_text (GTK_EDITABLE (row)), ==, value);
  g_assert_cmpint (gtk_editable_get_editable (GTK_EDITABLE (row)), ==, editable);
}

/* ---------------------------------------------------------------------------------------------------- */

static void
on_added (GObject *source, GAsyncResult *result, gpointer user_data)
{
  added = goa_provider_add_account_finish (GOA_PROVIDER (source), result, &failure);
  finished = TRUE;
}

static GoaAccountPreset *
new_preset (void)
{
  GoaAccountPreset *preset = g_new0 (GoaAccountPreset, 1);

  preset->group = g_strdup (GROUP);
  preset->address = g_strdup (GROUP);
  return preset;
}

static GoaAccountPreset *
matrix_preset (const char *expected_issuer)
{
  GoaAccountPreset *preset = new_preset ();

  preset->server = g_strdup (base);
  preset->issuer = g_strdup (expected_issuer);
  preset->user_id = g_strdup ("@alice:example.org");
  return preset;
}

static GoaAccountPreset *
mail_preset (const char *mail_issuer)
{
  GoaAccountPreset *preset = new_preset ();

  preset->issuer = g_strdup (mail_issuer);
  preset->imap_host = g_strdup ("127.0.0.1");
  preset->smtp_host = g_strdup ("127.0.0.1");
  return preset;
}

static GoaAccountPreset *
nextcloud_preset (void)
{
  GoaAccountPreset *preset = new_preset ();

  preset->server = g_strconcat (base, "/nc", NULL);
  return preset;
}

static void
start (const char *provider_type, GoaAccountPreset *preset)
{
  g_autoptr(GoaProvider) provider = goa_provider_get_for_provider_type (provider_type);

  g_assert_nonnull (provider);
  finished = FALSE;
  g_clear_object (&added);
  g_clear_error (&failure);
  g_clear_pointer (&browser_uri, g_free);
  g_clear_pointer (&added_details, g_variant_unref);
  if (preset != NULL)
    goa_account_preset_offer (G_OBJECT (provider), preset);
  goa_provider_add_account (provider, client, window, NULL, on_added, NULL);
}

static void
close_dialog (void)
{
  if (dialog () != NULL)
    {
      /* See test-tuta-dialog.c. */
      settle ();
      adw_dialog_close (ADW_DIALOG (dialog ()));
    }
  wait_until (finished);
  wait_until (dialog () == NULL);
}

static void
assert_added_in_group (const char *group)
{
  const char *value = NULL;

  wait_until (finished);
  g_assert_no_error (failure);
  g_assert_nonnull (added);
  g_assert_nonnull (added_details);
  g_variant_lookup (added_details, "Group", "&s", &value);
  g_assert_cmpstr (value, ==, group);
  wait_until (dialog () == NULL);
}

/* The flow is over, with its reason, and nothing was made: the group can
 * offer the member again.
 */
static void
assert_failed (GQuark domain, int code)
{
  wait_until (finished);
  g_assert_nonnull (failure);
  g_assert_false (g_error_matches (failure, GOA_ERROR, GOA_ERROR_DIALOG_DISMISSED));
  if (domain != 0)
    g_assert_error (failure, domain, code);
  g_assert_null (added);
  g_assert_null (added_details);
  wait_until (dialog () == NULL);
}

/* ---------------------------------------------------------------------------------------------------- */

static void
test_matrix (void)
{
  g_autofree char *hint = NULL;

  start ("matrix", matrix_preset (issuer));
  wait_until (can_sign_in ());
  assert_field ("_Matrix ID", base, FALSE);
  sign_in ();
  browser_returns ("code=abc");
  hint = dup_query_value (browser_uri, "login_hint");
  g_assert_cmpstr (hint, ==, "mxid:@alice:example.org");
  assert_added_in_group (GROUP);
}

static void
test_matrix_refused (void)
{
  start ("matrix", matrix_preset (issuer));
  wait_until (can_sign_in ());
  sign_in ();
  browser_returns ("error=access_denied");
  assert_failed (G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED);
}

static void
test_matrix_another_issuer (void)
{
  start ("matrix", matrix_preset ("http://127.0.0.1:1/"));
  wait_until (can_sign_in ());
  sign_in ();
  assert_failed (G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED);
  g_assert_null (browser_uri);
}

/* The preset takes it, the dialog would not. */
static void
test_matrix_unusable (void)
{
  GoaAccountPreset *preset = matrix_preset (issuer);

  g_set_str (&preset->server, "HTTPS://matrix.example.org/");
  start ("matrix", preset);
  assert_failed (G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT);
}

static void
test_mail (void)
{
  start ("mail_oauth", mail_preset (issuer));
  wait_until (can_sign_in ());
  assert_field ("_Email Address", GROUP, FALSE);
  assert_field ("Sign-in _Service", issuer, FALSE);
  assert_field ("_IMAP Server", "127.0.0.1", FALSE);
  assert_field ("S_MTP Server", "127.0.0.1", FALSE);
  assert_field ("Calendar (CalDAV)", "", FALSE);
  assert_field ("Contacts (CardDAV)", "", FALSE);
  sign_in ();
  browser_returns ("code=abc");
  assert_added_in_group (GROUP);
}

static void
test_mail_refused (void)
{
  start ("mail_oauth", mail_preset (issuer));
  wait_until (can_sign_in ());
  sign_in ();
  browser_returns ("error=access_denied");
  assert_failed (0, 0);
}

/* Each passes the preset's https check and is refused by the dialog's. */
static void
test_mail_unusable (void)
{
  const char *issuers[] = {
    "https://auth.example.org/?tenant=1", "https://auth.example.org/#a",
    "https://user@auth.example.org/", "https://auth.example.org/a/%2e%2e/b",
  };
  GoaAccountPreset *preset;

  for (gsize i = 0; i < G_N_ELEMENTS (issuers); i++)
    {
      start ("mail_oauth", mail_preset (issuers[i]));
      assert_failed (G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT);
    }

  preset = mail_preset (issuer);
  preset->caldav_uri = g_strdup ("https://dav.example.org/a%2f..%2fb");
  start ("mail_oauth", preset);
  assert_failed (G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT);

  preset = mail_preset (issuer);
  g_set_str (&preset->address, "alice");
  start ("mail_oauth", preset);
  assert_failed (G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT);
}

static void
test_nextcloud (void)
{
  g_autofree char *server = g_strconcat (base, "/nc", NULL);

  start ("owncloud", nextcloud_preset ());
  wait_until (can_sign_in ());
  assert_field ("_Server Address", server, FALSE);
  sign_in ();
  assert_added_in_group (GROUP);
}

static void
test_nextcloud_no_answer (void)
{
  g_atomic_int_set (&nextcloud_broken, TRUE);
  start ("owncloud", nextcloud_preset ());
  assert_failed (GOA_ERROR, GOA_ERROR_NOT_SUPPORTED);
  g_atomic_int_set (&nextcloud_broken, FALSE);
}

static const char *
fake_token_uri (GoaOAuth2Provider *provider)
{
  static char *uri = NULL;

  if (uri == NULL)
    uri = g_strconcat (issuer, "token", NULL);
  return uri;
}

static char *
fake_identity (GoaOAuth2Provider  *provider,
               const char         *access_token,
               char              **out_presentation_identity,
               GCancellable       *cancellable,
               GError            **error)
{
  *out_presentation_identity = g_strdup (GROUP);
  return g_strdup (GROUP);
}

static void
on_responded (GObject *source, GAsyncResult *result, gpointer user_data)
{
  g_autoptr(GVariant) reply = g_dbus_connection_call_finish (G_DBUS_CONNECTION (source), result, NULL);
}

/* Microsoft's sign-in, token and identity services are the only fakes: the
 * dialog, the provider and its OAuth2 base are the real ones.
 */
static void
test_microsoft (void)
{
  g_autoptr(GoaProvider) provider = goa_provider_get_for_provider_type ("ms_graph");
  GoaOAuth2ProviderClass *klass = GOA_OAUTH2_PROVIDER_GET_CLASS (provider);
  g_autoptr(GDBusConnection) bus = g_bus_get_sync (G_BUS_TYPE_SESSION, NULL, NULL);
  g_autofree char *redirect = NULL;
  g_autofree char *response = NULL;

  klass->get_token_uri = fake_token_uri;
  klass->get_identity_sync = fake_identity;

  start ("ms_graph", new_preset ());
  wait_until (can_sign_in ());
  sign_in ();
  wait_until (browser_uri != NULL);
  redirect = dup_query_value (browser_uri, "redirect_uri");
  response = g_strconcat (redirect, "?code=abc", NULL);
  /* What the browser's redirect to goa-oauth2: ends in. */
  g_dbus_connection_call (bus, "org.gnome.OnlineAccounts.OAuth2", "/org/gnome/OnlineAccounts/OAuth2",
                          "org.gnome.OnlineAccounts.OAuth2", "Response",
                          g_variant_new ("(ss)", "client", response), NULL,
                          G_DBUS_CALL_FLAGS_NONE, -1, NULL, on_responded, NULL);
  assert_added_in_group (GROUP);
}

/* Without a preset, a dialog is as it was: the person types, and a failed
 * sign-in leaves it open.
 */
static void
test_no_preset (void)
{
  start ("matrix", NULL);
  wait_until (dialog () != NULL);
  assert_field ("_Matrix ID", "", TRUE);
  close_dialog ();
  g_assert_error (failure, GOA_ERROR, GOA_ERROR_DIALOG_DISMISSED);

  start ("mail_oauth", NULL);
  wait_until (dialog () != NULL);
  assert_field ("_Email Address", "", TRUE);
  gtk_editable_set_text (GTK_EDITABLE (find (is_row, "_Email Address")), "bob@example.org");
  gtk_editable_set_text (GTK_EDITABLE (find (is_row, "Sign-in _Service")), issuer);
  gtk_editable_set_text (GTK_EDITABLE (find (is_row, "_IMAP Server")), "127.0.0.1");
  gtk_editable_set_text (GTK_EDITABLE (find (is_row, "S_MTP Server")), "127.0.0.1");
  wait_until (can_sign_in ());
  sign_in ();
  browser_returns ("error=access_denied");
  wait_until (state () != DIALOG_BUSY);
  g_assert_cmpint (state (), ==, DIALOG_ERROR);
  g_assert_false (finished);
  close_dialog ();
}

int
main (int argc, char **argv)
{
  GTestDBus *test_bus;
  g_autoptr(GAsyncQueue) ready = g_async_queue_new ();
  g_autofree char *dbus_daemon = g_find_program_in_path ("dbus-daemon");
  g_autofree char *config_home = NULL;
  g_autofree char *display = NULL;

  g_test_init (&argc, &argv, NULL);
  /* The toolkit's warnings differ from one system to the next. */
  g_log_set_always_fatal (G_LOG_LEVEL_CRITICAL | G_LOG_FATAL_MASK);
  if (dbus_daemon == NULL)
    {
      g_printerr ("skipped: no dbus-daemon\n");
      return 77;
    }

  config_home = g_dir_make_tmp ("goa-preset-XXXXXX", NULL);
  g_setenv ("XDG_CONFIG_HOME", config_home, TRUE);
  display = g_strdup (g_getenv ("DISPLAY"));
  test_bus = g_test_dbus_new (G_TEST_DBUS_NONE);
  g_test_dbus_up (test_bus);
  /* It unsets this, so that nothing starts on the person's bus. */
  if (display != NULL)
    g_setenv ("DISPLAY", display, TRUE);
  if (!gtk_init_check ())
    {
      g_printerr ("skipped: no display\n");
      return 77;
    }
  adw_init ();

  g_thread_new ("server", serve, ready);
  base = g_async_queue_pop (ready);
  issuer = g_strconcat (base, "/", NULL);
  browser = soup_session_new ();
  start_daemon ();
  /* So that a wait ends even when nothing happens. */
  g_timeout_add (50, on_tick, NULL);

  window = adw_window_new ();
  gtk_window_set_default_size (GTK_WINDOW (window), 800, 700);
  gtk_window_present (GTK_WINDOW (window));

  g_test_add_func ("/preset-dialog/matrix", test_matrix);
  g_test_add_func ("/preset-dialog/matrix-refused", test_matrix_refused);
  g_test_add_func ("/preset-dialog/matrix-another-issuer", test_matrix_another_issuer);
  g_test_add_func ("/preset-dialog/matrix-unusable", test_matrix_unusable);
  g_test_add_func ("/preset-dialog/mail", test_mail);
  g_test_add_func ("/preset-dialog/mail-refused", test_mail_refused);
  g_test_add_func ("/preset-dialog/mail-unusable", test_mail_unusable);
  g_test_add_func ("/preset-dialog/nextcloud", test_nextcloud);
  g_test_add_func ("/preset-dialog/nextcloud-no-answer", test_nextcloud_no_answer);
  g_test_add_func ("/preset-dialog/microsoft", test_microsoft);
  g_test_add_func ("/preset-dialog/no-preset", test_no_preset);
  /* The bus is not taken down: that waits for every reference to its
   * connections. It ends with this process.
   */
  return g_test_run ();
}
