/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */

/*
 * Drives the dialog of the Tuta provider as a person would, against the
 * goa-daemon and the fake helper that test-tuta-daemon.py runs. It goes
 * through the public API of the providers and looks the dialog's widgets up
 * by their titles. test-tuta-daemon.py checks what the helper was asked.
 *
 * Usage: test-tuta-dialog SCENARIO
 * It needs a display, and the helper's log in $FAKE_TUTA_LOG.
 */

#include "config.h"

#include <string.h>

#include <adwaita.h>
#include <goabackend/goabackend.h>

#define ADDRESS_ROW "Tuta _Address"
#define PASSWORD_ROW "_Password"
#define CODE_ROW "Authenticator _Code"
#define SECURITY_KEYS "Security keys do not work yet. A second factor has to be " \
                      "a code from an authenticator app."

/* GoaDialogState is not public: these are its values. */
enum { DIALOG_IDLE, DIALOG_READY, DIALOG_BUSY, DIALOG_ERROR, DIALOG_DONE };

static GoaClient *client;
static GoaProvider *provider;
/* The dialog's parent, as the Settings window is. */
static GtkWidget *window;

/* What the provider answered. */
static gboolean finished;
static GoaObject *added;
static GError *failure;

/* ---------------------------------------------------------------------------------------------------- */
/* Waiting */

static gboolean
on_tick (gpointer user_data)
{
  return G_SOURCE_CONTINUE;
}

#define wait_until(condition)                                           \
  G_STMT_START {                                                        \
    gint64 deadline = g_get_monotonic_time () + 20 * G_USEC_PER_SEC;    \
    while (!(condition))                                                \
      {                                                                 \
        if (g_get_monotonic_time () > deadline)                         \
          g_error ("Timed out waiting for: %s", #condition);            \
        g_main_context_iteration (NULL, TRUE);                          \
      }                                                                 \
  } G_STMT_END

/* Long enough for a helper to be started and asked something. */
static void
settle (void)
{
  gint64 deadline = g_get_monotonic_time () + G_USEC_PER_SEC;

  while (g_get_monotonic_time () < deadline)
    g_main_context_iteration (NULL, TRUE);
}

static gboolean
asked (const char *op)
{
  g_autofree char *log = NULL;
  g_autofree char *needle = g_strdup_printf ("\"op\": \"%s\"", op);

  return g_file_get_contents (g_getenv ("FAKE_TUTA_LOG"), &log, NULL, NULL)
         && strstr (log, needle) != NULL;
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
is_label (GtkWidget *widget, const char *text)
{
  return GTK_IS_LABEL (widget) && g_str_equal (gtk_label_get_label (GTK_LABEL (widget)), text);
}

static gboolean
is_dialog (GtkWidget *widget, const char *unused)
{
  return ADW_IS_DIALOG (widget);
}

static gboolean
is_banner (GtkWidget *widget, const char *unused)
{
  return ADW_IS_BANNER (widget);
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
  GListModel *windows = gtk_window_get_toplevels ();

  for (guint i = 0; i < g_list_model_get_n_items (windows); i++)
    {
      g_autoptr(GtkWidget) window = g_list_model_get_item (windows, i);
      GtkWidget *found = find_in (window, match, text);

      if (found != NULL)
        return found;
    }
  return NULL;
}

static GtkWidget *
row (const char *title)
{
  GtkWidget *found = find (is_row, title);

  g_assert_nonnull (found);
  return found;
}

static void
type (const char *title, const char *text)
{
  gtk_editable_set_text (GTK_EDITABLE (row (title)), text);
}

static int
state (void)
{
  int value;

  g_object_get (find (is_dialog, NULL), "state", &value, NULL);
  return value;
}

static GtkWidget *
sign_in_button (void)
{
  return adw_dialog_get_default_widget (ADW_DIALOG (find (is_dialog, NULL)));
}

static gboolean
code_shown (void)
{
  GtkWidget *group = gtk_widget_get_ancestor (row (CODE_ROW), ADW_TYPE_PREFERENCES_GROUP);

  return gtk_widget_get_visible (group);
}

static void
sign_in (void)
{
  g_assert_true (gtk_widget_get_sensitive (sign_in_button ()));
  /* Not gtk_widget_activate(): a button then waits before it is clicked. */
  g_signal_emit_by_name (sign_in_button (), "clicked");
}

/* Signs in and waits for the dialog to show the error. */
static void
sign_in_fails (const char *message)
{
  GtkWidget *banner;

  sign_in ();
  wait_until (state () != DIALOG_BUSY);
  g_assert_cmpint (state (), ==, DIALOG_ERROR);
  banner = find (is_banner, NULL);
  g_assert_true (adw_banner_get_revealed (ADW_BANNER (banner)));
  g_assert_cmpstr (adw_banner_get_title (ADW_BANNER (banner)), ==, message);
}

static void
sign_in_asks_for_the_code (void)
{
  sign_in ();
  wait_until (state () != DIALOG_BUSY);
  g_assert_cmpint (state (), ==, DIALOG_IDLE);
  g_assert_true (code_shown ());
  g_assert_false (gtk_widget_get_sensitive (sign_in_button ()));
}

static void
close_dialog (void)
{
  /* As a person would, only once the dialog is on the screen. Without a
   * closing animation, libadwaita emits "closed" from within the close, and
   * upstream's goa_provider_task_run_in_dialog() then closes the dialog again
   * from there, which trips an assertion.
   */
  settle ();
  adw_dialog_close (ADW_DIALOG (find (is_dialog, NULL)));
  wait_until (finished);
  g_assert_error (failure, GOA_ERROR, GOA_ERROR_DIALOG_DISMISSED);
}

/* ---------------------------------------------------------------------------------------------------- */

static void
on_added (GObject *source, GAsyncResult *result, gpointer user_data)
{
  added = goa_provider_add_account_finish (provider, result, &failure);
  finished = TRUE;
}

static void
on_refreshed (GObject *source, GAsyncResult *result, gpointer user_data)
{
  goa_provider_refresh_account_finish (provider, result, &failure);
  finished = TRUE;
}

static void
open_add (void)
{
  goa_provider_add_account (provider, client, window, NULL, on_added, NULL);
  wait_until (find (is_dialog, NULL) != NULL);

  g_assert_nonnull (find (is_label, SECURITY_KEYS));
  g_assert_false (code_shown ());
  g_assert_false (gtk_widget_get_sensitive (sign_in_button ()));
}

/* Signing in again to the one account there is. */
static void
open_again (void)
{
  GList *accounts = goa_client_get_accounts (client);

  g_assert_cmpuint (g_list_length (accounts), ==, 1);
  goa_provider_refresh_account (provider, client, accounts->data, window, NULL, on_refreshed, NULL);
  g_list_free_full (accounts, g_object_unref);
  wait_until (find (is_dialog, NULL) != NULL);

  /* The address is the account's: it is not asked for. */
  g_assert_null (find (is_row, ADDRESS_ROW));
}

static void
fill (const char *address, const char *password)
{
  type (ADDRESS_ROW, address);
  type (PASSWORD_ROW, password);
}

static void
assert_added (const char *address)
{
  wait_until (finished);
  g_assert_no_error (failure);
  g_assert_cmpstr (goa_account_get_identity (goa_object_peek_account (added)), ==, address);
}

/* ---------------------------------------------------------------------------------------------------- */

static void
run (const char *scenario)
{
  if (g_str_equal (scenario, "second-factor"))
    {
      open_add ();
      fill (" 2fa@tuta.example ", "right password");
      sign_in_asks_for_the_code ();
      type (CODE_ROW, "000000");
      sign_in_fails ("Enter the code from the authenticator app");
      type (CODE_ROW, " 123456 ");
      sign_in ();
      assert_added ("2fa@tuta.example");
      settle ();
    }
  else if (g_str_equal (scenario, "another-address"))
    {
      open_add ();
      fill ("2fa@tuta.example", "right password");
      sign_in_asks_for_the_code ();
      type (CODE_ROW, "123");
      /* The code was asked for the other account. */
      type (ADDRESS_ROW, "ada@tuta.example");
      g_assert_false (code_shown ());
      g_assert_cmpstr (gtk_editable_get_text (GTK_EDITABLE (row (CODE_ROW))), ==, "");
      sign_in ();
      assert_added ("ada@tuta.example");
      wait_until (asked ("cancel_sign_in"));
      settle ();
    }
  else if (g_str_equal (scenario, "close-at-the-code"))
    {
      open_add ();
      fill ("2fa@tuta.example", "right password");
      sign_in_asks_for_the_code ();
      close_dialog ();
      wait_until (asked ("cancel_sign_in"));
    }
  else if (g_str_equal (scenario, "close-while-signing-in"))
    {
      open_add ();
      fill ("slow@tuta.example", "right password");
      sign_in ();
      wait_until (asked ("login"));
      g_assert_cmpint (state (), ==, DIALOG_BUSY);
      close_dialog ();
      wait_until (asked ("revoke"));
    }
  else if (g_str_equal (scenario, "errors"))
    {
      open_add ();
      fill ("ada@tuta.example", "wrong password");
      sign_in_fails ("Tuta refused the address or password");
      fill ("old@tuta.example", "right password");
      sign_in_fails ("Tuta no longer accepts this version. Update the system");
      fill ("key@tuta.example", "right password");
      sign_in_fails ("Security keys do not work yet. Use an account with an authenticator app");
      close_dialog ();
      settle ();
    }
  else if (g_str_equal (scenario, "duplicate"))
    {
      open_add ();
      fill ("ada@tuta.example", "right password");
      sign_in ();
      wait_until (finished);
      g_assert_error (failure, GOA_ERROR, GOA_ERROR_ACCOUNT_EXISTS);
      settle ();
    }
  else if (g_str_equal (scenario, "not-added"))
    {
      open_add ();
      fill ("ada@tuta.example", "right password");
      sign_in ();
      wait_until (finished);
      g_assert_nonnull (failure);
      g_assert_null (added);
      wait_until (asked ("revoke"));
    }
  else if (g_str_equal (scenario, "again"))
    {
      open_again ();
      type (PASSWORD_ROW, "right password");
      sign_in ();
      wait_until (finished);
      g_assert_no_error (failure);
      wait_until (asked ("revoke"));
    }
  else if (g_str_equal (scenario, "again-close-at-the-code"))
    {
      open_again ();
      type (PASSWORD_ROW, "right password");
      sign_in_asks_for_the_code ();
      close_dialog ();
      wait_until (asked ("cancel_sign_in"));
      settle ();
    }
  else if (g_str_equal (scenario, "again-close-while-signing-in"))
    {
      open_again ();
      type (PASSWORD_ROW, "right password");
      sign_in ();
      wait_until (asked ("login"));
      close_dialog ();
      wait_until (asked ("revoke"));
      settle ();
    }
  else
    {
      g_error ("No scenario %s", scenario);
    }
}

int
main (int argc, char **argv)
{
  g_autoptr(GError) error = NULL;

  g_assert_cmpint (argc, ==, 2);
  adw_init ();

  client = goa_client_new_sync (NULL, &error);
  g_assert_no_error (error);
  provider = goa_provider_get_for_provider_type ("tuta");
  g_assert_nonnull (provider);
  /* So that a wait ends even when nothing happens. */
  g_timeout_add (50, on_tick, NULL);

  window = adw_window_new ();
  gtk_window_present (GTK_WINDOW (window));

  run (argv[1]);
  return 0;
}
