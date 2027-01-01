/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */

#include "config.h"

#include <string.h>

#include "goatutahelper.h"

/* The helper gives each operation 90 seconds, and it needs time to start. */
#define TIMEOUT_MS 100000

struct _GoaTutaHelper
{
  GMutex lock;
  char *path;
  char *email;
  guint timeout_ms;

  /* The helper in serve mode, or NULL until a request needs one. */
  GSubprocess *process;
  GDataInputStream *replies;

  /* Credentials: never logged, never given to a caller of call(). */
  JsonNode *session;
  JsonNode *pending_session;
  /* To tell that the password changed while a sign-in waits, without
   * keeping the password: its HMAC with a key made for this sign-in. */
  char *pending_key;
  char *pending_digest;
};

G_DEFINE_QUARK (goa-tuta-error-quark, goa_tuta_error)

GoaTutaHelper *
goa_tuta_helper_new (const char *path,
                     const char *email)
{
  GoaTutaHelper *self = g_new0 (GoaTutaHelper, 1);

  g_mutex_init (&self->lock);
  self->path = g_strdup (path);
  self->email = g_strdup (email);
  self->timeout_ms = TIMEOUT_MS;
  return self;
}

static void
forget_pending (GoaTutaHelper *self)
{
  g_clear_pointer (&self->pending_session, json_node_unref);
  g_clear_pointer (&self->pending_key, g_free);
  g_clear_pointer (&self->pending_digest, g_free);
}

static void
stop (GoaTutaHelper *self)
{
  if (self->process != NULL)
    g_subprocess_force_exit (self->process);
  g_clear_object (&self->replies);
  g_clear_object (&self->process);
}

void
goa_tuta_helper_free (GoaTutaHelper *self)
{
  if (self == NULL)
    return;
  stop (self);
  g_clear_pointer (&self->session, json_node_unref);
  forget_pending (self);
  g_free (self->path);
  g_free (self->email);
  g_mutex_clear (&self->lock);
  g_free (self);
}

void
goa_tuta_helper_set_timeout (GoaTutaHelper *self,
                             guint          milliseconds)
{
  self->timeout_ms = milliseconds;
}

/* ---------------------------------------------------------------------------------------------------- */
/* One line to the helper and one line back */

typedef struct
{
  GDataInputStream *replies;
  GCancellable *cancellable;
  char *reply;
  GError *error;
  gboolean done;
} Exchange;

static void
on_reply (GObject      *source,
          GAsyncResult *result,
          gpointer      user_data)
{
  Exchange *exchange = user_data;

  exchange->reply = g_data_input_stream_read_line_finish_utf8 (exchange->replies, result,
                                                               NULL, &exchange->error);
  exchange->done = TRUE;
}

static void
on_written (GObject      *source,
            GAsyncResult *result,
            gpointer      user_data)
{
  Exchange *exchange = user_data;

  if (!g_output_stream_write_all_finish (G_OUTPUT_STREAM (source), result, NULL, &exchange->error))
    {
      exchange->done = TRUE;
      return;
    }
  g_data_input_stream_read_line_async (exchange->replies, G_PRIORITY_DEFAULT,
                                       exchange->cancellable, on_reply, exchange);
}

static gboolean
on_timeout (gpointer user_data)
{
  g_cancellable_cancel (user_data);
  return G_SOURCE_REMOVE;
}

static void
on_caller_cancelled (GCancellable *caller,
                     GCancellable *cancellable)
{
  g_cancellable_cancel (cancellable);
}

static void
set_failed (GError     **error,
            const char  *message)
{
  g_set_error_literal (error, GOA_TUTA_ERROR, GOA_TUTA_ERROR_FAILED, message);
}

/* Sends request and returns the helper's reply. */
static JsonObject *
exchange_lines (GoaTutaHelper  *self,
                JsonObject     *request,
                GCancellable   *caller,
                GError        **error)
{
  g_autoptr(GMainContext) context = g_main_context_new ();
  g_autoptr(GCancellable) cancellable = g_cancellable_new ();
  g_autoptr(GSource) timeout = g_timeout_source_new (self->timeout_ms);
  g_autoptr(JsonNode) node = json_node_init_object (json_node_alloc (), request);
  g_autofree char *json = json_to_string (node, FALSE);
  g_autofree char *line = g_strconcat (json, "\n", NULL);
  g_autofree char *reply = NULL;
  g_autoptr(JsonNode) parsed = NULL;
  Exchange exchange = { self->replies, cancellable, NULL, NULL, FALSE };
  gulong handler = 0;

  if (caller != NULL)
    handler = g_cancellable_connect (caller, G_CALLBACK (on_caller_cancelled), cancellable, NULL);

  g_main_context_push_thread_default (context);
  g_source_set_callback (timeout, on_timeout, cancellable, NULL);
  g_source_attach (timeout, context);
  g_output_stream_write_all_async (g_subprocess_get_stdin_pipe (self->process),
                                   line, strlen (line), G_PRIORITY_DEFAULT,
                                   cancellable, on_written, &exchange);
  while (!exchange.done)
    g_main_context_iteration (context, TRUE);
  g_source_destroy (timeout);
  g_main_context_pop_thread_default (context);

  if (caller != NULL)
    g_cancellable_disconnect (caller, handler);

  reply = exchange.reply;
  /* The reasons would be the system's words about a pipe. */
  g_clear_error (&exchange.error);
  if (reply != NULL)
    parsed = json_from_string (reply, NULL);
  if (parsed == NULL || !JSON_NODE_HOLDS_OBJECT (parsed))
    {
      /* The caller's cancellation also cancels ours: it is not a timeout. */
      if (g_cancellable_set_error_if_cancelled (caller, error))
        return NULL;
      set_failed (error, g_cancellable_is_cancelled (cancellable)
                         ? "The Tuta helper did not answer in time"
                         : "The Tuta helper failed");
      return NULL;
    }
  return json_node_dup_object (parsed);
}

static JsonObject *
object_member (JsonObject *object,
               const char *name)
{
  JsonNode *node = json_object_get_member (object, name);

  return node != NULL && JSON_NODE_HOLDS_OBJECT (node) ? json_node_get_object (node) : NULL;
}

static gboolean
start (GoaTutaHelper  *self,
       GCancellable   *cancellable,
       GError        **error)
{
  g_autoptr(JsonObject) serve = json_object_new ();
  g_autoptr(JsonObject) reply = NULL;
  const char *argv[] = { self->path, NULL };
  JsonObject *result;

  if (self->process != NULL)
    return TRUE;

  self->process = g_subprocess_newv (argv,
                                     G_SUBPROCESS_FLAGS_STDIN_PIPE | G_SUBPROCESS_FLAGS_STDOUT_PIPE,
                                     error);
  if (self->process == NULL)
    return FALSE;
  self->replies = g_data_input_stream_new (g_subprocess_get_stdout_pipe (self->process));

  json_object_set_int_member (serve, "version", 1);
  json_object_set_string_member (serve, "op", "serve");
  reply = exchange_lines (self, serve, cancellable, error);
  if (reply == NULL)
    {
      stop (self);
      return FALSE;
    }
  result = object_member (reply, "result");
  if (result == NULL || !json_object_get_boolean_member_with_default (result, "serving", FALSE))
    {
      stop (self);
      set_failed (error, "The Tuta helper is too old");
      return FALSE;
    }
  return TRUE;
}

/* The SDK's fixed codes, in words for the person. */
static void
set_helper_error (GError     **error,
                  const char  *code)
{
  if (g_str_equal (code, "login_failed"))
    g_set_error_literal (error, GOA_TUTA_ERROR, GOA_TUTA_ERROR_NOT_AUTHORIZED,
                         "Tuta refused the address or password");
  else if (g_str_equal (code, "session_revoked") || g_str_equal (code, "session_invalid")
           || g_str_equal (code, "resume_failed"))
    g_set_error_literal (error, GOA_TUTA_ERROR, GOA_TUTA_ERROR_NOT_AUTHORIZED,
                         "The Tuta session has ended. Sign in again");
  else if (g_str_equal (code, "unsupported_u2f") || g_str_equal (code, "unsupported_webauthn")
           || g_str_equal (code, "unsupported_second_factor"))
    g_set_error_literal (error, GOA_TUTA_ERROR, GOA_TUTA_ERROR_SECOND_FACTOR_UNSUPPORTED,
                         "Security keys do not work yet. Use an account with an authenticator app");
  else if (g_str_equal (code, "pending_session_expired"))
    g_set_error_literal (error, GOA_TUTA_ERROR, GOA_TUTA_ERROR_NOT_AUTHORIZED,
                         "The sign-in waited too long for its code. Sign in again");
  else if (g_str_equal (code, "client_outdated"))
    g_set_error_literal (error, GOA_TUTA_ERROR, GOA_TUTA_ERROR_UPDATE_NEEDED,
                         "Tuta no longer accepts this version. Update the system");
  else if (g_str_equal (code, "rate_limited"))
    g_set_error_literal (error, GOA_TUTA_ERROR, GOA_TUTA_ERROR_THROTTLED,
                         "Tuta asks to wait a few minutes");
  else
    g_set_error (error, GOA_TUTA_ERROR, GOA_TUTA_ERROR_FAILED, "Tuta request failed: %s",
                 strspn (code, "abcdefghijklmnopqrstuvwxyz0123456789_") == strlen (code)
                 ? code : "unknown");
}

static JsonObject *
new_request (const char *op,
             const char *session_member,
             JsonNode   *session)
{
  JsonObject *request = json_object_new ();

  json_object_set_int_member (request, "version", 1);
  json_object_set_string_member (request, "op", op);
  if (session != NULL)
    json_object_set_member (request, session_member, json_node_copy (session));
  return request;
}

/* The result of request, or NULL and, if the helper refused it, its code and
 * the waiting session the refusal carries, which lives as long as *reply_out.
 * A failed request is not sent again: it may have been done.
 */
static JsonObject *
send_request (GoaTutaHelper  *self,
              JsonObject     *request,
              const char    **code_out,
              JsonNode      **pending_out,
              GCancellable   *cancellable,
              GError        **error)
{
  g_autoptr(JsonObject) reply = NULL;
  JsonObject *result, *failure;
  const char *code;

  /* Before the helper is touched: nothing is sent for a caller that left. */
  if (g_cancellable_set_error_if_cancelled (cancellable, error))
    return NULL;
  if (!start (self, cancellable, error))
    return NULL;
  reply = exchange_lines (self, request, cancellable, error);
  if (reply == NULL)
    {
      stop (self);
      return NULL;
    }

  result = object_member (reply, "result");
  if (result != NULL)
    return json_object_ref (result);

  failure = object_member (reply, "error");
  code = failure != NULL ? json_object_get_string_member_with_default (failure, "code", NULL) : NULL;
  if (code == NULL)
    {
      stop (self);
      set_failed (error, "The Tuta helper failed");
      return NULL;
    }

  if (code_out != NULL)
    *code_out = g_intern_string (code);
  if (pending_out != NULL && object_member (failure, "pending_session") != NULL)
    *pending_out = json_node_copy (json_object_get_member (failure, "pending_session"));
  set_helper_error (error, code);
  return NULL;
}

/* Closes the waiting sign-in at Tuta and drops it. It is kept only when the
 * caller cancels, so that it can still be closed.
 */
static gboolean
cancel_pending (GoaTutaHelper  *self,
                GCancellable   *cancellable,
                GError        **error)
{
  g_autoptr(JsonObject) request = NULL;
  g_autoptr(JsonObject) result = NULL;
  g_autoptr(GError) local_error = NULL;

  if (self->pending_session == NULL)
    return TRUE;

  request = new_request ("cancel_sign_in", "pending_session", self->pending_session);
  result = send_request (self, request, NULL, NULL, cancellable, &local_error);
  if (!g_error_matches (local_error, G_IO_ERROR, G_IO_ERROR_CANCELLED))
    forget_pending (self);
  if (result != NULL)
    return TRUE;
  g_propagate_error (error, g_steal_pointer (&local_error));
  return FALSE;
}

/* ---------------------------------------------------------------------------------------------------- */
/* The session */

/* After a refused login: keeps the waiting sign-in the reply carries, or
 * one that a later try can still finish, and drops any other.
 */
static void
update_pending (GoaTutaHelper *self,
                const char    *password,
                const char    *code,
                JsonNode      *pending)
{
  /* The helper's own deadline and an outage do not say that it is gone. */
  if (pending == NULL && (g_str_equal (code, "timeout") || g_str_equal (code, "transport_failed")))
    return;

  if (pending != NULL)
    {
      forget_pending (self);
      self->pending_session = json_node_copy (pending);
      self->pending_key = g_uuid_string_random ();
      self->pending_digest = g_compute_hmac_for_string (G_CHECKSUM_SHA256,
                                                        (const guchar *) self->pending_key,
                                                        strlen (self->pending_key),
                                                        password, -1);
    }
  else if (g_str_equal (code, "pending_session_expired"))
    {
      /* Tuta has already let it go. */
      forget_pending (self);
    }
  else
    {
      cancel_pending (self, NULL, NULL);
    }
}

/* Whether a code for password can finish the waiting sign-in. */
static gboolean
pending_is_for (GoaTutaHelper *self,
                const char    *password)
{
  g_autofree char *digest = NULL;

  if (self->pending_session == NULL)
    return FALSE;
  digest = g_compute_hmac_for_string (G_CHECKSUM_SHA256,
                                      (const guchar *) self->pending_key,
                                      strlen (self->pending_key),
                                      password, -1);
  return g_str_equal (digest, self->pending_digest);
}

gboolean
goa_tuta_helper_sign_in (GoaTutaHelper  *self,
                         const char     *password,
                         const char     *totp,
                         GCancellable   *cancellable,
                         GError        **error)
{
  g_autoptr(GMutexLocker) locker = g_mutex_locker_new (&self->lock);
  g_autoptr(JsonObject) request = NULL;
  g_autoptr(JsonObject) result = NULL;
  g_autoptr(JsonNode) pending = NULL;
  g_autoptr(JsonNode) old_session = NULL;
  g_autoptr(GError) local_error = NULL;
  const char *code = NULL;

  /* Without a code, or with another password, this is a new sign-in, and the
   * helper would not check the password of the waiting one. */
  if (totp == NULL || !pending_is_for (self, password))
    {
      cancel_pending (self, cancellable, NULL);
      if (g_cancellable_set_error_if_cancelled (cancellable, error))
        return FALSE;
    }

  request = new_request ("login", "pending_session", self->pending_session);
  json_object_set_string_member (request, "email", self->email);
  json_object_set_string_member (request, "password", password);
  if (totp != NULL)
    json_object_set_string_member (request, "totp", totp);

  result = send_request (self, request, &code, &pending, cancellable, &local_error);
  if (result == NULL)
    {
      /* With no answer from the helper, what waits is kept. */
      if (code != NULL)
        update_pending (self, password, code, pending);
      if (pending != NULL
          && (g_str_equal (code, "second_factor_required")
              || g_str_equal (code, "second_factor_failed")
              || g_str_equal (code, "invalid_totp")))
        g_set_error_literal (error, GOA_TUTA_ERROR, GOA_TUTA_ERROR_SECOND_FACTOR_REQUIRED,
                             "Enter the code from the authenticator app");
      else
        g_propagate_error (error, g_steal_pointer (&local_error));
      return FALSE;
    }
  if (object_member (result, "session") == NULL)
    {
      cancel_pending (self, NULL, NULL);
      set_failed (error, "The Tuta helper failed");
      return FALSE;
    }
  /* The waiting sign-in, if any, is this session now. */
  forget_pending (self);
  old_session = g_steal_pointer (&self->session);
  self->session = json_node_copy (json_object_get_member (result, "session"));

  /* Close the session this one replaces. The sign-in has succeeded whether or
   * not that works, so it is not the caller's to cancel. */
  if (old_session != NULL)
    {
      g_autoptr(JsonObject) revoke = new_request ("revoke", "session", old_session);
      g_autoptr(JsonObject) revoked = send_request (self, revoke, NULL, NULL, NULL, NULL);
    }
  return TRUE;
}

gboolean
goa_tuta_helper_cancel_sign_in (GoaTutaHelper  *self,
                                GCancellable   *cancellable,
                                GError        **error)
{
  g_autoptr(GMutexLocker) locker = g_mutex_locker_new (&self->lock);

  return cancel_pending (self, cancellable, error);
}

char *
goa_tuta_helper_dup_session (GoaTutaHelper *self)
{
  g_autoptr(GMutexLocker) locker = g_mutex_locker_new (&self->lock);

  return self->session != NULL ? json_to_string (self->session, FALSE) : NULL;
}

gboolean
goa_tuta_helper_restore_session (GoaTutaHelper  *self,
                                 const char     *session,
                                 GError        **error)
{
  g_autoptr(GMutexLocker) locker = g_mutex_locker_new (&self->lock);
  g_autoptr(JsonNode) node = json_from_string (session, NULL);

  if (node == NULL || !JSON_NODE_HOLDS_OBJECT (node))
    {
      set_helper_error (error, "session_invalid");
      return FALSE;
    }
  g_clear_pointer (&self->session, json_node_unref);
  self->session = g_steal_pointer (&node);
  return TRUE;
}

JsonObject *
goa_tuta_helper_call (GoaTutaHelper  *self,
                      const char     *op,
                      JsonObject     *params,
                      GCancellable   *cancellable,
                      GError        **error)
{
  const char *refused_ops[] = { "login", "cancel_sign_in", "revoke", "serve", "watch", NULL };
  const char *refused_members[] = { "version", "op", "session", "pending_session", "password" };
  g_autoptr(GMutexLocker) locker = g_mutex_locker_new (&self->lock);
  g_autoptr(JsonObject) request = NULL;
  g_autoptr(GList) members = params != NULL ? json_object_get_members (params) : NULL;

  if (g_strv_contains (refused_ops, op))
    {
      set_failed (error, "Not an operation on a Tuta session");
      return NULL;
    }
  for (guint i = 0; i < G_N_ELEMENTS (refused_members); i++)
    {
      if (params != NULL && json_object_has_member (params, refused_members[i]))
        {
          set_failed (error, "A Tuta request cannot carry credentials");
          return NULL;
        }
    }
  if (self->session == NULL)
    {
      set_helper_error (error, "session_invalid");
      return NULL;
    }

  request = new_request (op, "session", self->session);
  for (GList *l = members; l != NULL; l = l->next)
    json_object_set_member (request, l->data,
                            json_node_copy (json_object_get_member (params, l->data)));
  return send_request (self, request, NULL, NULL, cancellable, error);
}

gboolean
goa_tuta_helper_revoke (GoaTutaHelper  *self,
                        GCancellable   *cancellable,
                        GError        **error)
{
  g_autoptr(GMutexLocker) locker = g_mutex_locker_new (&self->lock);
  g_autoptr(JsonObject) request = NULL;
  g_autoptr(JsonObject) result = NULL;
  g_autoptr(GError) pending_error = NULL;
  g_autoptr(GError) local_error = NULL;
  const char *code = NULL;

  /* Both may exist: a re-sign-in that stopped at the code prompt. */
  cancel_pending (self, cancellable, &pending_error);

  if (self->session != NULL)
    {
      request = new_request ("revoke", "session", self->session);
      result = send_request (self, request, &code, NULL, cancellable, &local_error);
      if (result == NULL && g_strcmp0 (code, "session_revoked") != 0)
        {
          g_propagate_error (error, g_steal_pointer (&local_error));
          return FALSE;
        }
      g_clear_pointer (&self->session, json_node_unref);
      stop (self);
    }

  if (pending_error != NULL)
    {
      g_propagate_error (error, g_steal_pointer (&pending_error));
      return FALSE;
    }
  return TRUE;
}
