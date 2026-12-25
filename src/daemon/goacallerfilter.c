/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 *
 * A sandboxed app gets credentials only for accounts with a feature it was
 * granted. Host processes run with the person's own authority, and get what
 * they ask for. A caller that cannot be identified gets nothing.
 *
 * A grant is a key file named after the app:
 *
 *   /usr/share/goa-1.0/sandbox-grants.d/org.example.App.conf
 *   [Grant]
 *   Features=mail;calendar;contacts
 *   GPGKey=mQINBF...
 *
 * A file of the same name in /etc/goa-1.0/sandbox-grants.d replaces it.
 *
 * Anyone can publish a Flatpak with any app id, so the id alone proves
 * nothing. GPGKey is the publisher's key, as in a .flatpakrepo file (several
 * are separated by ";"). The app gets credentials only while it runs from a
 * commit that such a key signed for this very app. The name and the address
 * of the remote do not count: a bundle or a .flatpakref chooses them.
 */

#define _GNU_SOURCE /* O_PATH, memfd_create() */

#include "config.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include <glib/gstdio.h>

#include "goacallerfilter.h"

#define MAX_FILE         (1024 * 1024)
#define BUS_TIMEOUT_MSEC 5000
#define IFACE            "org.gnome.OnlineAccounts."
#define GPGV             "/usr/bin/gpgv"

/* GDBus runs the authorize-method handlers in worker threads. Only verified
 * changes after goa_caller_filter_new(), under the lock.
 */
struct _GoaCallerFilter
{
  char *proc_root;
  char *admin_grants_dir;
  char *shipped_grants_dir;

  /* The packages whose signature was good: "<ref> <commit> <keys>". An
   * update deletes the commit of an app that still runs, and none of the
   * three parts can come to mean anything else.
   */
  GMutex lock;
  GHashTable *verified;
};

/* The methods that hand out a credential, or an account's data. */
static const struct
{
  const char *interface;
  const char *method;
} filtered[] = {
  { IFACE "OAuth2Based", "GetAccessToken" },
  { IFACE "OAuthBased", "GetAccessToken" },
  { IFACE "PasswordBased", "GetPassword" },
  { IFACE "Ticketing", "GetTicket" },
  /* Not a credential: an account's mail itself. */
  { IFACE "TunaTuta", "Call" },
};

/* What a grant can name, and the interface an account has while the feature
 * is switched on.
 */
static const struct
{
  const char *name;
  const char *interface;
} features[] = {
  { "calendar", IFACE "Calendar" },
  { "chat", IFACE "Chat" },
  { "contacts", IFACE "Contacts" },
  { "documents", IFACE "Documents" },
  { "files", IFACE "Files" },
  { "mail", IFACE "Mail" },
  /* A Tuta account has no Mail interface. Its Call checks the mail switch. */
  { "mail", IFACE "TunaTuta" },
  { "maps", IFACE "Maps" },
  { "music", IFACE "Music" },
  { "photos", IFACE "Photos" },
  { "printers", IFACE "Printers" },
  { "read-later", IFACE "ReadLater" },
  { "ticketing", IFACE "Ticketing" },
  { "todo", IFACE "Todo" },
};

/* ---------------------------------------------------------------------------------------------------- */

GoaCallerFilter *
goa_caller_filter_new (const char *proc_root,
                       const char *admin_grants_dir,
                       const char *shipped_grants_dir)
{
  GoaCallerFilter *self = g_atomic_rc_box_new0 (GoaCallerFilter);

  self->proc_root = g_strdup (proc_root);
  self->admin_grants_dir = g_strdup (admin_grants_dir);
  self->shipped_grants_dir = g_strdup (shipped_grants_dir);
  g_mutex_init (&self->lock);
  self->verified = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, NULL);
  return self;
}

GoaCallerFilter *
goa_caller_filter_ref (GoaCallerFilter *self)
{
  return g_atomic_rc_box_acquire (self);
}

static void
caller_filter_clear (gpointer data)
{
  GoaCallerFilter *self = data;

  g_free (self->proc_root);
  g_free (self->admin_grants_dir);
  g_free (self->shipped_grants_dir);
  g_hash_table_unref (self->verified);
  g_mutex_clear (&self->lock);
}

void
goa_caller_filter_unref (GoaCallerFilter *self)
{
  g_atomic_rc_box_release_full (self, caller_filter_clear);
}

/* ---------------------------------------------------------------------------------------------------- */

static gboolean
fail_errno (GError **error, const char *what, const char *path)
{
  int errsv = errno;

  g_set_error (error, G_IO_ERROR, g_io_error_from_errno (errsv), "%s %s: %s", what, path, g_strerror (errsv));
  return FALSE;
}

/* The process a pidfd refers to, or -1 when it has exited. */
static int
pidfd_get_pid (int pidfd)
{
  g_autofree char *path = g_strdup_printf ("/proc/self/fdinfo/%d", pidfd);
  g_autofree char *contents = NULL;
  g_auto(GStrv) lines = NULL;
  gsize i;

  if (!g_file_get_contents (path, &contents, NULL, NULL))
    return -1;

  lines = g_strsplit (contents, "\n", -1);
  for (i = 0; lines[i] != NULL; i++)
    {
      gint64 pid;

      if (g_str_has_prefix (lines[i], "Pid:") &&
          g_ascii_string_to_signed (g_strstrip (lines[i] + strlen ("Pid:")), 10, 1, G_MAXINT, &pid, NULL))
        return (int) pid;
    }
  return -1;
}

static gboolean
pidfd_is_alive (int pidfd)
{
  struct pollfd pfd = { .fd = pidfd, .events = POLLIN };

  /* It becomes readable when the process exits. */
  return poll (&pfd, 1, 0) == 0;
}

/* The process in a GetConnectionCredentials reply. With a pidfd,
 * out_pidfd holds it, so that the caller can check afterwards that the id
 * still meant the same process. Without one it is -1.
 */
gboolean
goa_caller_filter_get_process (GVariant     *credentials,
                               GUnixFDList  *fd_list,
                               int          *out_pid,
                               int          *out_pidfd,
                               GError      **error)
{
  gint32 handle;
  guint32 pid;

  *out_pid = -1;
  *out_pidfd = -1;

  if (g_variant_lookup (credentials, "ProcessFD", "h", &handle))
    {
      g_autofd int pidfd = -1;

      if (fd_list == NULL || handle < 0 || handle >= g_unix_fd_list_get_length (fd_list))
        {
          g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, "the bus sent no pidfd with its handle");
          return FALSE;
        }
      pidfd = g_unix_fd_list_get (fd_list, handle, error);
      if (pidfd < 0)
        return FALSE;
      *out_pid = pidfd_get_pid (pidfd);
      if (*out_pid < 0)
        {
          g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND, "the process is gone");
          return FALSE;
        }
      *out_pidfd = g_steal_fd (&pidfd);
      return TRUE;
    }

  if (g_variant_lookup (credentials, "ProcessID", "u", &pid) && pid > 0 && pid <= G_MAXINT)
    {
      *out_pid = (int) pid;
      return TRUE;
    }

  g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND, "the bus does not know its process");
  return FALSE;
}

static gboolean
is_app_id (const char *id)
{
  gsize len = strlen (id);

  return len > 0 && len <= 255 && strchr (id, '.') != NULL &&
         strspn (id, G_CSET_A_2_Z G_CSET_a_2_z G_CSET_DIGITS "._-") == len;
}

/* A value in a .flatpak-info file, or NULL. The first one counts, as in
 * tuna-desktop's accounts portal.
 */
static char *
get_info (const char *text, const char *group, const char *key)
{
  g_auto(GStrv) lines = g_strsplit (text, "\n", -1);
  gsize key_len = strlen (key);
  gboolean in_group = FALSE;
  gsize i;

  for (i = 0; lines[i] != NULL; i++)
    {
      char *line = g_strstrip (lines[i]);

      if (line[0] == '[' && g_str_has_suffix (line, "]"))
        in_group = g_str_equal (line, group);
      else if (in_group && g_str_has_prefix (line, key) && line[key_len] == '=')
        return g_strdup (g_strchug (line + key_len + 1));
    }
  return NULL;
}

/* Sets out_app_id and out_info, the text of its .flatpak-info, to NULL for a
 * process outside any sandbox. That is the case only when its root directory can be opened and has no .flatpak-info. Every
 * other failure is an error, and never means the host.
 */
static gboolean
identify_process (GoaCallerFilter  *self,
                  int               pid,
                  char            **out_app_id,
                  char            **out_info,
                  GError          **error)
{
  g_autofree char *app_id = NULL;
  g_autofree char *root = g_strdup_printf ("%s/%d/root", self->proc_root, pid);
  g_autofree char *text = NULL;
  g_autofd int root_fd = -1;
  g_autofd int fd = -1;
  struct stat st;
  gsize len = 0;

  *out_app_id = NULL;
  *out_info = NULL;

  root_fd = open (root, O_PATH | O_DIRECTORY | O_CLOEXEC);
  if (root_fd < 0)
    return fail_errno (error, "cannot open", root);

  fd = openat (root_fd, ".flatpak-info", O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
  if (fd < 0)
    {
      if (errno == ENOENT)
        return TRUE;
      return fail_errno (error, "cannot open .flatpak-info in", root);
    }
  if (fstat (fd, &st) < 0)
    return fail_errno (error, "cannot stat .flatpak-info in", root);
  if (!S_ISREG (st.st_mode))
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_REGULAR_FILE, ".flatpak-info in %s is not a file", root);
      return FALSE;
    }

  text = g_malloc (MAX_FILE + 1);
  while (len <= MAX_FILE)
    {
      gssize n = read (fd, text + len, MAX_FILE + 1 - len);

      if (n < 0 && errno == EINTR)
        continue;
      if (n < 0)
        return fail_errno (error, "cannot read .flatpak-info in", root);
      if (n == 0)
        break;
      len += n;
    }
  if (len <= MAX_FILE && g_utf8_validate (text, len, NULL))
    {
      text[len] = '\0';
      app_id = get_info (text, "[Application]", "name");
    }
  if (app_id == NULL || !is_app_id (app_id))
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, ".flatpak-info in %s names no application", root);
      return FALSE;
    }
  *out_app_id = g_steal_pointer (&app_id);
  *out_info = g_steal_pointer (&text);
  return TRUE;
}

static gboolean
identify_caller (GoaCallerFilter        *self,
                 GDBusMethodInvocation  *invocation,
                 char                  **out_app_id,
                 char                  **out_info,
                 GError                **error)
{
  const char *sender = g_dbus_method_invocation_get_sender (invocation);
  g_autoptr(GUnixFDList) fd_list = NULL;
  g_autoptr(GVariant) reply = NULL;
  g_autoptr(GVariant) credentials = NULL;
  g_autofree char *app_id = NULL;
  g_autofree char *info = NULL;
  g_autofd int pidfd = -1;
  int pid;

  *out_app_id = NULL;
  *out_info = NULL;

  if (sender == NULL)
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND, "the call has no sender");
      return FALSE;
    }

  reply = g_dbus_connection_call_with_unix_fd_list_sync (g_dbus_method_invocation_get_connection (invocation),
                                                         "org.freedesktop.DBus",
                                                         "/org/freedesktop/DBus",
                                                         "org.freedesktop.DBus",
                                                         "GetConnectionCredentials",
                                                         g_variant_new ("(s)", sender),
                                                         G_VARIANT_TYPE ("(a{sv})"),
                                                         G_DBUS_CALL_FLAGS_NONE,
                                                         BUS_TIMEOUT_MSEC,
                                                         NULL, &fd_list,
                                                         NULL, error);
  if (reply == NULL)
    return FALSE;
  credentials = g_variant_get_child_value (reply, 0);

  if (!goa_caller_filter_get_process (credentials, fd_list, &pid, &pidfd, error) ||
      !identify_process (self, pid, &app_id, &info, error))
    return FALSE;

  /* Still running, so what was read above was about this process, and not
   * about a later one with the same id.
   */
  if (pidfd >= 0 && !pidfd_is_alive (pidfd))
    {
      g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND, "the process is gone");
      return FALSE;
    }

  *out_app_id = g_steal_pointer (&app_id);
  *out_info = g_steal_pointer (&info);
  return TRUE;
}

/* ---------------------------------------------------------------------------------------------------- */

static gboolean
fail_package (GError **error, const char *what)
{
  g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED, what);
  return FALSE;
}

/* A file with this content that a child process can open as /dev/fd/N. */
static int
memfd_with (gconstpointer data, gsize len, GError **error)
{
  g_autofd int fd = memfd_create ("goa-caller-filter", MFD_CLOEXEC);
  gsize done = 0;

  while (fd >= 0 && done < len)
    {
      gssize n = write (fd, (const char *) data + done, len - done);

      if (n < 0 && errno == EINTR)
        continue;
      if (n <= 0)
        break;
      done += n;
    }
  if (fd < 0 || done < len)
    {
      fail_errno (error, "cannot write", "a memfd");
      return -1;
    }
  return g_steal_fd (&fd);
}

/* Whether this is one OpenPGP signature packet (RFC 9580, section 4.2) and
 * nothing else. gpgv also reads files that carry their own signed text, and
 * those must not pass for a signature of the commit.
 */
static gboolean
is_one_signature (const guint8 *data, gsize len)
{
  gsize header, body, i;
  guint tag, n;

  if (len < 2 || !(data[0] & 0x80))
    return FALSE;

  if (data[0] & 0x40)
    {
      tag = data[0] & 0x3f;
      if (data[1] < 192)
        n = 0, header = 2, body = data[1];
      else if (data[1] < 224 && len >= 3)
        n = 0, header = 3, body = ((data[1] - 192) << 8) + data[2] + 192;
      else if (data[1] == 255)
        n = 4, header = 2, body = 0;
      else
        return FALSE;
    }
  else
    {
      tag = (data[0] >> 2) & 0x0f;
      if ((data[0] & 3) == 3)
        return FALSE;
      n = 1 << (data[0] & 3), header = 1, body = 0;
    }

  if (len < header + n)
    return FALSE;
  for (i = 0; i < n; i++)
    body = (body << 8) | data[header + i];
  return tag == 2 && body == len - header - n;
}

static gboolean
verify_signature (GByteArray *keyring, GBytes *commit, GVariant *signature, GError **error)
{
  g_autoptr(GSubprocessLauncher) launcher = NULL;
  g_autoptr(GSubprocess) gpgv = NULL;
  g_autofd int keyring_fd = -1;
  g_autofd int signature_fd = -1;
  g_autofd int commit_fd = -1;
  gconstpointer data;
  gsize len;

  data = g_variant_get_fixed_array (signature, &len, 1);
  if (!is_one_signature (data, len))
    return fail_package (error, "a signature of its commit is malformed");
  signature_fd = memfd_with (data, len, error);
  if (signature_fd < 0)
    return FALSE;
  keyring_fd = memfd_with (keyring->data, keyring->len, error);
  if (keyring_fd < 0)
    return FALSE;
  data = g_bytes_get_data (commit, &len);
  commit_fd = memfd_with (data, len, error);
  if (commit_fd < 0)
    return FALSE;

  launcher = g_subprocess_launcher_new (G_SUBPROCESS_FLAGS_STDOUT_SILENCE | G_SUBPROCESS_FLAGS_STDERR_SILENCE);
  g_subprocess_launcher_take_fd (launcher, g_steal_fd (&keyring_fd), 3);
  g_subprocess_launcher_take_fd (launcher, g_steal_fd (&signature_fd), 4);
  g_subprocess_launcher_take_fd (launcher, g_steal_fd (&commit_fd), 5);
  gpgv = g_subprocess_launcher_spawn (launcher, error, GPGV, "--weak-digest", "SHA1",
                                      "--keyring", "/dev/fd/3", "/dev/fd/4", "/dev/fd/5", NULL);
  return gpgv != NULL && g_subprocess_wait_check (gpgv, NULL, error);
}

/* A file of a commit in the repository of a Flatpak installation. */
static GBytes *
load_object (const char *installation, const char *commit, const char *type, GError **error)
{
  g_autofree char *path = g_strdup_printf ("%s/repo/objects/%.2s/%s.%s", installation, commit, commit + 2, type);
  char *contents;
  gsize len;

  if (!g_file_get_contents (path, &contents, &len, error))
    return NULL;
  return g_bytes_new_take (contents, len);
}

/* Whether one of the keys signed this commit, and signed it for this ref. */
static gboolean
verify_commit (const char  *installation,
               const char  *ref,
               const char  *commit,
               char       **keys,
               GError     **error)
{
  g_autoptr(GByteArray) keyring = g_byte_array_new ();
  g_autoptr(GBytes) bytes = NULL;
  g_autoptr(GBytes) detached = NULL;
  g_autoptr(GVariant) object = NULL;
  g_autoptr(GVariant) metadata = NULL;
  g_autoptr(GVariant) signatures = NULL;
  g_autofree char *checksum = NULL;
  g_autofree const char **refs = NULL;
  gsize i;

  for (i = 0; keys[i] != NULL; i++)
    {
      gsize len;
      g_autofree guchar *key = g_base64_decode (keys[i], &len);

      g_byte_array_append (keyring, key, len);
    }

  bytes = load_object (installation, commit, "commit", error);
  if (bytes == NULL)
    return FALSE;
  checksum = g_compute_checksum_for_bytes (G_CHECKSUM_SHA256, bytes);
  if (!g_str_equal (checksum, commit))
    return fail_package (error, "its commit is damaged");

  /* The key may sign many apps, so the commit has to name this one. */
  object = g_variant_ref_sink (g_variant_new_from_bytes (G_VARIANT_TYPE ("(a{sv}aya(say)sstayay)"), bytes, FALSE));
  metadata = g_variant_get_child_value (object, 0);
  if (!g_variant_lookup (metadata, "ostree.ref-binding", "^a&s", &refs) || !g_strv_contains (refs, ref))
    return fail_package (error, "its commit was made for another app");

  detached = load_object (installation, commit, "commitmeta", error);
  if (detached == NULL)
    return FALSE;
  g_clear_pointer (&metadata, g_variant_unref);
  metadata = g_variant_ref_sink (g_variant_new_from_bytes (G_VARIANT_TYPE_VARDICT, detached, FALSE));
  signatures = g_variant_lookup_value (metadata, "ostree.gpgsigs", G_VARIANT_TYPE ("aay"));
  for (i = 0; signatures != NULL && i < g_variant_n_children (signatures); i++)
    {
      g_autoptr(GVariant) signature = g_variant_get_child_value (signatures, i);
      g_autoptr(GError) local_error = NULL;

      if (verify_signature (keyring, bytes, signature, &local_error))
        return TRUE;
      g_debug ("A signature of %s: %s", commit, local_error->message);
    }
  return fail_package (error, "its commit is not signed by a key in the grant");
}

/* Whether the app runs from a package of the publisher its grant names. What
 * runs is in .flatpak-info, which Flatpak writes and the app cannot change:
 * app-path is <installation>/app/<id>/<arch>/<branch>/<commit>/files.
 */
static gboolean
check_package (GoaCallerFilter  *self,
               const char       *app_id,
               const char       *info,
               char            **keys,
               GError          **error)
{
  g_autofree char *path = get_info (info, "[Instance]", "app-path");
  g_autofree char *replaced = get_info (info, "[Instance]", "original-app-path");
  g_autofree char *commit = get_info (info, "[Instance]", "app-commit");
  g_autofree char *installation = NULL;
  g_autofree char *ref = NULL;
  g_autofree char *all_keys = NULL;
  g_autofree char *package = NULL;
  g_auto(GStrv) parts = NULL;
  gboolean verified;
  guint n, i;

  /* flatpak run --app-path: other files in place of the app's own. */
  if (replaced != NULL)
    return fail_package (error, "its files were replaced");
  if (path == NULL || commit == NULL ||
      strlen (commit) != 64 || strspn (commit, "0123456789abcdef") != 64)
    return fail_package (error, "it does not run from an installed package");

  parts = g_strsplit (path, "/", -1);
  n = g_strv_length (parts);
  if (n < 8 || parts[0][0] != '\0' ||
      !g_str_equal (parts[n - 1], "files") ||
      !g_str_has_prefix (parts[n - 2], commit) ||
      !g_str_equal (parts[n - 5], app_id) ||
      !g_str_equal (parts[n - 6], "app"))
    return fail_package (error, "it does not run from an installed package");
  ref = g_strdup_printf ("app/%s/%s/%s", app_id, parts[n - 4], parts[n - 3]);
  /* What is left before the last six parts. */
  installation = g_strdup (path);
  for (i = 0; i < 6; i++)
    *strrchr (installation, '/') = '\0';
  all_keys = g_strjoinv (";", keys);
  package = g_strdup_printf ("%s %s %s", ref, commit, all_keys);

  g_mutex_lock (&self->lock);
  verified = g_hash_table_contains (self->verified, package);
  g_mutex_unlock (&self->lock);
  if (verified)
    return TRUE;

  if (!verify_commit (installation, ref, commit, keys, error))
    return FALSE;

  g_mutex_lock (&self->lock);
  g_hash_table_add (self->verified, g_steal_pointer (&package));
  g_mutex_unlock (&self->lock);
  return TRUE;
}

/* ---------------------------------------------------------------------------------------------------- */

/* The features and the keys in the grant of the app. The administrator's file counts as soon as
 * it exists: one that is empty, broken, or a link to nowhere takes the shipped
 * grant away.
 */
static gboolean
load_grant (GoaCallerFilter *self, const char *app_id, char ***out_features, char ***out_keys)
{
  g_autofree char *name = g_strconcat (app_id, ".conf", NULL);
  g_autofree char *path = g_build_filename (self->admin_grants_dir, name, NULL);
  g_autoptr(GKeyFile) key_file = g_key_file_new ();
  g_autoptr(GError) error = NULL;
  g_auto(GStrv) granted = NULL;
  g_auto(GStrv) keys = NULL;
  GStatBuf st;

  if (g_lstat (path, &st) != 0 && errno == ENOENT)
    {
      g_free (path);
      path = g_build_filename (self->shipped_grants_dir, name, NULL);
    }

  if (!g_key_file_load_from_file (key_file, path, G_KEY_FILE_NONE, &error) ||
      (granted = g_key_file_get_string_list (key_file, "Grant", "Features", NULL, &error)) == NULL ||
      (keys = g_key_file_get_string_list (key_file, "Grant", "GPGKey", NULL, &error)) == NULL)
    {
      if (!g_error_matches (error, G_FILE_ERROR, G_FILE_ERROR_NOENT))
        g_message ("Ignoring the grant %s: %s", path, error->message);
      return FALSE;
    }
  *out_features = g_steal_pointer (&granted);
  *out_keys = g_steal_pointer (&keys);
  return TRUE;
}

static gboolean
is_granted (GoaCallerFilter  *self,
            const char       *app_id,
            const char       *info,
            GDBusObject      *object,
            GError          **error)
{
  g_auto(GStrv) granted = NULL;
  g_auto(GStrv) keys = NULL;
  gsize i;

  if (!load_grant (self, app_id, &granted, &keys))
    return fail_package (error, "it has no grant");

  for (i = 0; i < G_N_ELEMENTS (features); i++)
    {
      g_autoptr(GDBusInterface) iface = NULL;

      if (!g_strv_contains ((const char * const *) granted, features[i].name))
        continue;
      iface = g_dbus_object_get_interface (object, features[i].interface);
      if (iface != NULL)
        return check_package (self, app_id, info, keys, error);
    }
  return fail_package (error, "it has no grant for the features of this account");
}

static gboolean
hands_out_credential (GDBusInterfaceSkeleton *interface, const char *method)
{
  const char *name = g_dbus_interface_skeleton_get_info (interface)->name;
  gsize i;

  for (i = 0; i < G_N_ELEMENTS (filtered); i++)
    {
      if (g_str_equal (name, filtered[i].interface) && g_str_equal (method, filtered[i].method))
        return TRUE;
    }
  return FALSE;
}

/* Runs in a worker thread. */
static gboolean
on_authorize_method (GDBusObjectSkeleton    *object,
                     GDBusInterfaceSkeleton *interface,
                     GDBusMethodInvocation  *invocation,
                     gpointer                user_data)
{
  GoaCallerFilter *self = user_data;
  const char *account_id;
  g_autofree char *app_id = NULL;
  g_autofree char *info = NULL;
  g_autoptr(GError) error = NULL;

  if (!hands_out_credential (interface, g_dbus_method_invocation_get_method_name (invocation)))
    return TRUE;

  account_id = strrchr (g_dbus_method_invocation_get_object_path (invocation), '/') + 1;

  if (!identify_caller (self, invocation, &app_id, &info, &error))
    {
      g_message ("Refused an unidentified caller the credentials of %s: %s", account_id, error->message);
      g_dbus_method_invocation_return_error_literal (invocation, G_DBUS_ERROR, G_DBUS_ERROR_ACCESS_DENIED,
                                                     "The caller could not be identified");
      return FALSE;
    }

  if (app_id == NULL || is_granted (self, app_id, info, G_DBUS_OBJECT (object), &error))
    return TRUE;

  g_message ("Refused %s the credentials of %s: %s", app_id, account_id, error->message);
  g_dbus_method_invocation_return_error (invocation, G_DBUS_ERROR, G_DBUS_ERROR_ACCESS_DENIED,
                                         "%s may not have the credentials of this account", app_id);
  return FALSE;
}

/**
 * goa_caller_filter_attach:
 * @self: A #GoaCallerFilter.
 * @object: The object of an account, not exported yet.
 *
 * Checks each call for a credential of @object before it reaches the provider.
 * This covers interfaces that are added to @object later.
 */
void
goa_caller_filter_attach (GoaCallerFilter *self, GDBusObjectSkeleton *object)
{
  g_signal_connect_data (object,
                         "authorize-method",
                         G_CALLBACK (on_authorize_method),
                         goa_caller_filter_ref (self),
                         (GClosureNotify) (void (*) (void)) goa_caller_filter_unref,
                         0);
}
