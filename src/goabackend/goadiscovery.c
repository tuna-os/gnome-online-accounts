/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 *
 * Finds the services behind one account address. The design, with its trust
 * rules, is tuna-desktop's docs/design/accounts-sso.md, "Discovery from one
 * address":
 *
 * - https only, and no redirect followed to another host;
 * - every host is under the address's domain, or named by a document on
 *   that domain. DNS is not such a document, so an SRV target must be under
 *   the domain.
 *
 * Thunderbird's ISPDB is not asked: it is not on the address's domain.
 */

#include "config.h"

#include <string.h>

#include <glib/gi18n-lib.h>
#include <json-glib/json-glib.h>
#include <libxml/parser.h>
#include <libxml/tree.h>

#include "goadiscovery.h"

#define MAX_DOCUMENT_SIZE (1024 * 1024)
#define MAX_REDIRECTS     5
#define TIMEOUT_SECONDS   10

/* ---------------------------------------------------------------------------------------------------- */

static void
matrix_free (GoaDiscoveryMatrix *matrix)
{
  g_free (matrix->homeserver_url);
  g_free (matrix->issuer);
  g_free (matrix->user_id);
  g_free (matrix);
}

static void
server_free (GoaDiscoveryServer *server)
{
  g_free (server->host);
  g_free (server->username);
  g_free (server);
}

static void
mail_free (GoaDiscoveryMail *mail)
{
  g_clear_pointer (&mail->imap, server_free);
  g_clear_pointer (&mail->smtp, server_free);
  g_free (mail->jmap_url);
  g_free (mail->issuer);
  g_free (mail->scope);
  g_free (mail);
}

static void
dav_free (GoaDiscoveryDav *dav)
{
  g_free (dav->url);
  g_free (dav->username);
  g_free (dav->issuer);
  g_free (dav->scope);
  g_free (dav);
}

G_DEFINE_AUTOPTR_CLEANUP_FUNC (GoaDiscoveryMatrix, matrix_free)
G_DEFINE_AUTOPTR_CLEANUP_FUNC (GoaDiscoveryServer, server_free)
G_DEFINE_AUTOPTR_CLEANUP_FUNC (GoaDiscoveryMail, mail_free)
G_DEFINE_AUTOPTR_CLEANUP_FUNC (GoaDiscoveryDav, dav_free)
G_DEFINE_AUTOPTR_CLEANUP_FUNC (xmlDoc, xmlFreeDoc)

void
goa_discovery_free (GoaDiscovery *discovery)
{
  if (discovery == NULL)
    return;

  g_free (discovery->address);
  g_free (discovery->domain);
  g_clear_pointer (&discovery->matrix, matrix_free);
  g_clear_pointer (&discovery->mail, mail_free);
  g_clear_pointer (&discovery->calendar, dav_free);
  g_clear_pointer (&discovery->contacts, dav_free);
  g_free (discovery->nextcloud_url);
  g_free (discovery->issuer_hint);
  for (gsize i = 0; i < GOA_DISCOVERY_N_SERVICES; i++)
    g_clear_error (&discovery->errors[i]);
  g_free (discovery);
}

SoupSession *
goa_discovery_session_new (void)
{
  return soup_session_new_with_options ("user-agent", "gnome-online-accounts/" PACKAGE_VERSION " ",
                                        "timeout", TIMEOUT_SECONDS,
                                        NULL);
}

/* ---------------------------------------------------------------------------------------------------- */
/* Trust rules */

/* Returns the ASCII, lower-case form of a public DNS name, or NULL. IP
 * addresses (also in inet_aton's short forms, such as 127.1), localhost and
 * single labels are refused: discovery must not point at this computer or
 * its network by such a name.
 */
static char *
normalize_host (const char *host)
{
  g_autofree char *ascii = NULL;
  g_autofree char *lower = NULL;
  g_auto(GStrv) labels = NULL;
  gsize len;
  guint n_labels;

  if (host == NULL || !g_utf8_validate (host, -1, NULL))
    return NULL;

  ascii = g_hostname_to_ascii (host);
  if (ascii == NULL)
    return NULL;

  lower = g_ascii_strdown (ascii, -1);
  len = strlen (lower);
  if (len > 0 && lower[len - 1] == '.')
    lower[--len] = '\0';
  if (len == 0 || len > 253)
    return NULL;

  labels = g_strsplit (lower, ".", -1);
  n_labels = g_strv_length (labels);
  for (guint i = 0; i < n_labels; i++)
    {
      gsize label_len = strlen (labels[i]);

      if (label_len == 0 || label_len > 63
          || labels[i][0] == '-' || labels[i][label_len - 1] == '-'
          || strspn (labels[i], "abcdefghijklmnopqrstuvwxyz0123456789-") != label_len)
        return NULL;
    }

  if (n_labels < 2
      || !g_ascii_isalpha (labels[n_labels - 1][0])
      || g_str_equal (labels[n_labels - 1], "localhost"))
    return NULL;

  return g_steal_pointer (&lower);
}

static gboolean
host_is_under (const char *host,
               const char *domain)
{
  gsize host_len = strlen (host);
  gsize domain_len = strlen (domain);

  return g_str_equal (host, domain)
         || (host_len > domain_len
             && host[host_len - domain_len - 1] == '.'
             && g_str_has_suffix (host, domain));
}

/* Checks a URL from a document. Returns the normalized host, or NULL with an
 * error. The caller keeps the URL as the document spells it: an issuer is
 * compared byte for byte.
 */
static char *
check_url (const char  *url,
           GError     **error)
{
  g_autoptr(GUri) uri = NULL;
  g_autofree char *host = NULL;
  gboolean clean = url != NULL;

  for (const char *p = url; clean && *p != '\0'; p++)
    clean = !g_ascii_iscntrl (*p) && *p != ' ' && *p != '\\';

  if (clean)
    uri = g_uri_parse (url, SOUP_HTTP_URI_FLAGS, NULL);

  if (uri != NULL
      && g_str_equal (g_uri_get_scheme (uri), "https")
      && g_uri_get_userinfo (uri) == NULL
      && g_uri_get_fragment (uri) == NULL)
    host = normalize_host (g_uri_get_host (uri));

  if (host == NULL)
    g_set_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                 _("“%s” is not a secure (https) address"), url != NULL ? url : "");
  return g_steal_pointer (&host);
}

static gboolean
url_is_safe (const char  *url,
             GError     **error)
{
  g_autofree char *host = check_url (url, error);

  return host != NULL;
}

/* ---------------------------------------------------------------------------------------------------- */
/* Fetching */

/* Whether @next has the scheme, host and port of @uri, which is https. A
 * Location such as "https:opaque" parses, but has no host. The ports are
 * the effective ones: SOUP_HTTP_URI_FLAGS turns a missing one into 443.
 */
static gboolean
is_same_origin (GUri *next,
                GUri *uri)
{
  return g_str_equal (g_uri_get_scheme (next), "https")
         && g_uri_get_userinfo (next) == NULL
         && g_uri_get_host (next) != NULL
         && g_ascii_strcasecmp (g_uri_get_host (next), g_uri_get_host (uri)) == 0
         && g_uri_get_port (next) == g_uri_get_port (uri);
}

/* GETs an https URL. A server that says the document is not there (404 or
 * 410) gives G_IO_ERROR_NOT_FOUND, and a host that does not exist
 * G_RESOLVER_ERROR_NOT_FOUND. Any other status is a failure.
 */
static GBytes *
fetch (SoupSession   *session,
       const char    *url,
       SoupMessage  **out_msg,
       GCancellable  *cancellable,
       GError       **error)
{
  g_autoptr(GUri) uri = NULL;

  if (!url_is_safe (url, error))
    return NULL;
  uri = g_uri_parse (url, SOUP_HTTP_URI_FLAGS, error);
  if (uri == NULL)
    return NULL;

  for (guint i = 0; i <= MAX_REDIRECTS; i++)
    {
      g_autoptr(SoupMessage) msg = soup_message_new_from_uri (SOUP_METHOD_GET, uri);
      g_autoptr(GInputStream) stream = NULL;
      g_autoptr(GError) local_error = NULL;
      guint status;

      soup_message_add_flags (msg, SOUP_MESSAGE_NO_REDIRECT);
      stream = soup_session_send (session, msg, cancellable, &local_error);
      if (stream == NULL)
        {
          g_propagate_error (error, g_steal_pointer (&local_error));
          return NULL;
        }

      status = soup_message_get_status (msg);
      if (SOUP_STATUS_IS_REDIRECTION (status))
        {
          const char *location = soup_message_headers_get_one (soup_message_get_response_headers (msg), "Location");
          g_autoptr(GUri) next = NULL;

          if (location != NULL)
            next = g_uri_parse_relative (uri, location, SOUP_HTTP_URI_FLAGS, NULL);
          if (next == NULL || !is_same_origin (next, uri))
            {
              g_set_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                           _("%s redirects to another host"), url);
              return NULL;
            }

          g_uri_unref (uri);
          uri = g_steal_pointer (&next);
          continue;
        }

      if (status != SOUP_STATUS_OK)
        {
          g_set_error (error, G_IO_ERROR,
                       status == SOUP_STATUS_NOT_FOUND || status == SOUP_STATUS_GONE
                         ? G_IO_ERROR_NOT_FOUND : G_IO_ERROR_FAILED,
                       "%s: HTTP %u", url, status);
          return NULL;
        }

      {
        g_autofree char *data = g_malloc (MAX_DOCUMENT_SIZE + 1);
        gsize length = 0;

        if (!g_input_stream_read_all (stream, data, MAX_DOCUMENT_SIZE + 1, &length, cancellable, error))
          return NULL;
        if (length > MAX_DOCUMENT_SIZE)
          {
            g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, _("%s is too large"), url);
            return NULL;
          }

        if (out_msg != NULL)
          *out_msg = g_steal_pointer (&msg);
        return g_bytes_new (data, length);
      }
    }

  g_set_error (error, G_IO_ERROR, G_IO_ERROR_TOO_MANY_LINKS, _("%s redirects too often"), url);
  return NULL;
}

/* json-glib's typed getters complain (and abort under fatal warnings) when
 * a member has another type, so check each one here.
 */
static JsonObject *
get_object (JsonObject *object,
            const char *name)
{
  JsonNode *node = object != NULL ? json_object_get_member (object, name) : NULL;

  return node != NULL && JSON_NODE_HOLDS_OBJECT (node) ? json_node_get_object (node) : NULL;
}

static const char *
get_string (JsonObject *object,
            const char *name)
{
  JsonNode *node = object != NULL ? json_object_get_member (object, name) : NULL;

  return node != NULL && JSON_NODE_HOLDS_VALUE (node) && json_node_get_value_type (node) == G_TYPE_STRING
         ? json_node_get_string (node) : NULL;
}

static JsonObject *
parse_json (GBytes      *bytes,
            const char  *what,
            GError     **error)
{
  g_autoptr(JsonParser) parser = json_parser_new ();
  JsonNode *root;
  gsize length;
  const char *data = g_bytes_get_data (bytes, &length);

  if (length == 0
      || !json_parser_load_from_data (parser, data, length, NULL)
      || (root = json_parser_get_root (parser)) == NULL
      || !JSON_NODE_HOLDS_OBJECT (root))
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, _("%s is not a valid document"), what);
      return NULL;
    }

  return json_object_ref (json_node_get_object (root));
}

static JsonObject *
fetch_json (SoupSession   *session,
            const char    *url,
            GCancellable  *cancellable,
            GError       **error)
{
  g_autoptr(GBytes) bytes = fetch (session, url, NULL, cancellable, error);

  return bytes != NULL ? parse_json (bytes, url, error) : NULL;
}

/* ---------------------------------------------------------------------------------------------------- */
/* Matrix */

static char *
matrix_user_id (const char *address,
                const char *domain)
{
  g_autofree char *local = g_ascii_strdown (address, strrchr (address, '@') - address);

  if (strspn (local, "abcdefghijklmnopqrstuvwxyz0123456789._=-/+") != strlen (local))
    return NULL;
  return g_strdup_printf ("@%s:%s", local, domain);
}

static GoaDiscoveryMatrix *
discover_matrix (SoupSession   *session,
                 const char    *address,
                 const char    *domain,
                 GCancellable  *cancellable,
                 GError       **error)
{
  const char *paths[] = {
    "/_matrix/client/v1/auth_metadata",
    "/_matrix/client/unstable/org.matrix.msc2965/auth_metadata"
  };
  g_autoptr(GoaDiscoveryMatrix) matrix = g_new0 (GoaDiscoveryMatrix, 1);
  g_autofree char *well_known = g_strdup_printf ("https://%s/.well-known/matrix/client", domain);
  g_autofree char *homeserver_host = NULL;
  g_autofree char *issuer_host = NULL;
  g_autoptr(JsonObject) document = NULL;
  g_autoptr(JsonObject) metadata = NULL;
  gsize len;

  document = fetch_json (session, well_known, cancellable, error);
  if (document == NULL)
    return NULL;

  matrix->homeserver_url = g_strdup (get_string (get_object (document, "m.homeserver"), "base_url"));
  homeserver_host = check_url (matrix->homeserver_url, error);
  if (homeserver_host == NULL)
    return NULL;
  len = strlen (matrix->homeserver_url);
  while (len > 0 && matrix->homeserver_url[len - 1] == '/')
    matrix->homeserver_url[--len] = '\0';

  for (gsize i = 0; i < G_N_ELEMENTS (paths) && metadata == NULL; i++)
    {
      g_autofree char *url = g_strconcat (matrix->homeserver_url, paths[i], NULL);
      g_autoptr(GError) local_error = NULL;

      metadata = fetch_json (session, url, cancellable, &local_error);
      if (g_error_matches (local_error, G_RESOLVER_ERROR, G_RESOLVER_ERROR_NOT_FOUND))
        {
          /* The domain does publish a homeserver, but a wrong one. */
          g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_HOST_NOT_FOUND, local_error->message);
          return NULL;
        }
      if (metadata == NULL && !g_error_matches (local_error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND))
        {
          g_propagate_error (error, g_steal_pointer (&local_error));
          return NULL;
        }
    }

  if (metadata == NULL)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
                   _("%s does not offer Matrix’s OAuth 2.0 sign-in"), matrix->homeserver_url);
      return NULL;
    }

  /* Under the domain, the metadata is a document on it, and may name any
   * issuer. On a host that only the .well-known names, it cannot vouch for a
   * third one.
   */
  matrix->issuer = g_strdup (get_string (metadata, "issuer"));
  issuer_host = check_url (matrix->issuer, error);
  if (issuer_host == NULL)
    return NULL;
  if (!host_is_under (homeserver_host, domain)
      && !g_str_equal (issuer_host, homeserver_host)
      && !host_is_under (issuer_host, domain))
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                   _("%s is not part of %s"), issuer_host, domain);
      return NULL;
    }

  matrix->user_id = matrix_user_id (address, domain);
  return g_steal_pointer (&matrix);
}

/* ---------------------------------------------------------------------------------------------------- */
/* Mail, calendar and contacts: what the three sources share */

/* Remembers the first failure of a service. That a domain publishes nothing
 * (it has no such document, or no such host) is not one.
 */
static void
note_error (GoaDiscovery        *discovery,
            GoaDiscoveryService  service,
            const GError        *error)
{
  if (error != NULL && discovery->errors[service] == NULL
      && !g_error_matches (error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND)
      && !g_error_matches (error, G_RESOLVER_ERROR, G_RESOLVER_ERROR_NOT_FOUND))
    discovery->errors[service] = g_error_copy (error);
}

/* A whole document failed: it could have named each missing service. */
static void
note_document_error (GoaDiscovery *discovery,
                     const GError *error)
{
  if (discovery->mail == NULL)
    note_error (discovery, GOA_DISCOVERY_SERVICE_MAIL, error);
  if (discovery->calendar == NULL)
    note_error (discovery, GOA_DISCOVERY_SERVICE_CALENDAR, error);
  if (discovery->contacts == NULL)
    note_error (discovery, GOA_DISCOVERY_SERVICE_CONTACTS, error);
}

static GoaDiscoveryServer *
server_new (const char  *host,
            guint16      port,
            gboolean     starttls,
            const char  *username,
            GError     **error)
{
  g_autofree char *normalized = normalize_host (host);
  GoaDiscoveryServer *server;

  if (normalized == NULL || port == 0)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                   _("“%s” is not a valid server name"), host != NULL ? host : "");
      return NULL;
    }

  server = g_new0 (GoaDiscoveryServer, 1);
  server->host = g_steal_pointer (&normalized);
  server->port = port;
  server->starttls = starttls;
  server->username = g_strdup (username);
  return server;
}

/* Takes @mail if it is a mail account (one that can also send) and no
 * earlier source had one.
 */
static void
offer_mail (GoaDiscovery      *discovery,
            GoaDiscoveryMail  *mail,
            const char        *issuer,
            const char        *scope)
{
  if (discovery->mail == NULL
      && (mail->jmap_url != NULL || (mail->imap != NULL && mail->smtp != NULL)))
    {
      mail->issuer = g_strdup (issuer);
      mail->scope = g_strdup (scope);
      discovery->mail = mail;
    }
  else
    mail_free (mail);
}

static void
offer_dav (GoaDiscovery         *discovery,
           GoaDiscoveryService   service,
           GoaDiscoverySource    source,
           const char           *url,
           const char           *username,
           const char           *issuer,
           const char           *scope)
{
  GoaDiscoveryDav **dav = service == GOA_DISCOVERY_SERVICE_CALENDAR ? &discovery->calendar : &discovery->contacts;
  g_autoptr(GError) error = NULL;

  if (*dav != NULL || url == NULL)
    return;

  if (!url_is_safe (url, &error))
    {
      note_error (discovery, service, error);
      return;
    }

  *dav = g_new0 (GoaDiscoveryDav, 1);
  (*dav)->source = source;
  (*dav)->url = g_strdup (url);
  (*dav)->username = g_strdup (username);
  (*dav)->issuer = g_strdup (issuer);
  (*dav)->scope = g_strdup (scope);
}

/* ---------------------------------------------------------------------------------------------------- */
/* PACC */

/* One TXT record of draft-ietf-mailmaint-pacc-05 §5.2.2.2:
 * "v=UAAC1; a=sha256; d=<base64>". Unknown tags are ignored; a record that
 * is malformed, or repeats a tag, matches nothing.
 */
static gboolean
txt_record_matches (const char *record,
                    const char *digest)
{
  g_auto(GStrv) tags = g_strsplit (record, ";", -1);
  g_autoptr(GHashTable) values = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, g_free);

  for (gsize i = 0; tags[i] != NULL; i++)
    {
      char *equals = strchr (tags[i], '=');

      if (equals == NULL)
        {
          /* only the end of the record may be empty */
          if (tags[i + 1] == NULL && g_strstrip (tags[i])[0] == '\0')
            break;
          return FALSE;
        }

      *equals = '\0';
      if (!g_hash_table_insert (values,
                                g_strdup (g_strstrip (tags[i])),
                                g_strdup (g_strstrip (equals + 1))))
        return FALSE;
    }

  return g_strcmp0 (g_hash_table_lookup (values, "v"), "UAAC1") == 0
         && g_strcmp0 (g_hash_table_lookup (values, "a"), "sha256") == 0
         && g_strcmp0 (g_hash_table_lookup (values, "d"), digest) == 0;
}

static void
free_records (GList *records)
{
  g_list_free_full (records, (GDestroyNotify) g_variant_unref);
}

static gboolean
pacc_digest_is_published (GResolver     *resolver,
                          const char    *domain,
                          GBytes        *bytes,
                          GCancellable  *cancellable,
                          GError       **error)
{
  g_autofree char *name = g_strconcat ("_ua-auto-config.", domain, NULL);
  g_autoptr(GChecksum) checksum = g_checksum_new (G_CHECKSUM_SHA256);
  g_autofree char *digest = NULL;
  g_autoptr(GError) local_error = NULL;
  guint8 raw[32];
  gsize raw_len = sizeof raw;
  GList *records;
  gboolean found = FALSE;

  g_checksum_update (checksum, g_bytes_get_data (bytes, NULL), g_bytes_get_size (bytes));
  g_checksum_get_digest (checksum, raw, &raw_len);
  digest = g_base64_encode (raw, raw_len);

  records = g_resolver_lookup_records (resolver, name, G_RESOLVER_RECORD_TXT, cancellable, &local_error);
  if (local_error != NULL && !g_error_matches (local_error, G_RESOLVER_ERROR, G_RESOLVER_ERROR_NOT_FOUND))
    {
      g_propagate_error (error, g_steal_pointer (&local_error));
      return FALSE;
    }

  for (GList *l = records; l != NULL && !found; l = l->next)
    {
      g_autofree const char **strings = NULL;
      g_autofree char *record = NULL;

      g_variant_get (l->data, "(^a&s)", &strings);
      record = g_strjoinv ("", (char **) strings);
      found = txt_record_matches (record, digest);
    }
  free_records (records);

  if (!found)
    g_set_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                 _("The mail settings of %s do not match the digest in its DNS"), domain);
  return found;
}

/* PACC: TLS from the start on the default port, and the address as the
 * username.
 */
static GoaDiscoveryServer *
pacc_server (GoaDiscovery *discovery,
             JsonObject   *protocols,
             const char   *name,
             guint16       port)
{
  JsonObject *entry = get_object (protocols, name);
  g_autoptr(GError) error = NULL;
  GoaDiscoveryServer *server;

  if (entry == NULL)
    return NULL;

  server = server_new (get_string (entry, "host"), port, FALSE, discovery->address, &error);
  note_error (discovery, GOA_DISCOVERY_SERVICE_MAIL, error);
  return server;
}

static gboolean
discover_pacc (GoaDiscovery  *discovery,
               SoupSession   *session,
               GResolver     *resolver,
               GCancellable  *cancellable,
               GError       **error)
{
  g_autofree char *url = g_strdup_printf ("https://ua-auto-config.%s/.well-known/user-agent-configuration.json",
                                          discovery->domain);
  g_autoptr(SoupMessage) msg = NULL;
  g_autoptr(GBytes) bytes = NULL;
  g_autoptr(JsonObject) document = NULL;
  g_autoptr(GError) jmap_error = NULL;
  JsonObject *protocols;
  JsonObject *oauth;
  GoaDiscoveryMail *mail;
  const char *issuer = NULL;
  const char *jmap_url;

  bytes = fetch (session, url, &msg, cancellable, error);
  if (bytes == NULL)
    return FALSE;

  if (g_strcmp0 (soup_message_headers_get_content_type (soup_message_get_response_headers (msg), NULL),
                 "application/json") != 0
      || soup_message_get_tls_protocol_version (msg) < G_TLS_PROTOCOL_VERSION_TLS_1_3)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                   _("%s is not served as JSON over TLS 1.3"), url);
      return FALSE;
    }

  if (!pacc_digest_is_published (resolver, discovery->domain, bytes, cancellable, error))
    return FALSE;

  document = parse_json (bytes, url, error);
  if (document == NULL)
    return FALSE;

  protocols = get_object (document, "protocols");
  oauth = get_object (get_object (document, "authentication"), "oauth-public");
  if (oauth != NULL)
    {
      issuer = get_string (oauth, "issuer");
      if (!url_is_safe (issuer, error))
        return FALSE;
    }

  mail = g_new0 (GoaDiscoveryMail, 1);
  mail->source = GOA_DISCOVERY_SOURCE_PACC;
  mail->imap = pacc_server (discovery, protocols, "imap", 993);
  mail->smtp = pacc_server (discovery, protocols, "submit", 465);
  jmap_url = get_string (get_object (protocols, "jmap"), "url");
  if (jmap_url != NULL && url_is_safe (jmap_url, &jmap_error))
    mail->jmap_url = g_strdup (jmap_url);
  note_error (discovery, GOA_DISCOVERY_SERVICE_MAIL, jmap_error);
  offer_mail (discovery, mail, issuer, NULL);

  offer_dav (discovery, GOA_DISCOVERY_SERVICE_CALENDAR, GOA_DISCOVERY_SOURCE_PACC,
             get_string (get_object (protocols, "caldav"), "url"), discovery->address, issuer, NULL);
  offer_dav (discovery, GOA_DISCOVERY_SERVICE_CONTACTS, GOA_DISCOVERY_SOURCE_PACC,
             get_string (get_object (protocols, "carddav"), "url"), discovery->address, issuer, NULL);
  return TRUE;
}

/* ---------------------------------------------------------------------------------------------------- */
/* Autoconfig */

/* The next element called @name, starting at @node itself. */
static xmlNode *
find_element (xmlNode    *node,
              const char *name)
{
  for (; node != NULL; node = node->next)
    if (node->type == XML_ELEMENT_NODE && g_str_equal ((const char *) node->name, name))
      return node;
  return NULL;
}

static char *
dup_child_text (xmlNode    *parent,
                const char *name)
{
  xmlNode *child = parent != NULL ? find_element (parent->children, name) : NULL;
  xmlChar *content = child != NULL ? xmlNodeGetContent (child) : NULL;
  char *text = content != NULL ? g_strstrip (g_strdup ((const char *) content)) : NULL;

  xmlFree (content);
  if (text != NULL && text[0] == '\0')
    g_clear_pointer (&text, g_free);
  return text;
}

static gboolean
has_type (xmlNode    *node,
          const char *type)
{
  xmlChar *value = xmlGetProp (node, (const xmlChar *) "type");
  gboolean equal = value != NULL && g_ascii_strcasecmp ((const char *) value, type) == 0;

  xmlFree (value);
  return equal;
}

static char *
dup_username (xmlNode    *section,
              const char *address)
{
  g_autofree char *text = dup_child_text (section, "username");
  const char *at = strrchr (address, '@');
  g_autofree char *local = g_strndup (address, at - address);
  g_autoptr(GString) username = NULL;
  const char *p;

  if (text == NULL)
    return g_strdup (address);

  /* One pass, so that a replacement is never expanded again. */
  username = g_string_new (NULL);
  for (p = text; *p != '\0';)
    {
      if (g_str_has_prefix (p, "%EMAILADDRESS%"))
        {
          g_string_append (username, address);
          p += strlen ("%EMAILADDRESS%");
        }
      else if (g_str_has_prefix (p, "%EMAILLOCALPART%"))
        {
          g_string_append (username, local);
          p += strlen ("%EMAILLOCALPART%");
        }
      else if (g_str_has_prefix (p, "%EMAILDOMAIN%"))
        {
          g_string_append (username, at + 1);
          p += strlen ("%EMAILDOMAIN%");
        }
      else
        g_string_append_c (username, *p++);
    }
  return g_strdup (username->str);
}

/* The first usable server of a type: the document lists them in its order
 * of preference. One without TLS is refused.
 */
static GoaDiscoveryServer *
autoconfig_server (GoaDiscovery *discovery,
                   xmlNode      *provider,
                   const char   *element,
                   const char   *type)
{
  GoaDiscoveryServer *server = NULL;

  for (xmlNode *node = find_element (provider->children, element);
       node != NULL && server == NULL;
       node = find_element (node->next, element))
    {
      g_autofree char *host = NULL;
      g_autofree char *port = NULL;
      g_autofree char *socket_type = NULL;
      g_autofree char *username = NULL;
      g_autoptr(GError) error = NULL;
      guint64 port_number = 0;
      gboolean starttls;

      if (!has_type (node, type))
        continue;

      host = dup_child_text (node, "hostname");
      port = dup_child_text (node, "port");
      socket_type = dup_child_text (node, "socketType");
      username = dup_username (node, discovery->address);
      starttls = socket_type != NULL && g_ascii_strcasecmp (socket_type, "STARTTLS") == 0;

      if (!starttls
          && (socket_type == NULL
              || (g_ascii_strcasecmp (socket_type, "SSL") != 0 && g_ascii_strcasecmp (socket_type, "TLS") != 0)))
        g_set_error (&error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                     _("%s does not use TLS"), host != NULL ? host : element);
      else if (port == NULL || !g_ascii_string_to_unsigned (port, 10, 1, G_MAXUINT16, &port_number, NULL))
        g_set_error (&error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                     _("%s has no valid port"), host != NULL ? host : element);
      else
        server = server_new (host, port_number, starttls, username, &error);
      note_error (discovery, GOA_DISCOVERY_SERVICE_MAIL, error);
    }

  return server;
}

static void
autoconfig_dav (GoaDiscovery        *discovery,
                GoaDiscoveryService  service,
                xmlNode             *root,
                const char          *element,
                const char          *type,
                const char          *issuer,
                const char          *scope)
{
  for (xmlNode *node = find_element (root->children, element);
       node != NULL;
       node = find_element (node->next, element))
    {
      g_autofree char *url = NULL;
      g_autofree char *username = NULL;

      if (!has_type (node, type))
        continue;

      url = dup_child_text (node, "url");
      username = dup_username (node, discovery->address);
      offer_dav (discovery, service, GOA_DISCOVERY_SOURCE_AUTOCONFIG, url, username, issuer, scope);
    }
}

static gboolean
discover_autoconfig (GoaDiscovery  *discovery,
                     SoupSession   *session,
                     const char    *url,
                     GCancellable  *cancellable,
                     GError       **error)
{
  g_autoptr(GBytes) bytes = fetch (session, url, NULL, cancellable, error);
  g_autoptr(xmlDoc) doc = NULL;
  g_autofree char *issuer = NULL;
  g_autofree char *scope = NULL;
  xmlNode *root = NULL;
  xmlNode *provider;
  xmlNode *oauth;

  if (bytes == NULL)
    return FALSE;

  if (g_bytes_get_size (bytes) > 0)
    doc = xmlReadMemory (g_bytes_get_data (bytes, NULL), g_bytes_get_size (bytes), NULL, NULL,
                         XML_PARSE_NONET | XML_PARSE_NOERROR | XML_PARSE_NOWARNING);
  /* The format has no DTD, and with one come entities to expand. */
  if (doc != NULL && doc->intSubset == NULL)
    root = xmlDocGetRootElement (doc);
  if (root == NULL || !g_str_equal ((const char *) root->name, "clientConfig"))
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA, _("%s is not a valid document"), url);
      return FALSE;
    }

  oauth = find_element (root->children, "oAuth2");
  issuer = dup_child_text (oauth, "issuer");
  scope = dup_child_text (oauth, "scope");
  if (issuer != NULL)
    {
      /* The draft's own example is a bare "login.example.com". */
      if (strstr (issuer, "://") == NULL)
        {
          char *with_scheme = g_strconcat ("https://", issuer, NULL);

          g_free (issuer);
          issuer = with_scheme;
        }
      if (!url_is_safe (issuer, error))
        return FALSE;
    }

  provider = find_element (root->children, "emailProvider");
  if (provider != NULL && discovery->mail == NULL)
    {
      GoaDiscoveryMail *mail = g_new0 (GoaDiscoveryMail, 1);

      mail->source = GOA_DISCOVERY_SOURCE_AUTOCONFIG;
      mail->imap = autoconfig_server (discovery, provider, "incomingServer", "imap");
      mail->smtp = autoconfig_server (discovery, provider, "outgoingServer", "smtp");
      for (xmlNode *node = find_element (provider->children, "incomingServer");
           node != NULL && mail->jmap_url == NULL;
           node = find_element (node->next, "incomingServer"))
        {
          g_autofree char *jmap_url = has_type (node, "jmap") ? dup_child_text (node, "url") : NULL;
          g_autoptr(GError) jmap_error = NULL;

          if (jmap_url != NULL && url_is_safe (jmap_url, &jmap_error))
            mail->jmap_url = g_steal_pointer (&jmap_url);
          note_error (discovery, GOA_DISCOVERY_SERVICE_MAIL, jmap_error);
        }
      offer_mail (discovery, mail, issuer, scope);
    }

  autoconfig_dav (discovery, GOA_DISCOVERY_SERVICE_CALENDAR, root, "calendar", "caldav", issuer, scope);
  autoconfig_dav (discovery, GOA_DISCOVERY_SERVICE_CONTACTS, root, "addressbook", "carddav", issuer, scope);
  return TRUE;
}

/* ---------------------------------------------------------------------------------------------------- */
/* SRV */

/* The best target under the domain. DNS is not a document on the domain
 * (without DNSSEC anyone on the path can write it), so it cannot name a host
 * elsewhere; RFC 6186 §6 and RFC 6764 §8 ask for the same care.
 */
static char *
lookup_srv (GResolver     *resolver,
            const char    *service,
            const char    *domain,
            guint16       *out_port,
            GCancellable  *cancellable,
            GError       **error)
{
  g_autoptr(GError) local_error = NULL;
  g_autofree char *refused = NULL;
  char *host = NULL;
  GList *targets;

  targets = g_resolver_lookup_service (resolver, service, "tcp", domain, cancellable, &local_error);
  for (GList *l = targets; l != NULL && host == NULL; l = l->next)
    {
      g_autofree char *candidate = normalize_host (g_srv_target_get_hostname (l->data));
      guint16 port = g_srv_target_get_port (l->data);

      if (candidate != NULL && port != 0 && host_is_under (candidate, domain))
        {
          host = g_steal_pointer (&candidate);
          *out_port = port;
        }
      else if (refused == NULL)
        refused = g_strdup (g_srv_target_get_hostname (l->data));
    }
  g_resolver_free_targets (targets);

  if (host != NULL)
    return host;

  if (refused != NULL)
    g_set_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                 _("%s is not part of %s"), refused, domain);
  else if (local_error == NULL || g_error_matches (local_error, G_RESOLVER_ERROR, G_RESOLVER_ERROR_NOT_FOUND))
    g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_FOUND, "_%s._tcp.%s", service, domain);
  else
    g_propagate_error (error, g_steal_pointer (&local_error));
  return NULL;
}

/* RFC 6764 §4: a TXT record beside the SRV record may give the path. */
static char *
lookup_dav_path (GResolver    *resolver,
                 const char   *service,
                 const char   *domain,
                 GCancellable *cancellable)
{
  g_autofree char *name = g_strdup_printf ("_%s._tcp.%s", service, domain);
  GList *records = g_resolver_lookup_records (resolver, name, G_RESOLVER_RECORD_TXT, cancellable, NULL);
  char *path = NULL;

  for (GList *l = records; l != NULL; l = l->next)
    {
      g_autofree const char **strings = NULL;

      g_variant_get (l->data, "(^a&s)", &strings);
      for (gsize i = 0; strings[i] != NULL && path == NULL; i++)
        if (g_ascii_strncasecmp (strings[i], "path=/", strlen ("path=/")) == 0)
          path = g_strdup (strings[i] + strlen ("path="));
    }
  free_records (records);
  return path;
}

static GoaDiscoveryServer *
srv_server (GoaDiscovery *discovery,
            GResolver    *resolver,
            const char   *service,
            gboolean      starttls,
            GCancellable *cancellable)
{
  g_autoptr(GError) error = NULL;
  g_autofree char *host = NULL;
  GoaDiscoveryServer *server = NULL;
  guint16 port = 0;

  host = lookup_srv (resolver, service, discovery->domain, &port, cancellable, &error);
  if (host != NULL)
    server = server_new (host, port, starttls, discovery->address, &error);
  note_error (discovery, GOA_DISCOVERY_SERVICE_MAIL, error);
  return server;
}

static void
srv_dav (GoaDiscovery        *discovery,
         GoaDiscoveryService  service,
         GResolver           *resolver,
         const char          *srv_service,
         const char          *well_known,
         GCancellable        *cancellable)
{
  g_autoptr(GError) error = NULL;
  g_autofree char *host = NULL;
  g_autofree char *path = NULL;
  g_autofree char *authority = NULL;
  g_autofree char *url = NULL;
  guint16 port = 0;

  host = lookup_srv (resolver, srv_service, discovery->domain, &port, cancellable, &error);
  if (host == NULL)
    {
      note_error (discovery, service, error);
      return;
    }

  path = lookup_dav_path (resolver, srv_service, discovery->domain, cancellable);
  authority = port == 443 ? g_strdup (host) : g_strdup_printf ("%s:%u", host, port);
  url = g_strconcat ("https://", authority, path != NULL ? path : well_known, NULL);
  offer_dav (discovery, service, GOA_DISCOVERY_SOURCE_SRV, url, discovery->address, NULL, NULL);
}

static void
discover_srv (GoaDiscovery *discovery,
              GResolver    *resolver,
              GCancellable *cancellable)
{
  if (discovery->mail == NULL)
    {
      GoaDiscoveryMail *mail = g_new0 (GoaDiscoveryMail, 1);

      mail->source = GOA_DISCOVERY_SOURCE_SRV;
      mail->imap = srv_server (discovery, resolver, "imaps", FALSE, cancellable);
      mail->smtp = srv_server (discovery, resolver, "submission", TRUE, cancellable);
      offer_mail (discovery, mail, NULL, NULL);
    }
  if (discovery->calendar == NULL)
    srv_dav (discovery, GOA_DISCOVERY_SERVICE_CALENDAR, resolver, "caldavs", "/.well-known/caldav", cancellable);
  if (discovery->contacts == NULL)
    srv_dav (discovery, GOA_DISCOVERY_SERVICE_CONTACTS, resolver, "carddavs", "/.well-known/carddav", cancellable);
}

#ifdef GOA_ICLOUD_ENABLED
/* ---------------------------------------------------------------------------------------------------- */
/* iCloud */

/* Whether @domain is one of Apple's mail domains. A custom iCloud Mail
 * domain is not recognised.
 */
static gboolean
is_icloud (const char *domain)
{
  const char *apple[] = { "icloud.com", "me.com", "mac.com", NULL };

  return g_strv_contains (apple, domain);
}
#endif

#ifdef GOA_TUTA_ENABLED
/* ---------------------------------------------------------------------------------------------------- */
/* Tuta */

/* Whether @domain is one of Tuta's mail domains, the official client's
 * TUTA_MAIL_ADDRESS_DOMAINS. A custom Tuta domain is not recognised.
 */
static gboolean
is_tuta (const char *domain)
{
  const char *tuta[] = { "tuta.com", "tutanota.com", "tutanota.de", "tutamail.com", "tuta.io", "keemail.me", NULL };

  return g_strv_contains (tuta, domain);
}
#endif

/* ---------------------------------------------------------------------------------------------------- */
/* Microsoft */

/* Whether Microsoft hosts the mail of @domain: one of its own consumer
 * domains, or a company's whose preferred MX host is Exchange Online's.
 */
static gboolean
is_microsoft (GResolver    *resolver,
              const char   *domain,
              GCancellable *cancellable)
{
  const char *personal[] = { "outlook.com", "hotmail.com", "live.com", NULL };
  g_autoptr(GError) error = NULL;
  guint16 best = G_MAXUINT16;
  gboolean found = FALSE;
  GList *records;

  if (g_strv_contains (personal, domain))
    return TRUE;

  records = g_resolver_lookup_records (resolver, domain, G_RESOLVER_RECORD_MX, cancellable, &error);
  if (error != NULL)
    g_debug ("No MX record for %s: %s", domain, error->message);

  for (GList *l = records; l != NULL; l = l->next)
    {
      g_autofree char *host = NULL;
      const char *exchange;
      guint16 preference;
      gboolean microsoft;

      g_variant_get (l->data, "(q&s)", &preference, &exchange);
      host = normalize_host (exchange);
      microsoft = host != NULL && host_is_under (host, "mail.protection.outlook.com");

      /* The lowest number is preferred; a backup MX does not count. */
      if (preference < best)
        found = microsoft;
      else if (preference == best)
        found = found || microsoft;
      best = MIN (best, preference);
    }
  free_records (records);

  return found;
}

/* ---------------------------------------------------------------------------------------------------- */

/* Each source fills in the services that the ones before it did not name. */
static void
discover_groupware (GoaDiscovery *discovery,
                    SoupSession  *session,
                    GResolver    *resolver,
                    GCancellable *cancellable)
{
  g_autofree char *autoconfig_host = g_strdup_printf ("https://autoconfig.%s/mail/config-v1.1.xml",
                                                      discovery->domain);
  g_autofree char *autoconfig_well_known = g_strdup_printf ("https://%s/.well-known/autoconfig/mail/config-v1.1.xml",
                                                            discovery->domain);
  const char *autoconfig[] = { autoconfig_host, autoconfig_well_known };
  g_autoptr(GError) pacc_error = NULL;

  if (!discover_pacc (discovery, session, resolver, cancellable, &pacc_error))
    note_document_error (discovery, pacc_error);

  for (gsize i = 0; i < G_N_ELEMENTS (autoconfig); i++)
    {
      g_autoptr(GError) error = NULL;

      if (discovery->mail != NULL && discovery->calendar != NULL && discovery->contacts != NULL)
        return;
      if (!discover_autoconfig (discovery, session, autoconfig[i], cancellable, &error))
        note_document_error (discovery, error);
    }

  discover_srv (discovery, resolver, cancellable);
}

/* The Tuna accounts document, version 1. It is on the domain, so it may name
 * a host elsewhere. Whatever is wrong with it only means that no Nextcloud
 * was found.
 */
static void
discover_nextcloud (GoaDiscovery *discovery,
                    SoupSession  *session,
                    GCancellable *cancellable)
{
  g_autofree char *document_url = g_strdup_printf ("https://%s/.well-known/tunaos/accounts", discovery->domain);
  g_autoptr(GError) error = NULL;
  g_autoptr(JsonObject) document = fetch_json (session, document_url, cancellable, &error);
  JsonNode *version;
  const char *issuer;
  const char *url;

  if (document == NULL)
    {
      g_debug ("No Tuna accounts document: %s", error->message);
      return;
    }

  version = json_object_get_member (document, "version");
  if (version == NULL || !JSON_NODE_HOLDS_VALUE (version)
      || json_node_get_value_type (version) != G_TYPE_INT64
      || json_node_get_int (version) != 1)
    {
      g_debug ("%s is not version 1", document_url);
      return;
    }

  issuer = get_string (document, "issuer");
  if (url_is_safe (issuer, NULL))
    discovery->issuer_hint = g_strdup (issuer);

  url = get_string (get_object (get_object (document, "services"), "nextcloud"), "url");
  if (url_is_safe (url, &error))
    discovery->nextcloud_url = g_strdup (url);
  else
    g_debug ("%s names no usable Nextcloud: %s", document_url, error->message);
}

static gboolean
parse_address (const char  *address,
               char       **out_address,
               char       **out_domain,
               GError     **error)
{
  g_autofree char *trimmed = g_strstrip (g_strdup (address != NULL ? address : ""));
  const char *at = strrchr (trimmed, '@');
  g_autofree char *domain = at != NULL && at != trimmed ? normalize_host (at + 1) : NULL;
  gboolean valid = domain != NULL && g_utf8_validate (trimmed, -1, NULL);

  for (const char *p = trimmed; *p != '\0'; p++)
    if (g_ascii_iscntrl (*p) || *p == ' ')
      valid = FALSE;

  /* Every name in co.uk is "under" co.uk. */
  if (!valid || soup_tld_domain_is_public_suffix (domain))
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                   _("Enter an address such as alice@example.org"));
      return FALSE;
    }

  *out_address = g_steal_pointer (&trimmed);
  *out_domain = g_steal_pointer (&domain);
  return TRUE;
}

GoaDiscovery *
goa_discover (SoupSession   *session,
              GResolver     *resolver,
              const char    *address,
              GCancellable  *cancellable,
              GError       **error)
{
  g_autoptr(GoaDiscovery) discovery = g_new0 (GoaDiscovery, 1);
  g_autoptr(GError) matrix_error = NULL;

  g_return_val_if_fail (SOUP_IS_SESSION (session), NULL);
  g_return_val_if_fail (G_IS_RESOLVER (resolver), NULL);

  if (!parse_address (address, &discovery->address, &discovery->domain, error))
    return NULL;

  discovery->matrix = discover_matrix (session, discovery->address, discovery->domain, cancellable, &matrix_error);
  note_error (discovery, GOA_DISCOVERY_SERVICE_MATRIX, matrix_error);
  discover_groupware (discovery, session, resolver, cancellable);
  discover_nextcloud (discovery, session, cancellable);
#ifdef GOA_ICLOUD_ENABLED
  if (is_icloud (discovery->domain))
    discovery->provider = GOA_ICLOUD_NAME;
  else
#endif
#ifdef GOA_TUTA_ENABLED
  if (is_tuta (discovery->domain))
    discovery->provider = GOA_TUTA_NAME;
  else
#endif
  if (is_microsoft (resolver, discovery->domain, cancellable))
    discovery->provider = GOA_MS_GRAPH_NAME;

  if (g_cancellable_set_error_if_cancelled (cancellable, error))
    return NULL;

  /* An earlier source's failure no longer matters. */
  if (discovery->mail != NULL)
    g_clear_error (&discovery->errors[GOA_DISCOVERY_SERVICE_MAIL]);
  if (discovery->calendar != NULL)
    g_clear_error (&discovery->errors[GOA_DISCOVERY_SERVICE_CALENDAR]);
  if (discovery->contacts != NULL)
    g_clear_error (&discovery->errors[GOA_DISCOVERY_SERVICE_CONTACTS]);

  return g_steal_pointer (&discovery);
}
