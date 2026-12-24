/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */

#include "config.h"

#include <string.h>

#include <glib/gi18n-lib.h>

#include "goamailoauth.h"

#define OAUTH_METADATA_PATH  "/.well-known/oauth-authorization-server"
#define OPENID_METADATA_PATH "/.well-known/openid-configuration"
#define SCOPE_OFFLINE_ACCESS "offline_access"

struct _GoaMailOAuthSignIn
{
  char              *issuer;
  char              *token_endpoint;
  char              *client_id;
  char              *scope;             /* what was registered and asked for */
  char              *state;
  char              *code_verifier;
  char              *authorization_uri;
  GoaMatrixLoopback *loopback;
};

/* ---------------------------------------------------------------------------------------------------- */

void
goa_mail_oauth_server_free (GoaMailOAuthServer *server)
{
  if (server == NULL)
    return;

  g_free (server->issuer);
  g_free (server->authorization_endpoint);
  g_free (server->token_endpoint);
  g_free (server->registration_endpoint);
  g_free (server->revocation_endpoint);
  g_strfreev (server->scopes_supported);
  g_strfreev (server->protected_resources);
  g_free (server);
}

/* ---------------------------------------------------------------------------------------------------- */
/* HTTP and JSON helpers */

static void
got_headers (SoupMessage *msg,
             gpointer     user_data)
{
  /* libsoup looks for Location when the body is complete. Without it, a
   * redirect is an ordinary response with a status nobody here accepts.
   */
  soup_message_headers_remove (soup_message_get_response_headers (msg), "Location");
}

static void
request_queued (SoupSession *session,
                SoupMessage *msg,
                gpointer     user_data)
{
  g_signal_connect (msg, "got-headers", G_CALLBACK (got_headers), NULL);
}

/* A session that follows no redirect, for the goa_matrix_*() functions
 * too, which create their own messages: a redirect would send a code, a
 * verifier or a refresh token to an address nobody checked.
 */
static SoupSession *
session_new (void)
{
  SoupSession *session = goa_matrix_session_new ();

  g_signal_connect (session, "request-queued", G_CALLBACK (request_queued), NULL);
  return session;
}

/* Returns the JSON object of an application/json response, or NULL. An
 * error is set only when there was no HTTP response at all.
 */
static JsonObject *
send_for_json (SoupMessage   *msg,
               GCancellable  *cancellable,
               GError       **error)
{
  g_autoptr(SoupSession) session = session_new ();
  g_autoptr(GBytes) body = NULL;
  g_autoptr(JsonParser) parser = json_parser_new ();
  const char *content_type;
  JsonNode *root;

  soup_message_headers_replace (soup_message_get_request_headers (msg), "Accept", "application/json");
  body = soup_session_send_and_read (session, msg, cancellable, error);
  if (body == NULL)
    return NULL;

  content_type = soup_message_headers_get_content_type (soup_message_get_response_headers (msg), NULL);
  if (content_type == NULL || g_ascii_strcasecmp (content_type, "application/json") != 0
      || g_bytes_get_size (body) == 0
      || !json_parser_load_from_data (parser, g_bytes_get_data (body, NULL), g_bytes_get_size (body), NULL)
      || (root = json_parser_get_root (parser)) == NULL
      || !JSON_NODE_HOLDS_OBJECT (root))
    return NULL;

  return json_object_ref (json_node_get_object (root));
}

static const char *
get_string (JsonObject *object,
            const char *member)
{
  JsonNode *node = json_object_get_member (object, member);

  if (node == NULL || !JSON_NODE_HOLDS_VALUE (node) || json_node_get_value_type (node) != G_TYPE_STRING)
    return NULL;
  return json_node_get_string (node);
}

static gboolean
get_true (JsonObject *object,
          const char *member)
{
  JsonNode *node = json_object_get_member (object, member);

  return node != NULL && JSON_NODE_HOLDS_VALUE (node)
         && json_node_get_value_type (node) == G_TYPE_BOOLEAN
         && json_node_get_boolean (node);
}

static gboolean
array_has (JsonObject *object,
           const char *member,
           const char *value)
{
  JsonNode *node = json_object_get_member (object, member);
  JsonArray *array;

  if (node == NULL || !JSON_NODE_HOLDS_ARRAY (node))
    return FALSE;

  array = json_node_get_array (node);
  for (guint i = 0; i < json_array_get_length (array); i++)
    {
      JsonNode *element = json_array_get_element (array, i);

      if (JSON_NODE_HOLDS_VALUE (element)
          && json_node_get_value_type (element) == G_TYPE_STRING
          && g_strcmp0 (json_node_get_string (element), value) == 0)
        return TRUE;
    }
  return FALSE;
}

/* Whether the space-separated list @granted has every scope in @wanted. */
static gboolean
scope_covers (const char *granted,
              const char *wanted)
{
  g_auto(GStrv) have = g_strsplit (granted, " ", -1);
  g_auto(GStrv) want = g_strsplit (wanted, " ", -1);

  for (gsize i = 0; want[i] != NULL; i++)
    if (!g_strv_contains ((const char * const *) have, want[i]))
      return FALSE;
  return TRUE;
}

/* ---------------------------------------------------------------------------------------------------- */
/* Metadata (RFC 8414) */

/* The path of an issuer that has neither query nor fragment: "" or "/...". */
static const char *
issuer_path (const char *issuer)
{
  const char *authority = strstr (issuer, "://");
  const char *path;

  if (authority == NULL)
    return "";
  path = strchr (authority + 3, '/');
  return path != NULL ? path : "";
}

/* Section 3.1 of the draft: an https URL without userinfo, query or
 * fragment, whose path has no dot segment and no needless
 * percent-encoding. The caller may also name a loopback http address, for
 * a server under test.
 */
static gboolean
issuer_is_valid (const char *issuer)
{
  g_autoptr(GUri) parsed = NULL;
  g_auto(GStrv) segments = NULL;

  if (!goa_matrix_endpoint_is_safe (issuer, TRUE))
    return FALSE;

  parsed = g_uri_parse (issuer, G_URI_FLAGS_ENCODED, NULL);
  if (parsed == NULL || g_uri_get_userinfo (parsed) != NULL
      || strpbrk (issuer, "?#\\") != NULL)
    return FALSE;

  segments = g_strsplit (issuer_path (issuer), "/", -1);
  for (gsize i = 0; segments[i] != NULL; i++)
    {
      if (g_str_equal (segments[i], ".") || g_str_equal (segments[i], ".."))
        return FALSE;

      for (const char *p = strchr (segments[i], '%'); p != NULL; p = strchr (p + 1, '%'))
        {
          char c;

          if (!g_ascii_isxdigit (p[1]) || !g_ascii_isxdigit (p[2]))
            return FALSE;
          c = (char) (g_ascii_xdigit_value (p[1]) << 4 | g_ascii_xdigit_value (p[2]));
          if (g_ascii_isalnum (c) || (c != '\0' && strchr ("-._~", c) != NULL))
            return FALSE;
        }
    }

  return TRUE;
}

static gboolean
set_invalid_issuer (GError     **error,
                    const char  *issuer)
{
  g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
               _("“%s” is not the secure (https) address of a sign-in service"),
               issuer != NULL ? issuer : "");
  return FALSE;
}

/* Plain http only when the caller itself named a loopback http issuer. */
gboolean
goa_mail_oauth_endpoint_is_safe (const char *issuer,
                                 const char *endpoint)
{
  return issuer != NULL && issuer_is_valid (issuer)
         && goa_matrix_endpoint_is_safe (endpoint, !goa_matrix_endpoint_is_safe (issuer, FALSE));
}

static char *
dup_safe_endpoint (JsonObject *metadata,
                   const char *member,
                   gboolean    allow_loopback_http)
{
  const char *uri = get_string (metadata, member);

  return goa_matrix_endpoint_is_safe (uri, allow_loopback_http) ? g_strdup (uri) : NULL;
}

/* The strings of the array @member, or NULL when the member is absent. A
 * member that is not an array lists nothing: for protected_resources, it
 * must not fall back to the rule for servers without a list.
 */
static char **
dup_strings (JsonObject *metadata,
             const char *member)
{
  JsonNode *node = json_object_get_member (metadata, member);
  g_autoptr(GStrvBuilder) strings = g_strv_builder_new ();

  if (node == NULL)
    return NULL;

  if (JSON_NODE_HOLDS_ARRAY (node))
    {
      JsonArray *array = json_node_get_array (node);

      for (guint i = 0; i < json_array_get_length (array); i++)
        {
          JsonNode *element = json_array_get_element (array, i);

          if (JSON_NODE_HOLDS_VALUE (element) && json_node_get_value_type (element) == G_TYPE_STRING)
            g_strv_builder_add (strings, json_node_get_string (element));
        }
    }

  return g_strv_builder_end (strings);
}

/* Checks what section 3.4 of the draft has a client check. */
GoaMailOAuthServer *
goa_mail_oauth_server_new_from_metadata (const char  *issuer,
                                         JsonObject  *metadata,
                                         GError     **error)
{
  const struct { const char *member; const char *value; } required[] = {
    { "scopes_supported", GOA_MAIL_OAUTH_SCOPE },
    { "response_types_supported", "code" },
    { "grant_types_supported", "authorization_code" },
    { "grant_types_supported", "refresh_token" },
    { "token_endpoint_auth_methods_supported", "none" },
    { "code_challenge_methods_supported", "S256" },
  };
  g_autoptr(GoaMailOAuthServer) server = g_new0 (GoaMailOAuthServer, 1);
  gboolean allow_loopback_http;

  if (!issuer_is_valid (issuer))
    {
      set_invalid_issuer (error, issuer);
      return NULL;
    }

  /* Plain http only when the caller itself named a loopback http issuer. */
  allow_loopback_http = !goa_matrix_endpoint_is_safe (issuer, FALSE);

  if (g_strcmp0 (get_string (metadata, "issuer"), issuer) != 0)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   _("The sign-in service at %s says it is a different one"), issuer);
      return NULL;
    }

  server->issuer = g_strdup (issuer);
  server->authorization_endpoint = dup_safe_endpoint (metadata, "authorization_endpoint", allow_loopback_http);
  server->token_endpoint = dup_safe_endpoint (metadata, "token_endpoint", allow_loopback_http);
  server->registration_endpoint = dup_safe_endpoint (metadata, "registration_endpoint", allow_loopback_http);
  server->revocation_endpoint = dup_safe_endpoint (metadata, "revocation_endpoint", allow_loopback_http);

  if (server->authorization_endpoint == NULL || server->token_endpoint == NULL
      || server->registration_endpoint == NULL)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
                   _("%s lacks a secure authorization, token or registration endpoint"), issuer);
      return NULL;
    }

  for (gsize i = 0; i < G_N_ELEMENTS (required); i++)
    if (!array_has (metadata, required[i].member, required[i].value))
      {
        g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
                     _("%s does not support open sign-in for mail: %s lacks “%s”"),
                     issuer, required[i].member, required[i].value);
        return NULL;
      }

  if (!get_true (metadata, "authorization_response_iss_parameter_supported"))
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
                   _("%s does not name itself in its sign-in responses (RFC 9207)"), issuer);
      return NULL;
    }

  server->scopes_supported = dup_strings (metadata, "scopes_supported");
  server->protected_resources = dup_strings (metadata, "protected_resources");

  return g_steal_pointer (&server);
}

GoaMailOAuthServer *
goa_mail_oauth_discover (const char    *issuer,
                         GCancellable  *cancellable,
                         GError       **error)
{
  g_autofree char *origin = NULL;
  g_autofree char *path = NULL;
  g_autofree char *oauth_uri = NULL;
  g_autofree char *openid_uri = NULL;
  const char *uris[2];

  if (!issuer_is_valid (issuer))
    {
      set_invalid_issuer (error, issuer);
      return NULL;
    }

  /* RFC 8414 puts the well-known part between host and path; OpenID
   * Connect Discovery, the draft's fallback, puts it at the end. Both drop
   * a trailing slash first.
   */
  path = g_strdup (issuer_path (issuer));
  origin = g_strndup (issuer, strlen (issuer) - strlen (path));
  if (g_str_has_suffix (path, "/"))
    path[strlen (path) - 1] = '\0';
  oauth_uri = g_strconcat (origin, OAUTH_METADATA_PATH, path, NULL);
  openid_uri = g_strconcat (origin, path, OPENID_METADATA_PATH, NULL);
  uris[0] = oauth_uri;
  uris[1] = openid_uri;

  for (gsize i = 0; i < G_N_ELEMENTS (uris); i++)
    {
      g_autoptr(SoupMessage) msg = soup_message_new (SOUP_METHOD_GET, uris[i]);
      g_autoptr(JsonObject) metadata = NULL;
      g_autoptr(GError) local_error = NULL;

      if (msg == NULL)
        break;

      metadata = send_for_json (msg, cancellable, &local_error);
      if (local_error != NULL)
        {
          g_propagate_error (error, g_steal_pointer (&local_error));
          return NULL;
        }
      if (metadata != NULL && soup_message_get_status (msg) == SOUP_STATUS_OK)
        return goa_mail_oauth_server_new_from_metadata (issuer, metadata, error);
    }

  g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
               _("%s does not offer open sign-in for mail"), issuer);
  return NULL;
}

/* ---------------------------------------------------------------------------------------------------- */
/* Resource servers */

/* The one spelling of a bare host name or IP address: lower case, A-labels,
 * no brackets. NULL for anything else, such as a URL or a host with a port.
 */
static char *
canonical_host (const char *input)
{
  g_autofree char *trimmed = NULL;
  g_autofree char *host = NULL;
  g_autofree char *lower = NULL;
  g_auto(GStrv) labels = NULL;
  gsize length;
  guint n_labels;

  if (input == NULL || !g_utf8_validate (input, -1, NULL))
    return NULL;

  trimmed = g_strstrip (g_strdup (input));
  length = strlen (trimmed);
  if (length > 2 && trimmed[0] == '[' && trimmed[length - 1] == ']')
    {
      trimmed[length - 1] = '\0';
      memmove (trimmed, trimmed + 1, length - 1);
      if (strchr (trimmed, ':') == NULL)
        return NULL;
    }

  if (g_hostname_is_ip_address (trimmed))
    {
      g_autoptr(GInetAddress) address = NULL;

      /* A zone, as in fe80::1%eth0, means something on this machine only. */
      if (strchr (trimmed, '%') != NULL)
        return NULL;
      address = g_inet_address_new_from_string (trimmed);
      return address != NULL ? g_inet_address_to_string (address) : NULL;
    }

  host = g_hostname_to_ascii (trimmed);
  if (host == NULL || strlen (host) > 253)
    return NULL;
  lower = g_ascii_strdown (host, -1);

  labels = g_strsplit (lower, ".", -1);
  n_labels = g_strv_length (labels);
  for (guint i = 0; i < n_labels; i++)
    {
      gsize label_length = strlen (labels[i]);

      if (label_length == 0 || label_length > 63
          || labels[i][0] == '-' || labels[i][label_length - 1] == '-'
          || strspn (labels[i], "abcdefghijklmnopqrstuvwxyz0123456789-") != label_length)
        return NULL;
    }

  /* No top-level domain starts with a digit, but the old ways to write an
   * IPv4 address, such as 127.1, end with a label that does.
   */
  if (n_labels == 0 || g_ascii_isdigit (labels[n_labels - 1][0]))
    return NULL;

  return g_steal_pointer (&lower);
}

char *
goa_mail_oauth_host_from_input (const char  *input,
                                GError     **error)
{
  char *host = canonical_host (input);

  if (host == NULL)
    g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                 _("“%s” is not the name of a mail server, such as imap.example.org"),
                 input != NULL ? input : "");
  return host;
}

/* Whether a server that reads "%2F" or a backslash as a slash could find a
 * dot segment in the percent-encoded @path, and so leave the part of the
 * server that was matched. GLib has resolved the plain ones.
 */
static gboolean
has_dot_segment (const char *path)
{
  g_autofree char *decoded = g_uri_unescape_string (path, NULL);
  g_auto(GStrv) segments = NULL;

  if (decoded == NULL)
    return TRUE;

  segments = g_strsplit_set (decoded, "/\\", -1);
  return g_strv_contains ((const char * const *) segments, ".")
         || g_strv_contains ((const char * const *) segments, "..");
}

/* An http or https URL in its one spelling: the host as canonical_host()
 * has it, no default port, no needless percent-encoding, and the path as
 * given otherwise. NULL for a URL with userinfo or a dot segment too.
 */
static GUri *
parse_http_uri (const char *input)
{
  g_autoptr(GUri) parsed = NULL;
  g_autofree char *host = NULL;
  gboolean https;
  int port;

  /* With this flag GLib decodes only the unreserved characters. */
  parsed = g_uri_parse (input, G_URI_FLAGS_ENCODED, NULL);
  if (parsed == NULL)
    return NULL;

  https = g_str_equal (g_uri_get_scheme (parsed), "https");
  if ((!https && !g_str_equal (g_uri_get_scheme (parsed), "http"))
      || g_uri_get_userinfo (parsed) != NULL
      || has_dot_segment (g_uri_get_path (parsed)))
    return NULL;

  host = canonical_host (g_uri_get_host (parsed));
  if (host == NULL)
    return NULL;

  port = g_uri_get_port (parsed);
  if (port == (https ? 443 : 80))
    port = -1;

  return g_uri_build (G_URI_FLAGS_ENCODED, g_uri_get_scheme (parsed), NULL, host, port,
                      g_uri_get_path (parsed), g_uri_get_query (parsed), g_uri_get_fragment (parsed));
}

/* The address of a CalDAV or CardDAV server: typed by the person, or from
 * the caller's own storage. Its query and fragment are dropped. The rule for
 * plain http is that of goa_mail_oauth_endpoint_is_safe().
 */
char *
goa_mail_oauth_dav_uri_from_input (const char  *issuer,
                                   const char  *input,
                                   GError     **error)
{
  g_autofree char *trimmed = g_strstrip (g_strdup (input != NULL ? input : ""));
  g_autoptr(GUri) uri = NULL;

  if (goa_mail_oauth_endpoint_is_safe (issuer, trimmed))
    uri = parse_http_uri (trimmed);
  if (uri == NULL)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                   _("“%s” is not the secure (https) address of a calendar or contacts server"), trimmed);
      return NULL;
    }

  return g_uri_to_string_partial (uri, G_URI_HIDE_QUERY | G_URI_HIDE_FRAGMENT);
}

/* The draft's rule for a server that does not list its resources: whether
 * @host, which is canonical, has the issuer's registrable domain.
 */
static gboolean
host_belongs_to_issuer (const GoaMailOAuthServer *server,
                        const char               *host)
{
  g_autoptr(GUri) issuer = NULL;
  g_autofree char *issuer_host = NULL;
  const char *domain;
  const char *issuer_domain;

  issuer = g_uri_parse (server->issuer, G_URI_FLAGS_NONE, NULL);
  issuer_host = issuer != NULL ? canonical_host (g_uri_get_host (issuer)) : NULL;
  if (issuer_host == NULL)
    return FALSE;

  /* These have no registrable domain. The draft permits none of them; the
   * issuer's own host is as trusted as the issuer.
   */
  if (g_hostname_is_ip_address (host) || g_str_equal (host, "localhost"))
    return g_str_equal (host, issuer_host);

  /* NULL for a name without a dot, a public suffix, and a name under a
   * top-level domain that is not on the Public Suffix List.
   */
  domain = soup_tld_get_base_domain (host, NULL);
  issuer_domain = soup_tld_get_base_domain (issuer_host, NULL);
  return domain != NULL && issuer_domain != NULL && g_str_equal (domain, issuer_domain);
}

/* The value of the resource parameter for the mail server @host, or NULL
 * when it is not a resource server of @server. @host is canonical.
 */
static const char *
resource_for_host (const GoaMailOAuthServer *server,
                   const char               *host)
{
  /* A server that lists its resources lists all of them. */
  if (server->protected_resources != NULL)
    {
      for (gsize i = 0; server->protected_resources[i] != NULL; i++)
        {
          g_autofree char *entry = canonical_host (server->protected_resources[i]);

          if (g_strcmp0 (entry, host) == 0)
            return server->protected_resources[i];
        }
      return NULL;
    }

  return host_belongs_to_issuer (server, host) ? host : NULL;
}

/* The same for @uri, from goa_mail_oauth_dav_uri_from_input(). */
static const char *
resource_for_uri (const GoaMailOAuthServer *server,
                  const char               *uri)
{
  g_autoptr(GUri) endpoint = parse_http_uri (uri);
  const char *best = NULL;
  gsize best_length = 0;

  if (endpoint == NULL)
    return NULL;

  if (server->protected_resources == NULL)
    return host_belongs_to_issuer (server, g_uri_get_host (endpoint)) ? uri : NULL;

  for (gsize i = 0; server->protected_resources[i] != NULL; i++)
    {
      g_autoptr(GUri) entry = parse_http_uri (server->protected_resources[i]);
      const char *entry_path;
      const char *path;
      gsize length;

      /* An entry with a query names less than its path does. */
      if (entry == NULL || g_uri_get_query (entry) != NULL || g_uri_get_fragment (entry) != NULL
          || !g_str_equal (g_uri_get_scheme (entry), g_uri_get_scheme (endpoint))
          || !g_str_equal (g_uri_get_host (entry), g_uri_get_host (endpoint))
          || g_uri_get_port (entry) != g_uri_get_port (endpoint))
        continue;

      entry_path = g_uri_get_path (entry);
      length = strlen (entry_path);
      if (length > 0 && entry_path[length - 1] == '/')
        length--;

      path = g_uri_get_path (endpoint);
      if (strncmp (path, entry_path, length) != 0 || (path[length] != '\0' && path[length] != '/'))
        continue;

      if (best == NULL || length > best_length)
        {
          best = server->protected_resources[i];
          best_length = length;
        }
    }

  return best;
}

static void
add_resource (GPtrArray  *resources,
              const char *resource)
{
  if (!g_ptr_array_find_with_equal_func (resources, resource, g_str_equal, NULL))
    g_ptr_array_add (resources, g_strdup (resource));
}

/* Returns the distinct resource values for @mail_hosts and @dav_uris, which
 * may be NULL. When one of them is not a resource server of @server, none is
 * returned: an access token must not go there.
 */
char **
goa_mail_oauth_server_dup_resources (const GoaMailOAuthServer  *server,
                                     const char * const        *mail_hosts,
                                     const char * const        *dav_uris,
                                     GError                   **error)
{
  g_autoptr(GPtrArray) resources = g_ptr_array_new_with_free_func (g_free);

  if (mail_hosts == NULL || mail_hosts[0] == NULL)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT,
                   _("No mail server was given"));
      return NULL;
    }

  for (gsize i = 0; mail_hosts[i] != NULL; i++)
    {
      g_autofree char *host = goa_mail_oauth_host_from_input (mail_hosts[i], error);
      const char *resource;

      if (host == NULL)
        return NULL;

      resource = resource_for_host (server, host);
      if (resource == NULL)
        {
          g_set_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                       _("The sign-in service %s is not the one for the mail server %s"),
                       server->issuer, host);
          return NULL;
        }
      add_resource (resources, resource);
    }

  for (gsize i = 0; dav_uris != NULL && dav_uris[i] != NULL; i++)
    {
      g_autofree char *uri = goa_mail_oauth_dav_uri_from_input (server->issuer, dav_uris[i], error);
      const char *resource;

      if (uri == NULL)
        return NULL;

      resource = resource_for_uri (server, uri);
      if (resource == NULL)
        {
          g_set_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                       _("The sign-in service %s is not the one for %s"), server->issuer, uri);
          return NULL;
        }
      add_resource (resources, resource);
    }

  g_ptr_array_add (resources, NULL);
  return (char **) g_ptr_array_free (g_steal_pointer (&resources), FALSE);
}

/* ---------------------------------------------------------------------------------------------------- */
/* Registration (RFC 7591) */

static void
add_string (JsonBuilder *builder,
            const char  *name,
            const char  *value)
{
  json_builder_set_member_name (builder, name);
  json_builder_add_string_value (builder, value);
}

static void
add_array (JsonBuilder *builder,
           const char  *name,
           const char  *first,
           const char  *second)
{
  json_builder_set_member_name (builder, name);
  json_builder_begin_array (builder);
  json_builder_add_string_value (builder, first);
  if (second != NULL)
    json_builder_add_string_value (builder, second);
  json_builder_end_array (builder);
}

static char *
register_client (const GoaMailOAuthServer  *server,
                 const char                *wanted_scope,
                 const char                *redirect_uri,
                 GCancellable              *cancellable,
                 GError                   **error)
{
  g_autoptr(JsonBuilder) builder = json_builder_new ();
  g_autoptr(JsonNode) root = NULL;
  g_autoptr(SoupMessage) msg = NULL;
  g_autoptr(JsonObject) response = NULL;
  g_autoptr(GBytes) body = NULL;
  g_autoptr(GError) local_error = NULL;
  const char *client_id;
  const char *scope;
  char *json;
  guint status;

  json_builder_begin_object (builder);
  add_string (builder, "client_name", GOA_MAIL_OAUTH_CLIENT_NAME);
  add_string (builder, "client_uri", GOA_MATRIX_CLIENT_URI);
  add_string (builder, "application_type", "native");
  add_string (builder, "token_endpoint_auth_method", "none");
  add_string (builder, "scope", wanted_scope);
  add_array (builder, "redirect_uris", redirect_uri, NULL);
  add_array (builder, "response_types", "code", NULL);
  add_array (builder, "grant_types", "authorization_code", "refresh_token");
  json_builder_end_object (builder);
  root = json_builder_get_root (builder);
  json = json_to_string (root, FALSE);
  body = g_bytes_new_take (json, strlen (json));

  msg = soup_message_new (SOUP_METHOD_POST, server->registration_endpoint);
  if (msg == NULL)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   _("The registration endpoint is not a valid URL"));
      return NULL;
    }
  soup_message_set_request_body_from_bytes (msg, "application/json", body);

  response = send_for_json (msg, cancellable, &local_error);
  if (local_error != NULL)
    {
      g_propagate_error (error, g_steal_pointer (&local_error));
      return NULL;
    }

  status = soup_message_get_status (msg);
  if (response == NULL || (status != SOUP_STATUS_CREATED && status != SOUP_STATUS_OK))
    {
      const char *code = response != NULL ? get_string (response, "error") : NULL;

      g_set_error (error, G_IO_ERROR, G_IO_ERROR_FAILED,
                   _("Client registration failed: HTTP %u %s"), status, code != NULL ? code : "");
      return NULL;
    }

  client_id = get_string (response, "client_id");
  if (client_id == NULL || *client_id == '\0')
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   _("Client registration returned no client_id"));
      return NULL;
    }

  /* The server may change what was asked for (section 4.4 of the draft). A
   * client_secret is ignored: this stays a public client.
   */
  scope = get_string (response, "scope");
  if ((scope != NULL && !scope_covers (scope, wanted_scope))
      || (json_object_has_member (response, "redirect_uris")
          && !array_has (response, "redirect_uris", redirect_uri)))
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
                   _("The server did not register this app for the access it needs"));
      return NULL;
    }

  return g_strdup (client_id);
}

/* ---------------------------------------------------------------------------------------------------- */
/* Authorization */

/* The scopes for mail, and for calendars and contacts when they are wanted.
 * NULL when the server has no such scope: a token without it is of no use.
 */
static char *
build_scope (const GoaMailOAuthServer  *server,
             gboolean                   calendars,
             gboolean                   contacts,
             GError                   **error)
{
  const char * const *supported = (const char * const *) server->scopes_supported;
  const struct { gboolean wanted; const char *scope; } scopes[] = {
    { TRUE, GOA_MAIL_OAUTH_SCOPE },
    { calendars, GOA_MAIL_OAUTH_SCOPE_CALENDARS },
    { contacts, GOA_MAIL_OAUTH_SCOPE_CONTACTS },
  };
  g_autoptr(GString) scope = g_string_new (NULL);

  for (gsize i = 0; i < G_N_ELEMENTS (scopes); i++)
    {
      if (!scopes[i].wanted)
        continue;
      if (!g_strv_contains (supported, scopes[i].scope))
        {
          g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
                       _("%s does not support open sign-in for this account: %s lacks “%s”"),
                       server->issuer, "scopes_supported", scopes[i].scope);
          return NULL;
        }
      g_string_append_printf (scope, "%s%s", scope->len > 0 ? " " : "", scopes[i].scope);
    }

  /* Some OpenID Connect servers give no refresh token without this one. */
  if (g_strv_contains (supported, SCOPE_OFFLINE_ACCESS))
    g_string_append (scope, " " SCOPE_OFFLINE_ACCESS);

  return g_string_free (g_steal_pointer (&scope), FALSE);
}

static char *
build_authorization_uri (const GoaMailOAuthServer *server,
                         const char               *scope,
                         const char               *client_id,
                         const char               *redirect_uri,
                         const char               *state,
                         const char               *code_challenge,
                         const char               *login_hint,
                         const char * const       *resources)
{
  g_autoptr(GHashTable) query = g_hash_table_new (g_str_hash, g_str_equal);
  g_autofree char *encoded = NULL;
  GString *uri;

  g_hash_table_insert (query, (gpointer) "response_type", (gpointer) "code");
  g_hash_table_insert (query, (gpointer) "client_id", (gpointer) client_id);
  g_hash_table_insert (query, (gpointer) "redirect_uri", (gpointer) redirect_uri);
  g_hash_table_insert (query, (gpointer) "scope", (gpointer) scope);
  g_hash_table_insert (query, (gpointer) "state", (gpointer) state);
  g_hash_table_insert (query, (gpointer) "code_challenge", (gpointer) code_challenge);
  g_hash_table_insert (query, (gpointer) "code_challenge_method", (gpointer) "S256");
  if (scope_covers (scope, SCOPE_OFFLINE_ACCESS))
    g_hash_table_insert (query, (gpointer) "prompt", (gpointer) "consent");
  if (login_hint != NULL && *login_hint != '\0')
    g_hash_table_insert (query, (gpointer) "login_hint", (gpointer) login_hint);
  encoded = soup_form_encode_hash (query);

  uri = g_string_new (server->authorization_endpoint);
  g_string_append_c (uri, strchr (server->authorization_endpoint, '?') ? '&' : '?');
  g_string_append (uri, encoded);
  /* One per resource (RFC 8707), which a hash table cannot hold. The token
   * requests need none: the token is then for all of these.
   */
  for (gsize i = 0; resources[i] != NULL; i++)
    {
      g_autofree char *resource = soup_form_encode ("resource", resources[i], NULL);

      g_string_append_printf (uri, "&%s", resource);
    }
  return g_string_free (uri, FALSE);
}

/* @mail_hosts, @caldav_uri and @carddav_uri will get the access token. The
 * latter two are NULL for an account without calendars or contacts, which
 * are then not asked for.
 */
GoaMailOAuthSignIn *
goa_mail_oauth_sign_in_new (const GoaMailOAuthServer  *server,
                            const char * const        *mail_hosts,
                            const char                *caldav_uri,
                            const char                *carddav_uri,
                            const char                *login_hint,
                            GCancellable              *cancellable,
                            GError                   **error)
{
  g_autoptr(GoaMailOAuthSignIn) self = g_new0 (GoaMailOAuthSignIn, 1);
  g_autofree char *code_challenge = NULL;
  g_auto(GStrv) resources = NULL;
  const char *dav_uris[3] = { NULL };
  gsize n_dav_uris = 0;

  if (caldav_uri != NULL)
    dav_uris[n_dav_uris++] = caldav_uri;
  if (carddav_uri != NULL)
    dav_uris[n_dav_uris++] = carddav_uri;

  resources = goa_mail_oauth_server_dup_resources (server, mail_hosts, dav_uris, error);
  if (resources == NULL)
    return NULL;

  self->scope = build_scope (server, caldav_uri != NULL, carddav_uri != NULL, error);
  if (self->scope == NULL)
    return NULL;

  self->issuer = g_strdup (server->issuer);
  self->token_endpoint = g_strdup (server->token_endpoint);
  self->state = goa_matrix_generate_state ();
  goa_matrix_generate_pkce (&self->code_verifier, &code_challenge);

  self->loopback = goa_matrix_loopback_new (error);
  if (self->loopback == NULL)
    return NULL;
  goa_matrix_loopback_expect (self->loopback, self->state, self->issuer);

  self->client_id = register_client (server, self->scope,
                                     goa_matrix_loopback_get_registered_uri (self->loopback),
                                     cancellable, error);
  if (self->client_id == NULL)
    return NULL;

  self->authorization_uri = build_authorization_uri (server, self->scope, self->client_id,
                                                     goa_matrix_loopback_get_redirect_uri (self->loopback),
                                                     self->state, code_challenge, login_hint,
                                                     (const char * const *) resources);
  return g_steal_pointer (&self);
}

const char *
goa_mail_oauth_sign_in_get_client_id (GoaMailOAuthSignIn *self)
{
  return self->client_id;
}

const char *
goa_mail_oauth_sign_in_get_scope (GoaMailOAuthSignIn *self)
{
  return self->scope;
}

const char *
goa_mail_oauth_sign_in_get_authorization_uri (GoaMailOAuthSignIn *self)
{
  return self->authorization_uri;
}

void
goa_mail_oauth_sign_in_free (GoaMailOAuthSignIn *self)
{
  if (self == NULL)
    return;

  g_free (self->issuer);
  g_free (self->token_endpoint);
  g_free (self->client_id);
  g_free (self->scope);
  g_free (self->state);
  g_free (self->code_verifier);
  g_free (self->authorization_uri);
  goa_matrix_loopback_free (self->loopback);
  g_free (self);
}

/* Without DPoP, only a bearer token is of use (section 6.2 of the draft). */
static gboolean
check_token_type (const GoaMatrixTokens  *tokens,
                  GError                **error)
{
  if (tokens->token_type != NULL && g_ascii_strcasecmp (tokens->token_type, "Bearer") == 0)
    return TRUE;

  g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
               _("The server did not give a bearer token"));
  return FALSE;
}

GoaMatrixTokens *
goa_mail_oauth_sign_in_finish (GoaMailOAuthSignIn  *self,
                               guint                timeout_seconds,
                               GCancellable        *cancellable,
                               GError             **error)
{
  g_autoptr(SoupSession) session = session_new ();
  g_autoptr(GoaMatrixTokens) tokens = NULL;
  g_autoptr(GError) local_error = NULL;
  g_autofree char *code = NULL;
  g_autofree char *issuer = NULL;
  GoaMatrixServer server = { .token_endpoint = self->token_endpoint };
  const struct { const char *scope; const char *message; } needed[] = {
    { GOA_MAIL_OAUTH_SCOPE, _("The sign-in did not give access to mail") },
    { GOA_MAIL_OAUTH_SCOPE_CALENDARS, _("The sign-in did not give access to calendars") },
    { GOA_MAIL_OAUTH_SCOPE_CONTACTS, _("The sign-in did not give access to contacts") },
  };

  code = goa_matrix_loopback_wait (self->loopback, self->state, timeout_seconds, cancellable, &local_error);

  /* RFC 9207, before the code goes anywhere, and for an error response
   * too. Discovery accepts only servers that send iss, so a response
   * without one is as wrong as one from another issuer.
   */
  if (goa_matrix_loopback_get_response_issuer (self->loopback, &issuer)
      && g_strcmp0 (issuer, self->issuer) != 0)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                   _("The sign-in response did not come from %s"), self->issuer);
      return NULL;
    }
  if (code == NULL)
    {
      g_propagate_error (error, g_steal_pointer (&local_error));
      return NULL;
    }

  tokens = goa_matrix_exchange_code (session, &server, self->client_id,
                                     goa_matrix_loopback_get_redirect_uri (self->loopback),
                                     code, self->code_verifier, cancellable, error);
  if (tokens == NULL || !check_token_type (tokens, error))
    return NULL;

  if (tokens->refresh_token == NULL || *tokens->refresh_token == '\0')
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_DATA,
                   _("The server did not give a refresh token"));
      return NULL;
    }

  /* The person may have allowed less than was asked for. */
  for (gsize i = 0; tokens->scope != NULL && i < G_N_ELEMENTS (needed); i++)
    if (scope_covers (self->scope, needed[i].scope) && !scope_covers (tokens->scope, needed[i].scope))
      {
        g_set_error_literal (error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED, needed[i].message);
        return NULL;
      }

  return g_steal_pointer (&tokens);
}

/* ---------------------------------------------------------------------------------------------------- */
/* Refresh and revocation (RFC 7009) */

/* The returned refresh token is always the one to use next: the new one
 * when the server rotated it, else @refresh_token. Store it before using
 * the access token. G_IO_ERROR_PERMISSION_DENIED means "sign in again".
 */
GoaMatrixTokens *
goa_mail_oauth_refresh (const GoaMailOAuthServer  *server,
                        const char                *client_id,
                        const char                *refresh_token,
                        GCancellable              *cancellable,
                        GError                   **error)
{
  g_autoptr(SoupSession) session = session_new ();
  g_autoptr(GoaMatrixTokens) tokens = NULL;

  tokens = goa_matrix_refresh (session, server->token_endpoint, client_id, refresh_token,
                               cancellable, error);
  if (tokens == NULL || !check_token_type (tokens, error))
    return NULL;

  if (tokens->refresh_token == NULL || *tokens->refresh_token == '\0')
    {
      g_free (tokens->refresh_token);
      tokens->refresh_token = g_strdup (refresh_token);
    }

  return g_steal_pointer (&tokens);
}

gboolean
goa_mail_oauth_revoke (const GoaMailOAuthServer  *server,
                       const char                *client_id,
                       const char                *refresh_token,
                       GCancellable              *cancellable,
                       GError                   **error)
{
  g_autoptr(SoupSession) session = session_new ();

  if (server->revocation_endpoint == NULL)
    {
      g_set_error (error, G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED,
                   _("%s has no way to revoke a sign-in"), server->issuer);
      return FALSE;
    }

  return goa_matrix_revoke (session, server->revocation_endpoint, client_id,
                            refresh_token, "refresh_token", cancellable, error);
}
