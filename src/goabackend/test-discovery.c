/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 *
 * goadiscovery.c against a fake DNS resolver and fake https servers. One
 * SoupServer with a TLS certificate for every test host plays them all: a
 * proxy type of our own sends each connection to it, GIO still checks the
 * certificate against the URL's host, and the server picks the answer by
 * the Host header. Nothing leaves the computer.
 */

#include "config.h"

#include <string.h>

#include <glib/gstdio.h>

#include "goadiscovery.h"

/* A throwaway self-signed certificate and its key, valid until 2120, for
 * example.org, *.example.org, matrix.hosted.net and broken.org (but not
 * *.broken.org). Nothing outside this test trusts it.
 */
static const char test_certificate[] =
  "-----BEGIN CERTIFICATE-----\n"
  "MIIBojCCAUigAwIBAgIBATAKBggqhkjOPQQDAjAsMSowKAYDVQQDDCFHT0EgZGlz\n"
  "Y292ZXJ5IHRlc3QgKG5vdCBhIHNlY3JldCkwIBcNMjAwMTAxMDAwMDAwWhgPMjEy\n"
  "MDAxMDEwMDAwMDBaMCwxKjAoBgNVBAMMIUdPQSBkaXNjb3ZlcnkgdGVzdCAobm90\n"
  "IGEgc2VjcmV0KTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABGrcoY7SMtOczIJ5\n"
  "CyAbRZJUZeZBy7DX4boQgKadOVk/jJlyrqSeAkpz+NsGxdyTowIIg5bRQUylI6kk\n"
  "d50C8LyjWTBXMA8GA1UdEwEB/wQFMAMBAf8wRAYDVR0RBD0wO4ILZXhhbXBsZS5v\n"
  "cmeCDSouZXhhbXBsZS5vcmeCEW1hdHJpeC5ob3N0ZWQubmV0ggpicm9rZW4ub3Jn\n"
  "MAoGCCqGSM49BAMCA0gAMEUCIQCVHK8drzF1KPRmk25sNWUNLEku/RHDG8jAGCC5\n"
  "9GP8SQIgG3VdGT7SRScvHDYrbXeP1LAl43vtJy1iBejQDzG9/yU=\n"
  "-----END CERTIFICATE-----\n"
  "-----BEGIN PRIVATE KEY-----\n"
  "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQggURX6Huv8P9OM5VZ\n"
  "kx9YOs9mGj2eLSDlSICagFHvv4ehRANCAARq3KGO0jLTnMyCeQsgG0WSVGXmQcuw\n"
  "1+G6EICmnTlZP4yZcq6kngJKc/jbBsXck6MCCIOW0UFMpSOpJHedAvC8\n"
  "-----END PRIVATE KEY-----\n";

#define MATRIX_CLIENT  "example.org/.well-known/matrix/client"
#define AUTH_METADATA  "/_matrix/client/v1/auth_metadata"
#define AUTH_UNSTABLE  "/_matrix/client/unstable/org.matrix.msc2965/auth_metadata"
#define PACC           "ua-auto-config.example.org/.well-known/user-agent-configuration.json"
#define PACC_TXT       "_ua-auto-config.example.org"
#define AUTOCONFIG     "autoconfig.example.org/mail/config-v1.1.xml"
#define AUTOCONFIG_WK  "example.org/.well-known/autoconfig/mail/config-v1.1.xml"
#define TUNA           "example.org/.well-known/tunaos/accounts"

#define JSON "application/json"
#define XML  "text/xml"

/* ---------------------------------------------------------------------------------------------------- */
/* The fake resolver */

#define FAKE_TYPE_RESOLVER (fake_resolver_get_type ())
G_DECLARE_FINAL_TYPE (FakeResolver, fake_resolver, FAKE, RESOLVER, GResolver)

struct _FakeResolver
{
  GResolver parent_instance;
  GHashTable *srv;       /* "_imaps._tcp.example.org" -> GList of GSrvTarget */
  GHashTable *txt;       /* name -> GList of GVariant (as) */
  GHashTable *mx;        /* name -> GList of GVariant (qs) */
  gboolean broken;       /* every lookup fails, as when DNS is down */
  gboolean asked_srv;
};

G_DEFINE_FINAL_TYPE (FakeResolver, fake_resolver, G_TYPE_RESOLVER)

static gboolean
fake_resolver_fails (FakeResolver  *self,
                     gboolean       found,
                     const char    *name,
                     GError       **error)
{
  if (self->broken)
    g_set_error (error, G_RESOLVER_ERROR, G_RESOLVER_ERROR_TEMPORARY_FAILURE, "DNS is down");
  else if (!found)
    g_set_error (error, G_RESOLVER_ERROR, G_RESOLVER_ERROR_NOT_FOUND, "No such name: %s", name);
  else
    return FALSE;
  return TRUE;
}

static GList *
fake_resolver_lookup_service (GResolver     *resolver,
                              const char    *rrname,
                              GCancellable  *cancellable,
                              GError       **error)
{
  FakeResolver *self = FAKE_RESOLVER (resolver);
  GList *targets = g_hash_table_lookup (self->srv, rrname);

  self->asked_srv = TRUE;
  if (fake_resolver_fails (self, targets != NULL, rrname, error))
    return NULL;
  return g_list_copy_deep (targets, (GCopyFunc) (void *) g_srv_target_copy, NULL);
}

static GList *
fake_resolver_lookup_records (GResolver            *resolver,
                              const char           *rrname,
                              GResolverRecordType   record_type,
                              GCancellable         *cancellable,
                              GError              **error)
{
  FakeResolver *self = FAKE_RESOLVER (resolver);
  GList *records;

  g_assert_true (record_type == G_RESOLVER_RECORD_TXT || record_type == G_RESOLVER_RECORD_MX);
  records = g_hash_table_lookup (record_type == G_RESOLVER_RECORD_MX ? self->mx : self->txt, rrname);
  if (fake_resolver_fails (self, records != NULL, rrname, error))
    return NULL;
  return g_list_copy_deep (records, (GCopyFunc) (void *) g_variant_ref, NULL);
}

/* Only the test without servers resolves host names, and finds none. */
static GList *
fake_resolver_lookup_by_name (GResolver     *resolver,
                              const char    *hostname,
                              GCancellable  *cancellable,
                              GError       **error)
{
  g_set_error (error, G_RESOLVER_ERROR, G_RESOLVER_ERROR_NOT_FOUND, "No such host: %s", hostname);
  return NULL;
}

static void
fake_resolver_lookup_by_name_async (GResolver           *resolver,
                                    const char          *hostname,
                                    GCancellable        *cancellable,
                                    GAsyncReadyCallback  callback,
                                    gpointer             user_data)
{
  g_autoptr(GTask) task = g_task_new (resolver, cancellable, callback, user_data);
  GError *error = NULL;

  fake_resolver_lookup_by_name (resolver, hostname, cancellable, &error);
  g_task_return_error (task, error);
}

static void
fake_resolver_lookup_by_name_with_flags_async (GResolver                *resolver,
                                               const char               *hostname,
                                               GResolverNameLookupFlags  flags,
                                               GCancellable             *cancellable,
                                               GAsyncReadyCallback       callback,
                                               gpointer                  user_data)
{
  fake_resolver_lookup_by_name_async (resolver, hostname, cancellable, callback, user_data);
}

static GList *
fake_resolver_lookup_by_name_finish (GResolver     *resolver,
                                     GAsyncResult  *result,
                                     GError       **error)
{
  return g_task_propagate_pointer (G_TASK (result), error);
}

static void
fake_resolver_finalize (GObject *object)
{
  FakeResolver *self = FAKE_RESOLVER (object);
  GHashTableIter iter;
  gpointer list;

  g_hash_table_iter_init (&iter, self->srv);
  while (g_hash_table_iter_next (&iter, NULL, &list))
    g_resolver_free_targets (list);
  g_hash_table_unref (self->srv);

  g_hash_table_iter_init (&iter, self->txt);
  while (g_hash_table_iter_next (&iter, NULL, &list))
    g_list_free_full (list, (GDestroyNotify) g_variant_unref);
  g_hash_table_unref (self->txt);

  g_hash_table_iter_init (&iter, self->mx);
  while (g_hash_table_iter_next (&iter, NULL, &list))
    g_list_free_full (list, (GDestroyNotify) g_variant_unref);
  g_hash_table_unref (self->mx);

  G_OBJECT_CLASS (fake_resolver_parent_class)->finalize (object);
}

static void
fake_resolver_class_init (FakeResolverClass *klass)
{
  GResolverClass *resolver_class = G_RESOLVER_CLASS (klass);

  G_OBJECT_CLASS (klass)->finalize = fake_resolver_finalize;
  resolver_class->lookup_service = fake_resolver_lookup_service;
  resolver_class->lookup_records = fake_resolver_lookup_records;
  resolver_class->lookup_by_name = fake_resolver_lookup_by_name;
  resolver_class->lookup_by_name_async = fake_resolver_lookup_by_name_async;
  resolver_class->lookup_by_name_finish = fake_resolver_lookup_by_name_finish;
  resolver_class->lookup_by_name_with_flags_async = fake_resolver_lookup_by_name_with_flags_async;
  resolver_class->lookup_by_name_with_flags_finish = fake_resolver_lookup_by_name_finish;
}

static void
fake_resolver_init (FakeResolver *self)
{
  self->srv = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, NULL);
  self->txt = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, NULL);
  self->mx = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, NULL);
}

/* ---------------------------------------------------------------------------------------------------- */
/* The proxy type "fake": the "proxy" is the fake server itself, and is told
 * nothing about the host that was asked for.
 */

#define FAKE_TYPE_PROXY (fake_proxy_get_type ())
G_DECLARE_FINAL_TYPE (FakeProxy, fake_proxy, FAKE, PROXY, GObject)

struct _FakeProxy
{
  GObject parent_instance;
};

static GIOStream *
fake_proxy_connect (GProxy         *proxy,
                    GIOStream      *connection,
                    GProxyAddress  *address,
                    GCancellable   *cancellable,
                    GError        **error)
{
  return g_object_ref (connection);
}

static void
fake_proxy_connect_async (GProxy              *proxy,
                          GIOStream           *connection,
                          GProxyAddress       *address,
                          GCancellable        *cancellable,
                          GAsyncReadyCallback  callback,
                          gpointer             user_data)
{
  g_autoptr(GTask) task = g_task_new (proxy, cancellable, callback, user_data);

  g_task_return_pointer (task, g_object_ref (connection), g_object_unref);
}

static GIOStream *
fake_proxy_connect_finish (GProxy        *proxy,
                           GAsyncResult  *result,
                           GError       **error)
{
  return g_task_propagate_pointer (G_TASK (result), error);
}

static gboolean
fake_proxy_supports_hostname (GProxy *proxy)
{
  return TRUE;
}

static void
fake_proxy_iface_init (GProxyInterface *iface)
{
  iface->connect = fake_proxy_connect;
  iface->connect_async = fake_proxy_connect_async;
  iface->connect_finish = fake_proxy_connect_finish;
  iface->supports_hostname = fake_proxy_supports_hostname;
}

G_DEFINE_FINAL_TYPE_WITH_CODE (FakeProxy, fake_proxy, G_TYPE_OBJECT,
                               G_IMPLEMENT_INTERFACE (G_TYPE_PROXY, fake_proxy_iface_init))

static void
fake_proxy_class_init (FakeProxyClass *klass)
{
}

static void
fake_proxy_init (FakeProxy *self)
{
}

/* ---------------------------------------------------------------------------------------------------- */
/* The fake https servers */

typedef struct
{
  guint status;
  char *content_type;    /* or the Location of a redirect */
  char *body;
} Answer;

typedef struct
{
  FakeResolver *resolver;
  SoupSession *session;
  char *ca_file;         /* GIO reads it when it first checks a certificate */

  GThread *thread;
  GMainContext *context;
  GMainLoop *loop;
  SoupServer *server;
  GMutex lock;
  GHashTable *answers;   /* "host/path" -> Answer */
  GString *requests;     /* "host/path" of each request, one per line */
} Fixture;

static void
answer_free (Answer *answer)
{
  g_free (answer->content_type);
  g_free (answer->body);
  g_free (answer);
}

static void
serve (SoupServer        *server,
       SoupServerMessage *msg,
       const char        *path,
       GHashTable        *query,
       gpointer           user_data)
{
  Fixture *f = user_data;
  const char *host = soup_message_headers_get_one (soup_server_message_get_request_headers (msg), "Host");
  g_autofree char *lower_host = g_ascii_strdown (host, -1);
  g_autofree char *key = g_strconcat (lower_host, path, NULL);
  Answer *answer;

  g_mutex_lock (&f->lock);
  g_string_append_printf (f->requests, "%s\n", key);
  answer = g_hash_table_lookup (f->answers, key);
  if (answer == NULL)
    soup_server_message_set_status (msg, SOUP_STATUS_NOT_FOUND, NULL);
  else if (SOUP_STATUS_IS_REDIRECTION (answer->status))
    {
      soup_server_message_set_status (msg, answer->status, NULL);
      if (answer->content_type != NULL)
        soup_message_headers_replace (soup_server_message_get_response_headers (msg), "Location", answer->content_type);
    }
  else
    {
      soup_server_message_set_status (msg, answer->status, NULL);
      soup_server_message_set_response (msg, answer->content_type, SOUP_MEMORY_COPY,
                                        answer->body, strlen (answer->body));
    }
  g_mutex_unlock (&f->lock);
}

static gpointer
server_thread (gpointer user_data)
{
  Fixture *f = user_data;

  g_main_context_push_thread_default (f->context);
  g_main_loop_run (f->loop);
  g_main_context_pop_thread_default (f->context);
  return NULL;
}

static void
fixture_set_up (Fixture       *f,
                gconstpointer  data)
{
  g_autoptr(GError) error = NULL;
  g_autoptr(GTlsCertificate) certificate = NULL;
  g_autoptr(GTlsDatabase) database = NULL;
  g_autoptr(GInetAddress) loopback = g_inet_address_new_loopback (G_SOCKET_FAMILY_IPV4);
  g_autoptr(GSocketAddress) any_port = g_inet_socket_address_new (loopback, 0);
  g_autoptr(GProxyResolver) proxy_resolver = NULL;
  g_autofree char *proxy = NULL;
  GSList *uris;
  int fd;

  f->resolver = g_object_new (FAKE_TYPE_RESOLVER, NULL);
  f->requests = g_string_new (NULL);
  f->answers = g_hash_table_new_full (g_str_hash, g_str_equal, g_free, (GDestroyNotify) answer_free);
  g_mutex_init (&f->lock);

  certificate = g_tls_certificate_new_from_pem (test_certificate, -1, &error);
  g_assert_no_error (error);
  fd = g_file_open_tmp ("goa-discovery-XXXXXX.pem", &f->ca_file, &error);
  g_assert_no_error (error);
  g_close (fd, NULL);
  g_file_set_contents (f->ca_file, test_certificate, -1, &error);
  g_assert_no_error (error);
  database = g_tls_file_database_new (f->ca_file, &error);
  g_assert_no_error (error);

  f->context = g_main_context_new ();
  f->loop = g_main_loop_new (f->context, FALSE);
  g_main_context_push_thread_default (f->context);
  f->server = soup_server_new ("tls-certificate", certificate, NULL);
  soup_server_add_handler (f->server, NULL, serve, f, NULL);
  soup_server_listen (f->server, any_port, SOUP_SERVER_LISTEN_HTTPS, &error);
  g_assert_no_error (error);
  g_main_context_pop_thread_default (f->context);

  uris = soup_server_get_uris (f->server);
  proxy = g_strdup_printf ("fake://127.0.0.1:%d", g_uri_get_port (uris->data));
  proxy_resolver = g_simple_proxy_resolver_new (proxy, NULL);
  g_slist_free_full (uris, (GDestroyNotify) g_uri_unref);
  f->thread = g_thread_new ("fake-https", server_thread, f);

  f->session = soup_session_new_with_options ("proxy-resolver", proxy_resolver,
                                              "tls-database", database,
                                              "timeout", 10,
                                              NULL);
}

static void
fixture_tear_down (Fixture       *f,
                   gconstpointer  data)
{
  soup_session_abort (f->session);
  g_object_unref (f->session);
  g_unlink (f->ca_file);
  g_free (f->ca_file);
  g_main_loop_quit (f->loop);
  g_thread_join (f->thread);
  soup_server_disconnect (f->server);
  g_object_unref (f->server);
  g_main_loop_unref (f->loop);
  g_main_context_unref (f->context);
  g_hash_table_unref (f->answers);
  g_string_free (f->requests, TRUE);
  g_mutex_clear (&f->lock);
  g_object_unref (f->resolver);
}

static void
answer (Fixture    *f,
        const char *key,
        guint       status,
        const char *content_type,
        const char *body)
{
  Answer *a = g_new0 (Answer, 1);

  a->status = status;
  a->content_type = g_strdup (content_type);
  a->body = g_strdup (body);
  g_mutex_lock (&f->lock);
  g_hash_table_replace (f->answers, g_strdup (key), a);
  g_mutex_unlock (&f->lock);
}

static gboolean
was_asked (Fixture    *f,
           const char *key)
{
  g_autofree char *line = g_strconcat (key, "\n", NULL);
  gboolean asked;

  g_mutex_lock (&f->lock);
  asked = strstr (f->requests->str, line) != NULL;
  g_mutex_unlock (&f->lock);
  return asked;
}

static void
add_srv (Fixture    *f,
         const char *name,
         const char *target,
         guint16     port,
         guint16     priority)
{
  GList *targets = g_hash_table_lookup (f->resolver->srv, name);

  targets = g_list_append (targets, g_srv_target_new (target, port, priority, 0));
  g_hash_table_replace (f->resolver->srv, g_strdup (name), targets);
}

/* A record of one or two character-strings. */
static void
add_txt (Fixture    *f,
         const char *name,
         const char *first,
         const char *second)
{
  const char *strings[] = { first, second, NULL };
  GList *records = g_hash_table_lookup (f->resolver->txt, name);

  records = g_list_append (records, g_variant_ref_sink (g_variant_new ("(^as)", strings)));
  g_hash_table_replace (f->resolver->txt, g_strdup (name), records);
}

static char *
sha256_base64 (const char *text)
{
  g_autoptr(GChecksum) checksum = g_checksum_new (G_CHECKSUM_SHA256);
  guint8 digest[32];
  gsize len = sizeof digest;

  g_checksum_update (checksum, (const guchar *) text, -1);
  g_checksum_get_digest (checksum, digest, &len);
  return g_base64_encode (digest, len);
}

static void
publish_pacc (Fixture    *f,
              const char *body)
{
  g_autofree char *digest = sha256_base64 (body);
  g_autofree char *record = g_strconcat ("v=UAAC1; a=sha256; d=", digest, NULL);

  answer (f, PACC, 200, JSON, body);
  add_txt (f, PACC_TXT, record, NULL);
}

static GoaDiscovery *
discover (Fixture    *f,
          const char *address)
{
  g_autoptr(GError) error = NULL;
  GoaDiscovery *discovery = goa_discover (f->session, G_RESOLVER (f->resolver), address, NULL, &error);

  g_assert_no_error (error);
  g_assert_nonnull (discovery);
  return discovery;
}

#define assert_refused(discovery, service) \
  g_assert_error ((discovery)->errors[GOA_DISCOVERY_SERVICE_##service], G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED)

static void
assert_no_errors (GoaDiscovery *discovery)
{
  for (gsize i = 0; i < GOA_DISCOVERY_N_SERVICES; i++)
    g_assert_no_error (discovery->errors[i]);
}

static void
assert_server (GoaDiscoveryServer *server,
               const char         *host,
               guint16             port,
               gboolean            starttls,
               const char         *username)
{
  g_assert_nonnull (server);
  g_assert_cmpstr (server->host, ==, host);
  g_assert_cmpuint (server->port, ==, port);
  g_assert_cmpint (server->starttls, ==, starttls);
  g_assert_cmpstr (server->username, ==, username);
}

/* ---------------------------------------------------------------------------------------------------- */
/* Documents */

static const char matrix_client[] =
  "{\"m.homeserver\": {\"base_url\": \"https://matrix.example.org/\"}}";
static const char auth_metadata[] =
  "{\"issuer\": \"https://auth.example.org/\"}";

/* Its servers are at another company: a document on the domain may do that. */
static const char pacc[] =
  "{\"protocols\": {"
  "\"imap\": {\"host\": \"imap.hosted.net\"}, \"submit\": {\"host\": \"smtp.hosted.net\"},"
  "\"jmap\": {\"url\": \"https://jmap.hosted.net/session\"},"
  "\"caldav\": {\"url\": \"https://dav.hosted.net/.well-known/caldav\"},"
  "\"carddav\": {\"url\": \"https://dav.hosted.net/.well-known/carddav\"}},"
  "\"authentication\": {\"password\": false, \"oauth-public\": {"
  "\"issuer\": \"https://login.hosted.net\", \"usernameEndpoint\": \"https://login.hosted.net/u\"}},"
  "\"info\": {\"provider\": {\"name\": \"Hosted\"}}}";

#define XML_IMAP(host, socket) \
  "<incomingServer type=\"imap\"><hostname>" host "</hostname><port>993</port>" \
  "<socketType>" socket "</socketType><username>%EMAILLOCALPART%</username></incomingServer>"
#define XML_SMTP(host) \
  "<outgoingServer type=\"smtp\"><hostname>" host "</hostname><port>587</port>" \
  "<socketType>STARTTLS</socketType><username>%EMAILADDRESS%</username></outgoingServer>"
#define XML_CONFIG(servers, rest) \
  "<?xml version=\"1.0\"?><clientConfig version=\"1.2\">" \
  "<emailProvider id=\"example.org\"><domain>example.org</domain>" servers "</emailProvider>" rest "</clientConfig>"

static const char autoconfig[] =
  XML_CONFIG (
    "<incomingServer type=\"pop3\"><hostname>pop.hosted.net</hostname></incomingServer>"
    XML_IMAP ("plain.hosted.net", "plain")
    XML_IMAP ("imap2.hosted.net", "SSL")
    XML_SMTP ("smtp2.hosted.net"),
    "<addressbook type=\"carddav\"><url>https://dav2.hosted.net/contacts</url></addressbook>"
    "<calendar type=\"caldav\"><url>https://dav2.hosted.net/calendar</url></calendar>"
    "<oAuth2><issuer>login2.hosted.net</issuer><scope>IMAP SMTP</scope></oAuth2>");

static const char tuna[] =
  "{\"version\": 1, \"issuer\": \"https://mail.example.org/\","
  "\"services\": {\"nextcloud\": {\"url\": \"https://cloud.example.org/\"}}}";

static void
publish_matrix (Fixture *f)
{
  answer (f, MATRIX_CLIENT, 200, JSON, matrix_client);
  answer (f, "matrix.example.org" AUTH_METADATA, 200, JSON, auth_metadata);
}

static void
publish_srv (Fixture *f)
{
  add_srv (f, "_imaps._tcp.example.org", "imap3.example.org", 993, 0);
  add_srv (f, "_submission._tcp.example.org", "smtp3.example.org", 587, 0);
  add_srv (f, "_caldavs._tcp.example.org", "dav3.example.org", 443, 0);
  add_srv (f, "_carddavs._tcp.example.org", "dav3.example.org", 8443, 0);
}

/* ---------------------------------------------------------------------------------------------------- */

static void
test_address (Fixture       *f,
              gconstpointer  data)
{
  const char *invalid[] = {
    NULL, "", "alice", "@example.org", "alice@", "alice@localhost", "alice@org", "alice@co.uk",
    "alice@127.0.0.1", "alice@[::1]", "alice@example.org/x", "alice@evil.net#.example.org",
    "alice@a..org", "alice@-a.org", "al ice@example.org", "alice@example.org\n<b@example.org>"
  };
  g_autofree char *label = g_strnfill (64, 'a');
  g_autofree char *long_label = g_strdup_printf ("alice@%s.org", label);
  g_autofree char *long_name = g_strdup_printf ("alice@%s.%s.%s.%s.org", label + 1, label + 1, label + 1, label + 1);
  const char *too_long[] = { long_label, long_name };
  g_autoptr(GoaDiscovery) discovery = NULL;
  g_autoptr(GoaDiscovery) idn = NULL;
  g_autoptr(GoaDiscovery) rooted = NULL;

  for (gsize i = 0; i < G_N_ELEMENTS (invalid); i++)
    {
      g_autoptr(GError) error = NULL;

      g_assert_null (goa_discover (f->session, G_RESOLVER (f->resolver), invalid[i], NULL, &error));
      g_assert_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT);
    }
  for (gsize i = 0; i < G_N_ELEMENTS (too_long); i++)
    {
      g_autoptr(GError) error = NULL;

      g_assert_null (goa_discover (f->session, G_RESOLVER (f->resolver), too_long[i], NULL, &error));
      g_assert_error (error, G_IO_ERROR, G_IO_ERROR_INVALID_ARGUMENT);
    }
  g_assert_cmpstr (f->requests->str, ==, "");

  discovery = discover (f, " Alice@Example.ORG ");
  g_assert_cmpstr (discovery->address, ==, "Alice@Example.ORG");
  g_assert_cmpstr (discovery->domain, ==, "example.org");

  idn = discover (f, "alice@bücher.example.org");
  g_assert_cmpstr (idn->domain, ==, "xn--bcher-kva.example.org");

  rooted = discover (f, "alice@example.org.");
  g_assert_cmpstr (rooted->domain, ==, "example.org");
}

static void
test_nothing_published (Fixture       *f,
                        gconstpointer  data)
{
  g_autoptr(GoaDiscovery) discovery = discover (f, "alice@example.org");

  g_assert_null (discovery->matrix);
  g_assert_null (discovery->mail);
  g_assert_null (discovery->calendar);
  g_assert_null (discovery->contacts);
  g_assert_null (discovery->nextcloud_url);
  g_assert_null (discovery->issuer_hint);
  assert_no_errors (discovery);
}

/* Only 404 and 410 say that nothing is published. A server that refuses to
 * answer, or cannot, has failed, and each service it might have named says so.
 */
static void
test_http_errors (Fixture       *f,
                  gconstpointer  data)
{
  const char *documents[] = { MATRIX_CLIENT, PACC, AUTOCONFIG, AUTOCONFIG_WK, TUNA };
  struct { guint status; gboolean absent; } cases[] = {
    { 404, TRUE }, { 410, TRUE },
    { 400, FALSE }, { 401, FALSE }, { 403, FALSE }, { 429, FALSE }, { 500, FALSE }, { 503, FALSE }
  };

  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++)
    for (gsize j = 0; j < G_N_ELEMENTS (documents); j++)
      {
        g_autoptr(GoaDiscovery) discovery = NULL;
        gboolean matrix = g_str_equal (documents[j], MATRIX_CLIENT);
        gboolean nextcloud = g_str_equal (documents[j], TUNA);

        g_test_message ("%u for %s", cases[i].status, documents[j]);
        for (gsize k = 0; k < G_N_ELEMENTS (documents); k++)
          answer (f, documents[k], k == j ? cases[i].status : 404, JSON, "{}");
        discovery = discover (f, "alice@example.org");

        g_assert_null (discovery->nextcloud_url);
        for (gsize service = 0; service < GOA_DISCOVERY_N_SERVICES; service++)
          {
            /* A Nextcloud that is not found is never an error. */
            gboolean affected = !nextcloud && matrix == (service == GOA_DISCOVERY_SERVICE_MATRIX);

            if (affected && !cases[i].absent)
              g_assert_error (discovery->errors[service], G_IO_ERROR, G_IO_ERROR_FAILED);
            else
              g_assert_no_error (discovery->errors[service]);
          }
      }
}

/* A host that does not exist is as good as a 404. */
static void
test_no_such_hosts (Fixture       *f,
                    gconstpointer  data)
{
  g_autoptr(GResolver) saved = g_resolver_get_default ();
  g_autoptr(SoupSession) session = soup_session_new_with_options ("proxy-resolver", NULL, NULL);
  g_autoptr(GoaDiscovery) discovery = NULL;
  g_autoptr(GError) error = NULL;

  g_resolver_set_default (G_RESOLVER (f->resolver));
  discovery = goa_discover (session, G_RESOLVER (f->resolver), "alice@example.org", NULL, &error);
  g_resolver_set_default (saved);

  g_assert_no_error (error);
  g_assert_null (discovery->mail);
  g_assert_null (discovery->nextcloud_url);
  assert_no_errors (discovery);
}

static void
test_everything (Fixture       *f,
                 gconstpointer  data)
{
  g_autoptr(GoaDiscovery) discovery = NULL;

  publish_matrix (f);
  publish_pacc (f, pacc);
  answer (f, AUTOCONFIG, 200, XML, autoconfig);
  publish_srv (f);
  answer (f, TUNA, 200, JSON, tuna);
  discovery = discover (f, "Alice@example.org");

  assert_no_errors (discovery);
  g_assert_cmpstr (discovery->matrix->homeserver_url, ==, "https://matrix.example.org");
  g_assert_cmpstr (discovery->matrix->issuer, ==, "https://auth.example.org/");
  g_assert_cmpstr (discovery->matrix->user_id, ==, "@alice:example.org");

  g_assert_cmpint (discovery->mail->source, ==, GOA_DISCOVERY_SOURCE_PACC);
  assert_server (discovery->mail->imap, "imap.hosted.net", 993, FALSE, "Alice@example.org");
  assert_server (discovery->mail->smtp, "smtp.hosted.net", 465, FALSE, "Alice@example.org");
  g_assert_cmpstr (discovery->mail->jmap_url, ==, "https://jmap.hosted.net/session");
  g_assert_cmpstr (discovery->mail->issuer, ==, "https://login.hosted.net");
  g_assert_cmpstr (discovery->calendar->url, ==, "https://dav.hosted.net/.well-known/caldav");
  g_assert_cmpstr (discovery->calendar->issuer, ==, "https://login.hosted.net");
  g_assert_cmpstr (discovery->contacts->url, ==, "https://dav.hosted.net/.well-known/carddav");
  g_assert_cmpstr (discovery->contacts->username, ==, "Alice@example.org");

  g_assert_cmpstr (discovery->nextcloud_url, ==, "https://cloud.example.org/");
  g_assert_cmpstr (discovery->issuer_hint, ==, "https://mail.example.org/");

  /* PACC had it all: nobody else was asked. */
  g_assert_false (was_asked (f, AUTOCONFIG));
  g_assert_false (was_asked (f, AUTOCONFIG_WK));
  g_assert_false (f->resolver->asked_srv);
}

/* ---------------------------------------------------------------------------------------------------- */
/* Matrix */

static void
test_matrix_unstable_path (Fixture       *f,
                           gconstpointer  data)
{
  g_autoptr(GoaDiscovery) discovery = NULL;

  answer (f, MATRIX_CLIENT, 200, JSON, matrix_client);
  answer (f, "matrix.example.org" AUTH_UNSTABLE, 200, JSON, auth_metadata);
  discovery = discover (f, "alice+x!@example.org");

  g_assert_nonnull (discovery->matrix);
  /* "!" is not allowed in a Matrix user ID */
  g_assert_null (discovery->matrix->user_id);
}

/* Only "not there" leads to the unstable path, and without either the
 * homeserver has no OAuth 2.0 sign-in.
 */
static void
test_matrix_no_metadata (Fixture       *f,
                         gconstpointer  data)
{
  answer (f, MATRIX_CLIENT, 200, JSON, matrix_client);
  {
    g_autoptr(GoaDiscovery) discovery = discover (f, "alice@example.org");

    g_assert_null (discovery->matrix);
    g_assert_error (discovery->errors[GOA_DISCOVERY_SERVICE_MATRIX], G_IO_ERROR, G_IO_ERROR_NOT_SUPPORTED);
    g_assert_true (was_asked (f, "matrix.example.org" AUTH_UNSTABLE));
  }

  answer (f, "matrix.example.org" AUTH_METADATA, 500, JSON, "{}");
  answer (f, "matrix.example.org" AUTH_UNSTABLE, 200, JSON, auth_metadata);
  {
    g_autoptr(GoaDiscovery) discovery = discover (f, "alice@example.org");

    g_assert_null (discovery->matrix);
    g_assert_error (discovery->errors[GOA_DISCOVERY_SERVICE_MATRIX], G_IO_ERROR, G_IO_ERROR_FAILED);
  }
}

/* A homeserver that refuses to answer, or does not exist, is a failure, not
 * one without OAuth 2.0 sign-in.
 */
static void
test_matrix_failed_metadata (Fixture       *f,
                             gconstpointer  data)
{
  const guint statuses[] = { 400, 401, 403, 405, 429 };
  const char *missing[] = { "matrix.example.org", NULL };
  g_autoptr(GResolver) saved = g_resolver_get_default ();

  answer (f, MATRIX_CLIENT, 200, JSON, matrix_client);
  answer (f, "matrix.example.org" AUTH_UNSTABLE, 200, JSON, auth_metadata);
  for (gsize i = 0; i < G_N_ELEMENTS (statuses); i++)
    {
      g_autoptr(GoaDiscovery) discovery = NULL;

      answer (f, "matrix.example.org" AUTH_METADATA, statuses[i], JSON, "{}");
      discovery = discover (f, "alice@example.org");
      g_assert_null (discovery->matrix);
      g_assert_error (discovery->errors[GOA_DISCOVERY_SERVICE_MATRIX], G_IO_ERROR, G_IO_ERROR_FAILED);
    }
  g_assert_false (was_asked (f, "matrix.example.org" AUTH_UNSTABLE));

  /* Past the fake proxy, the fake resolver knows no host. */
  g_simple_proxy_resolver_set_ignore_hosts (G_SIMPLE_PROXY_RESOLVER (soup_session_get_proxy_resolver (f->session)),
                                            (char **) missing);
  soup_session_abort (f->session);
  g_resolver_set_default (G_RESOLVER (f->resolver));
  {
    g_autoptr(GoaDiscovery) discovery = discover (f, "alice@example.org");

    g_assert_null (discovery->matrix);
    g_assert_error (discovery->errors[GOA_DISCOVERY_SERVICE_MATRIX], G_IO_ERROR, G_IO_ERROR_HOST_NOT_FOUND);
  }
  g_resolver_set_default (saved);
}

/* The .well-known may name a host elsewhere, but only that one. */
static void
test_matrix_hosted (Fixture       *f,
                    gconstpointer  data)
{
  answer (f, MATRIX_CLIENT, 200, JSON, "{\"m.homeserver\": {\"base_url\": \"https://matrix.hosted.net\"}}");
  answer (f, "matrix.hosted.net" AUTH_METADATA, 200, JSON, "{\"issuer\": \"https://matrix.hosted.net/auth\"}");
  {
    g_autoptr(GoaDiscovery) discovery = discover (f, "alice@example.org");

    g_assert_cmpstr (discovery->matrix->issuer, ==, "https://matrix.hosted.net/auth");
  }

  /* back under the domain */
  answer (f, "matrix.hosted.net" AUTH_METADATA, 200, JSON, auth_metadata);
  {
    g_autoptr(GoaDiscovery) discovery = discover (f, "alice@example.org");

    g_assert_cmpstr (discovery->matrix->issuer, ==, "https://auth.example.org/");
  }

  answer (f, "matrix.hosted.net" AUTH_METADATA, 200, JSON, "{\"issuer\": \"https://evil.net/\"}");
  {
    g_autoptr(GoaDiscovery) discovery = discover (f, "alice@example.org");

    g_assert_null (discovery->matrix);
    assert_refused (discovery, MATRIX);
  }

  /* "Under the domain" is not a matter of how the name looks. */
  answer (f, "matrix.hosted.net" AUTH_METADATA, 200, JSON, "{\"issuer\": \"https://notexample.org/\"}");
  {
    g_autoptr(GoaDiscovery) discovery = discover (f, "alice@example.org");

    g_assert_null (discovery->matrix);
    assert_refused (discovery, MATRIX);
  }

  answer (f, "matrix.hosted.net" AUTH_METADATA, 200, JSON, "{\"issuer\": \"https://example.org.evil.net/\"}");
  {
    g_autoptr(GoaDiscovery) discovery = discover (f, "alice@example.org");

    g_assert_null (discovery->matrix);
    assert_refused (discovery, MATRIX);
  }

  /* The metadata of a homeserver under the domain is a document on it. */
  publish_matrix (f);
  answer (f, "matrix.example.org" AUTH_METADATA, 200, JSON, "{\"issuer\": \"https://login.hosted.net/\"}");
  {
    g_autoptr(GoaDiscovery) discovery = discover (f, "alice@example.org");

    assert_no_errors (discovery);
    g_assert_cmpstr (discovery->matrix->issuer, ==, "https://login.hosted.net/");
  }
}

static void
test_matrix_refusals (Fixture       *f,
                      gconstpointer  data)
{
  const char *base_urls[] = {
    "\"http://matrix.example.org\"", "\"file:///etc/passwd\"", "\"https://127.0.0.1\"", "\"https://127.1\"",
    "\"https://[::1]\"", "\"https://localhost\"", "\"https://a.localhost\"", "\"https://router\"",
    "\"https://example.org@evil.net\"", "\"https://u:p@matrix.example.org\"",
    "\"https://matrix.example.org#x\"", "\"https://matrix.example.org\\\\@evil.net\"",
    "\"https://matrix.example.org/\\\\x\"", "\"https://matrix.example.org/a b\"", "\"https://matrix.example.org/\\tx\"",
    "\"\"", "7", "null", "{}"
  };
  const char *issuers[] = {
    "{\"issuer\": \"http://auth.example.org/\"}", "{\"issuer\": \"https://127.0.0.1/\"}",
    "{\"issuer\": \"https://u@auth.example.org/\"}", "{\"issuer\": []}", "{}"
  };
  const char *bodies[] = { "", "[]", "<html>", "{\"m.homeserver\": " };

  for (gsize i = 0; i < G_N_ELEMENTS (base_urls); i++)
    {
      g_autofree char *body = g_strdup_printf ("{\"m.homeserver\": {\"base_url\": %s}}", base_urls[i]);
      g_autoptr(GoaDiscovery) discovery = NULL;

      answer (f, MATRIX_CLIENT, 200, JSON, body);
      discovery = discover (f, "alice@example.org");
      g_assert_null (discovery->matrix);
      assert_refused (discovery, MATRIX);
    }

  for (gsize i = 0; i < G_N_ELEMENTS (bodies); i++)
    {
      g_autoptr(GoaDiscovery) discovery = NULL;

      answer (f, MATRIX_CLIENT, 200, JSON, bodies[i]);
      discovery = discover (f, "alice@example.org");
      g_assert_null (discovery->matrix);
      g_assert_error (discovery->errors[GOA_DISCOVERY_SERVICE_MATRIX], G_IO_ERROR, G_IO_ERROR_INVALID_DATA);
    }

  answer (f, MATRIX_CLIENT, 200, JSON, matrix_client);
  for (gsize i = 0; i < G_N_ELEMENTS (issuers); i++)
    {
      g_autoptr(GoaDiscovery) discovery = NULL;

      answer (f, "matrix.example.org" AUTH_METADATA, 200, JSON, issuers[i]);
      discovery = discover (f, "alice@example.org");
      g_assert_null (discovery->matrix);
      assert_refused (discovery, MATRIX);
    }
}

/* ---------------------------------------------------------------------------------------------------- */
/* Redirects */

static void
test_redirects (Fixture       *f,
                gconstpointer  data)
{
  const char *followed[] = {
    "/client", "client2", "https://example.org/client", "https://example.org:443/client",
    "//example.org:443/client", "HTTPS://EXAMPLE.org/client"
  };
  const char *refused[] = {
    "https://www.example.org/client", "https://evil.net/client", "http://example.org/client",
    "//evil.net/client", "https://example.org:8443/client", "https://u@example.org/client", "file:///etc/passwd",
    "http://example.org:443/client", "https://[",
    /* no host */
    "https:opaque", "https:", "https:/client", "https:///client", "https://:443/client", "mailto:alice@example.org",
    NULL /* no Location */
  };

  publish_matrix (f);
  answer (f, "example.org/client", 200, JSON, matrix_client);
  answer (f, "example.org/.well-known/matrix/client2", 200, JSON, matrix_client);
  answer (f, "www.example.org/client", 200, JSON, matrix_client);

  for (gsize i = 0; i < G_N_ELEMENTS (followed); i++)
    {
      g_autoptr(GoaDiscovery) discovery = NULL;

      g_test_message ("%s", followed[i]);
      answer (f, MATRIX_CLIENT, 302, followed[i], NULL);
      discovery = discover (f, "alice@example.org");
      assert_no_errors (discovery);
      g_assert_nonnull (discovery->matrix);
    }

  /* the port spelled out before the redirect, not after it */
  answer (f, MATRIX_CLIENT, 200, JSON, "{\"m.homeserver\": {\"base_url\": \"https://matrix.example.org:443\"}}");
  answer (f, "matrix.example.org" AUTH_METADATA, 302, "https://matrix.example.org/metadata", NULL);
  answer (f, "matrix.example.org/metadata", 200, JSON, auth_metadata);
  {
    g_autoptr(GoaDiscovery) discovery = discover (f, "alice@example.org");

    assert_no_errors (discovery);
    g_assert_nonnull (discovery->matrix);
  }

  for (gsize i = 0; i < G_N_ELEMENTS (refused); i++)
    {
      g_autoptr(GoaDiscovery) discovery = NULL;

      g_test_message ("%s", refused[i] != NULL ? refused[i] : "no Location");
      answer (f, MATRIX_CLIENT, 301, refused[i], NULL);
      discovery = discover (f, "alice@example.org");
      g_assert_null (discovery->matrix);
      assert_refused (discovery, MATRIX);
    }
  g_assert_false (was_asked (f, "www.example.org/client"));

  answer (f, MATRIX_CLIENT, 307, "/.well-known/matrix/client", NULL);
  {
    g_autoptr(GoaDiscovery) discovery = discover (f, "alice@example.org");

    g_assert_error (discovery->errors[GOA_DISCOVERY_SERVICE_MATRIX], G_IO_ERROR, G_IO_ERROR_TOO_MANY_LINKS);
  }

  /* the same rule for the other documents */
  answer (f, PACC, 302, "https://example.org/pacc", NULL);
  answer (f, "example.org/pacc", 200, JSON, pacc);
  answer (f, AUTOCONFIG, 302, "https://example.org/autoconfig", NULL);
  answer (f, "example.org/autoconfig", 200, XML, autoconfig);
  answer (f, TUNA, 302, "https://www.example.org/tuna", NULL);
  answer (f, "www.example.org/tuna", 200, JSON, tuna);
  {
    g_autoptr(GoaDiscovery) discovery = discover (f, "alice@example.org");

    g_assert_null (discovery->mail);
    assert_refused (discovery, MAIL);
    g_assert_null (discovery->nextcloud_url);
  }
  g_assert_false (was_asked (f, "example.org/pacc"));
  g_assert_false (was_asked (f, "example.org/autoconfig"));
  g_assert_false (was_asked (f, "www.example.org/tuna"));
}

/* ---------------------------------------------------------------------------------------------------- */
/* PACC */

static void
test_pacc_digest (Fixture       *f,
                  gconstpointer  data)
{
  g_autofree char *digest = sha256_base64 (pacc);
  g_autofree char *other = sha256_base64 ("the previous version");
  /* %s is the right digest */
  struct { const char *record; gboolean valid; } cases[] = {
    { "v=UAAC1; a=sha256; d=%s", TRUE },
    { "d = %s ;x=future;\ta=sha256;v=UAAC1 ; ", TRUE },
    { "v=UAAC1; a=sha256", FALSE },
    { "v=UAAC1; d=%s", FALSE },
    { "a=sha256; d=%s", FALSE },
    { "v=uaac1; a=sha256; d=%s", FALSE },
    { "v=UAAC1; a=SHA256; d=%s", FALSE },
    { "v=UAAC1; a=md5; d=%s", FALSE },
    { "v=UAAC1; a=sha256; D=%s", FALSE },
    { "v=UAAC1; a=sha256; d=AAAA; d=%s", FALSE },
    { "v=UAAC1; nonsense; a=sha256; d=%s", FALSE },
    { "%s", FALSE },
    { "", FALSE },
  };

  answer (f, PACC, 200, JSON, pacc);

  /* no record at all */
  {
    g_autoptr(GoaDiscovery) discovery = discover (f, "alice@example.org");

    g_assert_null (discovery->mail);
    assert_refused (discovery, MAIL);
    assert_refused (discovery, CALENDAR);
    assert_refused (discovery, CONTACTS);
  }

  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      g_auto(GStrv) parts = g_strsplit (cases[i].record, "%s", 2);
      g_autofree char *record = g_strjoinv (digest, parts);
      g_autoptr(GoaDiscovery) discovery = NULL;
      GList *old = g_hash_table_lookup (f->resolver->txt, PACC_TXT);

      g_hash_table_remove (f->resolver->txt, PACC_TXT);
      g_list_free_full (old, (GDestroyNotify) g_variant_unref);
      add_txt (f, PACC_TXT, record, NULL);

      discovery = discover (f, "alice@example.org");
      g_test_message ("%s", record);
      if (cases[i].valid)
        g_assert_nonnull (discovery->mail);
      else
        {
          g_assert_null (discovery->mail);
          assert_refused (discovery, MAIL);
        }
    }

  /* While a document changes there are two records; one may be split. */
  {
    g_autofree char *stale = g_strconcat ("v=UAAC1; a=sha256; d=", other, NULL);
    g_autofree char *head = g_strndup (digest, 10);
    g_autofree char *first = g_strconcat ("v=UAAC1; a=sha256; d=", head, NULL);
    g_autoptr(GoaDiscovery) discovery = NULL;

    add_txt (f, PACC_TXT, stale, NULL);
    add_txt (f, PACC_TXT, first, digest + 10);
    discovery = discover (f, "alice@example.org");
    g_assert_nonnull (discovery->mail);
  }

  /* DNS down: the document cannot be checked, so it is not used. */
  f->resolver->broken = TRUE;
  {
    g_autoptr(GoaDiscovery) discovery = discover (f, "alice@example.org");

    g_assert_null (discovery->mail);
    g_assert_error (discovery->errors[GOA_DISCOVERY_SERVICE_MAIL],
                    G_RESOLVER_ERROR, G_RESOLVER_ERROR_TEMPORARY_FAILURE);
  }
}

static void
test_pacc_refusals (Fixture       *f,
                    gconstpointer  data)
{
  publish_pacc (f, pacc);
  answer (f, PACC, 200, "text/html", pacc);
  {
    g_autoptr(GoaDiscovery) discovery = discover (f, "alice@example.org");

    g_assert_null (discovery->mail);
    assert_refused (discovery, MAIL);
  }

  /* An issuer that is not https: nothing in the document is used. */
  publish_pacc (f, "{\"protocols\": {\"caldav\": {\"url\": \"https://dav.example.org/\"}},"
                   "\"authentication\": {\"oauth-public\": {\"issuer\": \"http://login.example.org\"}}}");
  {
    g_autoptr(GoaDiscovery) discovery = discover (f, "alice@example.org");

    g_assert_null (discovery->calendar);
    assert_refused (discovery, CALENDAR);
  }

  /* Each bad entry is refused on its own. */
  publish_pacc (f, "{\"protocols\": {"
                   "\"imap\": {\"host\": \"192.168.1.1\"}, \"submit\": {\"host\": \"smtp.example.org\"},"
                   "\"jmap\": {\"url\": \"http://jmap.example.org/\"},"
                   "\"caldav\": {\"url\": \"http://dav.example.org/\"},"
                   "\"carddav\": {\"url\": \"https://dav.example.org/\"}}}");
  {
    g_autoptr(GoaDiscovery) discovery = discover (f, "alice@example.org");

    g_assert_null (discovery->mail);
    assert_refused (discovery, MAIL);
    g_assert_null (discovery->calendar);
    assert_refused (discovery, CALENDAR);
    g_assert_cmpstr (discovery->contacts->url, ==, "https://dav.example.org/");
    g_assert_null (discovery->contacts->issuer);
    g_assert_no_error (discovery->errors[GOA_DISCOVERY_SERVICE_CONTACTS]);
  }

  /* wrong types everywhere */
  publish_pacc (f, "{\"protocols\": {\"imap\": 1, \"submit\": {\"host\": {}}, \"caldav\": {\"url\": []},"
                   "\"carddav\": null}, \"authentication\": \"yes\"}");
  {
    g_autoptr(GoaDiscovery) discovery = discover (f, "alice@example.org");

    g_assert_null (discovery->mail);
    g_assert_null (discovery->calendar);
    g_assert_null (discovery->contacts);
  }
}

/* Runs in a process whose GnuTLS has no TLS 1.3. The document, its type and
 * its digest are all right, so only the TLS version can refuse it.
 */
static void
test_pacc_old_tls_subprocess (Fixture       *f,
                              gconstpointer  data)
{
  g_autoptr(SoupMessage) msg = soup_message_new (SOUP_METHOD_GET, "https://" PACC);
  g_autoptr(GBytes) bytes = NULL;
  g_autoptr(GError) error = NULL;

  publish_matrix (f);
  publish_pacc (f, pacc);

  /* The servers do answer, over TLS 1.2. */
  bytes = soup_session_send_and_read (f->session, msg, NULL, &error);
  g_assert_no_error (error);
  g_assert_cmpuint (soup_message_get_status (msg), ==, SOUP_STATUS_OK);
  g_assert_cmpint (soup_message_get_tls_protocol_version (msg), ==, G_TLS_PROTOCOL_VERSION_TLS_1_2);

  {
    g_autoptr(GoaDiscovery) discovery = discover (f, "alice@example.org");

    g_assert_null (discovery->mail);
    g_assert_null (discovery->calendar);
    g_assert_null (discovery->contacts);
    assert_refused (discovery, MAIL);
    assert_refused (discovery, CALENDAR);
    assert_refused (discovery, CONTACTS);
    /* only PACC asks for TLS 1.3 */
    g_assert_nonnull (discovery->matrix);
  }

  answer (f, AUTOCONFIG, 200, XML, autoconfig);
  {
    g_autoptr(GoaDiscovery) discovery = discover (f, "alice@example.org");

    g_assert_nonnull (discovery->mail);
    g_assert_cmpint (discovery->mail->source, ==, GOA_DISCOVERY_SOURCE_AUTOCONFIG);
    assert_no_errors (discovery);
  }
}

/* GIO has no API for the TLS versions of a connection. glib-networking's
 * GnuTLS backend reads them from the environment, once for the process.
 */
static void
test_pacc_old_tls (void)
{
  g_auto(GStrv) envp = g_environ_setenv (g_get_environ (), "G_TLS_GNUTLS_PRIORITY",
                                         "NORMAL:-VERS-ALL:+VERS-TLS1.2", TRUE);

  g_test_trap_subprocess_with_envp ("/discovery/pacc/old-tls/subprocess", (const char * const *) envp,
                                    0, G_TEST_SUBPROCESS_DEFAULT);
  g_test_trap_assert_passed ();
}

/* ---------------------------------------------------------------------------------------------------- */
/* Autoconfig */

static void
test_autoconfig (Fixture       *f,
                 gconstpointer  data)
{
  g_autoptr(GoaDiscovery) discovery = NULL;

  answer (f, AUTOCONFIG, 200, XML, autoconfig);
  answer (f, AUTOCONFIG_WK, 200, XML, XML_CONFIG (XML_IMAP ("late.example.org", "SSL"), ""));
  publish_srv (f);
  discovery = discover (f, "alice@example.org");

  assert_no_errors (discovery);
  g_assert_cmpint (discovery->mail->source, ==, GOA_DISCOVERY_SOURCE_AUTOCONFIG);
  /* the server without TLS came first, and was passed over */
  assert_server (discovery->mail->imap, "imap2.hosted.net", 993, FALSE, "alice");
  assert_server (discovery->mail->smtp, "smtp2.hosted.net", 587, TRUE, "alice@example.org");
  g_assert_cmpstr (discovery->mail->issuer, ==, "https://login2.hosted.net");
  g_assert_cmpstr (discovery->mail->scope, ==, "IMAP SMTP");
  g_assert_cmpstr (discovery->calendar->url, ==, "https://dav2.hosted.net/calendar");
  g_assert_cmpstr (discovery->contacts->url, ==, "https://dav2.hosted.net/contacts");
  g_assert_cmpstr (discovery->contacts->username, ==, "alice@example.org");

  g_assert_true (was_asked (f, PACC));
  g_assert_false (was_asked (f, AUTOCONFIG_WK));
  g_assert_false (f->resolver->asked_srv);
}

static void
test_autoconfig_well_known (Fixture       *f,
                            gconstpointer  data)
{
  g_autoptr(GoaDiscovery) discovery = NULL;

  answer (f, AUTOCONFIG_WK, 200, XML, autoconfig);
  publish_srv (f);
  discovery = discover (f, "alice@example.org");

  assert_no_errors (discovery);
  g_assert_cmpint (discovery->mail->source, ==, GOA_DISCOVERY_SOURCE_AUTOCONFIG);
  g_assert_true (was_asked (f, AUTOCONFIG));
  g_assert_false (f->resolver->asked_srv);
}

static void
test_autoconfig_refusals (Fixture       *f,
                          gconstpointer  data)
{
  struct { const char *document; int code; } cases[] = {
    /* no TLS */
    { XML_CONFIG (XML_IMAP ("imap.example.org", "plain") XML_SMTP ("smtp.example.org"), ""), G_IO_ERROR_PERMISSION_DENIED },
    { XML_CONFIG ("<incomingServer type=\"imap\"><hostname>imap.example.org</hostname><port>993</port></incomingServer>"
                  XML_SMTP ("smtp.example.org"), ""), G_IO_ERROR_PERMISSION_DENIED },
    { XML_CONFIG ("<incomingServer type=\"jmap\"><url>http://jmap.example.org/</url></incomingServer>", ""),
      G_IO_ERROR_PERMISSION_DENIED },
    /* no port, or not one */
    { XML_CONFIG ("<incomingServer type=\"imap\"><hostname>imap.example.org</hostname>"
                  "<socketType>SSL</socketType></incomingServer>" XML_SMTP ("smtp.example.org"), ""),
      G_IO_ERROR_INVALID_DATA },
    { XML_CONFIG ("<incomingServer type=\"imap\"><hostname>imap.example.org</hostname><port>65536</port>"
                  "<socketType>SSL</socketType></incomingServer>" XML_SMTP ("smtp.example.org"), ""),
      G_IO_ERROR_INVALID_DATA },
    { XML_CONFIG (XML_IMAP ("10.0.0.1", "SSL") XML_SMTP ("smtp.example.org"), ""), G_IO_ERROR_PERMISSION_DENIED },
    { XML_CONFIG (XML_IMAP ("imap.example.org", "SSL") XML_SMTP ("smtp.example.org"),
                  "<oAuth2><issuer>http://login.example.org</issuer></oAuth2>"), G_IO_ERROR_PERMISSION_DENIED },
    /* entities */
    { "<!DOCTYPE clientConfig [<!ENTITY h \"imap.example.org\">]><clientConfig version=\"1.1\"><emailProvider>"
      XML_IMAP ("&h;", "SSL") XML_SMTP ("smtp.example.org") "</emailProvider></clientConfig>", G_IO_ERROR_INVALID_DATA },
    { "<html/>", G_IO_ERROR_INVALID_DATA },
    { "not xml", G_IO_ERROR_INVALID_DATA },
    { "", G_IO_ERROR_INVALID_DATA },
  };

  for (gsize i = 0; i < G_N_ELEMENTS (cases); i++)
    {
      g_autoptr(GoaDiscovery) discovery = NULL;

      answer (f, AUTOCONFIG, 200, XML, cases[i].document);
      discovery = discover (f, "alice@example.org");
      g_assert_null (discovery->mail);
      g_assert_error (discovery->errors[GOA_DISCOVERY_SERVICE_MAIL], G_IO_ERROR, cases[i].code);
    }

  answer (f, AUTOCONFIG, 200, XML,
          XML_CONFIG ("", "<calendar type=\"caldav\"><url>http://dav.example.org/</url></calendar>"));
  {
    g_autoptr(GoaDiscovery) discovery = discover (f, "alice@example.org");

    g_assert_null (discovery->calendar);
    assert_refused (discovery, CALENDAR);
  }
}

static void
test_too_large (Fixture       *f,
                gconstpointer  data)
{
  g_autofree char *padding = g_strnfill (1024 * 1024, ' ');
  g_autofree char *body = g_strconcat (autoconfig, padding, NULL);
  g_autoptr(GoaDiscovery) discovery = NULL;

  answer (f, AUTOCONFIG, 200, XML, body);
  discovery = discover (f, "alice@example.org");
  g_assert_null (discovery->mail);
  g_assert_error (discovery->errors[GOA_DISCOVERY_SERVICE_MAIL], G_IO_ERROR, G_IO_ERROR_INVALID_DATA);
}

/* ---------------------------------------------------------------------------------------------------- */
/* SRV */

static void
test_srv (Fixture       *f,
          gconstpointer  data)
{
  g_autoptr(GoaDiscovery) discovery = NULL;

  publish_srv (f);
  add_txt (f, "_carddavs._tcp.example.org", "path=/dav/contacts", NULL);
  discovery = discover (f, "alice@example.org");

  assert_no_errors (discovery);
  g_assert_cmpint (discovery->mail->source, ==, GOA_DISCOVERY_SOURCE_SRV);
  assert_server (discovery->mail->imap, "imap3.example.org", 993, FALSE, "alice@example.org");
  assert_server (discovery->mail->smtp, "smtp3.example.org", 587, TRUE, "alice@example.org");
  g_assert_null (discovery->mail->issuer);
  g_assert_cmpstr (discovery->calendar->url, ==, "https://dav3.example.org/.well-known/caldav");
  g_assert_cmpstr (discovery->contacts->url, ==, "https://dav3.example.org:8443/dav/contacts");

  g_assert_true (was_asked (f, PACC));
  g_assert_true (was_asked (f, AUTOCONFIG));
  g_assert_true (was_asked (f, AUTOCONFIG_WK));
}

/* DNS alone cannot send the person to a host elsewhere. */
static void
test_srv_refusals (Fixture       *f,
                   gconstpointer  data)
{
  g_autoptr(GoaDiscovery) discovery = NULL;

  add_srv (f, "_imaps._tcp.example.org", "imap.evil.net", 993, 0);
  add_srv (f, "_submission._tcp.example.org", "smtp.example.org", 587, 0);
  add_srv (f, "_caldavs._tcp.example.org", "dav.notexample.org", 443, 0);
  add_srv (f, "_carddavs._tcp.example.org", "dav.evil.net", 443, 0);
  add_srv (f, "_carddavs._tcp.example.org", "dav.example.org", 443, 1);
  discovery = discover (f, "alice@example.org");

  g_assert_null (discovery->mail);
  assert_refused (discovery, MAIL);
  g_assert_null (discovery->calendar);
  assert_refused (discovery, CALENDAR);
  g_assert_cmpstr (discovery->contacts->url, ==, "https://dav.example.org/.well-known/carddav");
  g_assert_no_error (discovery->errors[GOA_DISCOVERY_SERVICE_CONTACTS]);
}

/* The TXT record beside the SRV record gives a path, never another host. */
static void
test_srv_path_refusals (Fixture       *f,
                        gconstpointer  data)
{
  g_autoptr(GoaDiscovery) discovery = NULL;

  add_srv (f, "_caldavs._tcp.example.org", "dav.example.org", 443, 0);
  add_txt (f, "_caldavs._tcp.example.org", "path=.evil.net/", "path=@evil.net/");
  add_srv (f, "_carddavs._tcp.example.org", "dav.example.org", 0, 0);
  discovery = discover (f, "alice@example.org");

  g_assert_cmpstr (discovery->calendar->url, ==, "https://dav.example.org/.well-known/caldav");
  /* no port */
  g_assert_null (discovery->contacts);
  assert_refused (discovery, CONTACTS);
}

/* Each service goes to the first source that has it. */
static void
test_sources_fill_gaps (Fixture       *f,
                        gconstpointer  data)
{
  g_autoptr(GoaDiscovery) discovery = NULL;

  publish_pacc (f, "{\"protocols\": {\"carddav\": {\"url\": \"https://dav.example.org/\"}, "
                   "\"imap\": {\"host\": \"receive-only.example.org\"}}}");
  answer (f, AUTOCONFIG, 200, XML,
          XML_CONFIG (XML_IMAP ("imap.example.org", "SSL") XML_SMTP ("smtp.example.org"), ""));
  publish_srv (f);
  discovery = discover (f, "alice@example.org");

  assert_no_errors (discovery);
  g_assert_cmpint (discovery->contacts->source, ==, GOA_DISCOVERY_SOURCE_PACC);
  g_assert_cmpint (discovery->mail->source, ==, GOA_DISCOVERY_SOURCE_AUTOCONFIG);
  g_assert_cmpstr (discovery->mail->imap->host, ==, "imap.example.org");
  g_assert_cmpint (discovery->calendar->source, ==, GOA_DISCOVERY_SOURCE_SRV);
}

/* ---------------------------------------------------------------------------------------------------- */
/* Nextcloud */

static void
test_nextcloud_not_found (Fixture       *f,
                          gconstpointer  data)
{
  const char *documents[] = {
    "", "[]", "<html>", "{}",
    "{\"services\": {\"nextcloud\": {\"url\": \"https://cloud.example.org/\"}}}",
    "{\"version\": 2, \"services\": {\"nextcloud\": {\"url\": \"https://cloud.example.org/\"}}}",
    "{\"version\": \"1\", \"services\": {\"nextcloud\": {\"url\": \"https://cloud.example.org/\"}}}",
    "{\"version\": 1}", "{\"version\": 1, \"services\": []}", "{\"version\": 1, \"services\": {\"nextcloud\": 1}}",
    "{\"version\": 1, \"services\": {\"nextcloud\": {\"url\": 1}}}",
    "{\"version\": 1, \"services\": {\"nextcloud\": {\"url\": \"http://cloud.example.org/\"}}}",
    "{\"version\": 1, \"services\": {\"nextcloud\": {\"url\": \"https://192.168.1.1/\"}}}",
    "{\"version\": 1, \"services\": {\"nextcloud\": {\"url\": \"https://localhost/\"}}}",
    "{\"version\": 1, \"services\": {\"nextcloud\": {\"url\": \"https://nas/\"}}}",
    "{\"version\": 1, \"services\": {\"nextcloud\": {\"url\": \"https://cloud.example.org@evil.net/\"}}}",
    "{\"version\": 1, \"services\": {\"nextcloud\": {\"url\": \"https:opaque\"}}}",
  };

  for (gsize i = 0; i < G_N_ELEMENTS (documents); i++)
    {
      g_autoptr(GoaDiscovery) discovery = NULL;

      answer (f, TUNA, 200, JSON, documents[i]);
      discovery = discover (f, "alice@example.org");
      g_assert_null (discovery->nextcloud_url);
      assert_no_errors (discovery);
    }

  answer (f, TUNA, 500, JSON, "{}");
  {
    g_autoptr(GoaDiscovery) discovery = discover (f, "alice@example.org");

    g_assert_null (discovery->nextcloud_url);
    assert_no_errors (discovery);
  }
}

/* The Tuna document is on the domain, so it may name a host elsewhere. */
static void
test_nextcloud_hosted (Fixture       *f,
                       gconstpointer  data)
{
  g_autoptr(GoaDiscovery) discovery = NULL;

  answer (f, TUNA, 200, JSON,
          "{\"version\": 1, \"issuer\": \"https://login.hosted.net/\","
          "\"services\": {\"nextcloud\": {\"url\": \"https://cloud.hosted.net/nc\"}}}");
  discovery = discover (f, "alice@example.org");

  assert_no_errors (discovery);
  g_assert_cmpstr (discovery->nextcloud_url, ==, "https://cloud.hosted.net/nc");
  g_assert_cmpstr (discovery->issuer_hint, ==, "https://login.hosted.net/");
}

static void
test_issuer_is_a_hint (Fixture       *f,
                       gconstpointer  data)
{
  publish_matrix (f);
  publish_srv (f);
  answer (f, TUNA, 200, JSON, tuna);
  {
    g_autoptr(GoaDiscovery) discovery = discover (f, "alice@example.org");

    /* It neither replaces a service's issuer nor fills in a missing one. */
    g_assert_cmpstr (discovery->issuer_hint, ==, "https://mail.example.org/");
    g_assert_cmpstr (discovery->matrix->issuer, ==, "https://auth.example.org/");
    g_assert_null (discovery->mail->issuer);
    g_assert_null (discovery->calendar->issuer);
    g_assert_null (discovery->contacts->issuer);
  }

  answer (f, TUNA, 200, JSON,
          "{\"version\": 1, \"issuer\": \"http://mail.example.org/\","
          "\"services\": {\"nextcloud\": {\"url\": \"https://cloud.example.org/\"}}}");
  {
    g_autoptr(GoaDiscovery) discovery = discover (f, "alice@example.org");

    g_assert_null (discovery->issuer_hint);
    g_assert_cmpstr (discovery->nextcloud_url, ==, "https://cloud.example.org/");
  }
}

/* ---------------------------------------------------------------------------------------------------- */
/* Failures stay where they are */

static void
test_failures_are_separate (Fixture       *f,
                            gconstpointer  data)
{
  /* Matrix down, the rest up */
  answer (f, MATRIX_CLIENT, 500, JSON, "{}");
  publish_pacc (f, pacc);
  answer (f, TUNA, 200, JSON, tuna);
  {
    g_autoptr(GoaDiscovery) discovery = discover (f, "alice@example.org");

    g_assert_null (discovery->matrix);
    g_assert_error (discovery->errors[GOA_DISCOVERY_SERVICE_MATRIX], G_IO_ERROR, G_IO_ERROR_FAILED);
    g_assert_nonnull (discovery->mail);
    g_assert_nonnull (discovery->calendar);
    g_assert_nonnull (discovery->contacts);
    g_assert_nonnull (discovery->nextcloud_url);
  }

  /* Mail, calendar and contacts down, the rest up */
  publish_matrix (f);
  answer (f, PACC, 500, JSON, "{}");
  f->resolver->broken = TRUE;
  {
    g_autoptr(GoaDiscovery) discovery = discover (f, "alice@example.org");

    g_assert_nonnull (discovery->matrix);
    g_assert_no_error (discovery->errors[GOA_DISCOVERY_SERVICE_MATRIX]);
    g_assert_null (discovery->mail);
    g_assert_nonnull (discovery->errors[GOA_DISCOVERY_SERVICE_MAIL]);
    g_assert_nonnull (discovery->errors[GOA_DISCOVERY_SERVICE_CALENDAR]);
    g_assert_nonnull (discovery->errors[GOA_DISCOVERY_SERVICE_CONTACTS]);
    g_assert_nonnull (discovery->nextcloud_url);
  }
}

static void
add_mx (Fixture    *f,
        const char *domain,
        guint16     preference,
        const char *exchange)
{
  GList *records = g_hash_table_lookup (f->resolver->mx, domain);

  records = g_list_append (records, g_variant_ref_sink (g_variant_new ("(qs)", preference, exchange)));
  g_hash_table_insert (f->resolver->mx, g_strdup (domain), records);
}

static void
assert_provider (Fixture    *f,
                 const char *address,
                 const char *provider)
{
  g_autoptr(GoaDiscovery) discovery = discover (f, address);

  g_assert_cmpstr (discovery->provider, ==, provider);
}

/* Microsoft's own domains need no DNS. */
static void
test_microsoft_personal (Fixture       *f,
                         gconstpointer  data)
{
  f->resolver->broken = TRUE;
  assert_provider (f, "alice@outlook.com", "ms_graph");
  assert_provider (f, "alice@HotMail.com", "ms_graph");
  assert_provider (f, "alice@live.com.", "ms_graph");
}

static void
test_microsoft_company (Fixture       *f,
                        gconstpointer  data)
{
  add_mx (f, "example.org", 10, "Example-ORG.mail.protection.outlook.com.");
  assert_provider (f, "alice@example.org", "ms_graph");
}

/* The order of the answer says nothing: the preference does. */
static void
test_microsoft_preference (Fixture       *f,
                           gconstpointer  data)
{
  add_mx (f, "example.org", 20, "example-org.mail.protection.outlook.com");
  add_mx (f, "example.org", 10, "mx.example.org");
  assert_provider (f, "alice@example.org", NULL);

  add_mx (f, "broken.org", 20, "mx.broken.org");
  add_mx (f, "broken.org", 10, "broken-org.mail.protection.outlook.com");
  assert_provider (f, "bob@broken.org", "ms_graph");
}

static void
test_microsoft_others (Fixture       *f,
                       gconstpointer  data)
{
  const char *hosts[] = {
    "mx.example.org",
    "evilmail.protection.outlook.com",
    "mail.protection.outlook.com.example.net",
    "example-org.mail.protection.outlook.co",
    "protection.outlook.com",
    "outlook.com",
    "",
  };

  assert_provider (f, "alice@example.org", NULL);
  assert_provider (f, "alice@outlook.com.example.org", NULL);
  assert_provider (f, "alice@notoutlook.com", NULL);
  for (gsize i = 0; i < G_N_ELEMENTS (hosts); i++)
    {
      g_list_free_full (g_hash_table_lookup (f->resolver->mx, "example.org"), (GDestroyNotify) g_variant_unref);
      g_hash_table_remove (f->resolver->mx, "example.org");
      add_mx (f, "example.org", 10, hosts[i]);
      assert_provider (f, "alice@example.org", NULL);
    }
}

/* Apple's domains need no DNS. A build without the iCloud provider names
 * none.
 */
static void
test_icloud_addresses (Fixture       *f,
                       gconstpointer  data)
{
#ifdef GOA_ICLOUD_ENABLED
  const char *provider = "icloud";
#else
  const char *provider = NULL;
#endif

  f->resolver->broken = TRUE;
  assert_provider (f, "alice@icloud.com", provider);
  assert_provider (f, "alice@me.com", provider);
  assert_provider (f, "alice@mac.com", provider);
  assert_provider (f, "alice@iCloud.COM", provider);
  assert_provider (f, "alice@Me.com.", provider);
  assert_provider (f, "alice@MAC.com.", provider);
}

static void
test_icloud_others (Fixture       *f,
                    gconstpointer  data)
{
  assert_provider (f, "alice@notme.com", NULL);
  assert_provider (f, "alice@icloud.com.example.org", NULL);
  assert_provider (f, "alice@mail.icloud.com", NULL);

  /* A custom iCloud Mail domain is not routed. */
  add_mx (f, "example.org", 10, "mx01.mail.icloud.com");
  assert_provider (f, "alice@example.org", NULL);
}

/* Tuta's domains need no DNS. A build without the Tuta provider names none. */
static void
test_tuta_addresses (Fixture       *f,
                     gconstpointer  data)
{
#ifdef GOA_TUTA_ENABLED
  const char *provider = "tuta";
#else
  const char *provider = NULL;
#endif

  f->resolver->broken = TRUE;
  assert_provider (f, "alice@tuta.com", provider);
  assert_provider (f, "alice@tutanota.com", provider);
  assert_provider (f, "alice@tutanota.de", provider);
  assert_provider (f, "alice@tutamail.com", provider);
  assert_provider (f, "alice@tuta.io", provider);
  assert_provider (f, "alice@keemail.me", provider);
  assert_provider (f, "alice@Tuta.COM", provider);
  assert_provider (f, "alice@KeeMail.me.", provider);
  assert_provider (f, "alice@TUTANOTA.de.", provider);
}

static void
test_tuta_others (Fixture       *f,
                  gconstpointer  data)
{
  assert_provider (f, "alice@nottuta.com", NULL);
  assert_provider (f, "alice@tuta.com.example.org", NULL);
  assert_provider (f, "alice@mail.tutanota.de", NULL);
  assert_provider (f, "alice@tuta.de", NULL);

  /* A custom Tuta domain is not routed. */
  add_mx (f, "example.org", 10, "mail.tutanota.de");
  assert_provider (f, "alice@example.org", NULL);
}

/* The certificate has broken.org but not *.broken.org. */
static void
test_bad_certificate (Fixture       *f,
                      gconstpointer  data)
{
  g_autoptr(GoaDiscovery) discovery = NULL;

  answer (f, "ua-auto-config.broken.org/.well-known/user-agent-configuration.json", 200, JSON, pacc);
  answer (f, "autoconfig.broken.org/mail/config-v1.1.xml", 200, XML, autoconfig);
  answer (f, "broken.org/.well-known/tunaos/accounts", 200, JSON,
          "{\"version\": 1, \"services\": {\"nextcloud\": {\"url\": \"https://cloud.broken.org/\"}}}");
  add_srv (f, "_caldavs._tcp.broken.org", "dav.broken.org", 443, 0);
  discovery = discover (f, "bob@broken.org");

  g_assert_null (discovery->mail);
  g_assert_error (discovery->errors[GOA_DISCOVERY_SERVICE_MAIL], G_TLS_ERROR, G_TLS_ERROR_BAD_CERTIFICATE);
  g_assert_cmpstr (discovery->calendar->url, ==, "https://dav.broken.org/.well-known/caldav");
  g_assert_cmpstr (discovery->nextcloud_url, ==, "https://cloud.broken.org/");
}

static void
test_cancelled (Fixture       *f,
                gconstpointer  data)
{
  g_autoptr(GCancellable) cancellable = g_cancellable_new ();
  g_autoptr(GError) error = NULL;

  g_cancellable_cancel (cancellable);
  g_assert_null (goa_discover (f->session, G_RESOLVER (f->resolver), "alice@example.org", cancellable, &error));
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_CANCELLED);
}

int
main (int    argc,
      char **argv)
{
  g_test_init (&argc, &argv, NULL);

  if (!g_tls_backend_supports_tls (g_tls_backend_get_default ()))
    {
      g_printerr ("GIO has no TLS backend: install glib-networking to run this test\n");
      return 77;
    }

  g_io_extension_point_implement (G_PROXY_EXTENSION_POINT_NAME, FAKE_TYPE_PROXY, "fake", 0);

#define ADD(path, func) \
  g_test_add ("/discovery/" path, Fixture, NULL, fixture_set_up, func, fixture_tear_down)

  ADD ("address", test_address);
  ADD ("nothing-published", test_nothing_published);
  ADD ("http-errors", test_http_errors);
  ADD ("no-such-hosts", test_no_such_hosts);
  ADD ("everything", test_everything);
  ADD ("matrix/unstable-path", test_matrix_unstable_path);
  ADD ("matrix/no-metadata", test_matrix_no_metadata);
  ADD ("matrix/failed-metadata", test_matrix_failed_metadata);
  ADD ("matrix/hosted", test_matrix_hosted);
  ADD ("matrix/refusals", test_matrix_refusals);
  ADD ("redirects", test_redirects);
  ADD ("pacc/digest", test_pacc_digest);
  ADD ("pacc/refusals", test_pacc_refusals);
  ADD ("microsoft/personal", test_microsoft_personal);
  ADD ("microsoft/company", test_microsoft_company);
  ADD ("microsoft/preference", test_microsoft_preference);
  ADD ("microsoft/others", test_microsoft_others);
  ADD ("icloud/addresses", test_icloud_addresses);
  ADD ("icloud/others", test_icloud_others);
  ADD ("tuta/addresses", test_tuta_addresses);
  ADD ("tuta/others", test_tuta_others);
  g_test_add_func ("/discovery/pacc/old-tls", test_pacc_old_tls);
  ADD ("pacc/old-tls/subprocess", test_pacc_old_tls_subprocess);
  ADD ("autoconfig/host", test_autoconfig);
  ADD ("autoconfig/well-known", test_autoconfig_well_known);
  ADD ("autoconfig/refusals", test_autoconfig_refusals);
  ADD ("too-large", test_too_large);
  ADD ("srv/lookup", test_srv);
  ADD ("srv/refusals", test_srv_refusals);
  ADD ("srv/path-refusals", test_srv_path_refusals);
  ADD ("sources-fill-gaps", test_sources_fill_gaps);
  ADD ("nextcloud/not-found", test_nextcloud_not_found);
  ADD ("nextcloud/hosted", test_nextcloud_hosted);
  ADD ("nextcloud/issuer-is-a-hint", test_issuer_is_a_hint);
  ADD ("failures-are-separate", test_failures_are_separate);
  ADD ("bad-certificate", test_bad_certificate);
  ADD ("cancelled", test_cancelled);

  return g_test_run ();
}
