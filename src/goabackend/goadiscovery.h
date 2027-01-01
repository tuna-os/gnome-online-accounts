/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */

#ifndef __GOA_DISCOVERY_H__
#define __GOA_DISCOVERY_H__

#include <gio/gio.h>
#include <libsoup/soup.h>

G_BEGIN_DECLS

/* What one account address, alice@example.org, says about its services.
 *
 * Everything here comes from the network and is untrusted: show each host
 * to the person before anything signs in to it.
 */

typedef enum
{
  GOA_DISCOVERY_SERVICE_MATRIX,
  GOA_DISCOVERY_SERVICE_MAIL,
  GOA_DISCOVERY_SERVICE_CALENDAR,
  GOA_DISCOVERY_SERVICE_CONTACTS,
  GOA_DISCOVERY_N_SERVICES
} GoaDiscoveryService;

typedef enum
{
  GOA_DISCOVERY_SOURCE_PACC,       /* draft-ietf-mailmaint-pacc */
  GOA_DISCOVERY_SOURCE_AUTOCONFIG, /* draft-ietf-mailmaint-autoconfig */
  GOA_DISCOVERY_SOURCE_SRV         /* RFC 6186, RFC 6764 */
} GoaDiscoverySource;

typedef struct
{
  char *homeserver_url;    /* client-server API base, no trailing slash */
  char *issuer;            /* from the homeserver's auth_metadata */
  char *user_id;           /* a proposal; NULL if the address makes no valid one */
} GoaDiscoveryMatrix;

typedef struct
{
  char     *host;
  guint16   port;
  gboolean  starttls;      /* TRUE: STARTTLS is mandatory; FALSE: TLS from the start */
  char     *username;
} GoaDiscoveryServer;

/* Has both IMAP and SMTP, or JMAP, or all three. */
typedef struct
{
  GoaDiscoverySource  source;
  GoaDiscoveryServer *imap;     /* nullable */
  GoaDiscoveryServer *smtp;     /* nullable */
  char               *jmap_url; /* nullable */
  char               *issuer;   /* nullable: the source named no OAuth issuer */
  char               *scope;    /* nullable */
} GoaDiscoveryMail;

typedef struct
{
  GoaDiscoverySource  source;
  char               *url;
  char               *username;
  char               *issuer;   /* nullable */
  char               *scope;    /* nullable */
} GoaDiscoveryDav;

typedef struct
{
  char               *address;
  char               *domain;        /* ASCII, lower case */

  /* The type of the GOA provider that hosts this address, or NULL.
   * "icloud" is for Apple's mail domains only and "tuta" for Tuta's, each
   * only when that provider is built. "ms_graph" is for Microsoft's domains,
   * and for a company's by its MX record, which is as untrusted as the rest.
   * It only picks the provider, whose sign-in server is fixed.
   */
  const char         *provider;      /* nullable, static */

  GoaDiscoveryMatrix *matrix;        /* nullable: not found */
  GoaDiscoveryMail   *mail;          /* nullable: not found */
  GoaDiscoveryDav    *calendar;      /* nullable: not found */
  GoaDiscoveryDav    *contacts;      /* nullable: not found */

  /* NULL: no Nextcloud found. That is never an error: offer a field for
   * the URL.
   */
  char               *nextcloud_url;

  /* The Tuna document's issuer, for wording such as "these services share
   * one sign-in". Never sign in to it: a service's issuer is the one in its
   * own result.
   */
  char               *issuer_hint;   /* nullable */

  /* Why a service was not found, when a lookup failed or its answer was
   * refused (G_IO_ERROR_PERMISSION_DENIED). NULL when the domain simply
   * publishes nothing, and when a later lookup found the service.
   */
  GError             *errors[GOA_DISCOVERY_N_SERVICES];
} GoaDiscovery;

void          goa_discovery_free        (GoaDiscovery *discovery);
G_DEFINE_AUTOPTR_CLEANUP_FUNC (GoaDiscovery, goa_discovery_free)

SoupSession  *goa_discovery_session_new (void);

/* Blocks: call it from a worker thread. The lookups run one after another,
 * so give it a cancellable. Returns NULL only for an address that cannot be
 * looked up (G_IO_ERROR_INVALID_ARGUMENT) and when cancelled.
 */
GoaDiscovery *goa_discover              (SoupSession   *session,
                                         GResolver     *resolver,
                                         const char    *address,
                                         GCancellable  *cancellable,
                                         GError       **error);

G_END_DECLS

#endif /* __GOA_DISCOVERY_H__ */
