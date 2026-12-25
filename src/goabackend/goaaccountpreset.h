/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */

#ifndef __GOA_ACCOUNT_PRESET_H__
#define __GOA_ACCOUNT_PRESET_H__

#include <gio/gio.h>

#include "goadiscovery.h"

G_BEGIN_DECLS

/* What a provider's add flow starts with when an account group runs it. It
 * only fills the provider's dialog: the person still confirms and signs in
 * there, and every check on typed input still applies.
 *
 * The filled fields cannot be edited, so the dialog could not offer another
 * try. A preset flow that fails ends with the error instead, and so does one
 * whose values the dialog would refuse; the group can then run it again.
 */
typedef struct
{
  char *group;        /* the new account's "Group" key */
  char *address;

  char *server;       /* Matrix homeserver or Nextcloud URL */
  char *user_id;      /* Matrix: the sign-in hint, or NULL */
  char *issuer;       /* Matrix and OAuth mail */
  char *imap_host;    /* OAuth mail */
  char *smtp_host;
  char *caldav_uri;   /* OAuth mail, or NULL */
  char *carddav_uri;
} GoaAccountPreset;

/* The preset of @provider_type ("matrix", "mail_oauth", "owncloud" or
 * "ms_graph") from what discovery found. Its values come from the network,
 * so every address must be https: loopback http is only for what the person
 * typed. NULL with @error for another provider, a service that was not
 * found, an insecure address or mail settings the provider cannot use.
 */
GoaAccountPreset *goa_account_preset_new         (const GoaDiscovery      *discovery,
                                                  const char              *provider_type,
                                                  const char              *group,
                                                  GError                 **error);
void              goa_account_preset_free        (GoaAccountPreset        *preset);
G_DEFINE_AUTOPTR_CLEANUP_FUNC (GoaAccountPreset, goa_account_preset_free)

/* Adds "Group" to AddAccount's details. A NULL @preset adds nothing. */
void              goa_account_preset_add_details (const GoaAccountPreset  *preset,
                                                  GVariantBuilder         *details);

/* FALSE when the server names another sign-in service than the one the
 * person confirmed. A NULL @expected accepts any.
 */
gboolean          goa_account_preset_check_issuer (const char             *expected,
                                                   const char             *issuer,
                                                   GError                **error);

/* Hands @preset, which is taken, to the next add flow of @provider. The
 * provider's add_account takes it before it returns.
 */
void              goa_account_preset_offer       (GObject                 *provider,
                                                  GoaAccountPreset        *preset);
GoaAccountPreset *goa_account_preset_take        (GObject                 *provider);

G_END_DECLS

#endif /* __GOA_ACCOUNT_PRESET_H__ */
