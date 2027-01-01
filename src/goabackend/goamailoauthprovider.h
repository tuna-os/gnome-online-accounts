/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */

#if !defined (__GOA_BACKEND_INSIDE_GOA_BACKEND_H__) && !defined (GOA_BACKEND_COMPILATION)
#error "Only <goabackend/goabackend.h> can be included directly."
#endif

#ifndef __GOA_MAIL_OAUTH_PROVIDER_H__
#define __GOA_MAIL_OAUTH_PROVIDER_H__

#include <glib-object.h>

#include "goaprovider-priv.h"

G_BEGIN_DECLS

#define GOA_TYPE_MAIL_OAUTH_PROVIDER (goa_mail_oauth_provider_get_type ())
G_DECLARE_FINAL_TYPE (GoaMailOAuthProvider, goa_mail_oauth_provider, GOA, MAIL_OAUTH_PROVIDER, GoaProvider);

G_END_DECLS

#endif /* __GOA_MAIL_OAUTH_PROVIDER_H__ */
