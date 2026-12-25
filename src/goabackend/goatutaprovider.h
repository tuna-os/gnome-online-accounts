/* -*- mode: C; c-file-style: "gnu"; indent-tabs-mode: nil; -*- */
/*
 * Copyright © 2026 TunaOS contributors
 *
 * SPDX-License-Identifier: LGPL-2.0-or-later
 */

#ifndef __GOA_TUTA_PROVIDER_H__
#define __GOA_TUTA_PROVIDER_H__

#include <glib-object.h>

#include "goaprovider.h"

G_BEGIN_DECLS

#define GOA_TYPE_TUTA_PROVIDER (goa_tuta_provider_get_type ())
G_DECLARE_FINAL_TYPE (GoaTutaProvider, goa_tuta_provider, GOA, TUTA_PROVIDER, GoaProvider)

G_END_DECLS

#endif /* __GOA_TUTA_PROVIDER_H__ */
