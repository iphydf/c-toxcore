/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013 Tox project.
 */

#ifndef C_TOXCORE_TOXCORE_LAN_DISCOVERY_H
#define C_TOXCORE_TOXCORE_LAN_DISCOVERY_H

#include <stdbool.h>
#include <stdint.h>

#include "attributes.h"
#include "crypto_core.h"
#include "logger.h"
#include "mem.h"
#include "net.h"
#include "network.h"

#define LAN_DISCOVERY_INTERVAL 10

typedef struct Broadcast_Info Broadcast_Info;

bool lan_discovery_send(Networking_Core *_Nonnull net, const Logger *_Nonnull log,
                        const Broadcast_Info *_Nullable broadcast,
                        const uint8_t dht_pk[_Nonnull CRYPTO_PUBLIC_KEY_SIZE], uint16_t port);

Broadcast_Info *TOX_OWNED _Nullable lan_discovery_init(const Memory *_Nonnull mem, const Network *_Nonnull ns);

void lan_discovery_kill(Broadcast_Info *TOX_OWNED _Nullable broadcast);

bool ip_is_local(const IP *_Nonnull ip);
bool ip_is_private(const IP *_Nonnull ip);
bool ip_is_lan(const IP *_Nonnull ip);

#endif /* C_TOXCORE_TOXCORE_LAN_DISCOVERY_H */
