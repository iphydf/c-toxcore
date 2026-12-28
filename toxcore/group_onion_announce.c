/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2020 The TokTok team.
 * Copyright © 2015 Tox project.
 */

#include "group_onion_announce.h"

#include <assert.h>
#include <string.h>

#include "DHT.h"
#include "attributes.h"
#include "ccompat.h"
#include "crypto_core.h"
#include "group_announce.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "network.h"
#include "onion_announce.h"
#include "timed_auth.h"

static_assert(TIMED_AUTH_SIZE <= ONION_ANNOUNCE_REQUEST_MAX_SIZE,
              "Timed auth does not fit into the onion packet");
static_assert(PACKED_NODE_SIZE_IP6 <= GCA_ANNOUNCE_MAX_SIZE,
              "IP6 does not fit into the GC_Announce");
static_assert(GCA_ANNOUNCE_MAX_SIZE <= ONION_MAX_EXTRA_DATA_SIZE,
              "GC_Announce does not fit into the onion packet extra data");
static_assert(GCA_ANNOUNCE_RESPONSE_MAX_SIZE > ONION_ANNOUNCE_RESPONSE_MAX_SIZE,
              "GCA_ANNOUNCE_RESPONSE_MAX_SIZE must exceed ONION_ANNOUNCE_RESPONSE_MAX_SIZE");

int gca_onion_finish_announce(GC_Announces_List *group_announce,
                              const Onion_Announce *onion_a,
                              const Logger *log, const Memory *mem,
                              const Mono_Time *mono_time, Networking_Core *net,
                              const IP_Port *source,
                              const Onion_Announce_Pending *pending)
{
    if (!pending->active || pending->extra_in_len > ONION_MAX_EXTRA_DATA_SIZE) {
        return 1;
    }

    GC_Public_Announce public_announce = {0};

    if (gca_unpack_public_announce(log, pending->extra_in, pending->extra_in_len,
                                   &public_announce) == -1) {
        LOGGER_WARNING(log, "Failed to unpack public group announce");
        return 1;
    }

    const GC_Peer_Announce *new_announce = gca_add_announce(group_announce, mem, mono_time, &public_announce);

    if (new_announce == nullptr) {
        LOGGER_DEBUG(log, "Failed to add group announce");
        return 1;
    }

    uint8_t peer_pk[ENC_PUBLIC_KEY_SIZE] = {0};
    memcpy(peer_pk, new_announce->base_announce.peer_public_key, ENC_PUBLIC_KEY_SIZE);

    GC_Announce gc_announces[GCA_MAX_SENT_ANNOUNCES] = {0};
    const int num_ann = gca_get_announces(group_announce, gc_announces, GCA_MAX_SENT_ANNOUNCES,
                                          public_announce.chat_public_key, peer_pk);

    if (num_ann < 0 || num_ann > (int)GCA_MAX_SENT_ANNOUNCES) {
        LOGGER_ERROR(log, "failed to get group announce");
        return 1;
    }

    uint8_t extra_out[GCA_MAX_SENT_ANNOUNCES * GCA_ANNOUNCE_MAX_SIZE] = {0};
    size_t announces_length = 0;

    if (gca_pack_announces_list(log, extra_out, sizeof(extra_out), gc_announces, (uint8_t)num_ann,
                                &announces_length) != num_ann) {
        LOGGER_WARNING(log, "Failed to pack group announces list");
        return 1;
    }

    if (announces_length > sizeof(extra_out)) {
        return 1;
    }

    return onion_announce_finish_response(onion_a, log, net, source, pending, extra_out, (uint16_t)announces_length);
}

int create_gca_announce_request(
    const Memory *mem, const Random *rng,
    uint8_t *TOX_COUNTED_BY(max_packet_length) packet, uint16_t max_packet_length,
    const uint8_t dest_client_id[CRYPTO_PUBLIC_KEY_SIZE],
    const uint8_t public_key[CRYPTO_PUBLIC_KEY_SIZE],
    const uint8_t secret_key[CRYPTO_SECRET_KEY_SIZE],
    const uint8_t ping_id[ONION_PING_ID_SIZE],
    const uint8_t client_id[CRYPTO_PUBLIC_KEY_SIZE],
    const uint8_t data_public_key[CRYPTO_PUBLIC_KEY_SIZE],
    uint64_t sendback_data,
    const uint8_t *TOX_COUNTED_BY(gc_data_length) gc_data, uint16_t gc_data_length)
{
    if (max_packet_length < ONION_ANNOUNCE_REQUEST_MAX_SIZE || gc_data_length == 0
            || gc_data_length > GCA_PUBLIC_ANNOUNCE_MAX_SIZE) {
        return -1;
    }

    uint8_t plain[ONION_PING_ID_SIZE + CRYPTO_PUBLIC_KEY_SIZE + CRYPTO_PUBLIC_KEY_SIZE +
                  ONION_ANNOUNCE_SENDBACK_DATA_LENGTH + GCA_PUBLIC_ANNOUNCE_MAX_SIZE] = {0};
    uint32_t pos = 0;

    memcpy(plain + pos, ping_id, ONION_PING_ID_SIZE);
    pos += ONION_PING_ID_SIZE;

    memcpy(plain + pos, client_id, CRYPTO_PUBLIC_KEY_SIZE);
    pos += CRYPTO_PUBLIC_KEY_SIZE;

    memcpy(plain + pos, data_public_key, CRYPTO_PUBLIC_KEY_SIZE);
    pos += CRYPTO_PUBLIC_KEY_SIZE;

    memcpy(plain + pos, &sendback_data, sizeof(sendback_data));
    pos += sizeof(sendback_data);

    memcpy(plain + pos, gc_data, gc_data_length);
    const size_t encrypted_size = pos + gc_data_length;

    const uint32_t ct_offset = 1U + CRYPTO_NONCE_SIZE + CRYPTO_PUBLIC_KEY_SIZE;
    if (ct_offset + encrypted_size + CRYPTO_MAC_SIZE > max_packet_length) {
        return -1;
    }

    packet[0] = NET_PACKET_ANNOUNCE_REQUEST;
    random_nonce(rng, packet + 1);
    memcpy(packet + 1 + CRYPTO_NONCE_SIZE, public_key, CRYPTO_PUBLIC_KEY_SIZE);

    const int len = encrypt_data(mem, dest_client_id, secret_key, packet + 1, plain,
                                 encrypted_size, packet + ct_offset);

    if (len < 0) {
        return -1;
    }

    const uint32_t full_length = (uint32_t)len + ct_offset;

    if (full_length != ONION_ANNOUNCE_REQUEST_MIN_SIZE + gc_data_length) {
        return -1;
    }

    return (int)full_length;
}
