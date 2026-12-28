/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013 Tox project.
 */

/**
 * The Tox public API.
 */
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 600
#endif /* _XOPEN_SOURCE */

#include "tox.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "DHT.h"
#include "Messenger.h"
#include "TCP_client.h"
#include "attributes.h"
#include "ccompat.h"
#include "crypto_core.h"
#include "ev.h"
#include "events/events_alloc.h"
#include "friend_requests.h"
#include "group.h"
#include "group_chats.h"
#include "group_common.h"
#include "logger.h"
#include "mem.h"
#include "mono_time.h"
#include "net.h"
#include "net_crypto.h"
#include "network.h"
#include "onion_client.h"
#include "os_event.h"
#include "state.h"
#include "tox_event_struct.h"
#include "tox_events.h"
#include "tox_log_level.h"
#include "tox_options.h"
#include "tox_private.h"
#include "tox_struct.h" // IWYU pragma: keep
#include "util.h"

#include "../toxencryptsave/defines.h"

#define SET_ERROR_PARAMETER(param, x) \
    do {                              \
        if (param != nullptr) {       \
            *param = x;               \
        }                             \
    } while (0)

static_assert(TOX_HASH_SIZE == CRYPTO_SHA256_SIZE,
              "TOX_HASH_SIZE is assumed to be equal to CRYPTO_SHA256_SIZE");
static_assert(FILE_ID_LENGTH == CRYPTO_SYMMETRIC_KEY_SIZE,
              "FILE_ID_LENGTH is assumed to be equal to CRYPTO_SYMMETRIC_KEY_SIZE");
static_assert(TOX_DHT_NODE_IP_STRING_SIZE == IP_NTOA_LEN,
              "TOX_DHT_NODE_IP_STRING_SIZE is assumed to be equal to IP_NTOA_LEN");
static_assert(TOX_GROUP_PEER_IP_STRING_MAX_LENGTH == IP_NTOA_LEN,
              "TOX_GROUP_PEER_IP_STRING_MAX_LENGTH is assumed to be equal to IP_NTOA_LEN");
static_assert(TOX_DHT_NODE_PUBLIC_KEY_SIZE == CRYPTO_PUBLIC_KEY_SIZE,
              "TOX_DHT_NODE_PUBLIC_KEY_SIZE is assumed to be equal to CRYPTO_PUBLIC_KEY_SIZE");
static_assert(TOX_FILE_ID_SIZE == CRYPTO_SYMMETRIC_KEY_SIZE,
              "TOX_FILE_ID_SIZE is assumed to be equal to CRYPTO_SYMMETRIC_KEY_SIZE");
static_assert(TOX_FILE_ID_SIZE == TOX_HASH_SIZE,
              "TOX_FILE_ID_SIZE is assumed to be equal to TOX_HASH_SIZE");
static_assert(TOX_PUBLIC_KEY_SIZE == CRYPTO_PUBLIC_KEY_SIZE,
              "TOX_PUBLIC_KEY_SIZE is assumed to be equal to CRYPTO_PUBLIC_KEY_SIZE");
static_assert(TOX_SECRET_KEY_SIZE == CRYPTO_SECRET_KEY_SIZE,
              "TOX_SECRET_KEY_SIZE is assumed to be equal to CRYPTO_SECRET_KEY_SIZE");
static_assert(TOX_MAX_NAME_LENGTH == MAX_NAME_LENGTH,
              "TOX_MAX_NAME_LENGTH is assumed to be equal to MAX_NAME_LENGTH");
static_assert(TOX_MAX_STATUS_MESSAGE_LENGTH == MAX_STATUSMESSAGE_LENGTH,
              "TOX_MAX_STATUS_MESSAGE_LENGTH is assumed to be equal to MAX_STATUSMESSAGE_LENGTH");
static_assert(TOX_GROUP_MAX_MESSAGE_LENGTH == GROUP_MAX_MESSAGE_LENGTH,
              "TOX_GROUP_MAX_MESSAGE_LENGTH is assumed to be equal to GROUP_MAX_MESSAGE_LENGTH");
static_assert(TOX_MAX_CUSTOM_PACKET_LENGTH == MAX_GC_CUSTOM_LOSSLESS_PACKET_SIZE,
              "TOX_MAX_CUSTOM_PACKET_LENGTH is assumed to be equal to MAX_GC_CUSTOM_LOSSLESS_PACKET_SIZE");
static_assert(TOX_MAX_CUSTOM_PACKET_LENGTH == MAX_CRYPTO_DATA_SIZE,
              "TOX_MAX_CUSTOM_PACKET_LENGTH is assumed to be equal to MAX_CRYPTO_DATA_SIZE");

bool tox_version_is_compatible(uint32_t major, uint32_t minor, uint32_t patch)
{
    return TOX_VERSION_IS_API_COMPATIBLE(major, minor, patch);
}

/** Load tox from data of size length. */
static int tox_load(Tox *_Nonnull tox, const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length)
{
    uint32_t data32[2] = {0};
    const uint32_t cookie_len = (uint32_t)sizeof(data32);

    if (length < cookie_len || tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr || tox->ev == nullptr) {
        return -1;
    }

    memcpy(&data32[0], data, sizeof(uint32_t));
    lendian_bytes_to_host32(&data32[1], data + sizeof(uint32_t));

    if (data32[0] != 0 || data32[1] != STATE_COOKIE_GLOBAL) {
        return -1;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    uint32_t pos = cookie_len;
    State_Section_Span span = {0};
    bool failed = false;

    while (state_reader_next(tox->log, data, length, STATE_COOKIE_TYPE, &pos, &span, &failed)) {
        if (span.offset > length || span.length > length - span.offset) {
            return -1;
        }

        State_Load_Status status = STATE_LOAD_STATUS_CONTINUE;

        if (!messenger_load_state_section(tox->m, &env, tox->ev, &tox->events_state,
                                          data + span.offset, span.length, span.type, &status)) {
            LOGGER_ERROR(tox->log, "Load state: contains unrecognized part (len %u, type %u)",
                         span.length, span.type);
            continue;
        }

        if (status == STATE_LOAD_STATUS_ERROR) {
            return -1;
        }

        if (status == STATE_LOAD_STATUS_END) {
            return 0;
        }
    }

    return failed ? -1 : 0;
}

static void tox_destroy_partial(Tox *TOX_OWNED _Nonnull tox, bool locked)
{
    Messenger *TOX_OWNED _Nullable m = TOX_TAKE(tox->m);
    Ev *TOX_OWNED _Nullable ev = TOX_TAKE(tox->ev);
    Logger *TOX_OWNED _Nullable log = TOX_TAKE(tox->log);
    Mono_Time *TOX_OWNED _Nullable mono_time = TOX_TAKE(tox->mono_time);
    Tox_Events *TOX_OWNED _Nullable events = TOX_TAKE(tox->events_state.events);
    Tox_Mutex *TOX_OWNED _Nullable mutex = TOX_TAKE(tox->mutex);
    const Memory *TOX_STATIC mem = tox->mem;

    if (log != nullptr && mono_time != nullptr) {
        const Messenger_Env env = { log, mono_time };
        kill_messenger(m, &env, ev);
    } else {
        kill_messenger(m, nullptr, ev);
    }

    tox_events_free(events);
    ev_kill(ev);
    logger_kill(log);
    mono_time_free(mem, mono_time);

    if (mutex != nullptr) {
        if (locked) {
            pthread_mutex_unlock(&mutex->lock);
        }

        pthread_mutex_destroy(&mutex->lock);
        free(mutex);
    }

    free(tox);
}

static Tox *TOX_OWNED _Nullable tox_new_system_with_options(
    const struct Tox_Options *_Nonnull opts, Tox_Err_New *_Nullable error,
    const Memory *TOX_STATIC _Nonnull mem, const Memory *TOX_STATIC _Nonnull secure_mem,
    const Random *TOX_STATIC _Nonnull rng, const Network *TOX_STATIC _Nonnull ns,
    tox_mono_time_cb *_Nullable mono_time_callback, const Ev_Funcs *TOX_STATIC _Nullable ev_funcs)
{
    Messenger_Options m_options = {false};

    m_options.dns_enabled = !tox_options_get_experimental_disable_dns(opts);

    const Tox_Savedata_View savedata = tox_options_get_savedata(opts);
    const Tox_Options_Savedata_Type savedata_type = tox_options_get_savedata_type(opts);
    bool has_savedata_sk = false;
    bool has_savedata_tox = false;

    if (savedata_type != TOX_OPTIONS_SAVEDATA_TYPE_NONE) {
        if (savedata.data == nullptr || savedata.length == 0) {
            SET_ERROR_PARAMETER(error, TOX_ERR_NEW_LOAD_BAD_FORMAT);
            return nullptr;
        }

        if (savedata_type == TOX_OPTIONS_SAVEDATA_TYPE_SECRET_KEY) {
            if (savedata.length != TOX_SECRET_KEY_SIZE) {
                SET_ERROR_PARAMETER(error, TOX_ERR_NEW_LOAD_BAD_FORMAT);
                return nullptr;
            }

            has_savedata_sk = true;
        } else if (savedata_type == TOX_OPTIONS_SAVEDATA_TYPE_TOX_SAVE) {
            if (savedata.length < TOX_ENC_SAVE_MAGIC_LENGTH || savedata.length > UINT32_MAX) {
                SET_ERROR_PARAMETER(error, TOX_ERR_NEW_LOAD_BAD_FORMAT);
                return nullptr;
            }

            if (memcmp(savedata.data, TOX_ENC_SAVE_MAGIC_NUMBER, TOX_ENC_SAVE_MAGIC_LENGTH) == 0) {
                SET_ERROR_PARAMETER(error, TOX_ERR_NEW_LOAD_ENCRYPTED);
                return nullptr;
            }

            has_savedata_tox = true;
        }
    }

    m_options.ipv6enabled = tox_options_get_ipv6_enabled(opts);
    m_options.udp_disabled = !tox_options_get_udp_enabled(opts);
    m_options.port_range[0] = tox_options_get_start_port(opts);
    m_options.port_range[1] = tox_options_get_end_port(opts);
    m_options.tcp_server_port = tox_options_get_tcp_port(opts);
    m_options.hole_punching_enabled = tox_options_get_hole_punching_enabled(opts);
    m_options.local_discovery_enabled = tox_options_get_local_discovery_enabled(opts);
    m_options.dht_announcements_enabled = tox_options_get_dht_announcements_enabled(opts);
    m_options.groups_persistence_enabled = tox_options_get_experimental_groups_persistence(opts);

    if (m_options.udp_disabled) {
        m_options.local_discovery_enabled = false;
    }

    Logger *TOX_OWNED _Nullable log = logger_new(mem);

    if (log == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_NEW_MALLOC);
        return nullptr;
    }

    Tox_Options_Log_Callback log_cb = {nullptr};
    tox_options_get_log_callback_out(opts, &log_cb);
    logger_callback_log(log, log_cb.cb);

    const Tox_Handshake_Mode handshake_mode = tox_options_get_handshake_mode(opts);

    switch (handshake_mode) {
        case TOX_HANDSHAKE_MODE_NOISE_ONLY: {
            m_options.handshake_mode = CRYPTO_HANDSHAKE_MODE_NOISE_ONLY;
            break;
        }

        case TOX_HANDSHAKE_MODE_NOISE_AND_LEGACY: {
            m_options.handshake_mode = CRYPTO_HANDSHAKE_MODE_NOISE_BOTH;
            break;
        }

        case TOX_HANDSHAKE_MODE_LEGACY_ONLY: {
            m_options.handshake_mode = CRYPTO_HANDSHAKE_MODE_LEGACY_ONLY;
            break;
        }

        default: {
            LOGGER_WARNING(log, "invalid handshake mode %u, using Noise and legacy", (unsigned int)handshake_mode);
            m_options.handshake_mode = CRYPTO_HANDSHAKE_MODE_NOISE_BOTH;
            break;
        }
    }

    switch (tox_options_get_proxy_type(opts)) {
        case TOX_OPTIONS_PROXY_TYPE_HTTP: {
            m_options.proxy_info.proxy_type = TCP_PROXY_HTTP;
            break;
        }

        case TOX_OPTIONS_PROXY_TYPE_SOCKS5: {
            m_options.proxy_info.proxy_type = TCP_PROXY_SOCKS5;
            break;
        }

        case TOX_OPTIONS_PROXY_TYPE_NONE: {
            m_options.proxy_info.proxy_type = TCP_PROXY_NONE;
            break;
        }

        default: {
            SET_ERROR_PARAMETER(error, TOX_ERR_NEW_PROXY_BAD_TYPE);
            logger_kill(log);
            return nullptr;
        }
    }

    Ev *TOX_OWNED _Nullable ev = nullptr;

    if (ev_funcs != nullptr) {
        ev = ev_new_custom(ev_funcs);
    } else {
        ev = os_event_new(mem, log);
    }

    if (ev == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_NEW_MALLOC);
        logger_kill(log);
        return nullptr;
    }

    if (m_options.proxy_info.proxy_type != TCP_PROXY_NONE) {
        if (tox_options_get_proxy_port(opts) == 0) {
            SET_ERROR_PARAMETER(error, TOX_ERR_NEW_PROXY_BAD_PORT);
            ev_kill(ev);
            logger_kill(log);
            return nullptr;
        }

        ip_init(&m_options.proxy_info.ip_port.ip, m_options.ipv6enabled);

        if (m_options.ipv6enabled) {
            m_options.proxy_info.ip_port.ip.type = IP_TYPE_UNSPEC;
        }

        const char *const proxy_host = tox_options_get_proxy_host(opts);
        const bool dns_enabled = !tox_options_get_experimental_disable_dns(opts);

        if (proxy_host == nullptr
                || !addr_resolve_or_parse_ip(ns, mem, proxy_host, &m_options.proxy_info.ip_port.ip, nullptr, dns_enabled)) {
            SET_ERROR_PARAMETER(error, TOX_ERR_NEW_PROXY_BAD_HOST);
            // TODO(irungentoo): TOX_ERR_NEW_PROXY_NOT_FOUND if domain.
            ev_kill(ev);
            logger_kill(log);
            return nullptr;
        }

        m_options.proxy_info.ip_port.port = net_htons(tox_options_get_proxy_port(opts));

        // Lookups don't go through the proxy.
        m_options.dns_enabled = false;
    }

    Mono_Time *TOX_OWNED _Nullable mono_time = mono_time_new(mem, mono_time_callback);

    if (mono_time == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_NEW_MALLOC);
        ev_kill(ev);
        logger_kill(log);
        return nullptr;
    }

    Tox_Mutex *TOX_OWNED _Nullable mutex = nullptr;

    if (tox_options_get_experimental_thread_safety(opts)) {
        mutex = (Tox_Mutex *)calloc(1, sizeof(Tox_Mutex));

        if (mutex == nullptr) {
            SET_ERROR_PARAMETER(error, TOX_ERR_NEW_MALLOC);
            mono_time_free(mem, mono_time);
            ev_kill(ev);
            logger_kill(log);
            return nullptr;
        }

        if (pthread_mutex_init(&mutex->lock, nullptr) != 0) {
            free(mutex);
            SET_ERROR_PARAMETER(error, TOX_ERR_NEW_MALLOC);
            mono_time_free(mem, mono_time);
            ev_kill(ev);
            logger_kill(log);
            return nullptr;
        }
    }

    Messenger_Error m_error = MESSENGER_ERROR_NONE;
    Messenger *TOX_OWNED _Nullable m = nullptr;
    {
        const Messenger_Env env = { log, mono_time };
        m = new_messenger(&env, ev, mem, secure_mem, rng, ns, &m_options, &m_error);
    }

    if (m == nullptr) {
        switch (m_error) {
            case MESSENGER_ERROR_PORT:
            case MESSENGER_ERROR_TCP_SERVER: {
                SET_ERROR_PARAMETER(error, TOX_ERR_NEW_PORT_ALLOC);
                break;
            }
            case MESSENGER_ERROR_OTHER:
            case MESSENGER_ERROR_NONE: {
                SET_ERROR_PARAMETER(error, TOX_ERR_NEW_MALLOC);
                break;
            }
        }

        if (mutex != nullptr) {
            pthread_mutex_destroy(&mutex->lock);
            free(mutex);
        }

        mono_time_free(mem, mono_time);
        ev_kill(ev);
        logger_kill(log);
        return nullptr;
    }

    Group_Chats *TOX_OWNED _Nullable conferences = new_groupchats(mem);

    if (conferences == nullptr) {
        {
            const Messenger_Env env = { log, mono_time };
            kill_messenger(m, &env, ev);
        }

        if (mutex != nullptr) {
            pthread_mutex_destroy(&mutex->lock);
            free(mutex);
        }

        mono_time_free(mem, mono_time);
        ev_kill(ev);
        logger_kill(log);
        SET_ERROR_PARAMETER(error, TOX_ERR_NEW_MALLOC);
        return nullptr;
    }

    {
        const Messenger_Env env = { log, mono_time };
        m_put_conferences(m, &env, conferences);
    }

    Tox *TOX_OWNED _Nullable tox = (Tox *)calloc(1, sizeof(Tox));

    if (tox == nullptr) {
        {
            const Messenger_Env env = { log, mono_time };
            kill_messenger(m, &env, ev);
        }

        if (mutex != nullptr) {
            pthread_mutex_destroy(&mutex->lock);
            free(mutex);
        }

        mono_time_free(mem, mono_time);
        ev_kill(ev);
        logger_kill(log);
        SET_ERROR_PARAMETER(error, TOX_ERR_NEW_MALLOC);
        return nullptr;
    }

    tox->mem = mem;
    tox->rng = rng;
    tox->ns = ns;
    tox->sys.mono_time_callback = mono_time_callback;
    tox->sys.rng = rng;
    tox->sys.ns = ns;
    tox->sys.mem = mem;
    tox->sys.secure_mem = secure_mem;
    tox->sys.ev_funcs = ev_funcs;
    tox->av_id = -1;
    tox->log_callback = log_cb.cb;
    tox->log = log;
    tox->ev = ev;
    tox->mono_time = mono_time;
    tox->mutex = mutex;
    tox->m = m;

    tox_lock(tox);

    if (has_savedata_tox && savedata.data != nullptr
            && tox_load(tox, savedata.data, (uint32_t)savedata.length) == -1) {
        tox_destroy_partial(tox, true);
        SET_ERROR_PARAMETER(error, TOX_ERR_NEW_LOAD_BAD_FORMAT);
        return nullptr;
    }

    if (has_savedata_sk && savedata.data != nullptr && savedata.length == TOX_SECRET_KEY_SIZE
            && tox->m->net_crypto != nullptr) {
        load_secret_key(tox->m->net_crypto, savedata.data);
    }

    tox_unlock(tox);

    SET_ERROR_PARAMETER(error, TOX_ERR_NEW_OK);
    return tox;
}

static Tox *TOX_OWNED _Nullable tox_new_system(
    const struct Tox_Options *_Nullable options, Tox_Err_New *_Nullable error,
    const Memory *TOX_STATIC _Nonnull mem, const Memory *TOX_STATIC _Nonnull secure_mem,
    const Random *TOX_STATIC _Nonnull rng, const Network *TOX_STATIC _Nonnull ns,
    tox_mono_time_cb *_Nullable mono_time_callback, const Ev_Funcs *TOX_STATIC _Nullable ev_funcs)
{
    if (options != nullptr) {
        return tox_new_system_with_options(options, error, mem, secure_mem, rng, ns, mono_time_callback, ev_funcs);
    }

    struct Tox_Options *TOX_OWNED _Nullable default_options = tox_options_new(nullptr);

    if (default_options == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_NEW_MALLOC);
        return nullptr;
    }

    Tox *TOX_OWNED _Nullable tox = tox_new_system_with_options(
        default_options, error, mem, secure_mem, rng, ns, mono_time_callback, ev_funcs);
    tox_options_free(default_options);
    return tox;
}

Tox *TOX_API_OWNED _Nullable tox_new(const struct Tox_Options *options, Tox_Err_New *error)
{
    Tox_System sys = {0};
    tox_default_system(&sys);
    const Memory *TOX_STATIC mem = sys.mem;
    const Random *TOX_STATIC rng = sys.rng;
    const Network *TOX_STATIC ns = sys.ns;

    if (mem == nullptr || rng == nullptr || ns == nullptr) {
        // TODO(iphydf): Not quite right, but similar.
        SET_ERROR_PARAMETER(error, TOX_ERR_NEW_MALLOC);
        return nullptr;
    }

    const Memory *TOX_STATIC secure_mem = sys.secure_mem != nullptr ? sys.secure_mem : mem;
    return tox_new_system(options, error, mem, secure_mem, rng, ns, sys.mono_time_callback, sys.ev_funcs);
}

Tox *TOX_OWNED _Nullable tox_new_testing(const Tox_Options *options, Tox_Err_New *error,
        const Tox_Options_Testing *testing, Tox_Err_New_Testing *testing_error)
{
    if (testing == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_NEW_NULL);
        SET_ERROR_PARAMETER(testing_error, TOX_ERR_NEW_TESTING_NULL);
        return nullptr;
    }

    if (testing->operating_system == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_NEW_NULL);
        SET_ERROR_PARAMETER(testing_error, TOX_ERR_NEW_TESTING_NULL);
        return nullptr;
    }

    const Tox_System *sys = testing->operating_system;
    const Memory *TOX_STATIC mem = sys->mem;
    const Random *TOX_STATIC rng = sys->rng;
    const Network *TOX_STATIC ns = sys->ns;

    if (mem == nullptr || rng == nullptr || ns == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_NEW_NULL);
        SET_ERROR_PARAMETER(testing_error, TOX_ERR_NEW_TESTING_NULL);
        return nullptr;
    }

    SET_ERROR_PARAMETER(testing_error, TOX_ERR_NEW_TESTING_OK);
    const Memory *TOX_STATIC secure_mem = sys->secure_mem != nullptr ? sys->secure_mem : mem;
    return tox_new_system(options, error, mem, secure_mem, rng, ns, sys->mono_time_callback, sys->ev_funcs);
}

void tox_kill(Tox *TOX_API_OWNED _Nullable tox)
{
    if (tox == nullptr) {
        return;
    }

    tox_lock(tox);
    LOGGER_ASSERT(tox->log, tox->av_id < 0, "Attempted to kill tox while toxav is still alive");
    tox_destroy_partial(tox, true);
}

static uint32_t end_size(void)
{
    return (uint32_t)STATE_SECTION_HEADER_SIZE;
}

static void end_save(uint8_t data[_Nonnull STATE_SECTION_HEADER_SIZE])
{
    state_write_section_header(data, STATE_COOKIE_TYPE, 0, STATE_TYPE_END);
}

/** The global cookie: 4 zero bytes, then STATE_COOKIE_GLOBAL. */
#define SAVEDATA_COOKIE_SIZE (2U * sizeof(uint32_t))

static uint32_t savedata_size(const Tox *_Nonnull tox)
{
    if (tox->m == nullptr || tox->log == nullptr || tox->m->conferences_object == nullptr) {
        return 0;
    }

    return (uint32_t)SAVEDATA_COOKIE_SIZE
           + messenger_size(tox->m, tox->log)
           + conferences_size(tox->m->conferences_object)
           + end_size();
}

size_t tox_get_savedata_size(const Tox *tox)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const size_t ret = savedata_size(tox);
    tox_unlock(tox);
    return ret;
}

/** Writes the savedata into data, which has length bytes of room. */
static bool save_into(const Tox *_Nonnull tox, uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint32_t length)
{
    if (tox->m == nullptr || tox->log == nullptr || tox->m->conferences_object == nullptr) {
        return false;
    }

    const uint32_t size = savedata_size(tox);

    if (length < size || length < SAVEDATA_COOKIE_SIZE) {
        return false;
    }

    memzero(data, size);
    host_to_lendian_bytes32(data + sizeof(uint32_t), STATE_COOKIE_GLOBAL);
    uint32_t written = (uint32_t)SAVEDATA_COOKIE_SIZE;

    const uint32_t m_written = messenger_save(tox->m, tox->log, data + written, length - written);

    if (m_written > length - written) {
        return false;
    }

    written += m_written;

    const uint32_t conferences = conferences_save(tox->m->conferences_object, data + written, length - written);

    if (conferences == 0 || conferences > length - written || length - written - conferences < end_size()) {
        return false;
    }

    written += conferences;
    end_save(data + written);
    return true;
}

bool tox_get_savedata(const Tox *tox, uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(savedata_size) savedata,
                      size_t savedata_size, Tox_Err_Get_Savedata *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const uint32_t room = savedata_size > UINT32_MAX ? UINT32_MAX : (uint32_t)savedata_size;
    const bool saved = savedata != nullptr && save_into(tox, savedata, room);
    tox_unlock(tox);

    if (!saved) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GET_SAVEDATA_TOO_SMALL);
        return false;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_GET_SAVEDATA_OK);
    return true;
}

static int32_t resolve_bootstrap_node(const Tox *_Nonnull tox, const char *_Nullable host, uint16_t port,
                                      const Tox_Dht_Id _Nullable public_key,
                                      IP_Port root[_Nonnull NET_MAX_ADDRINFO_RESULTS],
                                      Tox_Err_Bootstrap *_Nullable error)
{
    assert(tox != nullptr);
    assert(root != nullptr);

    if (host == nullptr || public_key == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_BOOTSTRAP_NULL);
        return -1;
    }

    if (port == 0) {
        SET_ERROR_PARAMETER(error, TOX_ERR_BOOTSTRAP_BAD_PORT);
        return -1;
    }

    if (tox->m == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_BOOTSTRAP_BAD_HOST);
        return -1;
    }

    const int32_t count = net_getipport(tox->ns, tox->mem, host, root, NET_MAX_ADDRINFO_RESULTS,
                                        TOX_SOCK_DGRAM, tox->m->options.dns_enabled);

    if (count > 0) {
        char buf[IP_NTOA_LEN] = {0};
        net_ip_ntoa(&root[0].ip, buf, nullptr);
        LOGGER_DEBUG(tox->log, "net_getipport resolved '%s' to %s (count=%d)", host, buf, count);
    }

    if (count < 1) {
        LOGGER_DEBUG(tox->log, "could not resolve bootstrap node '%s'", host);
        SET_ERROR_PARAMETER(error, TOX_ERR_BOOTSTRAP_BAD_HOST);
        return -1;
    }

    return count;
}

bool tox_bootstrap(Tox *tox, const char *host, Tox_Port port, const Tox_Dht_Id _Nullable dht_id,
                   Tox_Err_Bootstrap *error)
{
    IP_Port root[NET_MAX_ADDRINFO_RESULTS] = {0};
    const int32_t count = resolve_bootstrap_node(tox, host, port, dht_id, root, error);

    if (count == -1 || dht_id == nullptr) {
        return false;
    }

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_BOOTSTRAP_BAD_HOST);
        return false;
    }

    assert(count >= 0);
    bool onion_success = false;
    // UDP bootstrap is default success if it's disabled (because we don't even try).
    bool udp_success = tox->m->options.udp_disabled;
    DHT *dht = TOX_TAKE(tox->m->dht);
    Networking_Core *net = TOX_TAKE(tox->m->net);

    for (int32_t i = 0; i < count && (uint32_t)i < NET_MAX_ADDRINFO_RESULTS; ++i) {
        if (!tox->m->options.ipv6enabled && root[i].ip.type == IP_TYPE_V6) {
            // We can't use ipv6 when it's disabled.
            continue;
        }

        root[i].port = net_htons(port);

        if (tox->m->onion_c != nullptr && onion_add_bs_path_node(tox->m->onion_c, &root[i], dht_id)) {
            // If UDP is enabled, the caller cares about whether any of the
            // bootstrap calls below will succeed. In TCP-only mode, adding
            // onion path nodes successfully is sufficient.
            onion_success = true;
        }

        if (!tox->m->options.udp_disabled && dht != nullptr && net != nullptr) {
            if (dht_bootstrap(dht, tox->log, tox->mono_time, net, &root[i], dht_id)) {
                // If any of the bootstrap calls worked, we call it success.
                udp_success = true;
            }
        }
    }

    tox->m->net = net;
    tox->m->dht = dht;
    const bool udp_disabled = tox->m->options.udp_disabled;
    tox_unlock(tox);

    if (count == 0 || !onion_success || !udp_success) {
        const char *TOX_NULL_TERMINATED suffix = count > 0 ? ", but failed to bootstrap with any of them" : "";
        const char *TOX_NULL_TERMINATED onion_str = onion_success ? "success" : "FAILURE";
        const char *TOX_NULL_TERMINATED udp_str = udp_disabled ? "disabled" : (udp_success ? "success" : "FAILURE");
        LOGGER_DEBUG(tox->log, "bootstrap node '%s' resolved to %d IP_Ports%s (onion: %s, UDP: %s)",
                     host, count, suffix, onion_str, udp_str);
        SET_ERROR_PARAMETER(error, TOX_ERR_BOOTSTRAP_BAD_HOST);
        return false;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_BOOTSTRAP_OK);
    return true;
}

bool tox_add_tcp_relay(Tox *tox, const char *host, Tox_Port port, const Tox_Dht_Id _Nullable dht_id,
                       Tox_Err_Bootstrap *error)
{
    IP_Port root[NET_MAX_ADDRINFO_RESULTS] = {0};
    const int32_t count = resolve_bootstrap_node(tox, host, port, dht_id, root, error);

    if (count == -1 || dht_id == nullptr) {
        return false;
    }

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr || tox->ev == nullptr
            || tox->m->net_crypto == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_BOOTSTRAP_BAD_HOST);
        return false;
    }

    assert(count >= 0);

    for (int32_t i = 0; i < count && (uint32_t)i < NET_MAX_ADDRINFO_RESULTS; ++i) {
        root[i].port = net_htons(port);

        add_tcp_relay(tox->m->net_crypto, tox->log, tox->mono_time, tox->ev, &root[i], dht_id);
    }

    tox_unlock(tox);

    if (count == 0) {
        SET_ERROR_PARAMETER(error, TOX_ERR_BOOTSTRAP_BAD_HOST);
        return false;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_BOOTSTRAP_OK);
    return true;
}

Tox_Connection tox_self_get_connection_status(const Tox *tox)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const Onion_Connection_Status ret = (tox->m != nullptr && tox->m->onion_c != nullptr)
                                        ? onion_connection_status(tox->m->onion_c)
                                        : ONION_CONNECTION_STATUS_NONE;
    tox_unlock(tox);

    switch (ret) {
        case ONION_CONNECTION_STATUS_NONE:
            return TOX_CONNECTION_NONE;

        case ONION_CONNECTION_STATUS_TCP:
            return TOX_CONNECTION_TCP;

        case ONION_CONNECTION_STATUS_UDP:
            return TOX_CONNECTION_UDP;
    }

    LOGGER_FATAL(tox->log, "impossible return value: %u", ret);
    return TOX_CONNECTION_NONE;
}

void tox_callback_self_connection_status(Tox *tox, tox_self_connection_status_cb *callback)
{
    assert(tox != nullptr);
    tox->self_connection_status_callback = callback;
}

uint32_t tox_iteration_interval(const Tox *tox)
{
    assert(tox != nullptr);
    tox_lock(tox);

    if (tox->m == nullptr) {
        tox_unlock(tox);
        return 0;
    }

    uint32_t ret = messenger_run_interval(tox->m);

    if (m_is_receiving_file(tox->m)) {
        ret = 1;
    }

    tox_unlock(tox);
    return ret;
}

Tox_Events *TOX_OWNED _Nullable tox_iterate_internal(Tox *tox, const Tox_Iterate_Options *options,
        Tox_Err_Events_Iterate *error)
{
    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr || tox->ev == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_EVENTS_ITERATE_OK);
        return nullptr;
    }

    // The handlers need the current time too. After a wait, it has moved on again.
    mono_time_update(tox->mono_time);

    // Handles the sockets that have handlers (the TCP server's); do_messenger polls the others.
    {
        const Messenger_Env env = { tox->log, tox->mono_time };
        messenger_poll_ev(tox->m, &env, tox->ev, tox_iterate_options_get_iterate_timeout_ms(options));
    }

    mono_time_update(tox->mono_time);

    tox_events_free(TOX_TAKE(tox->events_state.events));
    tox->events_state.error = TOX_ERR_EVENTS_ITERATE_OK;

    {
        const Messenger_Env env = { tox->log, tox->mono_time };
        do_messenger(tox->m, &env, tox->ev, &tox->events_state);
    }

    if (error != nullptr) {
        *error = tox->events_state.error;
    }

    return TOX_TAKE(tox->events_state.events);
}

void tox_iterate_with_options(Tox *tox, const Tox_Iterate_Options *options, void *user_data)
{
    assert(tox != nullptr);
    tox_lock(tox);

    Tox_Events *events = tox_iterate_internal(tox, options, nullptr);

    if (events != nullptr) {
        tox_events_dispatch(tox, events, user_data);
        tox_events_free(events);
    }

    tox_unlock(tox);
}

void tox_iterate(Tox *tox, void *user_data)
{
    tox_iterate_with_options(tox, nullptr, user_data);
}

void tox_self_get_address(const Tox *tox, Tox_Address _Nullable address)
{
    assert(tox != nullptr);

    if (address != nullptr) {
        tox_lock(tox);

        if (tox->m != nullptr) {
            getaddress(tox->m, address);
        }

        tox_unlock(tox);
    }
}

void tox_self_set_nospam(Tox *tox, uint32_t nospam)
{
    assert(tox != nullptr);
    tox_lock(tox);

    if (tox->m != nullptr && tox->m->fr != nullptr) {
        set_nospam(tox->m->fr, net_htonl(nospam));
    }

    tox_unlock(tox);
}

uint32_t tox_self_get_nospam(const Tox *tox)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const uint32_t ret = (tox->m != nullptr && tox->m->fr != nullptr) ? net_ntohl(get_nospam(tox->m->fr)) : 0;
    tox_unlock(tox);
    return ret;
}

void tox_self_get_public_key(const Tox *tox, Tox_Public_Key _Nullable public_key)
{
    assert(tox != nullptr);

    if (public_key != nullptr) {
        tox_lock(tox);

        if (tox->m != nullptr && tox->m->net_crypto != nullptr) {
            memcpy(public_key, nc_get_self_public_key(tox->m->net_crypto), CRYPTO_PUBLIC_KEY_SIZE);
        }

        tox_unlock(tox);
    }
}

void tox_self_get_secret_key(const Tox *tox, Tox_Secret_Key _Nullable secret_key)
{
    assert(tox != nullptr);

    if (secret_key != nullptr) {
        tox_lock(tox);

        if (tox->m != nullptr && tox->m->net_crypto != nullptr) {
            memcpy(secret_key, nc_get_self_secret_key(tox->m->net_crypto), CRYPTO_SECRET_KEY_SIZE);
        }

        tox_unlock(tox);
    }
}

bool tox_self_set_name(Tox *tox, const uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(length) name,
                       size_t length, Tox_Err_Set_Info *error)
{
    assert(tox != nullptr);

    if (name == nullptr && length != 0) {
        SET_ERROR_PARAMETER(error, TOX_ERR_SET_INFO_NULL);
        return false;
    }

    if (length > TOX_MAX_NAME_LENGTH) {
        SET_ERROR_PARAMETER(error, TOX_ERR_SET_INFO_TOO_LONG);
        return false;
    }

    tox_lock(tox);

    if (tox->m != nullptr && setname(tox->m, name, (uint16_t)length) == 0) {
        // TODO(irungentoo): function to set different per group names?
        if (tox->log != nullptr && tox->mono_time != nullptr) {
            const Messenger_Env env = { tox->log, tox->mono_time };
            Group_Chats *g_c = TOX_TAKE(tox->m->conferences_object);

            if (g_c != nullptr) {
                send_name_all_groups(g_c, tox->m, &env, &tox->events_state);
                m_put_conferences(tox->m, &env, g_c);
            }
        }

        SET_ERROR_PARAMETER(error, TOX_ERR_SET_INFO_OK);
        tox_unlock(tox);
        return true;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_SET_INFO_TOO_LONG);
    tox_unlock(tox);
    return false;
}

size_t tox_self_get_name_size(const Tox *tox)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const size_t ret = tox->m != nullptr ? (size_t)m_get_self_name_size(tox->m) : 0;
    tox_unlock(tox);
    return ret;
}

bool tox_self_get_name(const Tox *tox, uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(name_size) name,
                       size_t name_size, Tox_Err_Self_Get_Name *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const uint32_t room = name_size > UINT32_MAX ? UINT32_MAX : (uint32_t)name_size;
    const int ret = tox->m != nullptr ? getself_name(tox->m, name, room) : -1;
    tox_unlock(tox);

    if (ret == -1) {
        SET_ERROR_PARAMETER(error, TOX_ERR_SELF_GET_NAME_TOO_SMALL);
        return false;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_SELF_GET_NAME_OK);
    return true;
}

bool tox_self_set_status_message(Tox *tox,
                                 const uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(length) status_message,
                                 size_t length, Tox_Err_Set_Info *error)
{
    assert(tox != nullptr);

    if (status_message == nullptr && length != 0) {
        SET_ERROR_PARAMETER(error, TOX_ERR_SET_INFO_NULL);
        return false;
    }

    if (length > TOX_MAX_STATUS_MESSAGE_LENGTH) {
        SET_ERROR_PARAMETER(error, TOX_ERR_SET_INFO_TOO_LONG);
        return false;
    }

    tox_lock(tox);

    if (tox->m != nullptr && m_set_statusmessage(tox->m, status_message, (uint16_t)length) == 0) {
        SET_ERROR_PARAMETER(error, TOX_ERR_SET_INFO_OK);
        tox_unlock(tox);
        return true;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_SET_INFO_TOO_LONG);
    tox_unlock(tox);
    return false;
}

size_t tox_self_get_status_message_size(const Tox *tox)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const size_t ret = tox->m != nullptr ? (size_t)m_get_self_statusmessage_size(tox->m) : 0;
    tox_unlock(tox);
    return ret;
}

bool tox_self_get_status_message(const Tox *tox,
                                 uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(status_message_size) status_message,
                                 size_t status_message_size, Tox_Err_Self_Get_Status_Message *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const uint32_t room = status_message_size > UINT32_MAX ? UINT32_MAX : (uint32_t)status_message_size;
    const int ret = tox->m != nullptr ? m_copy_self_statusmessage(tox->m, status_message, room) : -1;
    tox_unlock(tox);

    if (ret == -1) {
        SET_ERROR_PARAMETER(error, TOX_ERR_SELF_GET_STATUS_MESSAGE_TOO_SMALL);
        return false;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_SELF_GET_STATUS_MESSAGE_OK);
    return true;
}

void tox_self_set_status(Tox *tox, Tox_User_Status status)
{
    assert(tox != nullptr);
    tox_lock(tox);

    if (tox->m != nullptr) {
        m_set_userstatus(tox->m, (uint8_t)status);
    }

    tox_unlock(tox);
}

Tox_User_Status tox_self_get_status(const Tox *tox)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const uint8_t status = tox->m != nullptr ? m_get_self_userstatus(tox->m) : USERSTATUS_NONE;
    tox_unlock(tox);
    return (Tox_User_Status)status;
}

static void set_friend_error(const Logger *_Nullable log, int32_t ret, Tox_Err_Friend_Add *_Nullable error)
{
    switch (ret) {
        case FAERR_TOOLONG: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_ADD_TOO_LONG);
            break;
        }

        case FAERR_NOMESSAGE: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_ADD_NO_MESSAGE);
            break;
        }

        case FAERR_OWNKEY: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_ADD_OWN_KEY);
            break;
        }

        case FAERR_ALREADYSENT: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_ADD_ALREADY_SENT);
            break;
        }

        case FAERR_BADCHECKSUM: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_ADD_BAD_CHECKSUM);
            break;
        }

        case FAERR_SETNEWNOSPAM: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_ADD_SET_NEW_NOSPAM);
            break;
        }

        case FAERR_NOMEM: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_ADD_MALLOC);
            break;
        }

        default: {
            /* can't happen */
            LOGGER_FATAL(log, "impossible return value: %d", ret);
            break;
        }
    }
}

uint32_t tox_friend_add(Tox *tox, const Tox_Address _Nullable address,
                        const uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(length) message,
                        size_t length, Tox_Err_Friend_Add *error)
{
    assert(tox != nullptr);

    if (address == nullptr || message == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_ADD_NULL);
        return UINT32_MAX;
    }

    if (length > TOX_MAX_FRIEND_REQUEST_LENGTH) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_ADD_TOO_LONG);
        return UINT32_MAX;
    }

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_ADD_MALLOC);
        tox_unlock(tox);
        return UINT32_MAX;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    const int32_t ret = m_addfriend(tox->m, &env, address, message, (uint16_t)length);

    if (ret >= 0) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_ADD_OK);
        tox_unlock(tox);
        return (uint32_t)ret;
    }

    set_friend_error(tox->log, ret, error);
    tox_unlock(tox);
    return UINT32_MAX;
}

uint32_t tox_friend_add_norequest(Tox *tox, const Tox_Public_Key _Nullable public_key, Tox_Err_Friend_Add *error)
{
    assert(tox != nullptr);

    if (public_key == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_ADD_NULL);
        return UINT32_MAX;
    }

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_ADD_MALLOC);
        tox_unlock(tox);
        return UINT32_MAX;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    const int32_t ret = m_addfriend_norequest(tox->m, &env, public_key);

    if (ret >= 0) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_ADD_OK);
        tox_unlock(tox);
        return (uint32_t)ret;
    }

    set_friend_error(tox->log, ret, error);
    tox_unlock(tox);
    return UINT32_MAX;
}

bool tox_friend_delete(Tox *tox, uint32_t friend_number, Tox_Err_Friend_Delete *error)
{
    assert(tox != nullptr);
    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_DELETE_FRIEND_NOT_FOUND);
        return false;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    const int ret = m_delfriend(tox->m, &env, m_friend_number(friend_number));
    tox_unlock(tox);

    // TODO(irungentoo): handle if realloc fails?
    if (ret == -1) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_DELETE_FRIEND_NOT_FOUND);
        return false;
    }

    if (tox->friend_connection_status_callback_av != nullptr) {
        tox->friend_connection_status_callback_av(tox, friend_number, TOX_CONNECTION_NONE, nullptr);
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_DELETE_OK);
    return true;
}

uint32_t tox_friend_by_public_key(const Tox *tox, const Tox_Public_Key _Nullable public_key,
                                  Tox_Err_Friend_By_Public_Key *error)
{
    assert(tox != nullptr);

    if (public_key == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_BY_PUBLIC_KEY_NULL);
        return UINT32_MAX;
    }

    tox_lock(tox);
    const int32_t ret = tox->m != nullptr ? getfriend_id(tox->m, public_key) : -1;
    tox_unlock(tox);

    if (ret == -1) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_BY_PUBLIC_KEY_NOT_FOUND);
        return UINT32_MAX;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_BY_PUBLIC_KEY_OK);
    assert(ret >= 0);
    return (uint32_t)ret;
}

bool tox_friend_get_public_key(const Tox *tox, uint32_t friend_number, Tox_Public_Key _Nullable public_key,
                               Tox_Err_Friend_Get_Public_Key *error)
{
    assert(tox != nullptr);

    tox_lock(tox);

    if (tox->m == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_GET_PUBLIC_KEY_FRIEND_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    // A NULL public key has no effect, but the friend must still exist.
    const bool found = public_key != nullptr
                       ? get_real_pk(tox->m, m_friend_number(friend_number), public_key) != -1
                       : m_friend_exists(tox->m, m_friend_number(friend_number));

    if (!found) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_GET_PUBLIC_KEY_FRIEND_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_GET_PUBLIC_KEY_OK);
    tox_unlock(tox);
    return true;
}

bool tox_friend_exists(const Tox *tox, uint32_t friend_number)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const bool ret = tox->m != nullptr && m_friend_exists(tox->m, m_friend_number(friend_number));
    tox_unlock(tox);
    return ret;
}

uint64_t tox_friend_get_last_online(const Tox *tox, uint32_t friend_number, Tox_Err_Friend_Get_Last_Online *error)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const uint64_t timestamp = tox->m != nullptr ? m_get_last_online(tox->m, m_friend_number(friend_number)) : UINT64_MAX;
    tox_unlock(tox);

    if (timestamp == UINT64_MAX) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_GET_LAST_ONLINE_FRIEND_NOT_FOUND);
        return UINT64_MAX;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_GET_LAST_ONLINE_OK);
    return timestamp;
}

size_t tox_self_get_friend_list_size(const Tox *tox)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const size_t ret = tox->m != nullptr ? count_friendlist(tox->m) : 0;
    tox_unlock(tox);
    return ret;
}

bool tox_self_get_friend_list(const Tox *tox,
                              Tox_Friend_Number *_Nullable TOX_API_COUNTED_BY_OR_NULL(friend_list_count) friend_list,
                              size_t friend_list_count, Tox_Err_Self_Get_Friend_List *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const uint32_t count = tox->m != nullptr ? count_friendlist(tox->m) : 0;

    if (count == 0) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_SELF_GET_FRIEND_LIST_OK);
        return true;
    }

    if (friend_list == nullptr || friend_list_count < count) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_SELF_GET_FRIEND_LIST_TOO_SMALL);
        return false;
    }

    copy_friendlist(tox->m, friend_list, count);
    tox_unlock(tox);

    SET_ERROR_PARAMETER(error, TOX_ERR_SELF_GET_FRIEND_LIST_OK);
    return true;
}

/** Whether a friend's name or status message was copied: -1 is no such friend, -2 too small a buffer. */
static bool friend_copied(int ret, Tox_Err_Friend_Query *_Nullable error)
{
    if (ret == -1) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_QUERY_FRIEND_NOT_FOUND);
        return false;
    }

    if (ret == -2) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_QUERY_TOO_SMALL);
        return false;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_QUERY_OK);
    return true;
}

size_t tox_friend_get_name_size(const Tox *tox, uint32_t friend_number, Tox_Err_Friend_Query *error)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const int ret = tox->m != nullptr ? m_get_name_size(tox->m, m_friend_number(friend_number)) : -1;
    tox_unlock(tox);

    if (ret == -1) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_QUERY_FRIEND_NOT_FOUND);
        return SIZE_MAX;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_QUERY_OK);
    return (size_t)ret;
}

bool tox_friend_get_name(const Tox *tox, uint32_t friend_number,
                         uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(name_size) name, size_t name_size,
                         Tox_Err_Friend_Query *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const uint32_t room = name_size > UINT32_MAX ? UINT32_MAX : (uint32_t)name_size;
    const int ret = tox->m != nullptr ? getname(tox->m, m_friend_number(friend_number), name, room) : -1;
    tox_unlock(tox);

    return friend_copied(ret, error);
}

void tox_callback_friend_name(Tox *tox, tox_friend_name_cb *callback)
{
    assert(tox != nullptr);
    tox->friend_name_callback = callback;
}

size_t tox_friend_get_status_message_size(const Tox *tox, uint32_t friend_number, Tox_Err_Friend_Query *error)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const int ret = tox->m != nullptr ? m_get_statusmessage_size(tox->m, m_friend_number(friend_number)) : -1;
    tox_unlock(tox);

    if (ret == -1) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_QUERY_FRIEND_NOT_FOUND);
        return SIZE_MAX;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_QUERY_OK);
    return (size_t)ret;
}

bool tox_friend_get_status_message(const Tox *tox, uint32_t friend_number,
                                   uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(status_message_size) status_message,
                                   size_t status_message_size, Tox_Err_Friend_Query *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const uint32_t room = status_message_size > UINT32_MAX ? UINT32_MAX : (uint32_t)status_message_size;
    const int ret = tox->m != nullptr ? m_copy_statusmessage(tox->m, m_friend_number(friend_number), status_message, room) : -1;
    tox_unlock(tox);

    return friend_copied(ret, error);
}

void tox_callback_friend_status_message(Tox *tox, tox_friend_status_message_cb *callback)
{
    assert(tox != nullptr);
    tox->friend_status_message_callback = callback;
}

Tox_User_Status tox_friend_get_status(const Tox *tox, uint32_t friend_number, Tox_Err_Friend_Query *error)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const int ret = tox->m != nullptr ? m_get_userstatus(tox->m, m_friend_number(friend_number)) : USERSTATUS_INVALID;
    tox_unlock(tox);

    if (ret == USERSTATUS_INVALID) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_QUERY_FRIEND_NOT_FOUND);
        return TOX_USER_STATUS_NONE;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_QUERY_OK);
    return (Tox_User_Status)ret;
}

void tox_callback_friend_status(Tox *tox, tox_friend_status_cb *callback)
{
    assert(tox != nullptr);
    tox->friend_status_callback = callback;
}

Tox_Connection tox_friend_get_connection_status(const Tox *tox, uint32_t friend_number, Tox_Err_Friend_Query *error)
{
    assert(tox != nullptr);
    tox_lock(tox);

    if (tox->m == nullptr || tox->mono_time == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_QUERY_FRIEND_NOT_FOUND);
        return TOX_CONNECTION_NONE;
    }

    const bool exists = m_friend_exists(tox->m, m_friend_number(friend_number));
    const Connection_Status connection_status = m_get_friend_connectionstatus(tox->m, tox->mono_time, m_friend_number(friend_number));
    tox_unlock(tox);

    if (!exists) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_QUERY_FRIEND_NOT_FOUND);
        return TOX_CONNECTION_NONE;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_QUERY_OK);
    return (Tox_Connection)connection_status;
}

void tox_callback_friend_connection_status(Tox *tox, tox_friend_connection_status_cb *callback)
{
    assert(tox != nullptr);
    tox->friend_connection_status_callback = callback;
}

bool tox_friend_get_typing(const Tox *tox, uint32_t friend_number, Tox_Err_Friend_Query *error)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const int ret = tox->m != nullptr ? m_get_istyping(tox->m, m_friend_number(friend_number)) : -1;
    tox_unlock(tox);

    if (ret == -1) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_QUERY_FRIEND_NOT_FOUND);
        return false;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_QUERY_OK);
    return ret != 0;
}

void tox_callback_friend_typing(Tox *tox, tox_friend_typing_cb *callback)
{
    assert(tox != nullptr);
    tox->friend_typing_callback = callback;
}

bool tox_self_set_typing(Tox *tox, uint32_t friend_number, bool typing, Tox_Err_Set_Typing *error)
{
    assert(tox != nullptr);
    tox_lock(tox);

    if (tox->m == nullptr || m_set_usertyping(tox->m, m_friend_number(friend_number), typing) == -1) {
        SET_ERROR_PARAMETER(error, TOX_ERR_SET_TYPING_FRIEND_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_SET_TYPING_OK);
    tox_unlock(tox);
    return true;
}

static void set_message_error(const Logger *_Nullable log, int ret, Tox_Err_Friend_Send_Message *_Nullable error)
{
    switch (ret) {
        case 0: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_SEND_MESSAGE_OK);
            break;
        }

        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_SEND_MESSAGE_FRIEND_NOT_FOUND);
            break;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_SEND_MESSAGE_TOO_LONG);
            break;
        }

        case -3: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_SEND_MESSAGE_FRIEND_NOT_CONNECTED);
            break;
        }

        case -4: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_SEND_MESSAGE_SENDQ);
            break;
        }

        case -5: {
            LOGGER_FATAL(log, "impossible: Messenger and Tox disagree on message types");
            break;
        }

        default: {
            /* can't happen */
            LOGGER_FATAL(log, "impossible return value: %d", ret);
            break;
        }
    }
}

uint32_t tox_friend_send_message(Tox *tox, uint32_t friend_number, Tox_Message_Type type,
                                 const uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(length) message,
                                 size_t length, Tox_Err_Friend_Send_Message *error)
{
    assert(tox != nullptr);

    if (message == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_SEND_MESSAGE_NULL);
        return 0;
    }

    if (length == 0) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_SEND_MESSAGE_EMPTY);
        return 0;
    }

    if (length > TOX_MAX_MESSAGE_LENGTH) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_SEND_MESSAGE_TOO_LONG);
        return 0;
    }

    uint32_t message_id = 0;
    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_SEND_MESSAGE_FRIEND_NOT_FOUND);
        tox_unlock(tox);
        return 0;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    set_message_error(tox->log, m_send_message_generic(tox->m, &env, m_friend_number(friend_number), (uint8_t)type,
                      message, (uint32_t)length, &message_id), error);
    tox_unlock(tox);
    return message_id;
}

void tox_callback_friend_read_receipt(Tox *tox, tox_friend_read_receipt_cb *callback)
{
    assert(tox != nullptr);
    tox->friend_read_receipt_callback = callback;
}

void tox_callback_friend_request(Tox *tox, tox_friend_request_cb *callback)
{
    assert(tox != nullptr);
    tox->friend_request_callback = callback;
}

void tox_callback_friend_message(Tox *tox, tox_friend_message_cb *callback)
{
    assert(tox != nullptr);
    tox->friend_message_callback = callback;
}

bool tox_hash(Tox_Hash _Nullable hash, const uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(length) data, size_t length)
{
    if (hash == nullptr || (data == nullptr && length != 0)) {
        return false;
    }

    crypto_sha256(hash, data, length);
    return true;
}

bool tox_file_control(Tox *tox, uint32_t friend_number, uint32_t file_number, Tox_File_Control control,
                      Tox_Err_File_Control *error)
{
    assert(tox != nullptr);
    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_FILE_CONTROL_FRIEND_NOT_FOUND);
        return false;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    const int ret = file_control(tox->m, &env, m_friend_number(friend_number), file_number, control);
    tox_unlock(tox);

    if (ret == 0) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FILE_CONTROL_OK);
        return true;
    }

    switch (ret) {
        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FILE_CONTROL_FRIEND_NOT_FOUND);
            return false;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FILE_CONTROL_FRIEND_NOT_CONNECTED);
            return false;
        }

        case -3: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FILE_CONTROL_NOT_FOUND);
            return false;
        }

        case -4: {
            /* can't happen (this code is returned if `control` is invalid type) */
            LOGGER_FATAL(tox->log, "impossible return value: %d", ret);
            return false;
        }

        case -5: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FILE_CONTROL_ALREADY_PAUSED);
            return false;
        }

        case -6: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FILE_CONTROL_DENIED);
            return false;
        }

        case -7: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FILE_CONTROL_NOT_PAUSED);
            return false;
        }

        case -8: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FILE_CONTROL_SENDQ);
            return false;
        }
    }

    /* can't happen */
    LOGGER_FATAL(tox->log, "impossible return value: %d", ret);

    return false;
}

bool tox_file_seek(Tox *tox, uint32_t friend_number, uint32_t file_number, uint64_t position,
                   Tox_Err_File_Seek *error)
{
    assert(tox != nullptr);
    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_FILE_SEEK_FRIEND_NOT_FOUND);
        return false;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    const int ret = file_seek(tox->m, &env, m_friend_number(friend_number), file_number, position);
    tox_unlock(tox);

    if (ret == 0) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FILE_SEEK_OK);
        return true;
    }

    switch (ret) {
        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FILE_SEEK_FRIEND_NOT_FOUND);
            return false;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FILE_SEEK_FRIEND_NOT_CONNECTED);
            return false;
        }

        case -3: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FILE_SEEK_NOT_FOUND);
            return false;
        }

        case -4: // fall-through
        case -5: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FILE_SEEK_DENIED);
            return false;
        }

        case -6: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FILE_SEEK_INVALID_POSITION);
            return false;
        }

        case -8: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FILE_SEEK_SENDQ);
            return false;
        }
    }

    /* can't happen */
    LOGGER_FATAL(tox->log, "impossible return value: %d", ret);

    return false;
}

void tox_callback_file_recv_control(Tox *tox, tox_file_recv_control_cb *callback)
{
    assert(tox != nullptr);
    tox->file_recv_control_callback = callback;
}

bool tox_file_get_file_id(const Tox *tox, uint32_t friend_number, uint32_t file_number,
                          Tox_File_Id _Nullable file_id, Tox_Err_File_Get *error)
{
    assert(tox != nullptr);

    if (file_id == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FILE_GET_NULL);
        return false;
    }

    tox_lock(tox);
    const int ret = tox->m != nullptr ? file_get_id(tox->m, m_friend_number(friend_number), file_number, file_id) : -1;
    tox_unlock(tox);

    if (ret == 0) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FILE_GET_OK);
        return true;
    }

    if (ret == -1) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FILE_GET_FRIEND_NOT_FOUND);
    } else {
        SET_ERROR_PARAMETER(error, TOX_ERR_FILE_GET_NOT_FOUND);
    }

    return false;
}

Tox_File_Serial tox_file_get_serial(const Tox *tox, Tox_Friend_Number friend_number, Tox_File_Number file_number,
                                    Tox_Err_File_Get *error)
{
    assert(tox != nullptr);

    uint64_t serial = 0;
    tox_lock(tox);
    const int ret = tox->m != nullptr ? file_get_serial(tox->m, m_friend_number(friend_number), file_number, &serial) : -1;
    tox_unlock(tox);

    if (ret == 0) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FILE_GET_OK);
        return serial;
    }

    if (ret == -1) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FILE_GET_FRIEND_NOT_FOUND);
    } else {
        SET_ERROR_PARAMETER(error, TOX_ERR_FILE_GET_NOT_FOUND);
    }

    return 0;
}

Tox_File_Number tox_file_by_id(const Tox *tox, Tox_Friend_Number friend_number,
                               const Tox_File_Id _Nullable file_id, Tox_Err_File_By_Id *error)
{
    assert(tox != nullptr);

    if (file_id == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FILE_BY_ID_NULL);
        return UINT32_MAX;
    }

    tox_lock(tox);
    const int32_t ret = tox->m != nullptr ? file_by_id(tox->m, m_friend_number(friend_number), file_id) : -1;
    tox_unlock(tox);

    if (ret >= 0) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FILE_BY_ID_OK);
        return (Tox_File_Number)ret;
    }

    if (ret == -1) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FILE_BY_ID_FRIEND_NOT_FOUND);
    } else {
        SET_ERROR_PARAMETER(error, TOX_ERR_FILE_BY_ID_NOT_FOUND);
    }

    return UINT32_MAX;
}

uint32_t tox_file_send(Tox *tox, uint32_t friend_number, uint32_t kind, uint64_t file_size,
                       const Tox_File_Id _Nullable file_id,
                       const uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(filename_length) filename,
                       size_t filename_length, Tox_Err_File_Send *error)
{
    assert(tox != nullptr);

    if (filename == nullptr && filename_length != 0) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FILE_SEND_NULL);
        return UINT32_MAX;
    }

    if (filename_length > TOX_MAX_FILENAME_LENGTH) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FILE_SEND_NAME_TOO_LONG);
        return UINT32_MAX;
    }

    uint8_t f_id[FILE_ID_LENGTH] = {0};

    if (file_id != nullptr) {
        memcpy(f_id, file_id, FILE_ID_LENGTH);
    } else {
        /* Tox keys are 32 bytes like FILE_ID_LENGTH. */
        new_symmetric_key(tox->rng, f_id);
    }

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_FILE_SEND_FRIEND_NOT_FOUND);
        return UINT32_MAX;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    const long int file_num = new_filesender(tox->m, &env, m_friend_number(friend_number), kind, file_size,
                              f_id, filename, (uint16_t)filename_length);
    tox_unlock(tox);

    if (file_num >= 0) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FILE_SEND_OK);
        return (uint32_t)file_num;
    }

    switch (file_num) {
        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FILE_SEND_FRIEND_NOT_FOUND);
            return UINT32_MAX;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FILE_SEND_NAME_TOO_LONG);
            return UINT32_MAX;
        }

        case -3: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FILE_SEND_TOO_MANY);
            return UINT32_MAX;
        }

        case -4: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FILE_SEND_FRIEND_NOT_CONNECTED);
            return UINT32_MAX;
        }
    }

    /* can't happen */
    LOGGER_FATAL(tox->log, "impossible return value: %ld", file_num);

    return UINT32_MAX;
}

bool tox_file_send_chunk(Tox *tox, uint32_t friend_number, uint32_t file_number, uint64_t position,
                         const uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(length) data,
                         size_t length, Tox_Err_File_Send_Chunk *error)
{
    assert(tox != nullptr);

    if (data == nullptr && length != 0) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FILE_SEND_CHUNK_NULL);
        return false;
    }

    // No chunk is this long: send_file_data, which checks the rest, takes 16 bits.
    if (length > UINT16_MAX) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FILE_SEND_CHUNK_INVALID_LENGTH);
        return false;
    }

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_FILE_SEND_CHUNK_FRIEND_NOT_FOUND);
        return false;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    const int ret = send_file_data(tox->m, &env, m_friend_number(friend_number), file_number, position, data, (uint16_t)length);
    tox_unlock(tox);

    if (ret == 0) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FILE_SEND_CHUNK_OK);
        return true;
    }

    switch (ret) {
        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FILE_SEND_CHUNK_FRIEND_NOT_FOUND);
            return false;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FILE_SEND_CHUNK_FRIEND_NOT_CONNECTED);
            return false;
        }

        case -3: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FILE_SEND_CHUNK_NOT_FOUND);
            return false;
        }

        case -4: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FILE_SEND_CHUNK_NOT_TRANSFERRING);
            return false;
        }

        case -5: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FILE_SEND_CHUNK_INVALID_LENGTH);
            return false;
        }

        case -6: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FILE_SEND_CHUNK_SENDQ);
            return false;
        }

        case -7: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FILE_SEND_CHUNK_WRONG_POSITION);
            return false;
        }
    }

    /* can't happen */
    LOGGER_FATAL(tox->log, "impossible return value: %d", ret);

    return false;
}

void tox_callback_file_chunk_request(Tox *tox, tox_file_chunk_request_cb *callback)
{
    assert(tox != nullptr);
    tox->file_chunk_request_callback = callback;
}

void tox_callback_file_recv(Tox *tox, tox_file_recv_cb *callback)
{
    assert(tox != nullptr);
    tox->file_recv_callback = callback;
}

void tox_callback_file_recv_chunk(Tox *tox, tox_file_recv_chunk_cb *callback)
{
    assert(tox != nullptr);
    tox->file_recv_chunk_callback = callback;
}

void tox_callback_conference_invite(Tox *tox, tox_conference_invite_cb *callback)
{
    assert(tox != nullptr);
    tox->conference_invite_callback = callback;
}

void tox_callback_conference_connected(Tox *tox, tox_conference_connected_cb *callback)
{
    assert(tox != nullptr);
    tox->conference_connected_callback = callback;
}

void tox_callback_conference_message(Tox *tox, tox_conference_message_cb *callback)
{
    assert(tox != nullptr);
    tox->conference_message_callback = callback;
}

void tox_callback_conference_title(Tox *tox, tox_conference_title_cb *callback)
{
    assert(tox != nullptr);
    tox->conference_title_callback = callback;
}

void tox_callback_conference_peer_name(Tox *tox, tox_conference_peer_name_cb *callback)
{
    assert(tox != nullptr);
    tox->conference_peer_name_callback = callback;
}

void tox_callback_conference_peer_list_changed(Tox *tox, tox_conference_peer_list_changed_cb *callback)
{
    assert(tox != nullptr);
    tox->conference_peer_list_changed_callback = callback;
}

uint32_t tox_conference_new(Tox *tox, Tox_Err_Conference_New *error)
{
    assert(tox != nullptr);
    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_NEW_INIT);
        return UINT32_MAX;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    Group_Chats *g_c = TOX_TAKE(tox->m->conferences_object);

    if (g_c == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_NEW_INIT);
        return UINT32_MAX;
    }

    const int ret = add_groupchat(g_c, tox->m, &env, &tox->events_state, tox->rng, GROUPCHAT_TYPE_TEXT);
    m_put_conferences(tox->m, &env, g_c);
    tox_unlock(tox);

    if (ret == -1) {
        SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_NEW_INIT);
        return UINT32_MAX;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_NEW_OK);
    return (uint32_t)ret;
}

bool tox_conference_delete(Tox *tox, uint32_t conference_number, Tox_Err_Conference_Delete *error)
{
    assert(tox != nullptr);
    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_DELETE_CONFERENCE_NOT_FOUND);
        return false;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    Group_Chats *g_c = TOX_TAKE(tox->m->conferences_object);

    if (g_c == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_DELETE_CONFERENCE_NOT_FOUND);
        return false;
    }

    const bool ret = del_groupchat(g_c, tox->m, &env, &tox->events_state, conference_number, true);
    m_put_conferences(tox->m, &env, g_c);
    tox_unlock(tox);

    if (!ret) {
        SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_DELETE_CONFERENCE_NOT_FOUND);
        return false;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_DELETE_OK);
    return true;
}

uint32_t tox_conference_peer_count(const Tox *tox, uint32_t conference_number, Tox_Err_Conference_Peer_Query *error)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const int ret = (tox->m != nullptr && tox->m->conferences_object != nullptr)
                    ? group_number_peers(tox->m->conferences_object, conference_number, false)
                    : -1;
    tox_unlock(tox);

    if (ret == -1) {
        SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_PEER_QUERY_CONFERENCE_NOT_FOUND);
        return UINT32_MAX;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_PEER_QUERY_OK);
    return (uint32_t)ret;
}

size_t tox_conference_peer_get_name_size(const Tox *tox, uint32_t conference_number, uint32_t peer_number,
        Tox_Err_Conference_Peer_Query *error)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const int ret = (tox->m != nullptr && tox->m->conferences_object != nullptr)
                    ? group_peername_size(tox->m->conferences_object, conference_number, peer_number, false)
                    : -1;
    tox_unlock(tox);

    switch (ret) {
        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_PEER_QUERY_CONFERENCE_NOT_FOUND);
            return SIZE_MAX;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_PEER_QUERY_PEER_NOT_FOUND);
            return SIZE_MAX;
        }
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_PEER_QUERY_OK);
    return (size_t)ret;
}

/** Whether a conference peer's name was copied: -1 is no such conference, -2 no such peer, -3 too small a buffer. */
static bool conference_peer_name_copied(int ret, Tox_Err_Conference_Peer_Query *_Nullable error)
{
    switch (ret) {
        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_PEER_QUERY_CONFERENCE_NOT_FOUND);
            return false;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_PEER_QUERY_PEER_NOT_FOUND);
            return false;
        }

        case -3: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_PEER_QUERY_TOO_SMALL);
            return false;
        }
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_PEER_QUERY_OK);
    return true;
}

bool tox_conference_peer_get_name(const Tox *tox, uint32_t conference_number, uint32_t peer_number,
                                  uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(name_size) name,
                                  size_t name_size, Tox_Err_Conference_Peer_Query *error)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const uint32_t room = name_size > UINT32_MAX ? UINT32_MAX : (uint32_t)name_size;
    const int ret = (tox->m != nullptr && tox->m->conferences_object != nullptr)
                    ? group_peername(tox->m->conferences_object, conference_number, peer_number, name, room, false)
                    : -1;
    tox_unlock(tox);

    return conference_peer_name_copied(ret, error);
}

bool tox_conference_peer_get_public_key(const Tox *tox, uint32_t conference_number, uint32_t peer_number,
                                        Tox_Public_Key _Nonnull public_key,
                                        Tox_Err_Conference_Peer_Query *error)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const int ret = (tox->m != nullptr && tox->m->conferences_object != nullptr)
                    ? group_peer_pubkey(tox->m->conferences_object, conference_number, peer_number, public_key, false)
                    : -1;
    tox_unlock(tox);

    switch (ret) {
        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_PEER_QUERY_CONFERENCE_NOT_FOUND);
            return false;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_PEER_QUERY_PEER_NOT_FOUND);
            return false;
        }
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_PEER_QUERY_OK);
    return true;
}

bool tox_conference_peer_number_is_ours(const Tox *tox, uint32_t conference_number, uint32_t peer_number,
                                        Tox_Err_Conference_Peer_Query *error)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const int ret = (tox->m != nullptr && tox->m->conferences_object != nullptr)
                    ? group_peernumber_is_ours(tox->m->conferences_object, conference_number, peer_number)
                    : -1;
    tox_unlock(tox);

    switch (ret) {
        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_PEER_QUERY_CONFERENCE_NOT_FOUND);
            return false;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_PEER_QUERY_PEER_NOT_FOUND);
            return false;
        }

        case -3: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_PEER_QUERY_NO_CONNECTION);
            return false;
        }
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_PEER_QUERY_OK);
    return ret != 0;
}

uint32_t tox_conference_offline_peer_count(const Tox *tox, uint32_t conference_number,
        Tox_Err_Conference_Peer_Query *error)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const int ret = (tox->m != nullptr && tox->m->conferences_object != nullptr)
                    ? group_number_peers(tox->m->conferences_object, conference_number, true)
                    : -1;
    tox_unlock(tox);

    if (ret == -1) {
        SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_PEER_QUERY_CONFERENCE_NOT_FOUND);
        return UINT32_MAX;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_PEER_QUERY_OK);
    return (uint32_t)ret;
}

size_t tox_conference_offline_peer_get_name_size(const Tox *tox, uint32_t conference_number,
        uint32_t offline_peer_number,
        Tox_Err_Conference_Peer_Query *error)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const int ret = (tox->m != nullptr && tox->m->conferences_object != nullptr)
                    ? group_peername_size(tox->m->conferences_object, conference_number, offline_peer_number, true)
                    : -1;
    tox_unlock(tox);

    switch (ret) {
        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_PEER_QUERY_CONFERENCE_NOT_FOUND);
            return SIZE_MAX;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_PEER_QUERY_PEER_NOT_FOUND);
            return SIZE_MAX;
        }
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_PEER_QUERY_OK);
    return (size_t)ret;
}

bool tox_conference_offline_peer_get_name(const Tox *tox, uint32_t conference_number, uint32_t offline_peer_number,
        uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(name_size) name, size_t name_size,
        Tox_Err_Conference_Peer_Query *error)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const uint32_t room = name_size > UINT32_MAX ? UINT32_MAX : (uint32_t)name_size;
    const int ret = (tox->m != nullptr && tox->m->conferences_object != nullptr)
                    ? group_peername(tox->m->conferences_object, conference_number, offline_peer_number, name, room, true)
                    : -1;
    tox_unlock(tox);

    return conference_peer_name_copied(ret, error);
}

bool tox_conference_offline_peer_get_public_key(const Tox *tox, uint32_t conference_number,
        uint32_t offline_peer_number,
        Tox_Public_Key _Nonnull public_key, Tox_Err_Conference_Peer_Query *error)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const int ret = (tox->m != nullptr && tox->m->conferences_object != nullptr)
                    ? group_peer_pubkey(tox->m->conferences_object, conference_number, offline_peer_number, public_key, true)
                    : -1;
    tox_unlock(tox);

    switch (ret) {
        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_PEER_QUERY_CONFERENCE_NOT_FOUND);
            return false;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_PEER_QUERY_PEER_NOT_FOUND);
            return false;
        }
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_PEER_QUERY_OK);
    return true;
}

uint64_t tox_conference_offline_peer_get_last_active(const Tox *tox, uint32_t conference_number,
        uint32_t offline_peer_number,
        Tox_Err_Conference_Peer_Query *error)
{
    assert(tox != nullptr);
    uint64_t last_active = UINT64_MAX;
    tox_lock(tox);
    const int ret = (tox->m != nullptr && tox->m->conferences_object != nullptr)
                    ? group_frozen_last_active(tox->m->conferences_object, conference_number, offline_peer_number, &last_active)
                    : -1;
    tox_unlock(tox);

    switch (ret) {
        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_PEER_QUERY_CONFERENCE_NOT_FOUND);
            return UINT64_MAX;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_PEER_QUERY_PEER_NOT_FOUND);
            return UINT64_MAX;
        }
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_PEER_QUERY_OK);
    return last_active;
}

bool tox_conference_set_max_offline(Tox *tox, uint32_t conference_number,
                                    uint32_t max_offline,
                                    Tox_Err_Conference_Set_Max_Offline *error)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const int ret = (tox->m != nullptr && tox->m->conferences_object != nullptr)
                    ? group_set_max_frozen(tox->m->conferences_object, conference_number, max_offline)
                    : -1;
    tox_unlock(tox);

    if (ret == -1) {
        SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_SET_MAX_OFFLINE_CONFERENCE_NOT_FOUND);
        return false;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_SET_MAX_OFFLINE_OK);
    return true;
}

bool tox_conference_invite(Tox *tox, uint32_t friend_number, uint32_t conference_number,
                           Tox_Err_Conference_Invite *error)
{
    assert(tox != nullptr);
    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_INVITE_CONFERENCE_NOT_FOUND);
        return false;
    }

    if (!m_friend_exists(tox->m, m_friend_number(friend_number))) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_INVITE_FRIEND_NOT_FOUND);
        return false;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    Group_Chats *g_c = TOX_TAKE(tox->m->conferences_object);

    if (g_c == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_INVITE_CONFERENCE_NOT_FOUND);
        return false;
    }

    const int ret = invite_friend(g_c, tox->m, &env, &tox->events_state, m_friend_number(friend_number), conference_number);
    m_put_conferences(tox->m, &env, g_c);
    tox_unlock(tox);

    switch (ret) {
        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_INVITE_CONFERENCE_NOT_FOUND);
            return false;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_INVITE_FAIL_SEND);
            return false;
        }

        case -3: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_INVITE_NO_CONNECTION);
            return false;
        }
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_INVITE_OK);
    return true;
}

uint32_t tox_conference_join(Tox *tox, uint32_t friend_number,
                             const uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(length) cookie, size_t length,
                             Tox_Err_Conference_Join *error)
{
    assert(tox != nullptr);

    if (cookie == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_JOIN_NULL);
        return UINT32_MAX;
    }

    // No cookie is this long: join_groupchat, which checks the rest, takes 16 bits.
    if (length > UINT16_MAX) {
        SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_JOIN_INVALID_LENGTH);
        return UINT32_MAX;
    }

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_JOIN_INIT_FAIL);
        return UINT32_MAX;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    Group_Chats *g_c = TOX_TAKE(tox->m->conferences_object);

    if (g_c == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_JOIN_INIT_FAIL);
        return UINT32_MAX;
    }

    const int ret = join_groupchat(g_c, tox->m, &env, &tox->events_state, m_friend_number(friend_number),
                                   GROUPCHAT_TYPE_TEXT, cookie, (uint16_t)length);
    m_put_conferences(tox->m, &env, g_c);
    tox_unlock(tox);

    switch (ret) {
        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_JOIN_INVALID_LENGTH);
            return UINT32_MAX;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_JOIN_WRONG_TYPE);
            return UINT32_MAX;
        }

        case -3: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_JOIN_FRIEND_NOT_FOUND);
            return UINT32_MAX;
        }

        case -4: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_JOIN_DUPLICATE);
            return UINT32_MAX;
        }

        case -5: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_JOIN_INIT_FAIL);
            return UINT32_MAX;
        }

        case -6: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_JOIN_FAIL_SEND);
            return UINT32_MAX;
        }
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_JOIN_OK);
    return (uint32_t)ret;
}

bool tox_conference_send_message(Tox *tox, uint32_t conference_number, Tox_Message_Type type,
                                 const uint8_t *_Nonnull TOX_API_COUNTED_BY(length) message,
                                 size_t length, Tox_Err_Conference_Send_Message *error)
{
    assert(tox != nullptr);

    if (length > TOX_MAX_MESSAGE_LENGTH) {
        SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_SEND_MESSAGE_TOO_LONG);
        return false;
    }

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_SEND_MESSAGE_CONFERENCE_NOT_FOUND);
        return false;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    Group_Chats *g_c = TOX_TAKE(tox->m->conferences_object);

    if (g_c == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_SEND_MESSAGE_CONFERENCE_NOT_FOUND);
        return false;
    }

    int ret = 0;

    if (type == TOX_MESSAGE_TYPE_NORMAL) {
        ret = group_message_send(g_c, tox->m, &env, &tox->events_state, conference_number, message, (uint16_t)length);
    } else {
        ret = group_action_send(g_c, tox->m, &env, &tox->events_state, conference_number, message, (uint16_t)length);
    }

    m_put_conferences(tox->m, &env, g_c);
    tox_unlock(tox);

    switch (ret) {
        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_SEND_MESSAGE_CONFERENCE_NOT_FOUND);
            return false;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_SEND_MESSAGE_TOO_LONG);
            return false;
        }

        case -3: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_SEND_MESSAGE_NO_CONNECTION);
            return false;
        }

        case -4: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_SEND_MESSAGE_FAIL_SEND);
            return false;
        }
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_SEND_MESSAGE_OK);
    return true;
}

size_t tox_conference_get_title_size(const Tox *tox, uint32_t conference_number, Tox_Err_Conference_Title *error)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const int ret = (tox->m != nullptr && tox->m->conferences_object != nullptr)
                    ? group_title_get_size(tox->m->conferences_object, conference_number)
                    : -1;
    tox_unlock(tox);

    switch (ret) {
        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_TITLE_CONFERENCE_NOT_FOUND);
            return SIZE_MAX;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_TITLE_INVALID_LENGTH);
            return SIZE_MAX;
        }
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_TITLE_OK);
    return (size_t)ret;
}

bool tox_conference_get_title(const Tox *tox, uint32_t conference_number,
                              uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(title_size) title, size_t title_size,
                              Tox_Err_Conference_Title *error)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const uint32_t room = title_size > UINT32_MAX ? UINT32_MAX : (uint32_t)title_size;
    const int ret = (tox->m != nullptr && tox->m->conferences_object != nullptr)
                    ? group_title_get(tox->m->conferences_object, conference_number, title, room)
                    : -1;
    tox_unlock(tox);

    switch (ret) {
        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_TITLE_CONFERENCE_NOT_FOUND);
            return false;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_TITLE_INVALID_LENGTH);
            return false;
        }

        case -3: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_TITLE_TOO_SMALL);
            return false;
        }
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_TITLE_OK);
    return true;
}

bool tox_conference_set_title(Tox *tox, uint32_t conference_number,
                              const uint8_t *_Nonnull TOX_API_COUNTED_BY(length) title, size_t length,
                              Tox_Err_Conference_Title *error)
{
    assert(tox != nullptr);

    if (length > TOX_MAX_NAME_LENGTH) {
        SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_TITLE_INVALID_LENGTH);
        return false;
    }

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_TITLE_CONFERENCE_NOT_FOUND);
        return false;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    Group_Chats *g_c = TOX_TAKE(tox->m->conferences_object);

    if (g_c == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_TITLE_CONFERENCE_NOT_FOUND);
        return false;
    }

    const int ret = group_title_send(g_c, tox->m, &env, &tox->events_state, conference_number, title, (uint8_t)length);
    m_put_conferences(tox->m, &env, g_c);
    tox_unlock(tox);

    switch (ret) {
        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_TITLE_CONFERENCE_NOT_FOUND);
            return false;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_TITLE_INVALID_LENGTH);
            return false;
        }

        case -3: {
            SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_TITLE_FAIL_SEND);
            return false;
        }
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_TITLE_OK);
    return true;
}

size_t tox_conference_get_chatlist_size(const Tox *tox)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const size_t ret = (tox->m != nullptr && tox->m->conferences_object != nullptr)
                       ? count_chatlist(tox->m->conferences_object)
                       : 0;
    tox_unlock(tox);
    return ret;
}

bool tox_conference_get_chatlist(const Tox *tox,
                                 Tox_Conference_Number *_Nullable TOX_API_COUNTED_BY_OR_NULL(chatlist_count) chatlist,
                                 size_t chatlist_count, Tox_Err_Conference_Get_Chatlist *error)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const uint32_t count = (tox->m != nullptr && tox->m->conferences_object != nullptr)
                           ? count_chatlist(tox->m->conferences_object)
                           : 0;

    if (count == 0) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_GET_CHATLIST_OK);
        return true;
    }

    if (chatlist == nullptr || chatlist_count < count) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_GET_CHATLIST_TOO_SMALL);
        return false;
    }

    copy_chatlist(tox->m->conferences_object, chatlist, count);
    tox_unlock(tox);

    SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_GET_CHATLIST_OK);
    return true;
}

Tox_Conference_Type tox_conference_get_type(const Tox *tox, uint32_t conference_number,
        Tox_Err_Conference_Get_Type *error)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const int ret = (tox->m != nullptr && tox->m->conferences_object != nullptr)
                    ? group_get_type(tox->m->conferences_object, conference_number)
                    : -1;
    tox_unlock(tox);

    if (ret == -1) {
        SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_GET_TYPE_CONFERENCE_NOT_FOUND);
        return TOX_CONFERENCE_TYPE_TEXT;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_GET_TYPE_OK);
    return (Tox_Conference_Type)ret;
}

bool tox_conference_get_id(const Tox *tox, uint32_t conference_number, Tox_Conference_Id _Nullable id,
                           Tox_Err_Conference_Get_Id *error)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const bool ret = (tox->m != nullptr && tox->m->conferences_object != nullptr)
                     && conference_get_id(tox->m->conferences_object, conference_number, id);
    tox_unlock(tox);

    if (!ret) {
        SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_GET_ID_CONFERENCE_NOT_FOUND);
        return false;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_GET_ID_OK);
    return true;
}

uint32_t tox_conference_by_id(const Tox *tox, const Tox_Conference_Id _Nullable id, Tox_Err_Conference_By_Id *error)
{
    assert(tox != nullptr);

    if (id == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_BY_ID_NULL);
        return UINT32_MAX;
    }

    tox_lock(tox);
    const int32_t ret = (tox->m != nullptr && tox->m->conferences_object != nullptr)
                        ? conference_by_id(tox->m->conferences_object, id)
                        : -1;
    tox_unlock(tox);

    if (ret == -1) {
        SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_BY_ID_NOT_FOUND);
        return UINT32_MAX;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_CONFERENCE_BY_ID_OK);
    assert(ret >= 0);
    return (uint32_t)ret;
}

static void set_custom_packet_error(int ret, Tox_Err_Friend_Custom_Packet *_Nullable error)
{
    switch (ret) {
        case 0: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_CUSTOM_PACKET_OK);
            break;
        }

        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_CUSTOM_PACKET_FRIEND_NOT_FOUND);
            break;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_CUSTOM_PACKET_TOO_LONG);
            break;
        }

        case -3: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_CUSTOM_PACKET_INVALID);
            break;
        }

        case -4: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_CUSTOM_PACKET_FRIEND_NOT_CONNECTED);
            break;
        }

        case -5: {
            SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_CUSTOM_PACKET_SENDQ);
            break;
        }
    }
}

// cppcheck-suppress constParameterPointer
bool tox_friend_send_lossy_packet(Tox *tox, uint32_t friend_number,
                                  const uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(length) data, size_t length,
                                  Tox_Err_Friend_Custom_Packet *error)
{
    assert(tox != nullptr);

    if (data == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_CUSTOM_PACKET_NULL);
        return false;
    }

    if (length == 0) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_CUSTOM_PACKET_EMPTY);
        return false;
    }

    if (data[0] < PACKET_ID_RANGE_LOSSY_START || data[0] > PACKET_ID_RANGE_LOSSY_END) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_CUSTOM_PACKET_INVALID);
        return false;
    }

    if (length > TOX_MAX_CUSTOM_PACKET_LENGTH) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_CUSTOM_PACKET_TOO_LONG);
        return false;
    }

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_CUSTOM_PACKET_FRIEND_NOT_FOUND);
        return false;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    const int ret = m_send_custom_lossy_packet(tox->m, &env, m_friend_number(friend_number), data, (uint32_t)length);
    tox_unlock(tox);

    set_custom_packet_error(ret, error);

    return ret == 0;
}

void tox_callback_friend_lossy_packet(Tox *tox, tox_friend_lossy_packet_cb *callback)
{
    assert(tox != nullptr);

    /* start at PACKET_ID_RANGE_LOSSY_CUSTOM_START so ToxAV Packets are excluded */
    for (uint8_t i = PACKET_ID_RANGE_LOSSY_CUSTOM_START; i <= PACKET_ID_RANGE_LOSSY_END; ++i) {
        tox->friend_lossy_packet_callback_per_pktid[i] = callback;
    }
}

// cppcheck-suppress constParameterPointer
bool tox_friend_send_lossless_packet(Tox *tox, uint32_t friend_number,
                                     const uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(length) data,
                                     size_t length, Tox_Err_Friend_Custom_Packet *error)
{
    assert(tox != nullptr);

    if (data == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_CUSTOM_PACKET_NULL);
        return false;
    }

    if (length == 0) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_CUSTOM_PACKET_EMPTY);
        return false;
    }

    if (length > TOX_MAX_CUSTOM_PACKET_LENGTH) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_CUSTOM_PACKET_TOO_LONG);
        return false;
    }

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_CUSTOM_PACKET_FRIEND_NOT_FOUND);
        return false;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    const int ret = send_custom_lossless_packet(tox->m, &env, m_friend_number(friend_number), data, (uint32_t)length);
    tox_unlock(tox);

    set_custom_packet_error(ret, error);

    return ret == 0;
}

bool tox_friend_send_lossless_packet_any_id(Tox *tox, uint32_t friend_number,
        const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(length) data,
        size_t length, Tox_Err_Friend_Custom_Packet *error)
{
    assert(tox != nullptr);

    if (data == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_CUSTOM_PACKET_NULL);
        return false;
    }

    if (length == 0) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_CUSTOM_PACKET_EMPTY);
        return false;
    }

    if (length > TOX_MAX_CUSTOM_PACKET_LENGTH) {
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_CUSTOM_PACKET_TOO_LONG);
        return false;
    }

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_FRIEND_CUSTOM_PACKET_FRIEND_NOT_FOUND);
        return false;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    const int ret = m_send_lossless_packet(tox->m, &env, m_friend_number(friend_number), data, (uint32_t)length);
    tox_unlock(tox);

    set_custom_packet_error(ret, error);

    return ret == 0;
}

void tox_callback_friend_lossless_packet(Tox *tox, tox_friend_lossless_packet_cb *callback)
{
    assert(tox != nullptr);

    for (uint8_t i = PACKET_ID_RANGE_LOSSLESS_CUSTOM_START; i <= PACKET_ID_RANGE_LOSSLESS_CUSTOM_END; ++i) {
        tox->friend_lossless_packet_callback_per_pktid[i] = callback;
    }
}

void tox_self_get_dht_id(const Tox *tox, Tox_Dht_Id _Nullable dht_id)
{
    assert(tox != nullptr);

    if (dht_id != nullptr) {
        tox_lock(tox);

        if (tox->m != nullptr && tox->m->dht != nullptr) {
            memcpy(dht_id, dht_get_self_public_key(tox->m->dht), CRYPTO_PUBLIC_KEY_SIZE);
        }

        tox_unlock(tox);
    }
}

Tox_Port tox_self_get_udp_port(const Tox *tox, Tox_Err_Get_Port *error)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const uint16_t port = tox->m == nullptr || tox->m->net == nullptr ? 0 : net_ntohs(net_port(tox->m->net));
    tox_unlock(tox);

    if (port == 0) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GET_PORT_NOT_BOUND);
        return 0;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_GET_PORT_OK);
    return port;
}

Tox_Port tox_self_get_tcp_port(const Tox *tox, Tox_Err_Get_Port *error)
{
    assert(tox != nullptr);
    tox_lock(tox);

    if (tox->m != nullptr && tox->m->tcp_server != nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GET_PORT_OK);
        const uint16_t ret = tox->m->options.tcp_server_port;
        tox_unlock(tox);
        return ret;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_GET_PORT_NOT_BOUND);
    tox_unlock(tox);
    return 0;
}

/* GROUPCHAT FUNCTIONS */

void tox_callback_group_invite(Tox *tox, tox_group_invite_cb *callback)
{
    assert(tox != nullptr);
    tox->group_invite_callback = callback;
}

void tox_callback_group_message(Tox *tox, tox_group_message_cb *callback)
{
    assert(tox != nullptr);
    tox->group_message_callback = callback;
}

void tox_callback_group_private_message(Tox *tox, tox_group_private_message_cb *callback)
{
    assert(tox != nullptr);
    tox->group_private_message_callback = callback;
}

void tox_callback_group_custom_packet(Tox *tox, tox_group_custom_packet_cb *callback)
{
    assert(tox != nullptr);
    tox->group_custom_packet_callback = callback;
}

void tox_callback_group_custom_private_packet(Tox *tox, tox_group_custom_private_packet_cb *callback)
{
    assert(tox != nullptr);
    tox->group_custom_private_packet_callback = callback;
}

void tox_callback_group_moderation(Tox *tox, tox_group_moderation_cb *callback)
{
    assert(tox != nullptr);
    tox->group_moderation_callback = callback;
}

void tox_callback_group_peer_name(Tox *tox, tox_group_peer_name_cb *callback)
{
    assert(tox != nullptr);
    tox->group_peer_name_callback = callback;
}

void tox_callback_group_peer_status(Tox *tox, tox_group_peer_status_cb *callback)
{
    assert(tox != nullptr);
    tox->group_peer_status_callback = callback;
}

void tox_callback_group_topic(Tox *tox, tox_group_topic_cb *callback)
{
    assert(tox != nullptr);
    tox->group_topic_callback = callback;
}

void tox_callback_group_privacy_state(Tox *tox, tox_group_privacy_state_cb *callback)
{
    assert(tox != nullptr);
    tox->group_privacy_state_callback = callback;
}

void tox_callback_group_topic_lock(Tox *tox, tox_group_topic_lock_cb *callback)
{
    assert(tox != nullptr);
    tox->group_topic_lock_callback = callback;
}

void tox_callback_group_voice_state(Tox *tox, tox_group_voice_state_cb *callback)
{
    assert(tox != nullptr);
    tox->group_voice_state_callback = callback;
}

void tox_callback_group_peer_limit(Tox *tox, tox_group_peer_limit_cb *callback)
{
    assert(tox != nullptr);
    tox->group_peer_limit_callback = callback;
}

void tox_callback_group_password(Tox *tox, tox_group_password_cb *callback)
{
    assert(tox != nullptr);
    tox->group_password_callback = callback;
}

void tox_callback_group_peer_join(Tox *tox, tox_group_peer_join_cb *callback)
{
    assert(tox != nullptr);
    tox->group_peer_join_callback = callback;
}

void tox_callback_group_peer_exit(Tox *tox, tox_group_peer_exit_cb *callback)
{
    assert(tox != nullptr);
    tox->group_peer_exit_callback = callback;
}

void tox_callback_group_self_join(Tox *tox, tox_group_self_join_cb *callback)
{
    assert(tox != nullptr);
    tox->group_self_join_callback = callback;
}

void tox_callback_group_join_fail(Tox *tox, tox_group_join_fail_cb *callback)
{
    assert(tox != nullptr);
    tox->group_join_fail_callback = callback;
}

uint32_t tox_group_new(Tox *tox, Tox_Group_Privacy_State privacy_state,
                       const uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(group_name_length) group_name,
                       size_t group_name_length,
                       const uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(name_length) name,
                       size_t name_length, Tox_Err_Group_New *error)
{
    assert(tox != nullptr);

    if (group_name_length > TOX_GROUP_MAX_GROUP_NAME_LENGTH) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_NEW_TOO_LONG);
        return UINT32_MAX;
    }

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr || tox->ev == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_NEW_INIT);
        return UINT32_MAX;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    GC_Session *c = TOX_TAKE(tox->m->group_handler);

    if (c == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_NEW_INIT);
        return UINT32_MAX;
    }

    const int ret = gc_group_add(c, tox->m, &env, tox->ev, (Group_Privacy_State) privacy_state,
                                 group_name, (uint16_t)group_name_length, name, name_length);
    m_put_group_handler(tox->m, &env, tox->ev, c);
    tox_unlock(tox);

    if (ret >= 0) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_NEW_OK);
        return (uint32_t)ret;
    }

    switch (ret) {
        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_NEW_TOO_LONG);
            return UINT32_MAX;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_NEW_EMPTY);
            return UINT32_MAX;
        }

        case -3: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_NEW_INIT);
            return UINT32_MAX;
        }

        case -4: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_NEW_STATE);
            return UINT32_MAX;
        }

        case -5: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_NEW_ANNOUNCE);
            return UINT32_MAX;
        }
    }

    /* can't happen */
    LOGGER_FATAL(tox->log, "impossible return value: %d", ret);

    return UINT32_MAX;
}

uint32_t tox_group_join(Tox *tox, const Tox_Group_Chat_Id _Nullable chat_id,
                        const uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(name_length) name, size_t name_length,
                        const uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(password_length) password,
                        size_t password_length, Tox_Err_Group_Join *error)
{
    assert(tox != nullptr);

    if (password_length > TOX_GROUP_MAX_PASSWORD_LENGTH) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_JOIN_PASSWORD);
        return UINT32_MAX;
    }

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr || tox->ev == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_JOIN_INIT);
        return UINT32_MAX;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    GC_Session *c = TOX_TAKE(tox->m->group_handler);

    if (c == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_JOIN_INIT);
        return UINT32_MAX;
    }

    const int ret = gc_group_join(c, tox->m, &env, tox->ev, chat_id, name, name_length,
                                  password, (uint16_t)password_length);
    m_put_group_handler(tox->m, &env, tox->ev, c);
    tox_unlock(tox);

    if (ret >= 0) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_JOIN_OK);
        return (uint32_t)ret;
    }

    switch (ret) {
        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_JOIN_INIT);
            return UINT32_MAX;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_JOIN_BAD_CHAT_ID);
            return UINT32_MAX;
        }

        case -3: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_JOIN_TOO_LONG);
            return UINT32_MAX;
        }

        case -4: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_JOIN_EMPTY);
            return UINT32_MAX;
        }

        case -5: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_JOIN_PASSWORD);
            return UINT32_MAX;
        }

        case -6: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_JOIN_CORE);
            return UINT32_MAX;
        }
    }

    /* can't happen */
    LOGGER_FATAL(tox->log, "impossible return value: %d", ret);

    return UINT32_MAX;
}

bool tox_group_is_connected(const Tox *tox, uint32_t group_number, Tox_Err_Group_Is_Connected *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const GC_Chat *chat = (tox->m != nullptr && tox->m->group_handler != nullptr)
                          ? gc_get_group_const(tox->m->group_handler, gc_group_number(group_number))
                          : nullptr;

    if (chat == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_IS_CONNECTED_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_IS_CONNECTED_OK);

    const bool ret = chat->connection_state == CS_CONNECTED || chat->connection_state == CS_CONNECTING;
    tox_unlock(tox);

    return ret;
}

bool tox_group_disconnect(Tox *tox, uint32_t group_number, Tox_Err_Group_Disconnect *error)
{
    assert(tox != nullptr);

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_DISCONNECT_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    GC_Session *c = TOX_TAKE(tox->m->group_handler);

    if (c == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_DISCONNECT_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const int gnum = gc_group_number(group_number);
    const GC_Chat *chat = gc_get_group_const(c, gnum);

    if (chat == nullptr) {
        m_put_group_handler(tox->m, &env, tox->ev, c);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_DISCONNECT_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    if (chat->connection_state == CS_DISCONNECTED) {
        m_put_group_handler(tox->m, &env, tox->ev, c);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_DISCONNECT_ALREADY_DISCONNECTED);
        tox_unlock(tox);
        return false;
    }

    const bool ret = gc_disconnect_from_group(c, tox->m, &env, gnum);
    m_put_group_handler(tox->m, &env, tox->ev, c);

    tox_unlock(tox);

    if (!ret) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_DISCONNECT_GROUP_NOT_FOUND);
        return false;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_DISCONNECT_OK);

    return true;
}

bool tox_group_leave(Tox *tox, uint32_t group_number,
                     const uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(length) part_message, size_t length,
                     Tox_Err_Group_Leave *error)
{
    assert(tox != nullptr);

    if (length > TOX_GROUP_MAX_PART_LENGTH) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_LEAVE_TOO_LONG);
        return false;
    }

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_LEAVE_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    GC_Session *c = TOX_TAKE(tox->m->group_handler);

    if (c == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_LEAVE_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const int gnum = gc_group_number(group_number);

    if (gc_get_group_const(c, gnum) == nullptr) {
        m_put_group_handler(tox->m, &env, tox->ev, c);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_LEAVE_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const int ret = gc_group_exit(c, tox->m, &env, gnum, part_message, (uint16_t)length);
    m_put_group_handler(tox->m, &env, tox->ev, c);
    tox_unlock(tox);

    switch (ret) {
        case 0: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_LEAVE_OK);
            return true;
        }

        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_LEAVE_TOO_LONG);
            return false;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_LEAVE_FAIL_SEND);
            return true;   /* the group was still successfully deleted */
        }
    }

    /* can't happen */
    LOGGER_FATAL(tox->log, "impossible return value: %d", ret);

    return false;
}

bool tox_group_self_set_name(Tox *tox, uint32_t group_number,
                             const uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(length) name, size_t length,
                             Tox_Err_Group_Self_Name_Set *error)
{
    assert(tox != nullptr);

    if (length > TOX_MAX_NAME_LENGTH) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SELF_NAME_SET_TOO_LONG);
        return false;
    }

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SELF_NAME_SET_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    GC_Session *c = TOX_TAKE(tox->m->group_handler);

    if (c == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SELF_NAME_SET_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const int ret = gc_set_self_nick(c, tox->m, &env, gc_group_number(group_number), name, (uint16_t)length);
    m_put_group_handler(tox->m, &env, tox->ev, c);
    tox_unlock(tox);

    switch (ret) {
        case 0: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SELF_NAME_SET_OK);
            return true;
        }

        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SELF_NAME_SET_GROUP_NOT_FOUND);
            return false;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SELF_NAME_SET_TOO_LONG);
            return false;
        }

        case -3: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SELF_NAME_SET_INVALID);
            return false;
        }

        case -4: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SELF_NAME_SET_FAIL_SEND);
            return false;
        }
    }

    /* can't happen */
    LOGGER_FATAL(tox->log, "impossible return value: %d", ret);

    return false;
}

size_t tox_group_self_get_name_size(const Tox *tox, uint32_t group_number, Tox_Err_Group_Self_Query *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const GC_Chat *chat = (tox->m != nullptr && tox->m->group_handler != nullptr)
                          ? gc_get_group_const(tox->m->group_handler, gc_group_number(group_number))
                          : nullptr;

    if (chat == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SELF_QUERY_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return SIZE_MAX;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SELF_QUERY_OK);

    const size_t ret = gc_get_self_nick_size(chat);
    tox_unlock(tox);

    return ret;
}

bool tox_group_self_get_name(const Tox *tox, uint32_t group_number,
                             uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(name_size) name, size_t name_size,
                             Tox_Err_Group_Self_Query *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const GC_Chat *chat = (tox->m != nullptr && tox->m->group_handler != nullptr)
                          ? gc_get_group_const(tox->m->group_handler, gc_group_number(group_number))
                          : nullptr;

    if (chat == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SELF_QUERY_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const uint32_t room = name_size > UINT32_MAX ? UINT32_MAX : (uint32_t)name_size;
    const bool copied = gc_get_self_nick(chat, name, room);
    tox_unlock(tox);

    if (!copied) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SELF_QUERY_TOO_SMALL);
        return false;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SELF_QUERY_OK);
    return true;
}

bool tox_group_self_set_status(Tox *tox, uint32_t group_number, Tox_User_Status status,
                               Tox_Err_Group_Self_Status_Set *error)
{
    assert(tox != nullptr);
    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SELF_STATUS_SET_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    GC_Session *c = TOX_TAKE(tox->m->group_handler);

    if (c == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SELF_STATUS_SET_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const int ret = gc_set_self_status(c, tox->m, &env, gc_group_number(group_number), (Group_Peer_Status) status);
    m_put_group_handler(tox->m, &env, tox->ev, c);
    tox_unlock(tox);

    switch (ret) {
        case 0: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SELF_STATUS_SET_OK);
            return true;
        }

        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SELF_STATUS_SET_GROUP_NOT_FOUND);
            return false;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SELF_STATUS_SET_FAIL_SEND);
            return false;
        }
    }

    /* can't happen */
    LOGGER_FATAL(tox->log, "impossible return value: %d", ret);

    return false;
}

Tox_User_Status tox_group_self_get_status(const Tox *tox, uint32_t group_number, Tox_Err_Group_Self_Query *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const GC_Chat *chat = (tox->m != nullptr && tox->m->group_handler != nullptr)
                          ? gc_get_group_const(tox->m->group_handler, gc_group_number(group_number))
                          : nullptr;

    if (chat == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SELF_QUERY_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return TOX_USER_STATUS_NONE;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SELF_QUERY_OK);

    const uint8_t status = gc_get_self_status(chat);
    tox_unlock(tox);

    return (Tox_User_Status)status;
}

Tox_Group_Role tox_group_self_get_role(const Tox *tox, uint32_t group_number, Tox_Err_Group_Self_Query *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const GC_Chat *chat = (tox->m != nullptr && tox->m->group_handler != nullptr)
                          ? gc_get_group_const(tox->m->group_handler, gc_group_number(group_number))
                          : nullptr;

    if (chat == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SELF_QUERY_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return TOX_GROUP_ROLE_OBSERVER;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SELF_QUERY_OK);

    const Group_Role role = gc_get_self_role(chat);
    tox_unlock(tox);

    return (Tox_Group_Role)role;
}

uint32_t tox_group_self_get_peer_id(const Tox *tox, uint32_t group_number, Tox_Err_Group_Self_Query *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const GC_Chat *chat = (tox->m != nullptr && tox->m->group_handler != nullptr)
                          ? gc_get_group_const(tox->m->group_handler, gc_group_number(group_number))
                          : nullptr;

    if (chat == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SELF_QUERY_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return UINT32_MAX;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SELF_QUERY_OK);

    const GC_Peer_Id ret = gc_get_self_peer_id(chat);
    tox_unlock(tox);

    return gc_peer_id_to_int(ret);
}

bool tox_group_self_get_public_key(const Tox *tox, uint32_t group_number, Tox_Public_Key _Nullable public_key,
                                   Tox_Err_Group_Self_Query *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const GC_Chat *chat = (tox->m != nullptr && tox->m->group_handler != nullptr)
                          ? gc_get_group_const(tox->m->group_handler, gc_group_number(group_number))
                          : nullptr;

    if (chat == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SELF_QUERY_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SELF_QUERY_OK);

    gc_get_self_public_key(chat, public_key);
    tox_unlock(tox);

    return true;
}

size_t tox_group_peer_get_name_size(const Tox *tox, uint32_t group_number, uint32_t peer_number,
                                    Tox_Err_Group_Peer_Query *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const GC_Chat *chat = (tox->m != nullptr && tox->m->group_handler != nullptr)
                          ? gc_get_group_const(tox->m->group_handler, gc_group_number(group_number))
                          : nullptr;

    if (chat == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_PEER_QUERY_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return SIZE_MAX;
    }

    const int ret = gc_get_peer_nick_size(chat, gc_peer_id_from_int(peer_number));
    tox_unlock(tox);

    if (ret == -1) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_PEER_QUERY_PEER_NOT_FOUND);
        return SIZE_MAX;
    } else {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_PEER_QUERY_OK);
        return (size_t)ret;
    }
}

bool tox_group_peer_get_name(const Tox *tox, uint32_t group_number, uint32_t peer_number,
                             uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(name_size) name,
                             size_t name_size, Tox_Err_Group_Peer_Query *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const GC_Chat *chat = (tox->m != nullptr && tox->m->group_handler != nullptr)
                          ? gc_get_group_const(tox->m->group_handler, gc_group_number(group_number))
                          : nullptr;

    if (chat == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_PEER_QUERY_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const uint32_t room = name_size > UINT32_MAX ? UINT32_MAX : (uint32_t)name_size;
    const int ret = gc_get_peer_nick(chat, gc_peer_id_from_int(peer_number), name, room);
    tox_unlock(tox);

    if (ret == -1) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_PEER_QUERY_PEER_NOT_FOUND);
        return false;
    }

    if (ret == -2) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_PEER_QUERY_TOO_SMALL);
        return false;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_PEER_QUERY_OK);
    return true;
}

Tox_User_Status tox_group_peer_get_status(const Tox *tox, uint32_t group_number, uint32_t peer_number,
        Tox_Err_Group_Peer_Query *error)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const GC_Chat *chat = (tox->m != nullptr && tox->m->group_handler != nullptr)
                          ? gc_get_group_const(tox->m->group_handler, gc_group_number(group_number))
                          : nullptr;

    if (chat == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_PEER_QUERY_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return TOX_USER_STATUS_NONE;
    }

    const uint8_t ret = gc_get_status(chat, gc_peer_id_from_int(peer_number));
    tox_unlock(tox);

    if (ret == UINT8_MAX) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_PEER_QUERY_PEER_NOT_FOUND);
        return TOX_USER_STATUS_NONE;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_PEER_QUERY_OK);
    return (Tox_User_Status)ret;
}

Tox_Group_Role tox_group_peer_get_role(const Tox *tox, uint32_t group_number, uint32_t peer_number,
                                       Tox_Err_Group_Peer_Query *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const GC_Chat *chat = (tox->m != nullptr && tox->m->group_handler != nullptr)
                          ? gc_get_group_const(tox->m->group_handler, gc_group_number(group_number))
                          : nullptr;

    if (chat == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_PEER_QUERY_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return TOX_GROUP_ROLE_OBSERVER;
    }

    const uint8_t ret = gc_get_role(chat, gc_peer_id_from_int(peer_number));
    tox_unlock(tox);

    if (ret == UINT8_MAX) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_PEER_QUERY_PEER_NOT_FOUND);
        return TOX_GROUP_ROLE_OBSERVER;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_PEER_QUERY_OK);
    return (Tox_Group_Role)ret;
}

bool tox_group_peer_get_public_key(const Tox *tox, uint32_t group_number, uint32_t peer_number,
                                   Tox_Public_Key _Nullable public_key,
                                   Tox_Err_Group_Peer_Query *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const GC_Chat *chat = (tox->m != nullptr && tox->m->group_handler != nullptr)
                          ? gc_get_group_const(tox->m->group_handler, gc_group_number(group_number))
                          : nullptr;

    if (chat == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_PEER_QUERY_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const int ret = gc_get_peer_public_key_by_peer_id(chat, gc_peer_id_from_int(peer_number), public_key);
    tox_unlock(tox);

    if (ret == -1) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_PEER_QUERY_PEER_NOT_FOUND);
        return false;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_PEER_QUERY_OK);
    return true;
}

Tox_Connection tox_group_peer_get_connection_status(const Tox *tox, uint32_t group_number, uint32_t peer_number,
        Tox_Err_Group_Peer_Query *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const GC_Chat *chat = (tox->m != nullptr && tox->m->group_handler != nullptr && tox->mono_time != nullptr)
                          ? gc_get_group_const(tox->m->group_handler, gc_group_number(group_number))
                          : nullptr;

    if (chat == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_PEER_QUERY_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return TOX_CONNECTION_NONE;
    }

    const unsigned int ret = gc_get_peer_connection_status(chat, tox->mono_time, gc_peer_id_from_int(peer_number));
    tox_unlock(tox);

    if (ret == 0) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_PEER_QUERY_PEER_NOT_FOUND);
        return TOX_CONNECTION_NONE;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_PEER_QUERY_OK);
    return (Tox_Connection)ret;
}

bool tox_group_set_topic(Tox *tox, uint32_t group_number,
                         const uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(length) topic, size_t length,
                         Tox_Err_Group_Topic_Set *error)
{
    assert(tox != nullptr);

    // A NULL topic unsets it, whatever its length.
    if (topic != nullptr && length > TOX_GROUP_MAX_TOPIC_LENGTH) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_TOPIC_SET_TOO_LONG);
        return false;
    }

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_TOPIC_SET_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    GC_Session *c = TOX_TAKE(tox->m->group_handler);

    if (c == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_TOPIC_SET_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    GC_Chat *chat = gc_get_group(c, gc_group_number(group_number));

    if (chat == nullptr) {
        m_put_group_handler(tox->m, &env, tox->ev, c);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_TOPIC_SET_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    if (chat->connection_state == CS_DISCONNECTED) {
        m_put_group_handler(tox->m, &env, tox->ev, c);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_TOPIC_SET_DISCONNECTED);
        tox_unlock(tox);
        return false;
    }

    const int ret = topic != nullptr
                    ? gc_set_topic(chat, tox->m, &env, topic, (uint16_t)length)
                    : gc_set_topic(chat, tox->m, &env, nullptr, 0);
    m_put_group_handler(tox->m, &env, tox->ev, c);
    tox_unlock(tox);

    switch (ret) {
        case 0: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_TOPIC_SET_OK);
            return true;
        }

        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_TOPIC_SET_TOO_LONG);
            return false;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_TOPIC_SET_PERMISSIONS);
            return false;
        }

        case -3: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_TOPIC_SET_FAIL_CREATE);
            return false;
        }

        case -4: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_TOPIC_SET_FAIL_SEND);
            return false;
        }
    }

    /* can't happen */
    LOGGER_FATAL(tox->log, "impossible return value: %d", ret);

    return false;
}

size_t tox_group_get_topic_size(const Tox *tox, uint32_t group_number, Tox_Err_Group_State_Query *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const GC_Chat *chat = (tox->m != nullptr && tox->m->group_handler != nullptr)
                          ? gc_get_group_const(tox->m->group_handler, gc_group_number(group_number))
                          : nullptr;

    if (chat == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_STATE_QUERY_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return SIZE_MAX;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_STATE_QUERY_OK);

    const size_t ret = gc_get_topic_size(chat);
    tox_unlock(tox);

    return ret;
}

/** Whether a group's state was copied into a buffer: false is too small a buffer. */
static bool group_state_copied(bool copied, Tox_Err_Group_State_Query *_Nullable error)
{
    if (!copied) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_STATE_QUERY_TOO_SMALL);
        return false;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_STATE_QUERY_OK);
    return true;
}

bool tox_group_get_topic(const Tox *tox, uint32_t group_number,
                         uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(topic_size) topic, size_t topic_size,
                         Tox_Err_Group_State_Query *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const GC_Chat *chat = (tox->m != nullptr && tox->m->group_handler != nullptr)
                          ? gc_get_group_const(tox->m->group_handler, gc_group_number(group_number))
                          : nullptr;

    if (chat == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_STATE_QUERY_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const uint32_t room = topic_size > UINT32_MAX ? UINT32_MAX : (uint32_t)topic_size;
    const bool copied = gc_get_topic(chat, topic, room);
    tox_unlock(tox);

    return group_state_copied(copied, error);
}

size_t tox_group_get_name_size(const Tox *tox, uint32_t group_number, Tox_Err_Group_State_Query *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const GC_Chat *chat = (tox->m != nullptr && tox->m->group_handler != nullptr)
                          ? gc_get_group_const(tox->m->group_handler, gc_group_number(group_number))
                          : nullptr;

    if (chat == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_STATE_QUERY_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return SIZE_MAX;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_STATE_QUERY_OK);

    const size_t ret = gc_get_group_name_size(chat);
    tox_unlock(tox);

    return ret;
}

bool tox_group_get_name(const Tox *tox, uint32_t group_number,
                        uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(name_size) name, size_t name_size,
                        Tox_Err_Group_State_Query *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const GC_Chat *chat = (tox->m != nullptr && tox->m->group_handler != nullptr)
                          ? gc_get_group_const(tox->m->group_handler, gc_group_number(group_number))
                          : nullptr;

    if (chat == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_STATE_QUERY_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const uint32_t room = name_size > UINT32_MAX ? UINT32_MAX : (uint32_t)name_size;
    const bool copied = gc_get_group_name(chat, name, room);
    tox_unlock(tox);

    return group_state_copied(copied, error);
}

bool tox_group_get_chat_id(const Tox *tox, uint32_t group_number, Tox_Group_Chat_Id _Nullable chat_id,
                           Tox_Err_Group_State_Query *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const GC_Chat *chat = (tox->m != nullptr && tox->m->group_handler != nullptr)
                          ? gc_get_group_const(tox->m->group_handler, gc_group_number(group_number))
                          : nullptr;

    if (chat == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_STATE_QUERY_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_STATE_QUERY_OK);
    gc_get_chat_id(chat, chat_id);
    tox_unlock(tox);

    return true;
}

static const GC_Chat *_Nullable find_group_by_chat_id(
    const GC_Session *_Nonnull c, const uint8_t chat_id[_Nonnull CHAT_ID_SIZE])
{
    if (c->chats == nullptr) {
        return nullptr;
    }

    const uint32_t limit = c->num_chats < c->chats_cap ? c->num_chats : c->chats_cap;

    for (uint32_t i = 0; i < limit; ++i) {
        const GC_Chat *chat = &c->chats[i];

        if (!gc_group_is_valid(chat)) {
            continue;
        }

        if (memcmp(chat_id, get_chat_id(&chat->chat_public_key), CHAT_ID_SIZE) == 0) {
            return chat;
        }
    }

    return nullptr;
}

Tox_Group_Number tox_group_by_id(const Tox *tox, const Tox_Group_Chat_Id _Nullable chat_id, Tox_Err_Group_By_Id *error)
{
    assert(tox != nullptr);

    if (chat_id == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_BY_ID_NULL);
        return UINT32_MAX;
    }

    tox_lock(tox);
    const GC_Chat *chat = (tox->m != nullptr && tox->m->group_handler != nullptr)
                          ? find_group_by_chat_id(tox->m->group_handler, chat_id)
                          : nullptr;

    if (chat == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_BY_ID_NOT_FOUND);
        tox_unlock(tox);
        return UINT32_MAX;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_BY_ID_OK);
    const uint32_t ret = (uint32_t)chat->group_number;
    tox_unlock(tox);

    return ret;
}

uint32_t tox_group_get_group_list_size(const Tox *tox)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const uint32_t ret = (tox->m != nullptr && tox->m->group_handler != nullptr)
                         ? gc_count_groups(tox->m->group_handler)
                         : 0;
    tox_unlock(tox);

    return ret;
}

bool tox_group_get_group_list(const Tox *tox,
                              Tox_Group_Number *_Nullable TOX_API_COUNTED_BY_OR_NULL(group_list_count) group_list,
                              size_t group_list_count, Tox_Err_Group_Get_Group_List *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const uint32_t count = (tox->m != nullptr && tox->m->group_handler != nullptr)
                           ? gc_count_groups(tox->m->group_handler)
                           : 0;

    if (count == 0) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_GET_GROUP_LIST_OK);
        return true;
    }

    if (group_list == nullptr || group_list_count < count) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_GET_GROUP_LIST_TOO_SMALL);
        return false;
    }

    gc_get_group_list(tox->m->group_handler, group_list, count);
    tox_unlock(tox);

    SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_GET_GROUP_LIST_OK);
    return true;
}

Tox_Group_Privacy_State tox_group_get_privacy_state(const Tox *tox, uint32_t group_number,
        Tox_Err_Group_State_Query *error)
{
    assert(tox != nullptr);
    tox_lock(tox);
    const GC_Chat *chat = (tox->m != nullptr && tox->m->group_handler != nullptr)
                          ? gc_get_group_const(tox->m->group_handler, gc_group_number(group_number))
                          : nullptr;

    if (chat == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_STATE_QUERY_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return TOX_GROUP_PRIVACY_STATE_PRIVATE;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_STATE_QUERY_OK);

    const uint8_t state = gc_get_privacy_state(chat);
    tox_unlock(tox);

    return (Tox_Group_Privacy_State)state;
}

Tox_Group_Topic_Lock tox_group_get_topic_lock(const Tox *tox, uint32_t group_number, Tox_Err_Group_State_Query *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const GC_Chat *chat = (tox->m != nullptr && tox->m->group_handler != nullptr)
                          ? gc_get_group_const(tox->m->group_handler, gc_group_number(group_number))
                          : nullptr;

    if (chat == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_STATE_QUERY_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return TOX_GROUP_TOPIC_LOCK_ENABLED;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_STATE_QUERY_OK);

    const Group_Topic_Lock topic_lock = gc_get_topic_lock_state(chat);
    tox_unlock(tox);

    return (Tox_Group_Topic_Lock)topic_lock;
}

Tox_Group_Voice_State tox_group_get_voice_state(const Tox *tox, uint32_t group_number,
        Tox_Err_Group_State_Query *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const GC_Chat *chat = (tox->m != nullptr && tox->m->group_handler != nullptr)
                          ? gc_get_group_const(tox->m->group_handler, gc_group_number(group_number))
                          : nullptr;

    if (chat == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_STATE_QUERY_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return TOX_GROUP_VOICE_STATE_FOUNDER;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_STATE_QUERY_OK);

    const Group_Voice_State voice_state = gc_get_voice_state(chat);
    tox_unlock(tox);

    return (Tox_Group_Voice_State)voice_state;
}

uint16_t tox_group_get_peer_limit(const Tox *tox, uint32_t group_number, Tox_Err_Group_State_Query *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const GC_Chat *chat = (tox->m != nullptr && tox->m->group_handler != nullptr)
                          ? gc_get_group_const(tox->m->group_handler, gc_group_number(group_number))
                          : nullptr;

    if (chat == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_STATE_QUERY_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return UINT16_MAX;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_STATE_QUERY_OK);

    const uint16_t ret = gc_get_max_peers(chat);
    tox_unlock(tox);

    return ret;
}

size_t tox_group_get_password_size(const Tox *tox, uint32_t group_number, Tox_Err_Group_State_Query *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const GC_Chat *chat = (tox->m != nullptr && tox->m->group_handler != nullptr)
                          ? gc_get_group_const(tox->m->group_handler, gc_group_number(group_number))
                          : nullptr;

    if (chat == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_STATE_QUERY_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return SIZE_MAX;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_STATE_QUERY_OK);

    const size_t ret = gc_get_password_size(chat);
    tox_unlock(tox);

    return ret;
}

bool tox_group_get_password(const Tox *tox, uint32_t group_number,
                            uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(password_size) password, size_t password_size,
                            Tox_Err_Group_State_Query *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    const GC_Chat *chat = (tox->m != nullptr && tox->m->group_handler != nullptr)
                          ? gc_get_group_const(tox->m->group_handler, gc_group_number(group_number))
                          : nullptr;

    if (chat == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_STATE_QUERY_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const uint32_t room = password_size > UINT32_MAX ? UINT32_MAX : (uint32_t)password_size;
    const bool copied = gc_get_password(chat, password, room);
    tox_unlock(tox);

    return group_state_copied(copied, error);
}

Tox_Group_Message_Id tox_group_send_message(
    Tox *tox, uint32_t group_number, Tox_Message_Type message_type,
    const uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(length) message,
    size_t length, Tox_Err_Group_Send_Message *error)
{
    assert(tox != nullptr);

    if (length > TOX_GROUP_MAX_MESSAGE_LENGTH) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_MESSAGE_TOO_LONG);
        return UINT32_MAX;
    }

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_MESSAGE_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return UINT32_MAX;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    GC_Session *c = TOX_TAKE(tox->m->group_handler);

    if (c == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_MESSAGE_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return UINT32_MAX;
    }

    GC_Chat *chat = gc_get_group(c, gc_group_number(group_number));

    if (chat == nullptr) {
        m_put_group_handler(tox->m, &env, tox->ev, c);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_MESSAGE_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return UINT32_MAX;
    }

    if (chat->connection_state == CS_DISCONNECTED) {
        m_put_group_handler(tox->m, &env, tox->ev, c);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_MESSAGE_DISCONNECTED);
        tox_unlock(tox);
        return UINT32_MAX;
    }

    uint32_t message_id = 0;
    const int ret = gc_send_message(chat, tox->m, &env, message, (uint16_t)length, (uint8_t)message_type, &message_id);
    m_put_group_handler(tox->m, &env, tox->ev, c);
    tox_unlock(tox);

    switch (ret) {
        case 0: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_MESSAGE_OK);
            return message_id;
        }

        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_MESSAGE_TOO_LONG);
            return UINT32_MAX;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_MESSAGE_EMPTY);
            return UINT32_MAX;
        }

        case -3: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_MESSAGE_BAD_TYPE);
            return UINT32_MAX;
        }

        case -4: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_MESSAGE_PERMISSIONS);
            return UINT32_MAX;
        }

        case -5: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_MESSAGE_FAIL_SEND);
            return UINT32_MAX;
        }
    }

    /* can't happen */
    LOGGER_FATAL(tox->log, "impossible return value: %d", ret);

    return UINT32_MAX;
}

Tox_Group_Message_Id tox_group_send_private_message(
    Tox *tox, uint32_t group_number, uint32_t peer_number,
    Tox_Message_Type message_type, const uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(length) message,
    size_t length, Tox_Err_Group_Send_Private_Message *error)
{
    assert(tox != nullptr);

    if (length > TOX_GROUP_MAX_MESSAGE_LENGTH) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_PRIVATE_MESSAGE_TOO_LONG);
        return UINT32_MAX;
    }

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_PRIVATE_MESSAGE_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return UINT32_MAX;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    GC_Session *c = TOX_TAKE(tox->m->group_handler);

    if (c == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_PRIVATE_MESSAGE_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return UINT32_MAX;
    }

    GC_Chat *chat = gc_get_group(c, gc_group_number(group_number));

    if (chat == nullptr) {
        m_put_group_handler(tox->m, &env, tox->ev, c);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_PRIVATE_MESSAGE_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return UINT32_MAX;
    }

    if (chat->connection_state == CS_DISCONNECTED) {
        m_put_group_handler(tox->m, &env, tox->ev, c);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_PRIVATE_MESSAGE_DISCONNECTED);
        tox_unlock(tox);
        return UINT32_MAX;
    }

    uint32_t message_id = 0;
    const int ret = gc_send_private_message(chat, tox->m, &env, gc_peer_id_from_int(peer_number),
                                            (uint8_t)message_type, message, (uint16_t)length, &message_id);
    m_put_group_handler(tox->m, &env, tox->ev, c);
    tox_unlock(tox);

    switch (ret) {
        case 0: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_PRIVATE_MESSAGE_OK);
            return message_id;
        }

        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_PRIVATE_MESSAGE_TOO_LONG);
            return UINT32_MAX;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_PRIVATE_MESSAGE_EMPTY);
            return UINT32_MAX;
        }

        case -3: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_PRIVATE_MESSAGE_PEER_NOT_FOUND);
            return UINT32_MAX;
        }

        case -4: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_PRIVATE_MESSAGE_BAD_TYPE);
            return UINT32_MAX;
        }

        case -5: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_PRIVATE_MESSAGE_PERMISSIONS);
            return UINT32_MAX;
        }

        case -6: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_PRIVATE_MESSAGE_FAIL_SEND);
            return UINT32_MAX;
        }
    }

    /* can't happen */
    LOGGER_FATAL(tox->log, "impossible return value: %d", ret);

    return UINT32_MAX;
}

bool tox_group_send_custom_packet(Tox *tox, uint32_t group_number, bool lossless,
                                  const uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(length) data,
                                  size_t length, Tox_Err_Group_Send_Custom_Packet *error)
{
    assert(tox != nullptr);

    if (length > (lossless ? TOX_GROUP_MAX_CUSTOM_LOSSLESS_PACKET_LENGTH : TOX_GROUP_MAX_CUSTOM_LOSSY_PACKET_LENGTH)) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_CUSTOM_PACKET_TOO_LONG);
        return false;
    }

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_CUSTOM_PACKET_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    GC_Session *c = TOX_TAKE(tox->m->group_handler);

    if (c == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_CUSTOM_PACKET_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    GC_Chat *chat = gc_get_group(c, gc_group_number(group_number));

    if (chat == nullptr) {
        m_put_group_handler(tox->m, &env, tox->ev, c);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_CUSTOM_PACKET_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    if (chat->connection_state == CS_DISCONNECTED) {
        m_put_group_handler(tox->m, &env, tox->ev, c);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_CUSTOM_PACKET_DISCONNECTED);
        tox_unlock(tox);
        return false;
    }

    const int ret = gc_send_custom_packet(chat, tox->m, &env, lossless, data, (uint16_t)length);
    m_put_group_handler(tox->m, &env, tox->ev, c);
    tox_unlock(tox);

    switch (ret) {
        case 0: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_CUSTOM_PACKET_OK);
            return true;
        }

        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_CUSTOM_PACKET_TOO_LONG);
            return false;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_CUSTOM_PACKET_EMPTY);
            return false;
        }

        case -3: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_CUSTOM_PACKET_FAIL_SEND);
            return false;
        }
    }

    /* can't happen */
    LOGGER_FATAL(tox->log, "impossible return value: %d", ret);

    return false;
}

bool tox_group_send_custom_private_packet(Tox *tox, uint32_t group_number, uint32_t peer_number, bool lossless,
        const uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(length) data, size_t length,
        Tox_Err_Group_Send_Custom_Private_Packet *error)
{
    assert(tox != nullptr);

    if (length > (lossless ? TOX_GROUP_MAX_CUSTOM_LOSSLESS_PACKET_LENGTH : TOX_GROUP_MAX_CUSTOM_LOSSY_PACKET_LENGTH)) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_CUSTOM_PRIVATE_PACKET_TOO_LONG);
        return false;
    }

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_CUSTOM_PRIVATE_PACKET_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    GC_Session *c = TOX_TAKE(tox->m->group_handler);

    if (c == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_CUSTOM_PRIVATE_PACKET_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    GC_Chat *chat = gc_get_group(c, gc_group_number(group_number));

    if (chat == nullptr) {
        m_put_group_handler(tox->m, &env, tox->ev, c);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_CUSTOM_PRIVATE_PACKET_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    if (chat->connection_state == CS_DISCONNECTED) {
        m_put_group_handler(tox->m, &env, tox->ev, c);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_CUSTOM_PRIVATE_PACKET_DISCONNECTED);
        tox_unlock(tox);
        return false;
    }

    const int ret = gc_send_custom_private_packet(chat, tox->m, &env, lossless, gc_peer_id_from_int(peer_number),
                    data, (uint16_t)length);
    m_put_group_handler(tox->m, &env, tox->ev, c);
    tox_unlock(tox);

    switch (ret) {
        case 0: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_CUSTOM_PRIVATE_PACKET_OK);
            return true;
        }

        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_CUSTOM_PRIVATE_PACKET_TOO_LONG);
            return false;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_CUSTOM_PRIVATE_PACKET_EMPTY);
            return false;
        }

        case -3: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_CUSTOM_PRIVATE_PACKET_PEER_NOT_FOUND);
            return false;
        }

        case -4: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SEND_CUSTOM_PRIVATE_PACKET_FAIL_SEND);
            return false;
        }
    }

    /* can't happen */
    LOGGER_FATAL(tox->log, "impossible return value: %d", ret);

    return false;
}

bool tox_group_invite_friend(Tox *tox, uint32_t group_number, uint32_t friend_number,
                             Tox_Err_Group_Invite_Friend *error)
{
    assert(tox != nullptr);

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_INVITE_FRIEND_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    GC_Session *c = TOX_TAKE(tox->m->group_handler);

    if (c == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_INVITE_FRIEND_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const int gnum = gc_group_number(group_number);
    const GC_Chat *chat = gc_get_group_const(c, gnum);

    if (chat == nullptr) {
        m_put_group_handler(tox->m, &env, tox->ev, c);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_INVITE_FRIEND_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    if (chat->connection_state == CS_DISCONNECTED) {
        m_put_group_handler(tox->m, &env, tox->ev, c);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_INVITE_FRIEND_DISCONNECTED);
        tox_unlock(tox);
        return false;
    }

    if (!friend_is_valid(tox->m, m_friend_number(friend_number))) {
        m_put_group_handler(tox->m, &env, tox->ev, c);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_INVITE_FRIEND_FRIEND_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const int ret = gc_invite_friend(c, tox->m, &env, gnum, m_friend_number(friend_number));
    m_put_group_handler(tox->m, &env, tox->ev, c);
    tox_unlock(tox);

    switch (ret) {
        case 0: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_INVITE_FRIEND_OK);
            return true;
        }

        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_INVITE_FRIEND_FRIEND_NOT_FOUND);
            return false;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_INVITE_FRIEND_INVITE_FAIL);
            return false;
        }

        case -3: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_INVITE_FRIEND_FAIL_SEND);
            return false;
        }
    }

    /* can't happen */
    LOGGER_FATAL(tox->log, "impossible return value: %d", ret);

    return false;
}

uint32_t tox_group_invite_accept(Tox *tox, uint32_t friend_number,
                                 const uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(length) invite_data, size_t length,
                                 const uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(name_length) name, size_t name_length,
                                 const uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(password_length) password,
                                 size_t password_length, Tox_Err_Group_Invite_Accept *error)
{
    assert(tox != nullptr);

    if (invite_data == nullptr || name == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_INVITE_ACCEPT_NULL);
        return UINT32_MAX;
    }

    // No invite is this long: gc_accept_invite, which checks the rest, takes 16 bits.
    if (length > UINT16_MAX) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_INVITE_ACCEPT_BAD_INVITE);
        return UINT32_MAX;
    }

    if (password_length > TOX_GROUP_MAX_PASSWORD_LENGTH) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_INVITE_ACCEPT_PASSWORD);
        return UINT32_MAX;
    }

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr || tox->ev == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_INVITE_ACCEPT_INIT_FAILED);
        return UINT32_MAX;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    GC_Session *c = TOX_TAKE(tox->m->group_handler);

    if (c == nullptr) {
        tox_unlock(tox);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_INVITE_ACCEPT_INIT_FAILED);
        return UINT32_MAX;
    }

    const int ret = gc_accept_invite(c, tox->m, &env, tox->ev, &tox->events_state,
                                     m_friend_number(friend_number), invite_data, (uint16_t)length,
                                     name, name_length, password, (uint16_t)password_length);
    m_put_group_handler(tox->m, &env, tox->ev, c);
    tox_unlock(tox);

    if (ret >= 0) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_INVITE_ACCEPT_OK);
        return (uint32_t)ret;
    }

    switch (ret) {
        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_INVITE_ACCEPT_BAD_INVITE);
            return UINT32_MAX;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_INVITE_ACCEPT_INIT_FAILED);
            return UINT32_MAX;
        }

        case -3: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_INVITE_ACCEPT_TOO_LONG);
            return UINT32_MAX;
        }

        case -4: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_INVITE_ACCEPT_EMPTY);
            return UINT32_MAX;
        }

        case -5: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_INVITE_ACCEPT_PASSWORD);
            return UINT32_MAX;
        }

        case -6: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_INVITE_ACCEPT_FRIEND_NOT_FOUND);
            return UINT32_MAX;
        }

        case -7: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_INVITE_ACCEPT_FAIL_SEND);
            return UINT32_MAX;
        }
    }

    /* can't happen */
    LOGGER_FATAL(tox->log, "impossible return value: %d", ret);

    return UINT32_MAX;
}

bool tox_group_set_password(Tox *tox, uint32_t group_number,
                            const uint8_t *_Nullable TOX_API_COUNTED_BY_OR_NULL(length) password, size_t length,
                            Tox_Err_Group_Set_Password *error)
{
    assert(tox != nullptr);

    if (length > TOX_GROUP_MAX_PASSWORD_LENGTH) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_PASSWORD_TOO_LONG);
        return false;
    }

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_PASSWORD_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    GC_Session *c = TOX_TAKE(tox->m->group_handler);

    if (c == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_PASSWORD_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    GC_Chat *chat = gc_get_group(c, gc_group_number(group_number));

    if (chat == nullptr) {
        m_put_group_handler(tox->m, &env, tox->ev, c);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_PASSWORD_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    if (chat->connection_state == CS_DISCONNECTED) {
        m_put_group_handler(tox->m, &env, tox->ev, c);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_PASSWORD_DISCONNECTED);
        tox_unlock(tox);
        return false;
    }

    const int ret = gc_founder_set_password(chat, tox->m, &env, password, (uint16_t)length);
    m_put_group_handler(tox->m, &env, tox->ev, c);
    tox_unlock(tox);

    switch (ret) {
        case 0: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_PASSWORD_OK);
            return true;
        }

        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_PASSWORD_PERMISSIONS);
            return false;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_PASSWORD_TOO_LONG);
            return false;
        }

        case -3: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_PASSWORD_FAIL_SEND);
            return false;
        }

        case -4: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_PASSWORD_MALLOC);
            return false;
        }
    }

    /* can't happen */
    LOGGER_FATAL(tox->log, "impossible return value: %d", ret);

    return false;
}

bool tox_group_set_privacy_state(Tox *tox, uint32_t group_number, Tox_Group_Privacy_State privacy_state,
                                 Tox_Err_Group_Set_Privacy_State *error)
{
    assert(tox != nullptr);

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_PRIVACY_STATE_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    GC_Session *c = TOX_TAKE(tox->m->group_handler);

    if (c == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_PRIVACY_STATE_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const int ret = gc_founder_set_privacy_state(c, tox->m, &env, gc_group_number(group_number),
                    (Group_Privacy_State) privacy_state);
    m_put_group_handler(tox->m, &env, tox->ev, c);
    tox_unlock(tox);

    switch (ret) {
        case 0: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_PRIVACY_STATE_OK);
            return true;
        }

        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_PRIVACY_STATE_GROUP_NOT_FOUND);
            return false;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_PRIVACY_STATE_PERMISSIONS);
            return false;
        }

        case -3: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_PRIVACY_STATE_DISCONNECTED);
            return false;
        }

        case -4: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_PRIVACY_STATE_FAIL_SET);
            return false;
        }

        case -5: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_PRIVACY_STATE_FAIL_SEND);
            return false;
        }
    }

    /* can't happen */
    LOGGER_FATAL(tox->log, "impossible return value: %d", ret);

    return false;
}

bool tox_group_set_topic_lock(Tox *tox, uint32_t group_number, Tox_Group_Topic_Lock topic_lock,
                              Tox_Err_Group_Set_Topic_Lock *error)
{
    assert(tox != nullptr);

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_TOPIC_LOCK_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    GC_Session *c = TOX_TAKE(tox->m->group_handler);

    if (c == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_TOPIC_LOCK_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const int ret = gc_founder_set_topic_lock(c, tox->m, &env, gc_group_number(group_number),
                    (Group_Topic_Lock) topic_lock);
    m_put_group_handler(tox->m, &env, tox->ev, c);
    tox_unlock(tox);

    switch (ret) {
        case 0: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_TOPIC_LOCK_OK);
            return true;
        }

        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_TOPIC_LOCK_GROUP_NOT_FOUND);
            return false;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_TOPIC_LOCK_INVALID);
            return false;
        }

        case -3: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_TOPIC_LOCK_PERMISSIONS);
            return false;
        }

        case -4: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_TOPIC_LOCK_DISCONNECTED);
            return false;
        }

        case -5: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_TOPIC_LOCK_FAIL_SET);
            return false;
        }

        case -6: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_TOPIC_LOCK_FAIL_SEND);
            return false;
        }
    }

    /* can't happen */
    LOGGER_FATAL(tox->log, "impossible return value: %d", ret);

    return false;
}

bool tox_group_set_voice_state(Tox *tox, uint32_t group_number, Tox_Group_Voice_State voice_state,
                               Tox_Err_Group_Set_Voice_State *error)
{
    assert(tox != nullptr);
    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_VOICE_STATE_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    GC_Session *c = TOX_TAKE(tox->m->group_handler);

    if (c == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_VOICE_STATE_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const int ret = gc_founder_set_voice_state(c, tox->m, &env, gc_group_number(group_number),
                    (Group_Voice_State)voice_state);
    m_put_group_handler(tox->m, &env, tox->ev, c);
    tox_unlock(tox);

    switch (ret) {
        case 0: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_VOICE_STATE_OK);
            return true;
        }

        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_VOICE_STATE_GROUP_NOT_FOUND);
            return false;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_VOICE_STATE_PERMISSIONS);
            return false;
        }

        case -3: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_VOICE_STATE_DISCONNECTED);
            return false;
        }

        case -4: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_VOICE_STATE_FAIL_SET);
            return false;
        }

        case -5: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_VOICE_STATE_FAIL_SEND);
            return false;
        }
    }

    /* can't happen */
    LOGGER_FATAL(tox->log, "impossible return value: %d", ret);

    return false;
}

bool tox_group_set_peer_limit(Tox *tox, uint32_t group_number, uint16_t peer_limit,
                              Tox_Err_Group_Set_Peer_Limit *error)
{
    assert(tox != nullptr);

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_PEER_LIMIT_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    GC_Session *c = TOX_TAKE(tox->m->group_handler);

    if (c == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_PEER_LIMIT_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    GC_Chat *chat = gc_get_group(c, gc_group_number(group_number));

    if (chat == nullptr) {
        m_put_group_handler(tox->m, &env, tox->ev, c);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_PEER_LIMIT_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    if (chat->connection_state == CS_DISCONNECTED) {
        m_put_group_handler(tox->m, &env, tox->ev, c);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_PEER_LIMIT_DISCONNECTED);
        tox_unlock(tox);
        return false;
    }

    const int ret = gc_founder_set_max_peers(chat, tox->m, &env, peer_limit);
    m_put_group_handler(tox->m, &env, tox->ev, c);
    tox_unlock(tox);

    switch (ret) {
        case 0: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_PEER_LIMIT_OK);
            return true;
        }

        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_PEER_LIMIT_PERMISSIONS);
            return false;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_PEER_LIMIT_FAIL_SET);
            return false;
        }

        case -3: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_PEER_LIMIT_FAIL_SEND);
            return false;
        }
    }

    /* can't happen */
    LOGGER_FATAL(tox->log, "impossible return value: %d", ret);

    return false;
}

bool tox_group_set_ignore(Tox *tox, uint32_t group_number, uint32_t peer_number, bool ignore,
                          Tox_Err_Group_Set_Ignore *error)
{
    assert(tox != nullptr);

    tox_lock(tox);
    GC_Chat *chat = (tox->m != nullptr && tox->m->group_handler != nullptr)
                    ? gc_get_group(tox->m->group_handler, gc_group_number(group_number))
                    : nullptr;

    if (chat == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_IGNORE_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const int ret = gc_set_ignore(chat, gc_peer_id_from_int(peer_number), ignore);
    tox_unlock(tox);

    switch (ret) {
        case 0: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_IGNORE_OK);
            return true;
        }

        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_IGNORE_PEER_NOT_FOUND);
            return false;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_IGNORE_SELF);
            return false;
        }
    }

    /* can't happen */
    LOGGER_FATAL(tox->log, "impossible return value: %d", ret);

    return false;
}

bool tox_group_set_role(Tox *tox, uint32_t group_number, uint32_t peer_number, Tox_Group_Role role,
                        Tox_Err_Group_Set_Role *error)
{
    assert(tox != nullptr);

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_ROLE_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    GC_Session *c = TOX_TAKE(tox->m->group_handler);

    if (c == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_ROLE_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const int ret = gc_set_peer_role(c, tox->m, &env, gc_group_number(group_number),
                                     gc_peer_id_from_int(peer_number), (Group_Role) role);
    m_put_group_handler(tox->m, &env, tox->ev, c);
    tox_unlock(tox);

    switch (ret) {
        case 0: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_ROLE_OK);
            return true;
        }

        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_ROLE_GROUP_NOT_FOUND);
            return false;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_ROLE_PEER_NOT_FOUND);
            return false;
        }

        case -3: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_ROLE_PERMISSIONS);
            return false;
        }

        case -4: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_ROLE_ASSIGNMENT);
            return false;
        }

        case -5: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_ROLE_FAIL_ACTION);
            return false;
        }

        case -6: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_SET_ROLE_SELF);
            return false;
        }
    }

    /* can't happen */
    LOGGER_FATAL(tox->log, "impossible return value: %d", ret);

    return false;
}

bool tox_group_kick_peer(Tox *tox, uint32_t group_number, uint32_t peer_number,
                         Tox_Err_Group_Kick_Peer *error)
{
    assert(tox != nullptr);

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_KICK_PEER_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    GC_Session *c = TOX_TAKE(tox->m->group_handler);

    if (c == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_KICK_PEER_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const int ret = gc_kick_peer(c, tox->m, &env, gc_group_number(group_number), gc_peer_id_from_int(peer_number));
    m_put_group_handler(tox->m, &env, tox->ev, c);
    tox_unlock(tox);

    switch (ret) {
        case 0: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_KICK_PEER_OK);
            return true;
        }

        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_KICK_PEER_GROUP_NOT_FOUND);
            return false;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_KICK_PEER_PEER_NOT_FOUND);
            return false;
        }

        case -3: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_KICK_PEER_PERMISSIONS);
            return false;
        }

        case -4: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_KICK_PEER_FAIL_ACTION);
            return false;
        }

        case -5: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_KICK_PEER_FAIL_SEND);
            return false;
        }

        case -6: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_KICK_PEER_SELF);
            return false;
        }
    }

    /* can't happen */
    LOGGER_FATAL(tox->log, "impossible return value: %d", ret);

    return false;
}

const Tox_System *tox_get_system(const Tox *tox)
{
    assert(tox != nullptr);
    return &tox->sys;
}

struct Tox_Iterate_Options {
    bool fail_hard;
    int32_t iterate_timeout_ms;
};

Tox_Iterate_Options *TOX_OWNED _Nullable tox_iterate_options_new(Tox_Err_Iterate_Options_New *error)
{
    // cppcheck-suppress misra-c2012-21.3
    Tox_Iterate_Options *options = (Tox_Iterate_Options *)calloc(1, sizeof(Tox_Iterate_Options));

    if (options != nullptr) {
        options->fail_hard = false;
        options->iterate_timeout_ms = 0;

        SET_ERROR_PARAMETER(error, TOX_ERR_ITERATE_OPTIONS_NEW_OK);

        return options;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_ITERATE_OPTIONS_NEW_MALLOC);
    return nullptr;
}

void tox_iterate_options_free(Tox_Iterate_Options *TOX_OWNED _Nullable options)
{
    // cppcheck-suppress misra-c2012-21.3
    free(options);
}

void tox_iterate_options_set_fail_hard(Tox_Iterate_Options *options, bool fail_hard)
{
    if (options != nullptr) {
        options->fail_hard = fail_hard;
    }
}

bool tox_iterate_options_get_fail_hard(const Tox_Iterate_Options *options)
{
    return options == nullptr ? false : options->fail_hard;
}

void tox_iterate_options_set_iterate_timeout_ms(Tox_Iterate_Options *options, int32_t iterate_timeout_ms)
{
    if (options != nullptr) {
        options->iterate_timeout_ms = iterate_timeout_ms;
    }
}

int32_t tox_iterate_options_get_iterate_timeout_ms(const Tox_Iterate_Options *options)
{
    return options == nullptr ? 0 : options->iterate_timeout_ms;
}

//!TOKSTYLE-

/* The 0.2 API, until the clients have moved: see the start of tox.h. */
bool tox_group_reconnect(Tox *tox, uint32_t group_number, Tox_Err_Group_Reconnect *error)
{
    assert(tox != nullptr);

    tox_lock(tox);

    if (tox->m == nullptr || tox->log == nullptr || tox->mono_time == nullptr || tox->ev == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_RECONNECT_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const Messenger_Env env = { tox->log, tox->mono_time };
    GC_Session *c = TOX_TAKE(tox->m->group_handler);

    if (c == nullptr) {
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_RECONNECT_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const int gnum = gc_group_number(group_number);

    if (gc_get_group_const(c, gnum) == nullptr) {
        m_put_group_handler(tox->m, &env, tox->ev, c);
        SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_RECONNECT_GROUP_NOT_FOUND);
        tox_unlock(tox);
        return false;
    }

    const int ret = gc_rejoin_group(c, tox->m, &env, tox->ev, gnum, nullptr, 0);
    m_put_group_handler(tox->m, &env, tox->ev, c);
    tox_unlock(tox);

    switch (ret) {
        case 0: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_RECONNECT_OK);
            return true;
        }

        case -1: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_RECONNECT_GROUP_NOT_FOUND);
            return false;
        }

        case -2: {
            SET_ERROR_PARAMETER(error, TOX_ERR_GROUP_RECONNECT_CORE);
            return false;
        }
    }

    return false;
}

//!TOKSTYLE+
