/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013 Tox project.
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "tox_options.h"

#include <stdlib.h> // free, malloc, calloc
#include <string.h> // memcpy, strlen

#include "ccompat.h" // nullptr

struct Tox_Options {
    /**
     * The type of socket to create.
     *
     * If this is set to false, an IPv4 socket is created, which subsequently
     * only allows IPv4 communication.
     * If it is set to true, an IPv6 socket is created, allowing both IPv4 and
     * IPv6 communication.
     */
    bool ipv6_enabled;

    /**
     * Enable the use of UDP communication when available.
     *
     * Setting this to false will force Tox to use TCP only. Communications will
     * need to be relayed through a TCP relay node, potentially slowing them
     * down.
     *
     * If a proxy is enabled, UDP will be disabled if either the Tox library or
     * the proxy don't support proxying UDP messages.
     */
    bool udp_enabled;

    /**
     * Enable local network peer discovery.
     *
     * Disabling this will cause Tox to not look for peers on the local network.
     */
    bool local_discovery_enabled;

    /**
     * Enable storing DHT announcements and forwarding corresponding requests.
     *
     * Disabling this will cause Tox to ignore the relevant packets.
     */
    bool dht_announcements_enabled;

    /**
     * Pass communications through a proxy.
     *
     * If this is set, `tox_bootstrap` and `tox_add_tcp_relay` only take IP
     * addresses. We can't look up names through the proxy, and the DNS server
     * would see them otherwise.
     */
    Tox_Options_Proxy_Type proxy_type;

    /**
     * Owned copy of the proxy host string (null-terminated).
     */
    char *TOX_OWNED TOX_NULL_TERMINATED _Nullable proxy_host;

    /**
     * The port to use to connect to the proxy server.
     *
     * Ports must be in the range (1, 65535). The value is ignored if
     * proxy_type is TOX_OPTIONS_PROXY_TYPE_NONE.
     */
    Tox_Port proxy_port;

    /**
     * The start port of the inclusive port range to attempt to use.
     *
     * If both start_port and end_port are 0, the default port range will be
     * used: `[33445, 33545]`.
     *
     * If either start_port or end_port is 0 while the other is non-zero, the
     * non-zero port will be the only port in the range.
     *
     * Having start_port > end_port will yield the same behavior as if
     * start_port and end_port were swapped.
     */
    Tox_Port start_port;

    /**
     * The end port of the inclusive port range to attempt to use.
     */
    Tox_Port end_port;

    /**
     * The port to use for the TCP server (relay). If 0, the TCP server is
     * disabled.
     *
     * Enabling it is not required for Tox to function properly.
     *
     * When enabled, your Tox instance can act as a TCP relay for other Tox
     * instance. This leads to increased traffic, thus when writing a client
     * it is recommended to enable TCP server only if the user has an option
     * to disable it.
     */
    Tox_Port tcp_port;

    /**
     * Enables or disables UDP hole-punching. (Default: enabled).
     */
    bool hole_punching_enabled;

    /**
     * The type of savedata to load from.
     */
    Tox_Options_Savedata_Type savedata_type;

    /**
     * Owned copy of the savedata.
     */
    uint8_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(savedata_length) savedata_data;

    /**
     * The length of the savedata.
     */
    size_t savedata_length;

    /**
     * Logging callback for the new Tox instance.
     */
    tox_options_log_cb *_Nullable log_callback;

    /*
     * These options are experimental, so avoid writing code that depends on
     * them. Options marked "experimental" may change their behaviour or go away
     * entirely in the future, or may be renamed to something non-experimental
     * if they become part of the supported API.
     */

    /**
     * Make public API functions thread-safe using a per-instance lock.
     *
     * Default: false.
     */
    bool experimental_thread_safety;

    /**
     * Enable saving DHT-based group chats to Tox save data (via
     * `tox_get_savedata`). This format will change in the future, so don't rely
     * on it.
     *
     * As an alternative, clients can save the group chat ID in client-owned
     * savedata. Then, when the client starts, it can use `tox_group_join`
     * with the saved chat ID to recreate the group chat.
     *
     * Default: false.
     */
    bool experimental_groups_persistence;

    /**
     * @brief Disable DNS hostname resolution.
     *
     * Hostnames or IP addresses are passed to the bootstrap/add_tcp_relay
     * function and proxy host options. If disabled (this flag is true), only
     * IP addresses are allowed.
     *
     * If this is set to true, the library will not attempt to resolve
     * hostnames. This is useful for clients that want to resolve hostnames
     * themselves and pass the resolved IP addresses to the library (e.g. in
     * case it wants to use Tor).
     * Passing hostnames will result in a TOX_ERR_BOOTSTRAP_BAD_HOST error if
     * this is set to true.
     *
     * Default: false. May become true in the future (0.3.0).
     */
    bool experimental_disable_dns;

    /**
     * @brief Whether the savedata data is owned by the Tox_Options object.
     *
     * If true, the setters for savedata and proxy_host try to copy the string.
     * If that fails, the value is not copied and the member is set to the
     * user-provided pointer. In that case, the user must not free the string
     * until the Tox_Options object is freed. Client code can check whether
     * allocation succeeded by checking the returned bool. If
     * experimental_owned_data is false, it will always return true. If set to
     * true, the return value will be false on allocation failure.
     *
     * If set to true, this must be set before any other member that allocates
     * memory is set.
     */
    bool experimental_owned_data;

    /**
     * @brief Handshake mode for crypto connections.
     *
     * Controls whether Noise IK, legacy, or both handshake protocols
     * are used when establishing encrypted connections with peers.
     *
     * Default: TOX_HANDSHAKE_MODE_NOISE_AND_LEGACY.
     */
    Tox_Handshake_Mode handshake_mode;
};

#define SET_ERROR_PARAMETER(param, x) \
    do {                              \
        if (param != nullptr) {       \
            *param = x;               \
        }                             \
    } while (0)


bool tox_options_get_ipv6_enabled(const Tox_Options *options)
{
    return options->ipv6_enabled;
}
void tox_options_set_ipv6_enabled(Tox_Options *options, bool ipv6_enabled)
{
    options->ipv6_enabled = ipv6_enabled;
}
bool tox_options_get_udp_enabled(const Tox_Options *options)
{
    return options->udp_enabled;
}
void tox_options_set_udp_enabled(Tox_Options *options, bool udp_enabled)
{
    options->udp_enabled = udp_enabled;
}
Tox_Options_Proxy_Type tox_options_get_proxy_type(const Tox_Options *options)
{
    return options->proxy_type;
}
void tox_options_set_proxy_type(Tox_Options *options, Tox_Options_Proxy_Type proxy_type)
{
    options->proxy_type = proxy_type;
}
const char *_Nullable tox_options_get_proxy_host(const Tox_Options *options)
{
    return options->proxy_host;
}
bool tox_options_set_proxy_host(Tox_Options *options, const char *proxy_host)
{
    if (proxy_host == nullptr) {
        free(TOX_TAKE(options->proxy_host));
        return true;
    }

    char *TOX_NULL_TERMINATED _Nullable owned_ptr = strdup(proxy_host);
    if (owned_ptr == nullptr) {
        return false;
    }

    free(TOX_TAKE(options->proxy_host));
    options->proxy_host = owned_ptr;
    return true;
}
Tox_Port tox_options_get_proxy_port(const Tox_Options *options)
{
    return options->proxy_port;
}
void tox_options_set_proxy_port(Tox_Options *options, Tox_Port proxy_port)
{
    options->proxy_port = proxy_port;
}
Tox_Port tox_options_get_start_port(const Tox_Options *options)
{
    return options->start_port;
}
void tox_options_set_start_port(Tox_Options *options, Tox_Port start_port)
{
    options->start_port = start_port;
}
Tox_Port tox_options_get_end_port(const Tox_Options *options)
{
    return options->end_port;
}
void tox_options_set_end_port(Tox_Options *options, Tox_Port end_port)
{
    options->end_port = end_port;
}
Tox_Port tox_options_get_tcp_port(const Tox_Options *options)
{
    return options->tcp_port;
}
void tox_options_set_tcp_port(Tox_Options *options, Tox_Port tcp_port)
{
    options->tcp_port = tcp_port;
}
bool tox_options_get_hole_punching_enabled(const Tox_Options *options)
{
    return options->hole_punching_enabled;
}
void tox_options_set_hole_punching_enabled(Tox_Options *options, bool hole_punching_enabled)
{
    options->hole_punching_enabled = hole_punching_enabled;
}
Tox_Options_Savedata_Type tox_options_get_savedata_type(const Tox_Options *options)
{
    return options->savedata_type;
}
void tox_options_set_savedata_type(Tox_Options *options, Tox_Options_Savedata_Type savedata_type)
{
    options->savedata_type = savedata_type;
}
size_t tox_options_get_savedata_length(const Tox_Options *options)
{
    return options->savedata_length;
}
tox_options_log_cb *tox_options_get_log_callback(const Tox_Options *options)
{
    return options->log_callback;
}
void tox_options_get_log_callback_out(const Tox_Options *options, Tox_Options_Log_Callback *out)
{
    out->cb = options->log_callback;
}
void tox_options_set_log_callback(Tox_Options *options, tox_options_log_cb *log_callback)
{
    options->log_callback = log_callback;
}
bool tox_options_get_local_discovery_enabled(const Tox_Options *options)
{
    return options->local_discovery_enabled;
}
void tox_options_set_local_discovery_enabled(Tox_Options *options, bool local_discovery_enabled)
{
    options->local_discovery_enabled = local_discovery_enabled;
}
bool tox_options_get_dht_announcements_enabled(const Tox_Options *options)
{
    return options->dht_announcements_enabled;
}
void tox_options_set_dht_announcements_enabled(Tox_Options *options, bool dht_announcements_enabled)
{
    options->dht_announcements_enabled = dht_announcements_enabled;
}
bool tox_options_get_experimental_thread_safety(const Tox_Options *options)
{
    return options->experimental_thread_safety;
}
void tox_options_set_experimental_thread_safety(
    Tox_Options *options, bool experimental_thread_safety)
{
    options->experimental_thread_safety = experimental_thread_safety;
}
bool tox_options_get_experimental_groups_persistence(const Tox_Options *options)
{
    return options->experimental_groups_persistence;
}
void tox_options_set_experimental_groups_persistence(
    Tox_Options *options, bool experimental_groups_persistence)
{
    options->experimental_groups_persistence = experimental_groups_persistence;
}
Tox_Handshake_Mode tox_options_get_handshake_mode(const Tox_Options *options)
{
    return options->handshake_mode;
}
void tox_options_set_handshake_mode(
    Tox_Options *options, Tox_Handshake_Mode handshake_mode)
{
    options->handshake_mode = handshake_mode;
}
bool tox_options_get_experimental_disable_dns(const Tox_Options *options)
{
    return options->experimental_disable_dns;
}
void tox_options_set_experimental_disable_dns(Tox_Options *options, bool experimental_disable_dns)
{
    options->experimental_disable_dns = experimental_disable_dns;
}
bool tox_options_get_experimental_owned_data(const Tox_Options *options)
{
    return options->experimental_owned_data;
}
void tox_options_set_experimental_owned_data(
    Tox_Options *options, bool experimental_owned_data)
{
    options->experimental_owned_data = experimental_owned_data;
}

Tox_Savedata_View tox_options_get_savedata(const Tox_Options *options)
{
    Tox_Savedata_View v = {options->savedata_data, options->savedata_length};
    return v;
}

bool tox_options_set_savedata_data(Tox_Options *options, const uint8_t savedata_data[_Nullable TOX_OPT_COUNTED_BY_OR_NULL(length)], size_t length)
{
    if (savedata_data == nullptr || length == 0) {
        uint8_t *old = TOX_TAKE(options->savedata_data);
        TOX_SET(options->savedata_data, options->savedata_length, nullptr, 0);
        free(old);
        return true;
    }

    uint8_t *owned_ptr = (uint8_t *)calloc(length, 1);
    if (owned_ptr == nullptr) {
        return false;
    }

    memcpy(owned_ptr, savedata_data, length);
    uint8_t *old = TOX_TAKE(options->savedata_data);
    TOX_SET(options->savedata_data, options->savedata_length, owned_ptr, length);
    free(old);
    return true;
}

void tox_options_default(Tox_Options *options)
{
    if (options != nullptr) {
        free(TOX_TAKE(options->proxy_host));
        uint8_t *old_sd = TOX_TAKE(options->savedata_data);
        TOX_SET(options->savedata_data, options->savedata_length, nullptr, 0);
        free(old_sd);

        options->ipv6_enabled = true;
        options->udp_enabled = true;
        options->local_discovery_enabled = true;
        options->dht_announcements_enabled = true;
        options->proxy_type = TOX_OPTIONS_PROXY_TYPE_NONE;
        options->proxy_port = 0;
        options->start_port = 0;
        options->end_port = 0;
        options->tcp_port = 0;
        options->hole_punching_enabled = true;
        options->savedata_type = TOX_OPTIONS_SAVEDATA_TYPE_NONE;
        options->log_callback = nullptr;
        options->experimental_thread_safety = false;
        options->experimental_groups_persistence = false;
        options->experimental_disable_dns = false;
        options->experimental_owned_data = true;
        options->handshake_mode = TOX_HANDSHAKE_MODE_NOISE_AND_LEGACY;
    }
}

void tox_options_copy(Tox_Options *dest, const Tox_Options *src)
{
    if (dest != nullptr && src != nullptr && dest != src) {
        free(TOX_TAKE(dest->proxy_host));
        uint8_t *old_sd = TOX_TAKE(dest->savedata_data);
        TOX_SET(dest->savedata_data, dest->savedata_length, nullptr, 0);
        free(old_sd);

        dest->ipv6_enabled = src->ipv6_enabled;
        dest->udp_enabled = src->udp_enabled;
        dest->local_discovery_enabled = src->local_discovery_enabled;
        dest->dht_announcements_enabled = src->dht_announcements_enabled;
        dest->proxy_type = src->proxy_type;
        dest->proxy_port = src->proxy_port;
        dest->start_port = src->start_port;
        dest->end_port = src->end_port;
        dest->tcp_port = src->tcp_port;
        dest->hole_punching_enabled = src->hole_punching_enabled;
        dest->savedata_type = src->savedata_type;
        dest->log_callback = src->log_callback;
        dest->experimental_thread_safety = src->experimental_thread_safety;
        dest->experimental_groups_persistence = src->experimental_groups_persistence;
        dest->experimental_disable_dns = src->experimental_disable_dns;
        dest->experimental_owned_data = src->experimental_owned_data;
        dest->handshake_mode = src->handshake_mode;

        tox_options_set_proxy_host(dest, src->proxy_host);
        tox_options_set_savedata_data(dest, src->savedata_data, src->savedata_length);
    }
}

Tox_Options *TOX_OPT_OWNED _Nullable tox_options_new(Tox_Err_Options_New *error)
{
    Tox_Options *options = (Tox_Options *)calloc(1, sizeof(Tox_Options));

    if (options != nullptr) {
        tox_options_default(options);
        SET_ERROR_PARAMETER(error, TOX_ERR_OPTIONS_NEW_OK);
        return options;
    }

    SET_ERROR_PARAMETER(error, TOX_ERR_OPTIONS_NEW_MALLOC);
    return nullptr;
}

void tox_options_free(Tox_Options *TOX_OPT_OWNED _Nullable options)
{
    if (options != nullptr) {
        free(TOX_TAKE(options->proxy_host));
        uint8_t *old_sd = TOX_TAKE(options->savedata_data);
        TOX_SET(options->savedata_data, options->savedata_length, nullptr, 0);
        free(old_sd);
        free(options);
    }
}

//!TOKSTYLE-

void tox_options_set_savedata_length(Tox_Options *options, size_t savedata_length)
{
    (void)options;
    (void)savedata_length;
}

//!TOKSTYLE+
