/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013 Tox project.
 */

#ifndef C_TOXCORE_TOXCORE_TOX_OPTIONS_H
#define C_TOXCORE_TOXCORE_TOX_OPTIONS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "tox_log_level.h"

//!TOKSTYLE-

/* Only clang knows these, as in tox_attributes.h, which this header doesn't include. */
#ifndef __clang__
#define _Nonnull
#define _Nullable
#endif

#if defined(__SAFE_C__) && !defined(__cplusplus)
#define TOX_OPT_COUNTED_BY_OR_NULL(n) __counted_by_or_null(n)
#define TOX_OPT_NOESCAPE _Noescape
#define TOX_OPT_OWNED _Owned
#define TOX_OPT_STATIC _Static
#define TOX_OPT_VIEW _View
#else
#define TOX_OPT_COUNTED_BY_OR_NULL(n)
#define TOX_OPT_NOESCAPE
#define TOX_OPT_OWNED
#define TOX_OPT_STATIC
#define TOX_OPT_VIEW
#endif

//!TOKSTYLE+

#ifdef __cplusplus
extern "C" {
#endif

struct Tox;

/** @{
 * @name Startup options
 */

/**
 * @brief A TCP or UDP port number.
 */
typedef uint16_t Tox_Port;

/**
 * @brief Type of proxy used to connect to TCP relays.
 */
typedef enum Tox_Options_Proxy_Type {
    /**
     * Don't use a proxy.
     */
    TOX_OPTIONS_PROXY_TYPE_NONE,

    /**
     * HTTP proxy using CONNECT.
     */
    TOX_OPTIONS_PROXY_TYPE_HTTP,

    /**
     * SOCKS proxy for simple socket pipes.
     */
    TOX_OPTIONS_PROXY_TYPE_SOCKS5,
} Tox_Options_Proxy_Type;

const char *TOX_OPT_STATIC _Nonnull tox_options_proxy_type_to_string(Tox_Options_Proxy_Type value);

/**
 * @brief Type of savedata to create the Tox instance from.
 */
typedef enum Tox_Options_Savedata_Type {
    /**
     * No savedata.
     */
    TOX_OPTIONS_SAVEDATA_TYPE_NONE,

    /**
     * Savedata is one that was obtained from tox_get_savedata.
     */
    TOX_OPTIONS_SAVEDATA_TYPE_TOX_SAVE,

    /**
     * Savedata is a secret key of length TOX_SECRET_KEY_SIZE.
     */
    TOX_OPTIONS_SAVEDATA_TYPE_SECRET_KEY,
} Tox_Options_Savedata_Type;

const char *TOX_OPT_STATIC _Nonnull tox_options_savedata_type_to_string(Tox_Options_Savedata_Type value);

/**
 * @brief Handshake mode for crypto connections.
 */
typedef enum Tox_Handshake_Mode {
    /**
     * Prefer Noise IK, but fall back to the legacy handshake when the
     * peer does not support Noise. This is the default.
     */
    TOX_HANDSHAKE_MODE_NOISE_AND_LEGACY,

    /**
     * Only use the Noise IK handshake. Connections with peers that
     * do not support Noise will fail.
     */
    TOX_HANDSHAKE_MODE_NOISE_ONLY,

    /**
     * Only use the legacy handshake. Noise is completely disabled.
     */
    TOX_HANDSHAKE_MODE_LEGACY_ONLY,
} Tox_Handshake_Mode;

const char *_Nonnull tox_handshake_mode_to_string(Tox_Handshake_Mode value);

/**
 * @brief This event is triggered when Tox logs an internal message.
 *
 * This is mostly useful for debugging. This callback can be called from any
 * function, not just tox_iterate. This means the user data lifetime must at
 * least extend between registering and unregistering it or tox_kill.
 *
 * Other toxcore modules such as toxav may concurrently call this callback at
 * any time. Thus, user code must make sure it is equipped to handle concurrent
 * execution, e.g. by employing appropriate mutex locking.
 *
 * No Tox API functions can be called from within the log callback: it may be
 * called in the middle of any of them.
 *
 * @param level The severity of the log message.
 * @param file The source file from which the message originated.
 * @param line The source line from which the message originated.
 * @param func The function from which the message originated.
 * @param message The log message.
 * @param user_data The user data pointer passed to tox_new in options.
 */
typedef void tox_options_log_cb(Tox_Log_Level level, const char *_Nonnull file,
                                uint32_t line, const char *_Nonnull func,
                                const char *_Nonnull TOX_OPT_NOESCAPE message);

typedef struct TOX_OPT_VIEW Tox_Savedata_View {
    const uint8_t *_Nullable TOX_OPT_COUNTED_BY_OR_NULL(length) data;
    size_t length;
} Tox_Savedata_View;

/**
 * @brief This struct contains all the startup options for Tox.
 *
 * Use tox_options_new to allocate an object of this type, and the accessor
 * functions to read and set its members.
 */
typedef struct Tox_Options Tox_Options;

bool tox_options_get_ipv6_enabled(const Tox_Options *_Nonnull options);

void tox_options_set_ipv6_enabled(Tox_Options *_Nonnull options, bool ipv6_enabled);

bool tox_options_get_udp_enabled(const Tox_Options *_Nonnull options);

void tox_options_set_udp_enabled(Tox_Options *_Nonnull options, bool udp_enabled);

bool tox_options_get_local_discovery_enabled(const Tox_Options *_Nonnull options);

void tox_options_set_local_discovery_enabled(Tox_Options *_Nonnull options, bool local_discovery_enabled);

bool tox_options_get_dht_announcements_enabled(const Tox_Options *_Nonnull options);

void tox_options_set_dht_announcements_enabled(
    Tox_Options *_Nonnull options, bool dht_announcements_enabled);

Tox_Options_Proxy_Type tox_options_get_proxy_type(const Tox_Options *_Nonnull options);

void tox_options_set_proxy_type(Tox_Options *_Nonnull options, Tox_Options_Proxy_Type proxy_type);

const char *_Nullable tox_options_get_proxy_host(const Tox_Options *_Nonnull options);

bool tox_options_set_proxy_host(Tox_Options *_Nonnull options, const char *_Nullable proxy_host);

Tox_Port tox_options_get_proxy_port(const Tox_Options *_Nonnull options);

void tox_options_set_proxy_port(Tox_Options *_Nonnull options, Tox_Port proxy_port);

Tox_Port tox_options_get_start_port(const Tox_Options *_Nonnull options);

void tox_options_set_start_port(Tox_Options *_Nonnull options, Tox_Port start_port);

Tox_Port tox_options_get_end_port(const Tox_Options *_Nonnull options);

void tox_options_set_end_port(Tox_Options *_Nonnull options, Tox_Port end_port);

Tox_Port tox_options_get_tcp_port(const Tox_Options *_Nonnull options);

void tox_options_set_tcp_port(Tox_Options *_Nonnull options, Tox_Port tcp_port);

bool tox_options_get_hole_punching_enabled(const Tox_Options *_Nonnull options);

void tox_options_set_hole_punching_enabled(Tox_Options *_Nonnull options, bool hole_punching_enabled);

Tox_Options_Savedata_Type tox_options_get_savedata_type(const Tox_Options *_Nonnull options);

void tox_options_set_savedata_type(Tox_Options *_Nonnull options, Tox_Options_Savedata_Type savedata_type);

Tox_Savedata_View tox_options_get_savedata(const Tox_Options *_Nonnull options);

bool tox_options_set_savedata_data(
    Tox_Options *_Nonnull options, const uint8_t savedata_data[_Nullable TOX_OPT_COUNTED_BY_OR_NULL(length)], size_t length);

size_t tox_options_get_savedata_length(const Tox_Options *_Nonnull options);

typedef struct Tox_Options_Log_Callback {
    tox_options_log_cb *_Nullable cb;
} Tox_Options_Log_Callback;

tox_options_log_cb *_Nullable tox_options_get_log_callback(const Tox_Options *_Nonnull options);

void tox_options_get_log_callback_out(const Tox_Options *_Nonnull options,
                                      Tox_Options_Log_Callback *_Nonnull out);

void tox_options_set_log_callback(Tox_Options *_Nonnull options, tox_options_log_cb *_Nullable log_callback);

bool tox_options_get_experimental_owned_data(const Tox_Options *_Nonnull options);

void tox_options_set_experimental_owned_data(Tox_Options *_Nonnull options, bool experimental_owned_data);

bool tox_options_get_experimental_thread_safety(const Tox_Options *_Nonnull options);

void tox_options_set_experimental_thread_safety(
    Tox_Options *_Nonnull options, bool experimental_thread_safety);

bool tox_options_get_experimental_groups_persistence(const Tox_Options *_Nonnull options);

void tox_options_set_experimental_groups_persistence(
    Tox_Options *_Nonnull options, bool experimental_groups_persistence);

Tox_Handshake_Mode tox_options_get_handshake_mode(const Tox_Options *_Nonnull options);

void tox_options_set_handshake_mode(Tox_Options *_Nonnull options, Tox_Handshake_Mode handshake_mode);

bool tox_options_get_experimental_disable_dns(const Tox_Options *_Nonnull options);

void tox_options_set_experimental_disable_dns(Tox_Options *_Nonnull options, bool experimental_disable_dns);

/**
 * @brief Initialises a Tox_Options object with the default options.
 *
 * The result of this function is independent of the original options. All
 * values will be overwritten, no values will be read (so it is permissible
 * to pass an uninitialised object).
 *
 * If options is NULL, this function has no effect.
 *
 * @param options An options object to be filled with default options.
 */
void tox_options_default(Tox_Options *_Nullable options);

/**
 * @brief Copy all options from one object to another.
 *
 * The result of this function is independent of the original options.
 *
 * If either options object is NULL, this function has no effect.
 *
 * @param dest The options object to be written to.
 * @param src The options object to be read from.
 */
void tox_options_copy(Tox_Options *_Nullable dest, const Tox_Options *_Nullable src);

typedef enum Tox_Err_Options_New {
    /**
     * The function returned successfully.
     */
    TOX_ERR_OPTIONS_NEW_OK,

    /**
     * The function failed to allocate enough memory for the options struct.
     */
    TOX_ERR_OPTIONS_NEW_MALLOC,
} Tox_Err_Options_New;

const char *_Nonnull tox_err_options_new_to_string(Tox_Err_Options_New value);

/**
 * @brief Releases all resources associated with an options objects.
 *
 * Passing a pointer that was not returned by tox_options_new results in
 * undefined behaviour.
 *
 * This function behaves like `free()`, so NULL is an acceptable argument value.
 */
void tox_options_free(Tox_Options *TOX_OPT_OWNED _Nullable options);

/**
 * @brief Allocates a new Tox_Options object and initialises it with the default
 *   options.
 *
 * This function can be used to preserve long term ABI compatibility by
 * giving the responsibility of allocation and deallocation to the Tox library.
 *
 * Objects returned from this function must be freed using the tox_options_free
 * function.
 *
 * @return A new Tox_Options object with default options or NULL on failure.
 */
Tox_Options *TOX_OPT_OWNED _Nullable tox_options_new(Tox_Err_Options_New *_Nullable error);

/** @} */

#ifdef __cplusplus
} /* extern "C" */
#endif

//!TOKSTYLE-
#ifndef DOXYGEN_IGNORE

/* The 0.2 names, until the clients have moved: see the start of tox.h. */
#ifdef __cplusplus
extern "C" {
#endif
typedef Tox_Options_Proxy_Type Tox_Proxy_Type;
#define TOX_PROXY_TYPE_NONE TOX_OPTIONS_PROXY_TYPE_NONE
#define TOX_PROXY_TYPE_HTTP TOX_OPTIONS_PROXY_TYPE_HTTP
#define TOX_PROXY_TYPE_SOCKS5 TOX_OPTIONS_PROXY_TYPE_SOCKS5
const char *TOX_OPT_STATIC _Nonnull tox_proxy_type_to_string(Tox_Proxy_Type value);
typedef Tox_Options_Savedata_Type Tox_Savedata_Type;
#define TOX_SAVEDATA_TYPE_NONE TOX_OPTIONS_SAVEDATA_TYPE_NONE
#define TOX_SAVEDATA_TYPE_TOX_SAVE TOX_OPTIONS_SAVEDATA_TYPE_TOX_SAVE
#define TOX_SAVEDATA_TYPE_SECRET_KEY TOX_OPTIONS_SAVEDATA_TYPE_SECRET_KEY
const char *TOX_OPT_STATIC _Nonnull tox_savedata_type_to_string(Tox_Savedata_Type value);
typedef tox_options_log_cb tox_log_cb;
void tox_options_set_savedata_length(Tox_Options *_Nonnull options, size_t savedata_length);
#ifdef __cplusplus
} /* extern "C" */
#endif

#endif
//!TOKSTYLE+

#endif /* C_TOXCORE_TOXCORE_TOX_OPTIONS_H */
