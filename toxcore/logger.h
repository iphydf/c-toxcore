/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013 Tox project.
 */

/**
 * Logger abstraction backed by callbacks for writing.
 */
#ifndef C_TOXCORE_TOXCORE_LOGGER_H
#define C_TOXCORE_TOXCORE_LOGGER_H

#include <stdint.h>
#include <stdio.h>

#include "attributes.h"
#include "mem.h"
#include "tox_log_level.h"

#ifdef __cplusplus
extern "C" {
#endif

#ifndef MIN_LOGGER_LEVEL
#define MIN_LOGGER_LEVEL LOGGER_LEVEL_INFO
#endif /* MIN_LOGGER_LEVEL */

typedef Tox_Log_Level Logger_Level;
#define LOGGER_LEVEL_TRACE   TOX_LOG_LEVEL_TRACE
#define LOGGER_LEVEL_DEBUG   TOX_LOG_LEVEL_DEBUG
#define LOGGER_LEVEL_INFO    TOX_LOG_LEVEL_INFO
#define LOGGER_LEVEL_WARNING TOX_LOG_LEVEL_WARNING
#define LOGGER_LEVEL_ERROR   TOX_LOG_LEVEL_ERROR

typedef struct Logger Logger;

typedef void logger_cb(Logger_Level level, const char *_Nonnull file, uint32_t line,
                       const char *_Nonnull func, const char *_Nonnull TOX_NOESCAPE message);

/**
 * Frees all resources associated with the logger.
 */
void logger_kill(Logger *TOX_OWNED _Nullable log);

/**
 * Creates a new logger with logging disabled (callback is NULL) by default.
 */
Logger *TOX_OWNED _Nullable logger_new(const Memory *_Nonnull mem);

/**
 * Sets the logger callback. Disables logging if set to NULL.
 */
void logger_callback_log(Logger *_Nonnull log, logger_cb *_Nullable function);

/**
 * Writes an already-formatted log message.
 */
void logger_write_msg(const Logger *_Nullable log, Logger_Level level, const char *_Nonnull file, uint32_t line,
                      const char *_Nonnull func, const char *_Nonnull TOX_NOESCAPE message);

/* @brief Terminate the program with a signal. */
void logger_abort(void);

#define LOGGER_WRITE(log, level, ...)                                              \
    do {                                                                           \
        if ((level) >= MIN_LOGGER_LEVEL) {                                         \
            char _tox_log_msg[1024];                                               \
            snprintf(_tox_log_msg, sizeof(_tox_log_msg), __VA_ARGS__);             \
            logger_write_msg((log), (level), __FILE__, __LINE__, __func__,         \
                             _tox_log_msg);                                        \
        }                                                                          \
    } while (0)

/* To log with a logger */
#define LOGGER_TRACE(log, ...)   LOGGER_WRITE(log, LOGGER_LEVEL_TRACE, __VA_ARGS__)
#define LOGGER_DEBUG(log, ...)   LOGGER_WRITE(log, LOGGER_LEVEL_DEBUG, __VA_ARGS__)
#define LOGGER_INFO(log, ...)    LOGGER_WRITE(log, LOGGER_LEVEL_INFO, __VA_ARGS__)
#define LOGGER_WARNING(log, ...) LOGGER_WRITE(log, LOGGER_LEVEL_WARNING, __VA_ARGS__)
#define LOGGER_ERROR(log, ...)   LOGGER_WRITE(log, LOGGER_LEVEL_ERROR, __VA_ARGS__)

#define LOGGER_FATAL(log, ...)          \
    do {                                \
        LOGGER_ERROR(log, __VA_ARGS__); \
        logger_abort();                 \
    } while (0)

#define LOGGER_ASSERT(log, cond, ...)              \
    do {                                           \
        if (!(cond)) {                             \
            LOGGER_ERROR(log, "Assertion failed"); \
            LOGGER_FATAL(log, __VA_ARGS__);        \
        }                                          \
    } while (0)

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXCORE_LOGGER_H */
