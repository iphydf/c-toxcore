/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013-2015 Tox project.
 */

/**
 * Text logging abstraction.
 */
#include "logger.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "ccompat.h"
#include "mem.h"

struct Logger {
    logger_cb *_Nullable callback;
};

Logger *TOX_OWNED _Nullable logger_new(const Memory *mem)
{
    (void)mem;
    return (Logger *)calloc(1, sizeof(Logger));
}

void logger_kill(Logger *TOX_OWNED _Nullable log)
{
    free(log);
}

void logger_callback_log(Logger *log, logger_cb *function)
{
    assert(log != nullptr);
    log->callback = function;
}

void logger_write_msg(const Logger *log, Logger_Level level, const char *file, uint32_t line, const char *func,
                      const char *TOX_NOESCAPE message)
{
    if (log == nullptr) {
        return;
    }

    if (log->callback == nullptr) {
        return;
    }

    // Only pass the file name, not the entire file path, for privacy reasons.
    const char *filename = strrchr(file, '/');
    if (filename != nullptr) {
        file = filename + 1;
    }
#if defined(_WIN32) || defined(__CYGWIN__)
    const char *windows_filename = strrchr(file, '\\');
    file = windows_filename != nullptr ? windows_filename + 1 : file;
#endif /* WIN32 */

    log->callback(level, file, line, func, message);
}

void logger_abort(void)
{
    abort();
}
