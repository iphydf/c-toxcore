/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2014 Tox project.
 */
#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 600
#endif /* _XOPEN_SOURCE */

#if !defined(OS_WIN32) && (defined(_WIN32) || defined(__WIN32__) || defined(WIN32))
#define OS_WIN32
#endif /* WIN32 */

#include "mono_time.h"

#ifdef OS_WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif /* OS_WIN32 */

#ifndef OS_WIN32
#include <sys/time.h>
#endif /* OS_WIN32 */

#include <pthread.h>
#include <time.h>

#include "attributes.h"
#include "ccompat.h"
#include "logger.h"
#include "mem.h"
#include "util.h"

#ifndef OS_WIN32
// While a phone or laptop is asleep, most clocks stop. We need one that doesn't, because our friends'
// clocks don't stop either.
#ifdef CLOCK_BOOTTIME
#define CLOCK_WITH_SLEEP CLOCK_BOOTTIME
#else
// It doesn't stop on Apple systems.
#define CLOCK_WITH_SLEEP CLOCK_MONOTONIC
#endif /* CLOCK_BOOTTIME */
#endif /* OS_WIN32 */

#ifndef ESP_PLATFORM
typedef struct Mono_Time_Lock {
    pthread_rwlock_t rwlock;
} Mono_Time_Lock;
#endif /* ESP_PLATFORM */

/** don't call into system billions of times for no reason */
struct Mono_Time {
    uint64_t cur_time;
    uint64_t base_time;

#ifndef ESP_PLATFORM
    /** protect @ref cur_time from concurrent access */
    Mono_Time_Lock *TOX_OWNED _Nullable time_update_lock;
#endif /* ESP_PLATFORM */

    mono_time_current_time_cb *_Nonnull current_time_callback;
    bool use_custom_time;
    uint64_t custom_time;
};

static uint64_t timespec_to_u64(struct timespec clock_mono)
{
    return UINT64_C(1000) * clock_mono.tv_sec + (clock_mono.tv_nsec / UINT64_C(1000000));
}

#ifdef OS_WIN32
static uint64_t current_time_monotonic_default(void)
{
    LARGE_INTEGER freq;
    LARGE_INTEGER count;
    if (!QueryPerformanceFrequency(&freq)) {
        return 0;
    }
    if (!QueryPerformanceCounter(&count)) {
        return 0;
    }
    struct timespec sp = {0};
    sp.tv_sec = count.QuadPart / freq.QuadPart;
    if (freq.QuadPart < 1000000000) {
        sp.tv_nsec = (count.QuadPart % freq.QuadPart) * 1000000000 / freq.QuadPart;
    } else {
        sp.tv_nsec = (long)((count.QuadPart % freq.QuadPart) * (1000000000.0 / freq.QuadPart));
    }
    return timespec_to_u64(sp);
}
#else
static uint64_t current_time_monotonic_default(void)
{
#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
    // The fuzzing harness didn't override the mono time callback.
    logger_abort();
#endif /* FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION */
    struct timespec clock_mono;

    if (clock_gettime(CLOCK_WITH_SLEEP, &clock_mono) != 0) {
        clock_gettime(CLOCK_MONOTONIC, &clock_mono);
    }

    return timespec_to_u64(clock_mono);
}
#endif /* !OS_WIN32 */

Mono_Time *TOX_OWNED _Nullable mono_time_new(const Memory *mem, mono_time_current_time_cb *current_time_callback)
{
    (void)mem;
    Mono_Time *mono_time = (Mono_Time *)calloc(1, sizeof(Mono_Time));

    if (mono_time == nullptr) {
        return nullptr;
    }

#ifndef ESP_PLATFORM
    Mono_Time_Lock *const rwlock = (Mono_Time_Lock *)calloc(1, sizeof(Mono_Time_Lock));

    if (rwlock == nullptr) {
        free(mono_time);
        return nullptr;
    }

    if (pthread_rwlock_init(&rwlock->rwlock, nullptr) != 0) {
        free(rwlock);
        free(mono_time);
        return nullptr;
    }

    mono_time->time_update_lock = rwlock;
#endif /* ESP_PLATFORM */

    mono_time_set_current_time_callback(mono_time, current_time_callback);

    mono_time->cur_time = 0;
#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
    // Maximum reproducibility. Never return time = 0.
    mono_time->base_time = 1000000000;
#else
    // Never return time = 0 in case time() returns 0 (e.g. on microcontrollers
    // without battery-powered RTC or ones where NTP didn't initialise it yet).
    mono_time->base_time = max_u64(1, (uint64_t)time(nullptr)) * UINT64_C(1000) - current_time_monotonic(mono_time);
#endif /* FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION */

    mono_time_update(mono_time);

    return mono_time;
}

void mono_time_free(const Memory *mem, Mono_Time *TOX_OWNED _Nullable mono_time)
{
    (void)mem;
    if (mono_time == nullptr) {
        return;
    }
#ifndef ESP_PLATFORM
    Mono_Time_Lock *rwlock = TOX_TAKE(mono_time->time_update_lock);
    if (rwlock != nullptr) {
        pthread_rwlock_destroy(&rwlock->rwlock);
        free(rwlock);
    }
#endif /* ESP_PLATFORM */
    free(mono_time);
}

void mono_time_update(Mono_Time *mono_time)
{
    const uint64_t cur_time =
        mono_time->base_time + current_time_monotonic(mono_time);

#ifndef ESP_PLATFORM
    if (mono_time->time_update_lock != nullptr) {
        pthread_rwlock_wrlock(&mono_time->time_update_lock->rwlock);
    }
#endif /* ESP_PLATFORM */
    mono_time->cur_time = cur_time;
#ifndef ESP_PLATFORM
    if (mono_time->time_update_lock != nullptr) {
        pthread_rwlock_unlock(&mono_time->time_update_lock->rwlock);
    }
#endif /* ESP_PLATFORM */
}

uint64_t mono_time_get_ms(const Mono_Time *mono_time)
{
#if !defined(ESP_PLATFORM) && !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
    // Fuzzing is only single thread for now, no locking needed */
    if (mono_time->time_update_lock != nullptr) {
        pthread_rwlock_rdlock(&mono_time->time_update_lock->rwlock);
    }
#endif /* !ESP_PLATFORM */
    const uint64_t cur_time = mono_time->cur_time;
#if !defined(ESP_PLATFORM) && !defined(FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION)
    if (mono_time->time_update_lock != nullptr) {
        pthread_rwlock_unlock(&mono_time->time_update_lock->rwlock);
    }
#endif /* !ESP_PLATFORM */
    return cur_time;
}

uint64_t mono_time_get(const Mono_Time *mono_time)
{
    return mono_time_get_ms(mono_time) / UINT64_C(1000);
}

bool mono_time_is_timeout(const Mono_Time *mono_time, uint64_t timestamp, uint64_t timeout)
{
    return timestamp + timeout <= mono_time_get(mono_time);
}

void mono_time_set_current_time_callback(Mono_Time *mono_time,
        mono_time_current_time_cb *current_time_callback)
{
    mono_time->use_custom_time = false;
    if (current_time_callback == nullptr) {
        mono_time->current_time_callback = current_time_monotonic_default;
    } else {
        mono_time->current_time_callback = current_time_callback;
    }
}

void mono_time_set_custom_time(Mono_Time *mono_time, uint64_t time_ms)
{
    mono_time->use_custom_time = true;
    mono_time->custom_time = time_ms;
}

/** @brief Return current monotonic time in milliseconds (ms).
 *
 * The starting point is unspecified and in particular is likely not comparable
 * to the return value of `mono_time_get_ms()`.
 */
uint64_t current_time_monotonic(const Mono_Time *mono_time)
{
    if (mono_time->use_custom_time) {
        return mono_time->custom_time;
    }
    return mono_time->current_time_callback();
}
