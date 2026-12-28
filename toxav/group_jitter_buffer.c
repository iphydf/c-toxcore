/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2014 Tox project.
 */
#include "group_jitter_buffer.h"

#include <stdlib.h>
#include <string.h>

#include "../toxcore/ccompat.h"
#include "../toxcore/mono_time.h"

#define GROUP_JBUF_DEAD_SECONDS 4U

typedef struct Group_JBuf_Slot {
    Group_Audio_Packet *TOX_OWNED _Nullable pkt;
} Group_JBuf_Slot;

struct Group_JitterBuffer {
    Group_JBuf_Slot *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(size) queue;
    uint32_t size;
    uint32_t capacity;
    uint16_t bottom;
    uint16_t top;
    uint64_t last_queued_time;
};

void group_audio_packet_free(Group_Audio_Packet *TOX_OWNED pk)
{
    if (pk == nullptr) {
        return;
    }

    uint8_t *data = TOX_TAKE(pk->data);
    TOX_SET(pk->data, pk->length, nullptr, 0);
    free(data);
    free(pk);
}

static void clear_slot(Group_JBuf_Slot *TOX_EMPTIES _Nonnull slot)
{
    group_audio_packet_free(TOX_TAKE(slot->pkt));
}

Group_JitterBuffer *TOX_OWNED group_jbuf_new(unsigned int capacity)
{
    uint32_t size = 1;

    while (size <= capacity) {
        if (size > UINT32_MAX / 2U) {
            return nullptr;
        }
        size *= 2U;
    }

    Group_JitterBuffer *q = (Group_JitterBuffer *)calloc(1, sizeof(Group_JitterBuffer));

    if (q == nullptr) {
        return nullptr;
    }

    Group_JBuf_Slot *queue = (Group_JBuf_Slot *)calloc(size, sizeof(Group_JBuf_Slot));

    if (queue == nullptr) {
        free(q);
        return nullptr;
    }

    TOX_SET(q->queue, q->size, queue, size);
    q->capacity = capacity;
    return q;
}

static void group_jbuf_clear(Group_JitterBuffer *_Nonnull q)
{
    if (q->queue == nullptr || q->size == 0) {
        return;
    }

    while (q->bottom != q->top) {
        const uint32_t idx = q->bottom % q->size;
        clear_slot(&q->queue[idx]);
        ++q->bottom;
    }
}

void group_jbuf_kill(Group_JitterBuffer *TOX_OWNED q)
{
    if (q == nullptr) {
        return;
    }

    if (q->queue != nullptr) {
        for (uint32_t i = 0; i < q->size; ++i) {
            clear_slot(&q->queue[i]);
        }
        Group_JBuf_Slot *queue = TOX_TAKE(q->queue);
        TOX_SET(q->queue, q->size, nullptr, 0);
        clear_slot(queue);
        free(queue);
    }

    free(q);
}

static Group_Audio_Packet *TOX_OWNED _Nullable alloc_audio_packet(
    uint16_t sequnum, const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    Group_Audio_Packet *pk = (Group_Audio_Packet *)calloc(1, sizeof(Group_Audio_Packet));

    if (pk == nullptr) {
        return nullptr;
    }

    if (length > 0) {
        uint8_t *buf = (uint8_t *)calloc(length, 1);
        if (buf == nullptr) {
            free(pk);
            return nullptr;
        }
        memcpy(buf, data, length);
        TOX_SET(pk->data, pk->length, buf, length);
    }

    pk->sequnum = sequnum;
    return pk;
}

int group_jbuf_write(Group_JitterBuffer *q, const Mono_Time *mono_time, uint16_t sequnum,
                     const uint8_t *TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (q->queue == nullptr || q->size == 0) {
        return -1;
    }

    const uint32_t num = sequnum % q->size;

    if (!mono_time_is_timeout(mono_time, q->last_queued_time, GROUP_JBUF_DEAD_SECONDS)) {
        if ((uint16_t)(sequnum - q->bottom) > (1U << 15)) {
            /* Drop old packet. */
            return -1;
        }
    }

    if ((uint16_t)(sequnum - q->bottom) > q->size) {
        Group_Audio_Packet *pk = alloc_audio_packet(sequnum, data, length);
        if (pk == nullptr) {
            return -1;
        }

        group_jbuf_clear(q);
        q->bottom = (uint16_t)(sequnum - q->capacity);
        Group_Audio_Packet *old = TOX_TAKE(q->queue[num].pkt);
        q->queue[num].pkt = pk;
        group_audio_packet_free(old);
        q->top = (uint16_t)(sequnum + 1U);
        q->last_queued_time = mono_time_get(mono_time);
        return 0;
    }

    if (q->queue[num].pkt != nullptr) {
        return -1;
    }

    Group_Audio_Packet *pk = alloc_audio_packet(sequnum, data, length);

    if (pk == nullptr) {
        return -1;
    }

    q->queue[num].pkt = pk;

    if ((uint16_t)(sequnum - q->bottom) >= (uint16_t)(q->top - q->bottom)) {
        q->top = (uint16_t)(sequnum + 1U);
    }

    q->last_queued_time = mono_time_get(mono_time);
    return 0;
}

Group_Audio_Packet *TOX_OWNED group_jbuf_read(Group_JitterBuffer *q, int *success)
{
    if (q->queue == nullptr || q->size == 0 || q->top == q->bottom) {
        *success = 0;
        return nullptr;
    }

    const uint32_t num = q->bottom % q->size;

    if (q->queue[num].pkt != nullptr) {
        Group_Audio_Packet *ret = TOX_TAKE(q->queue[num].pkt);
        ++q->bottom;
        *success = 1;
        return ret;
    }

    if ((uint16_t)(q->top - q->bottom) > q->capacity) {
        ++q->bottom;
        *success = 2;
        return nullptr;
    }

    *success = 0;
    return nullptr;
}
