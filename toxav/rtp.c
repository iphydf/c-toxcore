/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013-2015 Tox project.
 */
#include "rtp.h"

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include <sodium.h>

#include "../toxcore/ccompat.h"
#include "../toxcore/logger.h"
#include "../toxcore/mono_time.h"
#include "../toxcore/net.h"

/**
 * Maximum size of a single RTP frame in bytes.
 */
#define MAX_RTP_FRAME_SIZE (32U * 1024U * 1024U)

/** Number of payload bytes that fit in one packet. */
#define RTP_MAX_PIECE_SIZE (RTP_MAX_PACKET_SIZE - (RTP_HEADER_SIZE + 1U))

struct RTPMessage {
    uint32_t len;
    struct RTPHeader header;
    uint32_t data_size;
    uint8_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(data_size) data;
};

struct RTPWorkBuffer {
    bool is_keyframe;
    uint32_t received_len;
    struct RTPMessage *TOX_OWNED _Nullable buf;
};

struct RTPWorkBufferList {
    uint8_t next_free_entry;
    struct RTPWorkBuffer work_buffer[USED_RTP_WORKBUFFER_COUNT];

    // The last frame that we decoded, if there is one.
    bool has_last_frame;
    uint16_t last_sequnum;
    uint32_t last_timestamp;
};

struct RTPSession {
    uint8_t  payload_type;
    uint16_t sequnum;      /* Sending sequence number */
    uint16_t rsequnum;     /* Receiving sequence number */
    uint32_t rtimestamp;
    uint32_t ssrc;
    struct RTPMessage *TOX_OWNED _Nullable mp; /* Expected parted message */
    struct RTPWorkBufferList work_buffer_list;
    uint8_t  first_packets_counter; /* dismiss first few lost video packets */
    bool rtp_receive_active;
};

void rtp_message_free(RTPMessage *TOX_OWNED msg)
{
    if (msg == nullptr) {
        return;
    }

    uint8_t *data = TOX_TAKE(msg->data);
    TOX_SET(msg->data, msg->data_size, nullptr, 0);
    free(data);
    free(msg);
}

const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(*out_size) rtp_message_data(const RTPMessage *msg, uint32_t *out_size)
{
    *out_size = msg->data_size;
    return msg->data;
}

uint32_t rtp_message_len(const RTPMessage *msg)
{
    return msg->len;
}

uint32_t rtp_message_data_size(const RTPMessage *msg)
{
    return msg->data_size;
}

uint8_t rtp_message_pt(const RTPMessage *msg)
{
    return (uint8_t)msg->header.pt;
}

uint16_t rtp_message_sequnum(const RTPMessage *msg)
{
    return msg->header.sequnum;
}

uint32_t rtp_message_timestamp(const RTPMessage *msg)
{
    return msg->header.timestamp;
}

uint64_t rtp_message_flags(const RTPMessage *msg)
{
    return msg->header.flags;
}

uint32_t rtp_message_data_length_full(const RTPMessage *msg)
{
    return msg->header.data_length_full;
}

void rtp_receive_result_cleanup(RTP_Receive_Result *TOX_EMPTIES res)
{
    res->frame_count = 0;
    res->bwc_recv_bytes = 0;
    res->bwc_lost_bytes = 0;

    for (uint8_t i = 0; i < RTP_MAX_DELIVERED_FRAMES; ++i) {
        rtp_message_free(TOX_TAKE(res->frames[i]));
    }
}

bool rtp_session_is_receiving_active(const RTPSession *session)
{
    if (session == nullptr) {
        return false;
    }
    return session->rtp_receive_active;
}

uint32_t rtp_session_get_ssrc(const RTPSession *session)
{
    return session->ssrc;
}

void rtp_session_set_ssrc(RTPSession *session, uint32_t ssrc)
{
    session->ssrc = ssrc;
}

#define VIDEO_KEEP_KEYFRAME_IN_BUFFER_FOR_MS 15U

static void push_delivered_frame(RTP_Receive_Result *_Nonnull res, struct RTPMessage *TOX_OWNED _Nullable msg)
{
    if (msg == nullptr) {
        return;
    }

    if (res->frame_count >= RTP_MAX_DELIVERED_FRAMES) {
        rtp_message_free(msg);
        return;
    }

    const uint8_t idx = res->frame_count;
    rtp_message_free(TOX_TAKE(res->frames[idx]));
    res->frames[idx] = msg;
    ++res->frame_count;
}

/** Allocate a message with room for `data_size` bytes, not including the header. */
static struct RTPMessage *TOX_OWNED _Nullable alloc_message(const struct RTPHeader *_Nonnull header, uint32_t data_size)
{
    struct RTPMessage *msg = (struct RTPMessage *)calloc(1, sizeof(struct RTPMessage));

    if (msg == nullptr) {
        return nullptr;
    }

    if (data_size > 0) {
        uint8_t *buf = (uint8_t *)calloc(data_size, 1);
        if (buf == nullptr) {
            free(msg);
            return nullptr;
        }
        TOX_SET(msg->data, msg->data_size, buf, data_size);
    }

    msg->header = *header;
    return msg;
}

/**
 * Copy a part of a message to its place in `msg`.
 *
 * @retval false if the part doesn't fit. Nothing is copied then.
 */
static bool message_put(struct RTPMessage *_Nonnull msg, uint32_t offset,
                        const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, uint16_t length)
{
    if (offset > msg->data_size || length > msg->data_size - offset) {
        return false;
    }

    if (length == 0) {
        return true;
    }

    if (msg->data == nullptr) {
        return false;
    }

    memcpy(&msg->data[offset], data, length);
    return true;
}

/** Create a message with room for `data_size` bytes, and put its first received part at `offset`. */
static struct RTPMessage *TOX_OWNED _Nullable new_message(
    const Logger *_Nonnull log, const struct RTPHeader *_Nonnull header, uint32_t data_size,
    uint32_t offset, const uint8_t *_Nonnull TOX_COUNTED_BY(data_length) data, uint16_t data_length)
{
    struct RTPMessage *msg = alloc_message(header, data_size);

    if (msg == nullptr) {
        LOGGER_WARNING(log, "Could not allocate RTPMessage buffer");
        return nullptr;
    }

    if (!message_put(msg, offset, data, data_length)) {
        LOGGER_WARNING(log, "Packet too long for buffer: offset %u + len %u > total %u",
                       (unsigned)offset, (unsigned)data_length, (unsigned)data_size);
        rtp_message_free(msg);
        return nullptr;
    }

    msg->len = data_length; // result without header
    return msg;
}

#define GET_SLOT_RESULT_DROP_OLDEST_SLOT (-1)
#define GET_SLOT_RESULT_DROP_INCOMING (-2)

static int8_t get_slot(const Logger *_Nonnull log, struct RTPWorkBufferList *_Nonnull wkbl, bool is_keyframe,
                       const struct RTPHeader *_Nonnull header, bool is_multipart)
{
    if (is_multipart) {
        for (uint8_t i = 0; i < wkbl->next_free_entry && i < USED_RTP_WORKBUFFER_COUNT; ++i) {
            const struct RTPWorkBuffer *slot = &wkbl->work_buffer[i];

            if (slot->buf != nullptr && slot->buf->header.sequnum == header->sequnum && slot->buf->header.timestamp == header->timestamp) {
                return (int8_t)i;
            }
        }
    }

    if (wkbl->next_free_entry < USED_RTP_WORKBUFFER_COUNT) {
        if (wkbl->next_free_entry > 0) {
            const struct RTPWorkBuffer *slot = &wkbl->work_buffer[wkbl->next_free_entry - 1U];

            if (slot->buf != nullptr && slot->buf->header.timestamp > header->timestamp) {
                LOGGER_DEBUG(log, "workbuffer:2:timestamp too old");
                return GET_SLOT_RESULT_DROP_INCOMING;
            }
        }

        return (int8_t)wkbl->next_free_entry;
    }

    if (is_keyframe) {
        return GET_SLOT_RESULT_DROP_OLDEST_SLOT;
    }

    const struct RTPWorkBuffer *slot = &wkbl->work_buffer[0];

    if (!slot->is_keyframe) {
        return GET_SLOT_RESULT_DROP_OLDEST_SLOT;
    }

    if (slot->buf == nullptr || slot->received_len == slot->buf->header.data_length_full) {
        return GET_SLOT_RESULT_DROP_OLDEST_SLOT;
    }

    if (slot->buf->header.timestamp + VIDEO_KEEP_KEYFRAME_IN_BUFFER_FOR_MS <= header->timestamp) {
        return GET_SLOT_RESULT_DROP_OLDEST_SLOT;
    }

    LOGGER_INFO(log, "keep KEYFRAME in workbuffer");
    return GET_SLOT_RESULT_DROP_INCOMING;
}

static bool can_deliver_frame(const Logger *_Nonnull log, const struct RTPWorkBufferList *_Nonnull wkbl, uint8_t slot_id)
{
    if (wkbl->next_free_entry == 0) {
        return false;
    }

    if (wkbl->work_buffer[0].is_keyframe && slot_id != 0) {
        LOGGER_DEBUG(log, "can_deliver_frame: KEYFRAME waiting in slot 0");
        return false;
    }

    return true;
}

/** Remove an empty slot, and move all the entries after it one step up. */
static void remove_slot(struct RTPWorkBufferList *_Nonnull wkbl, uint8_t slot_id)
{
    if (slot_id >= USED_RTP_WORKBUFFER_COUNT) {
        return;
    }

    rtp_message_free(TOX_TAKE(wkbl->work_buffer[slot_id].buf));

    for (uint8_t i = slot_id; i + 1U < USED_RTP_WORKBUFFER_COUNT; ++i) {
        wkbl->work_buffer[i].is_keyframe = wkbl->work_buffer[i + 1U].is_keyframe;
        wkbl->work_buffer[i].received_len = wkbl->work_buffer[i + 1U].received_len;
        rtp_message_free(TOX_TAKE(wkbl->work_buffer[i].buf));
        wkbl->work_buffer[i].buf = TOX_TAKE(wkbl->work_buffer[i + 1U].buf);
    }

    wkbl->work_buffer[USED_RTP_WORKBUFFER_COUNT - 1U].is_keyframe = false;
    wkbl->work_buffer[USED_RTP_WORKBUFFER_COUNT - 1U].received_len = 0;
    rtp_message_free(TOX_TAKE(wkbl->work_buffer[USED_RTP_WORKBUFFER_COUNT - 1U].buf));

    if (wkbl->next_free_entry > 0) {
        --wkbl->next_free_entry;
    }
}

static bool fill_data_into_slot(const Logger *_Nonnull log, struct RTPWorkBufferList *_Nonnull wkbl,
                                const uint8_t slot_id, const struct RTPHeader *_Nonnull header,
                                const uint8_t *_Nonnull TOX_COUNTED_BY(incoming_data_length) incoming_data,
                                uint16_t incoming_data_length)
{
    if (slot_id >= USED_RTP_WORKBUFFER_COUNT) {
        return false;
    }

    struct RTPWorkBuffer *const slot = &wkbl->work_buffer[slot_id];

    if (slot->buf == nullptr) {
        if (header->data_length_full > MAX_RTP_FRAME_SIZE) {
            LOGGER_WARNING(log, "RTP frame too large: %u > %u", (unsigned)header->data_length_full, (unsigned)MAX_RTP_FRAME_SIZE);
            return false;
        }

        struct RTPMessage *msg = alloc_message(header, header->data_length_full);

        if (msg == nullptr) {
            LOGGER_ERROR(log, "Out of memory while trying to allocate for frame of size %u",
                         (unsigned)header->data_length_full);
            return false;
        }

        msg->len = 0;

        slot->buf = msg;
        slot->is_keyframe = (header->flags & RTP_KEY_FRAME) != 0;
        slot->received_len = 0;

        wkbl->next_free_entry = (uint8_t)(slot_id + 1U);
    } else {
        if (slot->buf->header.data_length_full != header->data_length_full) {
            LOGGER_WARNING(log, "Received packet with different length than previous packets in same frame: %u != %u",
                           header->data_length_full, slot->buf->header.data_length_full);
            return false;
        }
    }

    if (!message_put(slot->buf, header->offset_full, incoming_data, incoming_data_length)) {
        LOGGER_ERROR(log, "Packet too long for buffer: offset %u + len %u > total %u",
                     (unsigned)header->offset_full, (unsigned)incoming_data_length, (unsigned)header->data_length_full);
        return false;
    }

    slot->received_len += incoming_data_length;
    slot->buf->header.received_length_full = slot->received_len;

    return slot->received_len == header->data_length_full;
}

static void update_bwc_values(const Logger *_Nonnull log, RTPSession *_Nonnull session,
                              const struct RTPMessage *_Nonnull msg, RTP_Receive_Result *_Nonnull out_result)
{
    if (session->first_packets_counter < DISMISS_FIRST_LOST_VIDEO_PACKET_COUNT) {
        ++session->first_packets_counter;
    } else {
        const uint32_t data_length_full = msg->header.data_length_full; // without header
        const uint32_t received_length_full = msg->header.received_length_full; // without header
        out_result->bwc_recv_bytes += data_length_full;

        if (received_length_full < data_length_full) {
            LOGGER_DEBUG(log, "BWC: full length=%u received length=%u", data_length_full, received_length_full);
            out_result->bwc_lost_bytes += data_length_full - received_length_full;
        }
    }
}

static bool is_too_late(const struct RTPWorkBufferList *_Nonnull wkbl, const struct RTPHeader *_Nonnull header)
{
    if (!wkbl->has_last_frame) {
        return false;
    }

    const uint32_t age = wkbl->last_timestamp - header->timestamp;

    if (age == 0) {
        return (int16_t)(wkbl->last_sequnum - header->sequnum) >= 0;
    }

    return age <= INT32_MAX;
}

static void deliver_frame(const Logger *_Nonnull log, RTPSession *_Nonnull session, uint8_t slot_id,
                          RTP_Receive_Result *_Nonnull out_result)
{
    if (slot_id >= USED_RTP_WORKBUFFER_COUNT) {
        return;
    }

    if (!can_deliver_frame(log, &session->work_buffer_list, slot_id)) {
        return;
    }

    struct RTPMessage *msg = TOX_TAKE(session->work_buffer_list.work_buffer[slot_id].buf);

    if (msg != nullptr) {
        session->work_buffer_list.has_last_frame = true;
        session->work_buffer_list.last_sequnum = msg->header.sequnum;
        session->work_buffer_list.last_timestamp = msg->header.timestamp;

        msg->len = msg->data_size;
        LOGGER_DEBUG(log, "deliver_frame: slot=%u len=%u", (unsigned)slot_id, (unsigned)msg->len);
        update_bwc_values(log, session, msg, out_result);
        push_delivered_frame(out_result, msg);
    }

    remove_slot(&session->work_buffer_list, slot_id);
}

static int handle_video_packet(const Logger *_Nonnull log, RTPSession *_Nonnull session,
                               const struct RTPHeader *_Nonnull header,
                               const uint8_t *_Nonnull TOX_COUNTED_BY(incoming_data_length) incoming_data,
                               uint16_t incoming_data_length, RTP_Receive_Result *_Nonnull out_result)
{
    if (incoming_data_length == 0) {
        return -1;
    }

    const uint32_t full_frame_length = header->data_length_full;

    if (is_too_late(&session->work_buffer_list, header)) {
        LOGGER_DEBUG(log, "packet is too late");
        return -1;
    }

    const bool is_keyframe = (header->flags & RTP_KEY_FRAME) != 0;

    LOGGER_DEBUG(log, "wkbl->next_free_entry:003=%d", session->work_buffer_list.next_free_entry);

    const bool is_multipart = full_frame_length != incoming_data_length;

    int8_t slot_id = get_slot(log, &session->work_buffer_list, is_keyframe, header, is_multipart);
    LOGGER_DEBUG(log, "slot num=%d", slot_id);

    if (slot_id == GET_SLOT_RESULT_DROP_INCOMING) {
        return -1;
    }

    if (slot_id == GET_SLOT_RESULT_DROP_OLDEST_SLOT) {
        LOGGER_DEBUG(log, "there was no free slot, so we process the oldest frame");
        deliver_frame(log, session, 0, out_result);

        slot_id = get_slot(log, &session->work_buffer_list, is_keyframe, header, false);

        if (slot_id < 0) {
            return -1;
        }
    }

    LOGGER_DEBUG(log, "fill_data_into_slot.1");

    if (!fill_data_into_slot(
                log,
                &session->work_buffer_list,
                (uint8_t)slot_id,
                header,
                incoming_data,
                incoming_data_length)) {
        return -1;
    }

    while (slot_id > 0 && !session->work_buffer_list.work_buffer[0].is_keyframe) {
        deliver_frame(log, session, 0, out_result);
        --slot_id;
    }

    deliver_frame(log, session, (uint8_t)slot_id, out_result);
    return 0;
}

void rtp_receive_packet(RTPSession *session, const Logger *log,
                        const uint8_t *TOX_COUNTED_BY(length) data, size_t length,
                        RTP_Receive_Result *out_result)
{
    rtp_receive_result_cleanup(out_result);

    if (length < RTP_HEADER_SIZE + 1U || length > UINT16_MAX) {
        LOGGER_WARNING(log, "Invalid length of received buffer!");
        return;
    }

    const uint8_t packet_type = data[0];
    const uint16_t payload_size = (uint16_t)(length - 1U);
    const uint16_t body_size = (uint16_t)(payload_size - RTP_HEADER_SIZE);

    uint8_t hdr_bytes[RTP_HEADER_SIZE];
    memcpy(hdr_bytes, &data[1], RTP_HEADER_SIZE);

    struct RTPHeader header = {0};
    rtp_header_unpack(hdr_bytes, &header);

    if (header.pt != packet_type % 128U) {
        LOGGER_WARNING(log, "RTPHeader packet type and Tox protocol packet type did not agree: %u != %u",
                       (unsigned)header.pt, (unsigned)(packet_type % 128U));
        return;
    }

    if (header.pt != session->payload_type % 128U) {
        LOGGER_WARNING(log, "RTPHeader packet type does not match this session's payload type: %u != %u",
                       (unsigned)header.pt, (unsigned)(session->payload_type % 128U));
        return;
    }

    if ((header.flags & RTP_LARGE_FRAME) != 0 && header.offset_full >= header.data_length_full) {
        LOGGER_ERROR(log, "Invalid video packet: frame offset (%u) >= full frame length (%u)",
                     (unsigned)header.offset_full, (unsigned)header.data_length_full);
        return;
    }

    if (header.offset_lower >= header.data_length_lower) {
        LOGGER_ERROR(log, "Invalid old protocol video packet: frame offset (%u) >= full frame length (%u)",
                     (unsigned)header.offset_lower, (unsigned)header.data_length_lower);
        return;
    }

    LOGGER_DEBUG(log, "header.pt %u, video %u", (unsigned)header.pt, (unsigned)(RTP_TYPE_VIDEO % 128U));

    if ((header.flags & RTP_LARGE_FRAME) != 0 && header.pt == (RTP_TYPE_VIDEO % 128U)) {
        handle_video_packet(log, session, &header, &data[1U + RTP_HEADER_SIZE], body_size, out_result);
        return;
    }

    // Old 16-bit protocol
    if (header.data_length_lower == body_size) {
        session->rsequnum = header.sequnum;
        session->rtimestamp = header.timestamp;
        out_result->bwc_recv_bytes += payload_size;

        if (session->mp != nullptr) {
            push_delivered_frame(out_result, TOX_TAKE(session->mp));
        }

        struct RTPMessage *msg = new_message(log, &header, body_size, 0, &data[1U + RTP_HEADER_SIZE], body_size);

        if (msg != nullptr) {
            push_delivered_frame(out_result, msg);
        }

        return;
    }

    // Multipart message
    bool start_new_multipart = false;

    if (session->mp != nullptr) {
        if (session->mp->header.sequnum == header.sequnum &&
                session->mp->header.timestamp == header.timestamp) {
            if (session->mp->data_size - session->mp->len < (uint32_t)body_size ||
                    !message_put(session->mp, header.offset_lower, &data[1U + RTP_HEADER_SIZE], body_size)) {
                LOGGER_WARNING(log, "Corruption on the stream: multipart audio packet does not fit");
                return;
            }

            session->mp->len += body_size;
            const bool complete = session->mp->len == session->mp->data_size;
            out_result->bwc_recv_bytes += payload_size;

            if (complete) {
                push_delivered_frame(out_result, TOX_TAKE(session->mp));
            }
            return;
        } else {
            if (session->mp->header.timestamp > header.timestamp) {
                return;
            }

            push_delivered_frame(out_result, TOX_TAKE(session->mp));
            start_new_multipart = true;
        }
    } else {
        start_new_multipart = true;
    }

    if (start_new_multipart) {
        if ((uint32_t)(header.data_length_lower - header.offset_lower) < body_size) {
            LOGGER_WARNING(log, "Packet too long for buffer: offset %u + len %u > total %u",
                           (unsigned)header.offset_lower, (unsigned)body_size,
                           (unsigned)header.data_length_lower);
            return;
        }

        session->rsequnum = header.sequnum;
        session->rtimestamp = header.timestamp;
        out_result->bwc_recv_bytes += payload_size;

        struct RTPMessage *new_mp = new_message(log, &header, header.data_length_lower, header.offset_lower,
                                                &data[1U + RTP_HEADER_SIZE], body_size);
        rtp_message_free(TOX_TAKE(session->mp));
        session->mp = new_mp;

        if (session->mp == nullptr) {
            LOGGER_WARNING(log, "new_message() returned a null pointer");
            return;
        }
    }
}

size_t rtp_header_pack(uint8_t rdata[RTP_HEADER_SIZE], const struct RTPHeader *header)
{
    size_t offset = 0;
    rdata[offset] = (uint8_t)(((header->ve & 3U) << 6)
                              | ((header->pe & 1U) << 5)
                              | ((header->xe & 1U) << 4)
                              | (header->cc & 0xfU));
    ++offset;
    rdata[offset] = (uint8_t)(((header->ma & 1U) << 7)
                              | (header->pt & 0x7fU));
    ++offset;

    offset += net_pack_u16(&rdata[offset], header->sequnum);
    offset += net_pack_u32(&rdata[offset], header->timestamp);
    offset += net_pack_u32(&rdata[offset], header->ssrc);
    offset += net_pack_u64(&rdata[offset], header->flags);
    offset += net_pack_u32(&rdata[offset], header->offset_full);
    offset += net_pack_u32(&rdata[offset], header->data_length_full);
    offset += net_pack_u32(&rdata[offset], header->received_length_full);

    for (size_t i = 0; i < RTP_PADDING_FIELDS; ++i) {
        offset += net_pack_u32(&rdata[offset], 0);
    }

    offset += net_pack_u16(&rdata[offset], header->offset_lower);
    offset += net_pack_u16(&rdata[offset], header->data_length_lower);
    assert(offset == RTP_HEADER_SIZE);
    return offset;
}

size_t rtp_header_unpack(const uint8_t data[RTP_HEADER_SIZE], struct RTPHeader *header)
{
    size_t offset = 0;
    header->ve = (data[offset] >> 6) & 3U;
    header->pe = (data[offset] >> 5) & 1U;
    header->xe = (data[offset] >> 4) & 1U;
    header->cc = data[offset] & 0xfU;
    ++offset;

    header->ma = (data[offset] >> 7) & 1U;
    header->pt = data[offset] & 0x7fU;
    ++offset;

    offset += net_unpack_u16(&data[offset], &header->sequnum);
    offset += net_unpack_u32(&data[offset], &header->timestamp);
    offset += net_unpack_u32(&data[offset], &header->ssrc);
    offset += net_unpack_u64(&data[offset], &header->flags);
    offset += net_unpack_u32(&data[offset], &header->offset_full);
    offset += net_unpack_u32(&data[offset], &header->data_length_full);
    offset += net_unpack_u32(&data[offset], &header->received_length_full);

    offset += sizeof(uint32_t) * RTP_PADDING_FIELDS;

    offset += net_unpack_u16(&data[offset], &header->offset_lower);
    offset += net_unpack_u16(&data[offset], &header->data_length_lower);
    assert(offset == RTP_HEADER_SIZE);
    return offset;
}

static uint32_t rtp_random_u32(void)
{
    return randombytes_random();
}

RTPSession *TOX_OWNED rtp_new(const Logger *log, int payload_type)
{
    RTPSession *session = (RTPSession *)calloc(1, sizeof(RTPSession));

    if (session == nullptr) {
        LOGGER_WARNING(log, "Alloc failed! Program might misbehave!");
        return nullptr;
    }

    session->work_buffer_list.next_free_entry = 0;
    session->ssrc = payload_type == RTP_TYPE_VIDEO ? 0U : rtp_random_u32();
    session->payload_type = (uint8_t)payload_type;
    session->rtp_receive_active = true;
    session->first_packets_counter = 1;

    return session;
}

void rtp_kill(const Logger *_Nullable log, RTPSession *TOX_OWNED session)
{
    if (session == nullptr) {
        if (log != nullptr) {
            LOGGER_WARNING(log, "No session");
        }
        return;
    }

    if (log != nullptr) {
        LOGGER_DEBUG(log, "Terminated RTP session V3 work_buffer_list.next_free_entry: %d",
                     (int)session->work_buffer_list.next_free_entry);
    }

    for (uint8_t i = 0; i < USED_RTP_WORKBUFFER_COUNT; ++i) {
        rtp_message_free(TOX_TAKE(session->work_buffer_list.work_buffer[i].buf));
    }
    rtp_message_free(TOX_TAKE(session->mp));
    free(session);
}

void rtp_allow_receiving_mark(RTPSession *session)
{
    if (session != nullptr) {
        session->rtp_receive_active = true;
    }
}

void rtp_stop_receiving_mark(RTPSession *session)
{
    if (session != nullptr) {
        session->rtp_receive_active = false;
    }
}

static struct RTPHeader rtp_default_header(const RTPSession *_Nonnull session,
        const Mono_Time *_Nullable mono_time, uint32_t length, bool is_keyframe)
{
    uint16_t length_safe = (uint16_t)length;

    if (length > UINT16_MAX) {
        length_safe = UINT16_MAX;
    }

    struct RTPHeader header = {0};

    if (is_keyframe) {
        header.flags |= RTP_KEY_FRAME;
    }

    if (session->payload_type == RTP_TYPE_VIDEO) {
        header.flags |= RTP_LARGE_FRAME;
    }

    header.ve = 2;
    header.pe = 0;
    header.xe = 0;
    header.cc = 0;
    header.ma = 0;
    header.pt = session->payload_type % 128U;
    header.sequnum = session->sequnum;
    header.timestamp = mono_time != nullptr ? (uint32_t)current_time_monotonic(mono_time) : 0U;
    header.ssrc = session->ssrc;
    header.offset_lower = 0;
    header.data_length_lower = length_safe;
    header.data_length_full = length;
    header.offset_full = 0;

    return header;
}

bool rtp_send_begin(RTPSession *session, const Mono_Time *mono_time,
                    uint32_t length, bool is_keyframe, RTP_Packet_Sender *sender)
{
    *sender = (RTP_Packet_Sender) {
        0
    };

    if (session == nullptr) {
        sender->done = true;
        return false;
    }

    sender->payload_type = session->payload_type;
    sender->header = rtp_default_header(session, mono_time, length, is_keyframe);
    sender->sent = 0;
    sender->total_len = length;
    sender->done = false;

    ++session->sequnum;
    return true;
}

bool rtp_send_next_packet(RTP_Packet_Sender *sender,
                          const uint8_t *TOX_COUNTED_BY_OR_NULL(data_length) data,
                          uint32_t data_length,
                          uint8_t out_packet[RTP_MAX_PACKET_SIZE],
                          uint16_t *out_length)
{
    *out_length = 0;

    if (sender->done) {
        return false;
    }

    const uint32_t effective_total = sender->total_len < data_length ? sender->total_len : data_length;
    const uint32_t remaining = sender->sent <= effective_total ? effective_total - sender->sent : 0U;
    const uint16_t piece = remaining > RTP_MAX_PIECE_SIZE ? (uint16_t)RTP_MAX_PIECE_SIZE : (uint16_t)remaining;

    out_packet[0] = sender->payload_type;

    uint8_t hdr_bytes[RTP_HEADER_SIZE];
    rtp_header_pack(hdr_bytes, &sender->header);
    memcpy(&out_packet[1], hdr_bytes, RTP_HEADER_SIZE);

    if (piece > 0 && data != nullptr) {
        memcpy(&out_packet[1U + RTP_HEADER_SIZE], &data[sender->sent], piece);
    }

    *out_length = (uint16_t)(piece + RTP_HEADER_SIZE + 1U);

    sender->sent += piece;
    sender->header.offset_lower = (uint16_t)sender->sent;
    sender->header.offset_full = sender->sent;

    if (sender->sent >= effective_total) {
        sender->done = true;
    }

    return true;
}
