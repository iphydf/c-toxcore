/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013-2015 Tox project.
 */
#ifndef C_TOXCORE_TOXAV_RTP_H
#define C_TOXCORE_TOXAV_RTP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../toxcore/attributes.h"
#include "../toxcore/logger.h"
#include "../toxcore/mono_time.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * RTPHeader serialised size in bytes.
 */
#define RTP_HEADER_SIZE 80U

/**
 * The largest packet RTP sends: the largest Tox custom packet,
 * @ref TOX_MAX_CUSTOM_PACKET_LENGTH.
 */
#define RTP_MAX_PACKET_SIZE 1373U

/**
 * Number of 32 bit padding fields between @ref RTPHeader::offset_lower and
 * everything before it.
 */
#define RTP_PADDING_FIELDS 11U

/**
 * Payload type identifier. Also used as rtp callback prefix.
 */
typedef enum RTP_Type {
    RTP_TYPE_AUDIO = 192,
    RTP_TYPE_VIDEO = 193,
} RTP_Type;

/**
 * A bit mask (up to 64 bits) specifying features of the current frame affecting
 * the behaviour of the decoder.
 */
typedef enum RTPFlags {
    /**
     * Support frames larger than 64KiB. The full 32 bit length and offset are
     * set in @ref RTPHeader::data_length_full and @ref RTPHeader::offset_full.
     */
    RTP_LARGE_FRAME = 1 << 0,
    /**
     * Whether the packet is part of a key frame.
     */
    RTP_KEY_FRAME = 1 << 1,
} RTPFlags;

struct RTPHeader {
    /* Standard RTP header */
    unsigned ve: 2; /* Version has only 2 bits! */
    unsigned pe: 1; /* Padding */
    unsigned xe: 1; /* Extra header */
    unsigned cc: 4; /* Contributing sources count */

    unsigned ma: 1; /* Marker */
    unsigned pt: 7; /* Payload type */

    uint16_t sequnum;
    uint32_t timestamp;
    uint32_t ssrc;

    /* Non-standard Tox-specific fields */
    uint64_t flags;
    uint32_t offset_full;
    uint32_t data_length_full;
    uint32_t received_length_full;
    uint16_t offset_lower;
    uint16_t data_length_lower;
};

typedef struct RTPHeader RTPHeader;
typedef struct RTPMessage RTPMessage;
typedef struct RTPSession RTPSession;

#define USED_RTP_WORKBUFFER_COUNT 3U
#define DISMISS_FIRST_LOST_VIDEO_PACKET_COUNT 10U
#define RTP_MAX_DELIVERED_FRAMES (USED_RTP_WORKBUFFER_COUNT + 2U)

typedef struct RTP_Receive_Result {
    RTPMessage *TOX_OWNED _Nullable frames[RTP_MAX_DELIVERED_FRAMES];
    uint8_t frame_count;
    uint32_t bwc_recv_bytes;
    uint32_t bwc_lost_bytes;
} RTP_Receive_Result;

typedef struct RTP_Packet_Sender {
    uint8_t payload_type;
    struct RTPHeader header;
    uint32_t sent;
    uint32_t total_len;
    bool done;
} RTP_Packet_Sender;

/* RTPMessage accessors and destructor */
void rtp_message_free(RTPMessage *TOX_OWNED _Nullable msg);
const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(*out_size) rtp_message_data(
    const RTPMessage *_Nonnull msg, uint32_t *_Nonnull out_size);
uint32_t rtp_message_len(const RTPMessage *_Nonnull msg);
/** Number of bytes allocated for the data. */
uint32_t rtp_message_data_size(const RTPMessage *_Nonnull msg);
uint8_t rtp_message_pt(const RTPMessage *_Nonnull msg);
uint16_t rtp_message_sequnum(const RTPMessage *_Nonnull msg);
uint32_t rtp_message_timestamp(const RTPMessage *_Nonnull msg);
uint64_t rtp_message_flags(const RTPMessage *_Nonnull msg);
uint32_t rtp_message_data_length_full(const RTPMessage *_Nonnull msg);

void rtp_receive_result_cleanup(RTP_Receive_Result *TOX_EMPTIES _Nonnull res);

/* RTPSession accessors */
bool rtp_session_is_receiving_active(const RTPSession *_Nullable session);
uint32_t rtp_session_get_ssrc(const RTPSession *_Nonnull session);
void rtp_session_set_ssrc(RTPSession *_Nonnull session, uint32_t ssrc);

void rtp_receive_packet(RTPSession *_Nonnull session, const Logger *_Nonnull log,
                        const uint8_t *_Nonnull TOX_COUNTED_BY(length) data, size_t length,
                        RTP_Receive_Result *_Nonnull out_result);

/**
 * Serialise an RTPHeader to bytes to be sent over the network.
 */
size_t rtp_header_pack(uint8_t rdata[_Nonnull RTP_HEADER_SIZE], const struct RTPHeader *_Nonnull header);

/**
 * Deserialise an RTPHeader from bytes received over the network.
 */
size_t rtp_header_unpack(const uint8_t data[_Nonnull RTP_HEADER_SIZE], struct RTPHeader *_Nonnull header);

RTPSession *TOX_OWNED _Nullable rtp_new(const Logger *_Nonnull log, int payload_type);
void rtp_kill(const Logger *_Nullable log, RTPSession *TOX_OWNED _Nullable session);
void rtp_allow_receiving_mark(RTPSession *_Nullable session);
void rtp_stop_receiving_mark(RTPSession *_Nullable session);

/**
 * Initialise an RTP packet chunk sender for a frame of `length` bytes.
 */
bool rtp_send_begin(RTPSession *_Nullable session, const Mono_Time *_Nullable mono_time,
                    uint32_t length, bool is_keyframe, RTP_Packet_Sender *_Nonnull sender);

/**
 * Produce the next packet into `out_packet` (`*out_length` bytes).
 * Returns true while a packet was produced, false when finished.
 */
bool rtp_send_next_packet(RTP_Packet_Sender *_Nonnull sender,
                          const uint8_t *_Nullable TOX_COUNTED_BY_OR_NULL(data_length) data,
                          uint32_t data_length,
                          uint8_t out_packet[_Nonnull RTP_MAX_PACKET_SIZE],
                          uint16_t *_Nonnull out_length);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXAV_RTP_H */
