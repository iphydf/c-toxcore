/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013-2015 Tox project.
 */
#ifndef C_TOXCORE_TOXAV_VIDEO_H
#define C_TOXCORE_TOXAV_VIDEO_H

#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>

#include "../toxcore/attributes.h"
#include "../toxcore/logger.h"
#include "../toxcore/mono_time.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct VCSession VCSession;

#define VC_EFLAG_NONE 0
#define VC_EFLAG_FORCE_KF (1 << 0)

struct RTPMessage;

typedef struct VC_Decoded_Image {
    uint16_t width;
    uint16_t height;
    int32_t ystride;
    int32_t ustride;
    int32_t vstride;
    uint32_t y_size;
    uint32_t u_size;
    uint32_t v_size;
    uint8_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(y_size) y;
    uint8_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(u_size) u;
    uint8_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(v_size) v;
} VC_Decoded_Image;

void vc_decoded_image_cleanup(VC_Decoded_Image *TOX_EMPTIES _Nonnull img);

VCSession *TOX_OWNED _Nullable vc_new(const Logger *_Nonnull log, const Mono_Time *_Nonnull mono_time,
                                      uint32_t friend_number);
void vc_kill(VCSession *TOX_OWNED _Nullable vc, const Logger *_Nullable log);

/**
 * Decode the next queued video packet (if any) and copy out the decoded YUV420
 * planes into `out_img`. Returns true if an image was produced.
 */
bool vc_decode_next(VCSession *_Nonnull vc, const Logger *_Nonnull log,
                    VC_Decoded_Image *_Nonnull out_img);

/** Always consumes `msg`. */
int vc_queue_message(VCSession *_Nullable vc, const Logger *_Nonnull log,
                     struct RTPMessage *TOX_OWNED _Nullable msg);

int vc_reconfigure_encoder(VCSession *_Nullable vc, const Logger *_Nonnull log,
                           uint32_t bit_rate, uint16_t width, uint16_t height, int16_t kf_max_dist);

int vc_encode(VCSession *_Nonnull vc, const Logger *_Nonnull log,
              uint16_t width, uint16_t height,
              const uint8_t *_Nonnull TOX_COUNTED_BY((size_t)width * height) y,
              const uint8_t *_Nonnull TOX_COUNTED_BY((size_t)(width / 2U) * (height / 2U)) u,
              const uint8_t *_Nonnull TOX_COUNTED_BY((size_t)(width / 2U) * (height / 2U)) v,
              int encode_flags);

typedef struct VC_Encoded_Packet {
    uint8_t *TOX_OWNED _Nullable TOX_COUNTED_BY_OR_NULL(size) data;
    uint32_t size;
    bool is_keyframe;
} VC_Encoded_Packet;

void vc_encoded_packet_cleanup(VC_Encoded_Packet *TOX_EMPTIES _Nonnull pkt);

int vc_get_cx_data(VCSession *_Nonnull vc, VC_Encoded_Packet *_Nonnull out_pkt);
uint32_t vc_get_lcfd(VCSession *_Nonnull vc);

/** Returns true if there are frames that we haven't decoded yet. */
bool vc_has_frame(VCSession *_Nonnull vc);
void vc_lock_queue(VCSession *_Nonnull vc);
void vc_unlock_queue(VCSession *_Nonnull vc);
void vc_increment_frame_counter(VCSession *_Nonnull vc);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* C_TOXCORE_TOXAV_VIDEO_H */
