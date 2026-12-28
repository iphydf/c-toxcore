/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2016-2026 The TokTok team.
 * Copyright © 2013-2015 Tox project.
 */
#include "video.h"

#include <vpx/vpx_decoder.h>
#include <vpx/vpx_encoder.h>
#include <vpx/vpx_image.h>

#include <vpx/vp8cx.h>
#include <vpx/vp8dx.h>

#include <assert.h>
#include <stdlib.h>
#include <string.h>

#include "rtp.h"

#include "../toxcore/attributes.h"
#include "../toxcore/ccompat.h"
#include "../toxcore/logger.h"
#include "../toxcore/mono_time.h"
#include "../toxcore/util.h"

#define VIDEO_DECODE_BUFFER_SIZE 5U

struct VideoQueue {
    struct RTPMessage *TOX_OWNED _Nullable messages[VIDEO_DECODE_BUFFER_SIZE];
    uint8_t next_read;
    uint8_t next_write;
};

static bool video_queue_empty(const struct VideoQueue *_Nonnull q)
{
    return q->messages[q->next_read % VIDEO_DECODE_BUFFER_SIZE] == nullptr;
}

static void video_queue_write(struct VideoQueue *_Nonnull q, struct RTPMessage *TOX_OWNED _Nonnull msg)
{
    const uint8_t num = (uint8_t)(q->next_write % VIDEO_DECODE_BUFFER_SIZE);

    if (q->messages[num] != nullptr) {
        rtp_message_free(TOX_TAKE(q->messages[num]));
        q->next_read = (uint8_t)((num + 1U) % VIDEO_DECODE_BUFFER_SIZE);
    }

    q->messages[num] = msg;
    q->next_write = (uint8_t)((num + 1U) % VIDEO_DECODE_BUFFER_SIZE);
}

static struct RTPMessage *TOX_OWNED _Nullable video_queue_read(struct VideoQueue *_Nonnull q)
{
    const uint8_t num = (uint8_t)(q->next_read % VIDEO_DECODE_BUFFER_SIZE);

    if (q->messages[num] == nullptr) {
        return nullptr;
    }

    struct RTPMessage *msg = TOX_TAKE(q->messages[num]);
    q->next_read = (uint8_t)((num + 1U) % VIDEO_DECODE_BUFFER_SIZE);
    return msg;
}

static void video_queue_clear(struct VideoQueue *_Nonnull q)
{
    for (uint8_t i = 0; i < VIDEO_DECODE_BUFFER_SIZE; ++i) {
        rtp_message_free(TOX_TAKE(q->messages[i]));
    }
}

struct VCSession {
    /* encoding */
    vpx_codec_ctx_t *TOX_OWNED _Nullable encoder;
    vpx_codec_enc_cfg_t encoder_cfg;
    uint32_t frame_counter;

    vpx_image_t raw_encoder_frame;
    bool raw_encoder_frame_allocated;

    /* decoding */
    vpx_codec_ctx_t *TOX_OWNED _Nullable decoder;
    struct VideoQueue queue;

    uint32_t linfts;
    uint32_t lcfd;

    uint32_t friend_number;

    pthread_mutex_t queue_mutex;

    vpx_codec_iter_t TOX_SINGLE _Nullable iter;
};

#define VP8E_SET_CPUUSED_VALUE 16
#define VIDEO_BITRATE_INITIAL_VALUE 5000U
#define VIDEO_MAX_FRAME_SIZE (10U * 1024U * 1024U)
#define VIDEO_MAX_RESOLUTION_LIMIT 4096U

static vpx_codec_iface_t *_Nonnull video_codec_decoder_interface(void)
{
    return vpx_codec_vp8_dx();
}
static vpx_codec_iface_t *_Nonnull video_codec_encoder_interface(void)
{
    return vpx_codec_vp8_cx();
}

#define VIDEO_CODEC_DECODER_MAX_WIDTH  800U
#define VIDEO_CODEC_DECODER_MAX_HEIGHT 600U
#define VPX_MAX_DIST_START 40U
#define VPX_MAX_ENCODER_THREADS 1U
#define VPX_MAX_DECODER_THREADS 4U
#define VIDEO_VP8_DECODER_POST_PROCESSING_ENABLED 0

void vc_decoded_image_cleanup(VC_Decoded_Image *TOX_EMPTIES img)
{
    img->width = 0;
    img->height = 0;
    img->ystride = 0;
    img->ustride = 0;
    img->vstride = 0;

    uint8_t *y = TOX_TAKE(img->y);
    TOX_SET(img->y, img->y_size, nullptr, 0);
    uint8_t *u = TOX_TAKE(img->u);
    TOX_SET(img->u, img->u_size, nullptr, 0);
    uint8_t *v = TOX_TAKE(img->v);
    TOX_SET(img->v, img->v_size, nullptr, 0);

    free(y);
    free(u);
    free(v);
}

void vc_encoded_packet_cleanup(VC_Encoded_Packet *TOX_EMPTIES pkt)
{
    pkt->is_keyframe = false;
    uint8_t *d = TOX_TAKE(pkt->data);
    TOX_SET(pkt->data, pkt->size, nullptr, 0);
    free(d);
}

static vpx_codec_err_t vc_init_encoder_cfg(const Logger *_Nonnull log, vpx_codec_enc_cfg_t *_Nonnull cfg,
        int16_t kf_max_dist)
{
    const vpx_codec_err_t rc = vpx_codec_enc_config_default(video_codec_encoder_interface(), cfg, 0);

    if (rc != VPX_CODEC_OK) {
        LOGGER_ERROR(log, "vc_init_encoder_cfg:Failed to get config: %s", vpx_codec_err_to_string(rc));
        return rc;
    }

    cfg->rc_target_bitrate = VIDEO_BITRATE_INITIAL_VALUE;
    cfg->g_w = VIDEO_CODEC_DECODER_MAX_WIDTH;
    cfg->g_h = VIDEO_CODEC_DECODER_MAX_HEIGHT;
    cfg->g_pass = VPX_RC_ONE_PASS;
    cfg->g_error_resilient = VPX_ERROR_RESILIENT_DEFAULT | VPX_ERROR_RESILIENT_PARTITIONS;
    cfg->g_lag_in_frames = 0;

    cfg->kf_min_dist = 0;
    cfg->kf_mode = VPX_KF_AUTO;
    cfg->rc_end_usage = VPX_VBR;

    if (kf_max_dist > 1) {
        cfg->kf_max_dist = (unsigned int)kf_max_dist;
        LOGGER_DEBUG(log, "kf_max_dist=%u (1)", cfg->kf_max_dist);
    } else {
        cfg->kf_max_dist = VPX_MAX_DIST_START;
        LOGGER_DEBUG(log, "kf_max_dist=%u (2)", cfg->kf_max_dist);
    }

    cfg->g_threads = VPX_MAX_ENCODER_THREADS;
    cfg->rc_resize_allowed = 1;
    cfg->rc_resize_up_thresh = 40;
    cfg->rc_resize_down_thresh = 5;

    return VPX_CODEC_OK;
}

VCSession *TOX_OWNED vc_new(const Logger *log, const Mono_Time *mono_time, uint32_t friend_number)
{
    VCSession *vc = (VCSession *)calloc(1, sizeof(VCSession));
    vpx_codec_err_t rc = VPX_CODEC_OK;

    if (vc == nullptr) {
        LOGGER_ERROR(log, "Allocation failed! Application might misbehave!");
        return nullptr;
    }

    vpx_codec_ctx_t *decoder = (vpx_codec_ctx_t *)calloc(1, sizeof(vpx_codec_ctx_t));
    vpx_codec_ctx_t *encoder = (vpx_codec_ctx_t *)calloc(1, sizeof(vpx_codec_ctx_t));

    if (decoder == nullptr || encoder == nullptr || create_recursive_mutex(&vc->queue_mutex) != 0) {
        LOGGER_ERROR(log, "Failed to create the video session");
        free(decoder);
        free(encoder);
        free(vc);
        return nullptr;
    }

    const int cpu_used_value = VP8E_SET_CPUUSED_VALUE;

    vpx_codec_dec_cfg_t dec_cfg = {0};
    dec_cfg.threads = VPX_MAX_DECODER_THREADS;
    dec_cfg.w = VIDEO_CODEC_DECODER_MAX_WIDTH;
    dec_cfg.h = VIDEO_CODEC_DECODER_MAX_HEIGHT;

    LOGGER_DEBUG(log, "Using VP8 codec for decoder (0)");
    rc = vpx_codec_dec_init(decoder, video_codec_decoder_interface(), &dec_cfg,
                            VPX_CODEC_USE_FRAME_THREADING | VPX_CODEC_USE_POSTPROC);

    if (rc == VPX_CODEC_INCAPABLE) {
        LOGGER_WARNING(log, "Codec incapable of requested features, trying without postproc (0)");
        rc = vpx_codec_dec_init(decoder, video_codec_decoder_interface(), &dec_cfg, VPX_CODEC_USE_FRAME_THREADING);
    }

    if (rc == VPX_CODEC_INCAPABLE) {
        LOGGER_WARNING(log, "Threading not supported by this decoder, trying without (0)");
        rc = vpx_codec_dec_init(decoder, video_codec_decoder_interface(), &dec_cfg, 0);
    }

    if (rc != VPX_CODEC_OK) {
        LOGGER_ERROR(log, "Init video_decoder failed (rc=%d): %s", (int)rc, vpx_codec_err_to_string(rc));
        free(decoder);
        free(encoder);
        pthread_mutex_destroy(&vc->queue_mutex);
        free(vc);
        return nullptr;
    }

    if (VIDEO_VP8_DECODER_POST_PROCESSING_ENABLED == 1) {
        vp8_postproc_cfg_t pp = {VP8_DEBLOCK, 1, 0};
        const vpx_codec_err_t cc_res = vpx_codec_control(decoder, VP8_SET_POSTPROC, &pp);

        if (cc_res != VPX_CODEC_OK) {
            LOGGER_WARNING(log, "Failed to turn on postproc");
        } else {
            LOGGER_DEBUG(log, "turn on postproc: OK");
        }
    } else {
        vp8_postproc_cfg_t pp = {0, 0, 0};
        const vpx_codec_err_t cc_res = vpx_codec_control(decoder, VP8_SET_POSTPROC, &pp);

        if (cc_res != VPX_CODEC_OK) {
            LOGGER_WARNING(log, "Failed to turn OFF postproc");
        } else {
            LOGGER_DEBUG(log, "Disable postproc: OK");
        }
    }

    vpx_codec_enc_cfg_t cfg = {0};
    rc = vc_init_encoder_cfg(log, &cfg, 1);

    if (rc != VPX_CODEC_OK) {
        LOGGER_ERROR(log, "Failed to initialize encoder config (rc=%d): %s", (int)rc, vpx_codec_err_to_string(rc));
        vpx_codec_destroy(decoder);
        free(decoder);
        free(encoder);
        pthread_mutex_destroy(&vc->queue_mutex);
        free(vc);
        return nullptr;
    }

    LOGGER_DEBUG(log, "Using VP8 codec for encoder (0.1)");
    rc = vpx_codec_enc_init(encoder, video_codec_encoder_interface(), &cfg, VPX_CODEC_USE_FRAME_THREADING);

    if (rc == VPX_CODEC_INCAPABLE) {
        LOGGER_WARNING(log, "Threading not supported by this encoder, trying without (0.1)");
        rc = vpx_codec_enc_init(encoder, video_codec_encoder_interface(), &cfg, 0);
    }

    if (rc != VPX_CODEC_OK) {
        LOGGER_ERROR(log, "Failed to initialize encoder (rc=%d): %s", (int)rc, vpx_codec_err_to_string(rc));
        vpx_codec_destroy(decoder);
        free(decoder);
        free(encoder);
        pthread_mutex_destroy(&vc->queue_mutex);
        free(vc);
        return nullptr;
    }

    rc = vpx_codec_control(encoder, VP8E_SET_CPUUSED, cpu_used_value);

    if (rc != VPX_CODEC_OK) {
        LOGGER_ERROR(log, "Failed to set encoder control setting: %s", vpx_codec_err_to_string(rc));
        vpx_codec_destroy(encoder);
        vpx_codec_destroy(decoder);
        free(decoder);
        free(encoder);
        pthread_mutex_destroy(&vc->queue_mutex);
        free(vc);
        return nullptr;
    }

    vc->decoder = decoder;
    vc->encoder = encoder;
    vc->encoder_cfg = cfg;
    vc->linfts = (uint32_t)current_time_monotonic(mono_time);
    vc->lcfd = 60;
    vc->friend_number = friend_number;
    return vc;
}

void vc_kill(VCSession *TOX_OWNED vc, const Logger *_Nullable log)
{
    if (vc == nullptr) {
        return;
    }

    if (vc->raw_encoder_frame_allocated) {
        vpx_img_free(&vc->raw_encoder_frame);
    }

    vpx_codec_ctx_t *enc = TOX_TAKE(vc->encoder);
    if (enc != nullptr) {
        vpx_codec_destroy(enc);
        free(enc);
    }

    vpx_codec_ctx_t *dec = TOX_TAKE(vc->decoder);
    if (dec != nullptr) {
        vpx_codec_destroy(dec);
        free(dec);
    }

    pthread_mutex_lock(&vc->queue_mutex);
    video_queue_clear(&vc->queue);
    pthread_mutex_unlock(&vc->queue_mutex);
    pthread_mutex_destroy(&vc->queue_mutex);
    if (log != nullptr) {
        LOGGER_DEBUG(log, "Terminated video handler for friend %u", vc->friend_number);
    }
    free(vc);
}

bool vc_decode_next(VCSession *vc, const Logger *log, VC_Decoded_Image *out_img)
{
    vc_decoded_image_cleanup(out_img);

    pthread_mutex_lock(&vc->queue_mutex);
    struct RTPMessage *p = video_queue_read(&vc->queue);
    pthread_mutex_unlock(&vc->queue_mutex);

    if (p == nullptr) {
        LOGGER_TRACE(log, "no Video frame data available");
        return false;
    }

    uint32_t full_data_len = 0;

    if ((rtp_message_flags(p) & RTP_LARGE_FRAME) != 0) {
        full_data_len = rtp_message_data_length_full(p);
        LOGGER_DEBUG(log, "vc_iterate:001:full_data_len=%u", full_data_len);
    } else {
        full_data_len = rtp_message_len(p);
        LOGGER_DEBUG(log, "vc_iterate:002");
    }

    uint32_t data_size = 0;
    const uint8_t *data = rtp_message_data(p, &data_size);

    if (data == nullptr || full_data_len > data_size) {
        LOGGER_ERROR(log, "vc_iterate: Malicious packet detected! Lying length: %u actual: %u",
                     full_data_len, data_size);
        rtp_message_free(p);
        return false;
    }

    if (vc->decoder == nullptr) {
        rtp_message_free(p);
        return false;
    }

    LOGGER_DEBUG(log, "vc_iterate: p->len=%u", full_data_len);
    const vpx_codec_err_t rc = vpx_codec_decode(vc->decoder, data, full_data_len, nullptr, 0);
    rtp_message_free(p);

    if (rc != VPX_CODEC_OK) {
        LOGGER_ERROR(log, "Error decoding video: %d %s", (int)rc, vpx_codec_err_to_string(rc));
        return false;
    }

    vpx_codec_iter_t TOX_SINGLE _Nullable iter = nullptr;
    const vpx_image_t *dest = vpx_codec_get_frame(vc->decoder, &iter);

    if (dest == nullptr || dest->d_w > UINT16_MAX || dest->d_h > UINT16_MAX) {
        return false;
    }

    const uint16_t w = (uint16_t)dest->d_w;
    const uint16_t h = (uint16_t)dest->d_h;
    const int32_t ys = dest->stride[0];
    const int32_t us = dest->stride[1];
    const int32_t vs = dest->stride[2];

    if (ys < 0 || us < 0 || vs < 0 || dest->planes[0] == nullptr || dest->planes[1] == nullptr || dest->planes[2] == nullptr) {
        return false;
    }

    const uint32_t y_stride_u = (uint32_t)ys > w ? (uint32_t)ys : w;
    const uint32_t ch_w = (uint32_t)((w + 1U) / 2U);
    const uint32_t ch_h = (uint32_t)((h + 1U) / 2U);
    const uint32_t u_stride_u = (uint32_t)us > ch_w ? (uint32_t)us : ch_w;
    const uint32_t v_stride_u = (uint32_t)vs > ch_w ? (uint32_t)vs : ch_w;

    const uint32_t y_size = y_stride_u * h;
    const uint32_t u_size = u_stride_u * ch_h;
    const uint32_t v_size = v_stride_u * ch_h;

    if (y_size == 0 || u_size == 0 || v_size == 0) {
        return false;
    }

    uint8_t *y_buf = (uint8_t *)calloc(y_size, 1);
    uint8_t *u_buf = (uint8_t *)calloc(u_size, 1);
    uint8_t *v_buf = (uint8_t *)calloc(v_size, 1);

    if (y_buf == nullptr || u_buf == nullptr || v_buf == nullptr) {
        free(y_buf);
        free(u_buf);
        free(v_buf);
        return false;
    }

    memcpy(y_buf, dest->planes[0], y_size);
    memcpy(u_buf, dest->planes[1], u_size);
    memcpy(v_buf, dest->planes[2], v_size);

    out_img->width = w;
    out_img->height = h;
    out_img->ystride = ys;
    out_img->ustride = us;
    out_img->vstride = vs;
    TOX_SET(out_img->y, out_img->y_size, y_buf, y_size);
    TOX_SET(out_img->u, out_img->u_size, u_buf, u_size);
    TOX_SET(out_img->v, out_img->v_size, v_buf, v_size);
    return true;
}

int vc_queue_message(VCSession *vc, const Logger *log, struct RTPMessage *TOX_OWNED msg)
{
    if (vc == nullptr || msg == nullptr) {
        rtp_message_free(msg);
        return -1;
    }

    if (rtp_message_pt(msg) == (RTP_TYPE_VIDEO + 2U) % 128U) {
        LOGGER_WARNING(log, "Got dummy!");
        rtp_message_free(msg);
        return 0;
    }

    if (rtp_message_pt(msg) != RTP_TYPE_VIDEO % 128U) {
        LOGGER_WARNING(log, "Invalid payload type! pt=%d", (int)rtp_message_pt(msg));
        rtp_message_free(msg);
        return -1;
    }

    if (rtp_message_data_length_full(msg) > VIDEO_MAX_FRAME_SIZE) {
        LOGGER_ERROR(log, "Message too large! size=%u", (uint32_t)rtp_message_data_length_full(msg));
        rtp_message_free(msg);
        return -1;
    }

    pthread_mutex_lock(&vc->queue_mutex);

    if ((rtp_message_flags(msg) & RTP_LARGE_FRAME) != 0 && rtp_message_pt(msg) == RTP_TYPE_VIDEO % 128U) {
        LOGGER_DEBUG(log, "vc_queue_message: msg->len=%u", rtp_message_len(msg));
    }

    const uint32_t sent = rtp_message_timestamp(msg);
    video_queue_write(&vc->queue, msg);

    const uint32_t t_lcfd = sent - vc->linfts;
    vc->lcfd = t_lcfd > 100U ? vc->lcfd : t_lcfd;
    vc->linfts = sent;
    pthread_mutex_unlock(&vc->queue_mutex);
    return 0;
}

int vc_reconfigure_encoder(VCSession *vc, const Logger *log,
                           uint32_t bit_rate, uint16_t width, uint16_t height, int16_t kf_max_dist)
{
    if (vc == nullptr) {
        return -1;
    }

    if (width == 0 || height == 0 || width > VIDEO_MAX_RESOLUTION_LIMIT || height > VIDEO_MAX_RESOLUTION_LIMIT) {
        LOGGER_ERROR(log, "Invalid resolution requested: %ux%u", (uint32_t)width, (uint32_t)height);
        return -1;
    }

    vpx_codec_enc_cfg_t cfg2 = vc->encoder_cfg;

    if (cfg2.rc_target_bitrate == bit_rate && cfg2.g_w == width && cfg2.g_h == height && kf_max_dist == -1) {
        return 0;
    }

    if (vc->encoder == nullptr) {
        return -1;
    }

    if (cfg2.g_w == width && cfg2.g_h == height && kf_max_dist == -1) {
        LOGGER_INFO(log, "bitrate change from: %u to: %u", (uint32_t)cfg2.rc_target_bitrate, (uint32_t)bit_rate);
        cfg2.rc_target_bitrate = bit_rate;
        const vpx_codec_err_t rc = vpx_codec_enc_config_set(vc->encoder, &cfg2);

        if (rc != VPX_CODEC_OK) {
            LOGGER_ERROR(log, "Failed to set encoder control setting: %s", vpx_codec_err_to_string(rc));
            return -1;
        }

        vc->encoder_cfg = cfg2;
    } else {
        LOGGER_DEBUG(log, "Have to reinitialize vpx encoder for friend %u", vc->friend_number);
        vpx_codec_enc_cfg_t cfg = {0};
        vpx_codec_err_t rc = vc_init_encoder_cfg(log, &cfg, kf_max_dist);

        if (rc != VPX_CODEC_OK) {
            LOGGER_ERROR(log, "Failed to initialize encoder config: %s", vpx_codec_err_to_string(rc));
            return -1;
        }

        cfg.rc_target_bitrate = bit_rate;
        cfg.g_w = width;
        cfg.g_h = height;

        vpx_codec_ctx_t *new_encoder = (vpx_codec_ctx_t *)calloc(1, sizeof(vpx_codec_ctx_t));
        if (new_encoder == nullptr) {
            return -1;
        }

        LOGGER_DEBUG(log, "Using VP8 codec for encoder");
        rc = vpx_codec_enc_init(new_encoder, video_codec_encoder_interface(), &cfg, VPX_CODEC_USE_FRAME_THREADING);

        if (rc == VPX_CODEC_INCAPABLE) {
            LOGGER_WARNING(log, "Threading not supported by this encoder, trying without");
            rc = vpx_codec_enc_init(new_encoder, video_codec_encoder_interface(), &cfg, 0);
        }

        if (rc != VPX_CODEC_OK) {
            LOGGER_ERROR(log, "Failed to initialize encoder: %s", vpx_codec_err_to_string(rc));
            free(new_encoder);
            return -1;
        }

        const int cpu_used_value = VP8E_SET_CPUUSED_VALUE;

        rc = vpx_codec_control(new_encoder, VP8E_SET_CPUUSED, cpu_used_value);

        if (rc != VPX_CODEC_OK) {
            LOGGER_ERROR(log, "Failed to set encoder control setting: %s", vpx_codec_err_to_string(rc));
            vpx_codec_destroy(new_encoder);
            free(new_encoder);
            return -1;
        }

        vpx_codec_ctx_t *old = TOX_TAKE(vc->encoder);
        vc->encoder = new_encoder;
        if (old != nullptr) {
            vpx_codec_destroy(old);
            free(old);
        }
        vc->encoder_cfg = cfg;
        return 0;
    }

    return 0;
}

static void copy_plane(uint8_t *_Nonnull TOX_COUNTED_BY((size_t)height * (size_t)dst_stride) dst,
                       int dst_stride, uint16_t width, uint16_t height,
                       const uint8_t *_Nonnull TOX_COUNTED_BY((size_t)src_width * src_height) src,
                       uint16_t src_width, uint16_t src_height)
{
    for (uint16_t row = 0; row < height; ++row) {
        const size_t row_off = (size_t)row * (size_t)dst_stride;

        if (src_width == 0 || src_height == 0) {
            memset(&dst[row_off], 128, width);
            continue;
        }

        const uint16_t src_row = min_u16(row, (uint16_t)(src_height - 1U));
        memcpy(&dst[row_off], &src[(size_t)src_row * src_width], src_width);

        for (uint16_t col = src_width; col < width; ++col) {
            dst[row_off + col] = dst[row_off + src_width - 1U];
        }
    }
}

int vc_encode(VCSession *vc, const Logger *log, uint16_t width, uint16_t height,
              const uint8_t *TOX_COUNTED_BY((size_t)width * height) y,
              const uint8_t *TOX_COUNTED_BY((size_t)(width / 2U) * (height / 2U)) u,
              const uint8_t *TOX_COUNTED_BY((size_t)(width / 2U) * (height / 2U)) v,
              int encode_flags)
{
    if (vc->raw_encoder_frame_allocated && (vc->raw_encoder_frame.d_w != width || vc->raw_encoder_frame.d_h != height)) {
        vpx_img_free(&vc->raw_encoder_frame);
        vc->raw_encoder_frame_allocated = false;
    }

    if (!vc->raw_encoder_frame_allocated) {
        if (vpx_img_alloc(&vc->raw_encoder_frame, VPX_IMG_FMT_I420, width, height, 1) == nullptr) {
            LOGGER_ERROR(log, "Could not allocate image for frame");
            return -1;
        }

        vc->raw_encoder_frame_allocated = true;
    }

    vpx_image_t *img = &vc->raw_encoder_frame;

    const uint16_t chroma_width = (uint16_t)((width + 1U) / 2U);
    const uint16_t chroma_height = (uint16_t)((height + 1U) / 2U);
    copy_plane(img->planes[VPX_PLANE_Y], img->stride[VPX_PLANE_Y], width, height, y, width, height);
    copy_plane(img->planes[VPX_PLANE_U], img->stride[VPX_PLANE_U], chroma_width, chroma_height, u, (uint16_t)(width / 2U), (uint16_t)(height / 2U));
    copy_plane(img->planes[VPX_PLANE_V], img->stride[VPX_PLANE_V], chroma_width, chroma_height, v, (uint16_t)(width / 2U), (uint16_t)(height / 2U));

    int vpx_flags = 0;

    if ((encode_flags & VC_EFLAG_FORCE_KF) != 0) {
        vpx_flags |= VPX_EFLAG_FORCE_KF;
    }

    if (vc->encoder == nullptr) {
        return -1;
    }

    const vpx_codec_err_t vrc = vpx_codec_encode(vc->encoder, img,
                                vc->frame_counter, 1, vpx_flags, VPX_DL_REALTIME);

    if (vrc != VPX_CODEC_OK) {
        LOGGER_ERROR(log, "Could not encode video frame: %s", vpx_codec_err_to_string(vrc));
        return -1;
    }

    vc->iter = nullptr;
    return 0;
}

int vc_get_cx_data(VCSession *vc, VC_Encoded_Packet *out_pkt)
{
    vc_encoded_packet_cleanup(out_pkt);

    if (vc->encoder == nullptr) {
        return 0;
    }

    const vpx_codec_cx_pkt_t *pkt = vpx_codec_get_cx_data(vc->encoder, &vc->iter);

    while (pkt != nullptr && pkt->kind != VPX_CODEC_CX_FRAME_PKT) {
        pkt = vpx_codec_get_cx_data(vc->encoder, &vc->iter);
    }

    if (pkt == nullptr || pkt->data.frame.buf == nullptr || pkt->data.frame.sz > UINT32_MAX) {
        return 0;
    }

    const uint32_t sz = (uint32_t)pkt->data.frame.sz;
    uint8_t *buf = (uint8_t *)calloc(sz > 0 ? sz : 1U, 1);

    if (buf == nullptr) {
        return 0;
    }

    if (sz > 0) {
        memcpy(buf, pkt->data.frame.buf, sz);
    }

    TOX_SET(out_pkt->data, out_pkt->size, buf, sz);
    out_pkt->is_keyframe = (pkt->data.frame.flags & VPX_FRAME_IS_KEY) != 0;

    return 1;
}

uint32_t vc_get_lcfd(VCSession *vc)
{
    pthread_mutex_lock(&vc->queue_mutex);
    const uint32_t lcfd = vc->lcfd;
    pthread_mutex_unlock(&vc->queue_mutex);
    return lcfd;
}

bool vc_has_frame(VCSession *vc)
{
    pthread_mutex_lock(&vc->queue_mutex);
    const bool has_frame = !video_queue_empty(&vc->queue);
    pthread_mutex_unlock(&vc->queue_mutex);

    return has_frame;
}

void vc_lock_queue(VCSession *vc)
{
    pthread_mutex_lock(&vc->queue_mutex);
}

void vc_unlock_queue(VCSession *vc)
{
    pthread_mutex_unlock(&vc->queue_mutex);
}

void vc_increment_frame_counter(VCSession *vc)
{
    ++vc->frame_counter;
}
