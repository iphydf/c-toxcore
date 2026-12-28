#ifndef TOX_SAFEC_TYPES_VPX_ENCODER_H
#define TOX_SAFEC_TYPES_VPX_ENCODER_H

#include "vpx_codec.h"
#include "vpx_image.h"
#include_next <vpx/vpx_encoder.h>

#ifdef __SAFE_C__
#pragma clang safe_c types

vpx_codec_err_t vpx_codec_enc_init_ver(vpx_codec_ctx_t *ctx, vpx_codec_iface_t *iface,
                                       const vpx_codec_enc_cfg_t *cfg,
                                       vpx_codec_flags_t flags, int ver);
vpx_codec_err_t vpx_codec_enc_config_default(vpx_codec_iface_t *iface, vpx_codec_enc_cfg_t *cfg,
                                             unsigned int usage);
vpx_codec_err_t vpx_codec_enc_config_set(vpx_codec_ctx_t *ctx, const vpx_codec_enc_cfg_t *cfg);
vpx_codec_err_t vpx_codec_encode(vpx_codec_ctx_t *ctx, const vpx_image_t *_Nullable img,
                                 vpx_codec_pts_t pts, unsigned long duration,
                                 vpx_enc_frame_flags_t flags, vpx_enc_deadline_t deadline);
const vpx_codec_cx_pkt_t *_Nullable vpx_codec_get_cx_data(vpx_codec_ctx_t *ctx,
                                                          const void *_Nullable *iter);

#endif /* __SAFE_C__ */

#endif /* TOX_SAFEC_TYPES_VPX_ENCODER_H */
