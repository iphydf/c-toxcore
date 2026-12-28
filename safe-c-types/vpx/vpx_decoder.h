#ifndef TOX_SAFEC_TYPES_VPX_DECODER_H
#define TOX_SAFEC_TYPES_VPX_DECODER_H

#include "vpx_codec.h"
#include "vpx_image.h"
#include_next <vpx/vpx_decoder.h>

#ifdef __SAFE_C__
#pragma clang safe_c types

vpx_codec_err_t vpx_codec_dec_init_ver(vpx_codec_ctx_t *ctx, vpx_codec_iface_t *iface,
                                       const vpx_codec_dec_cfg_t *_Nullable cfg,
                                       vpx_codec_flags_t flags, int ver);
vpx_codec_err_t vpx_codec_decode(vpx_codec_ctx_t *ctx,
                                 const uint8_t *__counted_by_or_null(data_sz) data,
                                 unsigned int data_sz, void *_Nullable user_priv, long deadline);
vpx_image_t *_Nullable vpx_codec_get_frame(vpx_codec_ctx_t *ctx, const void *_Nullable *iter);

#endif /* __SAFE_C__ */

#endif /* TOX_SAFEC_TYPES_VPX_DECODER_H */
