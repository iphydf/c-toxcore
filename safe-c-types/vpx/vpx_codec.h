#ifndef TOX_SAFEC_TYPES_VPX_CODEC_H
#define TOX_SAFEC_TYPES_VPX_CODEC_H

#include_next <vpx/vpx_codec.h>

#ifdef __SAFE_C__
#pragma clang safe_c types

vpx_codec_err_t vpx_codec_destroy(vpx_codec_ctx_t *ctx);
const char *_Static vpx_codec_err_to_string(vpx_codec_err_t err);
const char *vpx_codec_error(const vpx_codec_ctx_t *ctx);
const char *_Nullable vpx_codec_error_detail(const vpx_codec_ctx_t *ctx);

#endif /* __SAFE_C__ */

#endif /* TOX_SAFEC_TYPES_VPX_CODEC_H */
