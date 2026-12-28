#ifndef TOX_SAFEC_TYPES_VPX_IMAGE_H
#define TOX_SAFEC_TYPES_VPX_IMAGE_H

#include_next <vpx/vpx_image.h>

#ifdef __SAFE_C__
#pragma clang safe_c types

void vpx_img_free(vpx_image_t *_Nullable img);
vpx_image_t *_Nullable vpx_img_alloc(vpx_image_t *_Nullable img, vpx_img_fmt_t fmt,
                                     unsigned int d_w, unsigned int d_h, unsigned int align);

#endif /* __SAFE_C__ */

#endif /* TOX_SAFEC_TYPES_VPX_IMAGE_H */
