#ifndef TOX_SAFEC_TYPES_OPUS_H
#define TOX_SAFEC_TYPES_OPUS_H

#include_next <opus.h>

#ifdef __SAFE_C__
#pragma clang safe_c types

const char *_Static __null_terminated opus_strerror(int error);

void opus_encoder_destroy(OpusEncoder *_Owned_by(opus_encoder_destroy) _Nullable st);
OpusEncoder *_Owned_by(opus_encoder_destroy) _Nullable opus_encoder_create(
    opus_int32 Fs, int channels, int application, int *_Nullable error)
    __attribute__((malloc(opus_encoder_destroy, 1)));
opus_int32 opus_encode(OpusEncoder *st, const opus_int16 *__counted_by(frame_size) pcm, int frame_size,
                       unsigned char *__counted_by(max_data_bytes) data, opus_int32 max_data_bytes);

void opus_decoder_destroy(OpusDecoder *_Owned_by(opus_decoder_destroy) _Nullable st);
OpusDecoder *_Owned_by(opus_decoder_destroy) _Nullable opus_decoder_create(
    opus_int32 Fs, int channels, int *_Nullable error)
    __attribute__((malloc(opus_decoder_destroy, 1)));
int opus_decode(OpusDecoder *st, const unsigned char *__counted_by_or_null(len) data,
                opus_int32 len, opus_int16 *__counted_by(frame_size) pcm, int frame_size, int decode_fec);

int opus_packet_get_nb_channels(const unsigned char *data);
int opus_decoder_get_nb_samples(const OpusDecoder *dec,
                                const unsigned char *__counted_by(len) packet, opus_int32 len);

#endif /* __SAFE_C__ */

#endif /* TOX_SAFEC_TYPES_OPUS_H */
