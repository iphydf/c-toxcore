#ifndef TOX_SAFEC_TYPES_ARPA_INET_H
#define TOX_SAFEC_TYPES_ARPA_INET_H

#include_next <arpa/inet.h>

#ifdef __SAFE_C__
#pragma clang safe_c types

const char *_Nullable inet_ntop(int af, const void *_Nonnull src, char *_Nonnull __counted_by(size) dst, socklen_t size);
int inet_pton(int af, const char *_Nonnull src, void *_Nonnull dst);

#endif /* __SAFE_C__ */

#endif /* TOX_SAFEC_TYPES_ARPA_INET_H */
