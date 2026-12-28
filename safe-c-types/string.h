#ifndef TOX_SAFEC_TYPES_STRING_H
#define TOX_SAFEC_TYPES_STRING_H

#include_next <string.h>

#ifdef __SAFE_C__
#pragma clang safe_c types

#if defined(__GLIBC__) && ((!defined(_GNU_SOURCE) && (defined(_POSIX_C_SOURCE) || defined(_XOPEN_SOURCE))) || defined(__USE_XOPEN2K))
int __xpg_strerror_r(int errnum, char *__counted_by(buflen) buf, size_t buflen);
#endif

#endif /* __SAFE_C__ */

#endif /* TOX_SAFEC_TYPES_STRING_H */
