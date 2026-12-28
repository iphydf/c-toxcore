#ifndef TOX_SAFEC_TYPES_SYS_SOCKET_H
#define TOX_SAFEC_TYPES_SYS_SOCKET_H

#include_next <sys/socket.h>

#ifdef __SAFE_C__
#pragma clang safe_c types

int getsockopt(int fd, int level, int optname, void *_Nonnull __sized_by(*optlen) optval, socklen_t *_Nonnull optlen);
int setsockopt(int fd, int level, int optname, const void *_Nonnull __sized_by(optlen) optval, socklen_t optlen);

#endif /* __SAFE_C__ */

#endif /* TOX_SAFEC_TYPES_SYS_SOCKET_H */
