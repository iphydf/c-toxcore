#ifndef TOX_SAFEC_TYPES_NETDB_H
#define TOX_SAFEC_TYPES_NETDB_H

#include_next <netdb.h>

#ifdef __SAFE_C__
#pragma clang safe_c types

void freeaddrinfo(struct addrinfo *_Owned _Nullable ai);

#endif /* __SAFE_C__ */

#endif /* TOX_SAFEC_TYPES_NETDB_H */
