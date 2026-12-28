#ifndef TOX_SAFEC_TYPES_PTHREAD_H
#define TOX_SAFEC_TYPES_PTHREAD_H

#include_next <pthread.h>

#ifdef __SAFE_C__
#pragma clang safe_c types

int pthread_mutex_init(pthread_mutex_t *mutex, const pthread_mutexattr_t *_Nullable attr);
int pthread_mutex_destroy(pthread_mutex_t *mutex);
int pthread_mutex_lock(pthread_mutex_t *mutex);
int pthread_mutex_trylock(pthread_mutex_t *mutex);
int pthread_mutex_unlock(pthread_mutex_t *mutex);
int pthread_mutexattr_init(pthread_mutexattr_t *attr);
int pthread_mutexattr_destroy(pthread_mutexattr_t *attr);
int pthread_mutexattr_settype(pthread_mutexattr_t *attr, int kind);

#if defined(__USE_UNIX98) || defined(__USE_XOPEN2K)
int pthread_rwlock_init(pthread_rwlock_t *rwlock, const pthread_rwlockattr_t *_Nullable attr);
int pthread_rwlock_destroy(pthread_rwlock_t *rwlock);
int pthread_rwlock_rdlock(pthread_rwlock_t *rwlock);
int pthread_rwlock_wrlock(pthread_rwlock_t *rwlock);
int pthread_rwlock_unlock(pthread_rwlock_t *rwlock);
#endif

#endif /* __SAFE_C__ */

#endif /* TOX_SAFEC_TYPES_PTHREAD_H */
