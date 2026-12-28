/* SPDX-License-Identifier: GPL-3.0-or-later
 * Copyright © 2022-2026 The TokTok team.
 */

/**
 * nonnull and Safe C attributes for GCC/Clang and Cimple.
 */
#ifndef C_TOXCORE_TOXCORE_TOX_ATTRIBUTES_H
#define C_TOXCORE_TOXCORE_TOX_ATTRIBUTES_H

/* No declarations here. */

//!TOKSTYLE-

#ifndef __clang__
#define _Nonnull
#define _Nullable
#endif

#if defined(__SAFE_C__) && !defined(__cplusplus)
#define TOX_COUNTED_BY(n) __counted_by(n)
#define TOX_COUNTED_BY_OR_NULL(n) __counted_by_or_null(n)
#define TOX_SIZED_BY(n) __sized_by(n)
#define TOX_SIZED_BY_OR_NULL(n) __sized_by_or_null(n)
#define TOX_NULL_TERMINATED __null_terminated
#define TOX_SINGLE __single
#define TOX_BIDI __bidi_indexable
#define TOX_OWNED _Owned
#define TOX_OWNED_BY(f) _Owned_by(f)
#define TOX_STATIC _Static
#define TOX_VIEW _View
#define TOX_EMPTIES _Empties
#define TOX_NOESCAPE _Noescape
#define TOX_TAGGED_BY(f) _Tagged_by(f)
#define TOX_WHEN(...) _When(__VA_ARGS__)
#define TOX_TAKE(x) _Take(x)
#define TOX_SET(p, n, np, nn) _Set(p, n, np, nn)
#define TOX_STR_TO_INDEXABLE(s) __null_terminated_to_indexable(s)
#define TOX_MALLOC_DEALLOC(fn, idx) __attribute__((malloc(fn, idx)))
#else
#define TOX_COUNTED_BY(n)
#define TOX_COUNTED_BY_OR_NULL(n)
#define TOX_SIZED_BY(n)
#define TOX_SIZED_BY_OR_NULL(n)
#define TOX_NULL_TERMINATED
#define TOX_SINGLE
#define TOX_BIDI
#define TOX_OWNED
#define TOX_OWNED_BY(f)
#define TOX_STATIC
#define TOX_VIEW
#define TOX_EMPTIES
#define TOX_NOESCAPE
#define TOX_TAGGED_BY(f)
#define TOX_WHEN(...)
#ifdef __GNUC__
#define TOX_TAKE(lv) __extension__ ({ __typeof__(lv) *_tox_p = &(lv); \
    __typeof__(lv) _tox_t = *_tox_p; *_tox_p = 0; _tox_t; })
#else
#define TOX_TAKE(lv) (lv)
#endif
#define TOX_SET(p, n, np, nn) ((void)((p) = (np), (n) = (nn)))
#define TOX_STR_TO_INDEXABLE(s) (s)
#define TOX_MALLOC_DEALLOC(fn, idx)
#endif

//!TOKSTYLE+

#endif /* C_TOXCORE_TOXCORE_TOX_ATTRIBUTES_H */
