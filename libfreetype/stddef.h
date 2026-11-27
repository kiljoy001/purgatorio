/* there's a better way.  we should use it. */
#ifdef __GNUC__
/*
 * The FreeType build adds -I. so this file shadows the C library's
 * stddef.h.  On a hosted GCC target the library already defines
 * size_t, ptrdiff_t and wchar_t; the hand-rolled versions below
 * conflict (and use the wrong width for 32-bit ARM).  Defer to the
 * real header.  Plan 9's compiler still takes the fallback path.
 */
#include_next <stddef.h>
#else
#ifdef _STDDEF_H_
#define	__STDDEF_H
#endif
#ifdef _SYS_TYPES_H_
#define	__STDDEF_H
#endif
#ifdef _STDLIB_H_
#define	__STDDEF_H
#endif

#ifndef __STDDEF_H
#define __STDDEF_H	/* various */
#define _STDDEF_H_	/* FreeBSD */

#ifndef NULL
#define NULL 0
#endif

#ifndef _PTRDIFF_T
#define	_PTRDIFF_T
typedef long ptrdiff_t;
#endif
#undef _BSD_PTRDIFF_T
#ifndef _SIZE_T
#define _SIZE_T
typedef unsigned long size_t;
#endif
#undef _BSD_SIZE_T
#ifndef _WCHAR_T
#define _WCHAR_T
typedef unsigned short wchar_t;
#endif
#undef _BSD_WCHAR_T

#endif /* __STDDEF_H */
#endif
