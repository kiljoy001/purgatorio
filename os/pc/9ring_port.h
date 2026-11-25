/*
 * 9ring_port.h - Purgatorio's configuration for the shared 9ring code.
 *
 * This file is included from 9ring.c, where u.h and ../port/lib.h are
 * already in scope, and from hostring.h, so it must not include them
 * again.  u.h defines u8..u64, offsetof is a non-constant address cast,
 * and the ring is fenced with the port's coherence().
 */

#ifndef _9RING_PORT_H_
#define _9RING_PORT_H_

#define P9RING_EXTERNAL_TYPES
#define P9RING_NO_ATOMICS
#define P9RING_NO_OFFSET_CHECKS
#define P9RING_FENCE() coherence()

extern void (*coherence)(void);
extern void *memcpy(void *, const void *, ulong);

#endif /* _9RING_PORT_H_ */
