/*
 * 9ring.c - build the shared ring and slot table inside the kernel.
 *
 * The canonical sources live in the 9ring submodule.  They are included
 * here so the kernel build gets the same code as the host library, with
 * u.h, lib.h and fns.h in scope for memcpy, memset and coherence.
 */

#include	"u.h"
#include	"../port/lib.h"
#include	"mem.h"
#include	"dat.h"
#include	"fns.h"
#include	"../port/error.h"

#include	"9ring_port.h"
#include	"../../9ring/src/ring.c"
#include	"../../9ring/src/conn.c"
