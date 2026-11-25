/*
 * hostring.h - Purgatorio's view of the shared 9P ring ABI.
 *
 * The layout and the slot table live in the 9ring submodule so the host,
 * Harvey and Purgatorio cannot drift apart.  Use <9ring.h> for the
 * canonical header; this file exists to install the port's configuration
 * first.
 */

#ifndef _HOSTRING_H_
#define _HOSTRING_H_

#include	"9ring_port.h"
#include	<9ring.h>

#endif /* _HOSTRING_H_ */
