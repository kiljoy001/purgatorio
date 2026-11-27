/*
 * Memory-only screen backend for the Inferno emu.
 *
 * devdraw still owns a real screen image, so every client of #i (draw)
 * works exactly as it does on X11: fonts, subfonts, images and the
 * refresh protocol are all in memory.  The screen is only a backing
 * store -- nothing is presented and no window system is required.
 *
 * This is what lets ttffs, wm and the rest of the draw stack run on a
 * headless 32-bit machine such as the tablet.
 */

#include	"dat.h"
#include	"fns.h"
#include	"error.h"

#include	<draw.h>
#include	<cursor.h>

extern ulong displaychan;

static uchar*	screendata;

uchar*
attachscreen(Rectangle *r, ulong *chan, int *d, int *width, int *softscreen)
{
	ulong ch;
	int depth;
	char chanbuf[16];

	Xsize &= ~0x3;			/* ensure multiple of 4 */
	if(Xsize <= 0)
		Xsize = 640;
	if(Ysize <= 0)
		Ysize = 480;

	ch = displaychan;
	if(ch == 0 || ch == ~0)
		ch = XRGB32;
	depth = chantodepth(ch);
	if(depth != 32){
		fprint(2, "emu: win-none needs a 32-bit channel, not %s\n",
			chantostr(chanbuf, ch));
		return nil;
	}

	r->min.x = 0;
	r->min.y = 0;
	r->max.x = Xsize;
	r->max.y = Ysize;

	if(screendata == nil){
		screendata = malloc((size_t)Xsize * Ysize * (depth >> 3));
		if(screendata == nil){
			fprint(2, "emu: can not allocate screen buffer (%dx%dx%d)\n",
				Xsize, Ysize, depth);
			return nil;
		}
		memset(screendata, 0, (size_t)Xsize * Ysize * (depth >> 3));
	}

	*chan = ch;
	*d = depth;
	*width = Xsize * (depth >> 3);
	*softscreen = 1;
	displaychan = ch;

	return screendata;
}

void
flushmemscreen(Rectangle r)
{
	USED(r.min.x);
	/* no presentation: the screen image is the output */
}

void
setpointer(int x, int y)
{
	USED(x);
	USED(y);
}

void
drawcursor(Drawcursor *c)
{
	USED(c);
}

char*
clipread(void)
{
	return nil;
}

int
clipwrite(char *buf)
{
	USED(buf);
	return 0;
}
