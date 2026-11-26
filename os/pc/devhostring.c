/*
 * devhostring.c - mountable client for 9vm's host 9P shared rings (#~).
 *
 * 9vm reserves the top 2 MiB of guest RAM, publishes it as a Multiboot
 * memory-map entry of type 0x9009, and serves 9P2000 requests from host
 * threads.  This device maps that region and exposes each ring as a plain
 * 9P byte stream:
 *
 *	#~/host		the host filesystem, ready for mount(2)
 *	#~/client	alias for host
 *	#~/ns		a 9P server the host relays to (9vm -ns), when offered
 *	#~/ctl		ring status
 *
 * A stream is duplex: writes submit one complete T-message, reads return
 * one complete R-message, in the order the host completes them, which
 * for ns is the order the server answers.  The slot table is P9Conn from
 * the shared 9ring code: one slot per outstanding request, tags matched
 * by completion, the last slot kept for Tflush, and out-of-order replies
 * accepted.  A slow request therefore does not pin the whole connection;
 * #~/ns has its own channel for a server that answers when it likes.  A
 * gdb-free kernel cannot be woken by the host, so reads spin briefly and
 * then sleep.
 */

#include	"u.h"
#include	"../port/lib.h"
#include	"mem.h"
#include	"dat.h"
#include	"fns.h"
#include	"../port/error.h"

#include	"hostring.h"
#include	"9ring_conn.h"

extern ulong multibootptr;

enum
{
	Qdir,
	Qhost,
	Qns,
	Qctl,
};

static Dirtab hostringdir[] =
{
	".",		{Qdir, 0, QTDIR},	0,	DMDIR|0555,
	"host",		{Qhost},		0,	0600,
	"client",	{Qhost},		0,	0600,
	"ns",		{Qns},			0,	0600,
	"ctl",		{Qctl},			0,	0444,
};

/* one ring: a channel of the shared region and its buffers */
typedef struct Ring Ring;
struct Ring
{
	char	*name;
	P9Channel	*ch;		/* nil until the host offers it */
	QLock	tx;		/* one writer at a time */
	QLock	rx;		/* one reader at a time */
	Lock	lk;
	Rendez	rd;
	P9Conn	c;		/* slots, tags, Tflush reserve */
	int	opens;
	int	dead;		/* a close left requests unanswered */
};

enum
{
	Rhost,
	Rns,
	Nring,
};

static P9HostShared *hostshared;
static ulong hostpa;
static Ring rings[Nring] = {
	{ "host" },
	{ "ns" },
};

static void
hostpause(Ring *r, int spins)
{
	if(spins < 50){
		microdelay(2);
		return;
	}
	tsleep(&r->rd, return0, nil, 1);
}

static ulong
gbit32(uchar *p)
{
	return (ulong)p[0] | ((ulong)p[1]<<8) |
		((ulong)p[2]<<16) | ((ulong)p[3]<<24);
}

static void
ringinit(Ring *r, P9Channel *ch, P9HostBuffer *buf)
{
	r->ch = ch;
	p9conn_init(&r->c, ch, buf);
}

static void
hostringinit(void)
{
	u32int *mb, *mm, l, base, size, type;
	P9HostShared *hs;

	base = 0;
	size = 0;
	if(multibootptr != 0 && multibootptr < 16*MB){
		/*
		 * The multiboot information and mmap entries are 32-bit
		 * fields even in a 64-bit guest; parse them as u32int,
		 * not as the host's ulong.
		 */
		mb = (u32int*)KADDR(multibootptr);
		if(mb[0] & (1<<6)){
			mm = (u32int*)KADDR(mb[12]);
			l = mb[11];
			while(mm[0] >= 20 && mm[0]+4 <= l){
				mm++;
				type = mm[4];
				if(type == 0x9009){
					base = mm[0];
					size = mm[2];
					break;
				}
				l -= mm[-1]+4;
				mm = (u32int*)((char*)mm + mm[-1]);
			}
		}
	}
	if(base == 0 || size < sizeof(P9HostShared)){
		print("hostring: no shared region in the memory map\n");
		return;
	}
	if(mmukmap(base, 0, size) == 0){
		print("hostring: cannot map %#lux\n", base);
		return;
	}
	hs = (P9HostShared*)KADDR(base);
	if(hs->magic != P9_HOST_MAGIC || hs->version != P9_HOST_VERSION){
		print("hostring: bad header magic %#lux version %lud\n",
			hs->magic, hs->version);
		return;
	}
	if(sizeof(P9Slot) != 32 || sizeof(P9Comp) != 16 ||
	   sizeof(P9TRing) != 8320 || sizeof(P9RRing) != 4224 ||
	   (uchar*)&hs->channel - (uchar*)hs != 64 ||
	   (uchar*)&hs->ns - (uchar*)hs != 64 + 12544 + P9_HOST_SLOTS*2*P9_HOST_MSIZE){
		print("hostring: structure layout mismatch\n");
		return;
	}
	hostshared = hs;
	hostpa = base;
	ringinit(&rings[Rhost], &hs->channel, hs->buffer);
	if(hs->features & P9_HOST_FEAT_NS)
		ringinit(&rings[Rns], &hs->ns, hs->nsbuffer);
	print("hostring: host transport at %#lux%s\n", base,
		rings[Rns].ch != nil ? ", ns relayed" : "");
}

/* the ring behind a file, or an error when the host does not offer it */
static Ring*
ringof(Chan *c)
{
	Ring *r;

	if(hostshared == nil)
		error("9ring: no host transport");
	switch((int)c->qid.path){
	case Qhost:
		r = &rings[Rhost];
		break;
	case Qns:
		r = &rings[Rns];
		break;
	default:
		error(Eperm);
		return nil;
	}
	if(r->ch == nil)
		error("9ring: channel not offered by the host");
	return r;
}

static Chan*
hostringattach(char *spec)
{
	return devattach('~', spec);
}

static Walkqid*
hostringwalk(Chan *c, Chan *nc, char **name, int nname)
{
	return devwalk(c, nc, name, nname, hostringdir,
		nelem(hostringdir), devgen);
}

static int
hostringstat(Chan *c, uchar *db, int n)
{
	return devstat(c, db, n, hostringdir, nelem(hostringdir), devgen);
}

static Chan*
hostringopen(Chan *c, int omode)
{
	Ring *r;

	if(c->qid.type & QTDIR){
		if(omode != OREAD)
			error(Ebadarg);
		c->mode = omode;
		c->flag |= COPEN;
		c->offset = 0;
		return c;
	}
	if(hostshared == nil)
		error("9ring: no host transport");
	if(c->qid.path == Qctl){
		if(omode & OWRITE)
			error(Eperm);
	}else{
		r = ringof(c);
		lock(&r->lk);
		if(r->dead){
			unlock(&r->lk);
			error("9ring: channel has unreaped requests");
		}
		if(r->opens > 0){
			unlock(&r->lk);
			error("9ring: channel busy");
		}
		r->opens++;
		unlock(&r->lk);
	}
	c->mode = openmode(omode);
	c->flag |= COPEN;
	c->offset = 0;
	c->iounit = P9_HOST_MSIZE;
	return c;
}

static void
hostringclose(Chan *c)
{
	Ring *r;

	if(c->qid.path == Qctl || (c->qid.type & QTDIR) || !(c->flag & COPEN))
		return;
	r = ringof(c);
	qlock(&r->rx);
	lock(&r->lk);
	if(r->opens > 0)
		r->opens--;
	/*
	 * Retire replies the client never read.  A request the host has
	 * not answered keeps its buffer: reusing it would accept a stale
	 * reply on the next open, so the channel is left closed.
	 */
	if(p9conn_reap(&r->c) != 0)
		r->dead = 1;
	unlock(&r->lk);
	qunlock(&r->rx);
}

static long
hostread(Ring *r, void *va, long n)
{
	P9Comp comp;
	long count;
	int rc, spins;

	if(n <= 0)
		return 0;
	qlock(&r->rx);
	if(waserror()){
		qunlock(&r->rx);
		nexterror();
	}
	spins = 0;
	for(;;){
		lock(&r->lk);
		if(r->c.rcur >= 0){
			unlock(&r->lk);
			break;
		}
		rc = p9conn_poll(&r->c, &comp);
		unlock(&r->lk);
		if(rc > 0)
			break;
		if(rc < 0)
			error("9ring: invalid host completion");
		hostpause(r, spins++);
	}
	lock(&r->lk);
	count = p9conn_read_response(&r->c, va, n);
	unlock(&r->lk);
	if(count <= 0)
		error("9ring: no host response");
	poperror();
	qunlock(&r->rx);
	return count;
}

static long
hostwrite(Ring *r, void *va, long n)
{
	uchar *m;
	ulong wirelen;
	u32 slot;
	u16 tag;
	int rc, spins;

	if(n < 7 || n > P9_HOST_MSIZE)
		error("9ring: invalid 9P message length");
	m = va;
	wirelen = gbit32(m);
	if(wirelen != n)
		error("9ring: 9P length does not match write");
	tag = m[5] | (m[6]<<8);
	qlock(&r->tx);
	if(waserror()){
		qunlock(&r->tx);
		nexterror();
	}
	spins = 0;
	for(;;){
		lock(&r->lk);
		rc = p9conn_alloc(&r->c, tag, m[4], &slot);
		if(rc == P9AllocDupTag){
			unlock(&r->lk);
			error("9ring: tag already in flight");
		}
		if(rc == P9AllocNoSlot){
			unlock(&r->lk);
			hostpause(r, spins++);
			continue;
		}
		rc = p9conn_submit(&r->c, slot, tag, m[4], m, n);
		unlock(&r->lk);
		if(rc == 0)
			break;
		/* the T ring was full; the slot is free again */
		hostpause(r, spins++);
	}
	wakeup(&r->rd);
	poperror();
	qunlock(&r->tx);
	return n;
}

static long
hostctlread(void *va, long n, vlong off)
{
	char buf[512];
	Ring *r;
	int len, i;

	if(off < 0)
		return 0;
	len = snprint(buf, sizeof(buf),
		"addr %#lux magic %#lux version %lud features %#lux slots %d\n",
		hostpa, hostshared ? hostshared->magic : 0,
		hostshared ? hostshared->version : 0,
		hostshared ? hostshared->features : 0, P9_HOST_SLOTS);
	for(i = 0; i < Nring; i++){
		r = &rings[i];
		if(r->ch == nil)
			continue;
		len += snprint(buf + len, sizeof(buf) - len,
			"%s free %#ux requests %llud replies %llud\n",
			r->name, r->c.free, (uvlong)r->c.nreq,
			(uvlong)r->c.nrep);
	}
	if(off >= len)
		return 0;
	if(n > len - off)
		n = len - off;
	memmove(va, buf + off, n);
	return n;
}

static long
hostringread(Chan *c, void *va, long n, vlong off)
{
	switch((int)c->qid.path){
	case Qhost:
	case Qns:
		return hostread(ringof(c), va, n);
	case Qctl:
		return hostctlread(va, n, off);
	}
	return 0;
}

static long
hostringwrite(Chan *c, void *va, long n, vlong off)
{
	USED(off);
	if(c->qid.path != Qhost && c->qid.path != Qns)
		error(Eperm);
	return hostwrite(ringof(c), va, n);
}

Dev hostringdevtab = {
	'~',
	"hostring",

	devreset,
	hostringinit,
	devshutdown,
	hostringattach,
	hostringwalk,
	hostringstat,
	hostringopen,
	devcreate,
	hostringclose,
	hostringread,
	devbread,
	hostringwrite,
	devbwrite,
	devremove,
	devwstat,
};
