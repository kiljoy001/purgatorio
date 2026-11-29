#include	"dat.h"
#include	"fns.h"
#include	"error.h"

#undef _POSIX_C_SOURCE 
#undef getwd

#include	<unistd.h>
#include	<signal.h>
#include 	<pthread.h>
#include	<limits.h>
#include	<errno.h>
#include	<semaphore.h>

#ifdef __NetBSD__
#include	<sched.h>
#define pthread_yield() (sched_yield())
#define PTHREAD_STACK_MIN ((size_t)sysconf(_SC_THREAD_STACK_MIN))
#endif
#define pthread_yield() (sched_yield())


/*
 * One wait per protocol.  A Proc used to have a single semaphore that
 * served the VM hand-off, qlock contention and Rendez sleeps alike, so
 * a post meant for one of them could satisfy another and leave the
 * first asleep for ever.  Each wait now has its own flag and condition:
 * a post is idempotent (a level, not a count), and it cannot be
 * consumed by the wrong wait.
 */
typedef struct Osdep Osdep;
struct Osdep {
	pthread_mutex_t	lk;
	pthread_cond_t	cv;
	int	vm;		/* VM hand-off */
	int	ql;		/* qlock */
	int	rd;		/* Rendez */
	pthread_t	self;
};

static void
osinit(Osdep *os)
{
	pthread_mutex_init(&os->lk, nil);
	pthread_cond_init(&os->cv, nil);
	os->vm = os->ql = os->rd = 0;
	os->self = 0;
}

/* w: 0 VM, 1 qlock, 2 Rendez */
static void
oswait(Proc *p, int w)
{
	Osdep *os;
	int *f;

	os = p->os;
	if(os == nil)
		panic("oswait: no Osdep for %s[%lud]", p->text, p->pid);
	f = w == 0 ? &os->vm : w == 1 ? &os->ql : &os->rd;
	pthread_mutex_lock(&os->lk);
	while(*f == 0)
		pthread_cond_wait(&os->cv, &os->lk);
	*f = 0;
	pthread_mutex_unlock(&os->lk);
}

static void
oswake(Proc *p, int w)
{
	Osdep *os;
	int *f;

	if(p == nil || (os = p->os) == nil)
		return;
	f = w == 0 ? &os->vm : w == 1 ? &os->ql : &os->rd;
	pthread_mutex_lock(&os->lk);
	*f = 1;
	pthread_cond_signal(&os->cv);
	pthread_mutex_unlock(&os->lk);
}

static pthread_key_t  prdakey;

extern int dflag;

Proc*
getup(void)
{
	return pthread_getspecific(prdakey);
}

void
pexit(char *msg, int t)
{
	Osenv *e;
	Proc *p;
	Osdep *os;

	USED(t);

	lock(&procs.l);
	p = up;
	if(p->prev)
		p->prev->next = p->next;
	else
		procs.head = p->next;

	if(p->next)
		p->next->prev = p->prev;
	else
		procs.tail = p->prev;
	unlock(&procs.l);

	if(0)
		print("pexit: %s: %s\n", p->text, msg);

	e = p->env;
	if(e != nil) {
		closefgrp(e->fgrp);
		closepgrp(e->pgrp);
		closeegrp(e->egrp);
		closesigs(e->sigs);
		free(e->user);
	}
	free(p->prog);
	os = p->os;
	if(os != nil){
		pthread_mutex_destroy(&os->lk);
		pthread_cond_destroy(&os->cv);
		free(os);
	}
	free(p);
	pthread_exit(0);
}

static void*
tramp(void *arg)
{
	Proc *p;
	Osdep *os;

	p = arg;
	os = p->os;
	os->self = pthread_self();
	if(pthread_setspecific(prdakey, arg))
		panic("set specific data failed in tramp\n");
	if(0){
		pthread_attr_t attr;
		memset(&attr, 0, sizeof(attr));
		pthread_getattr_np(pthread_self(), &attr);
		size_t s;
		pthread_attr_getstacksize(&attr, &s);
		print("stack size = %d\n", s);
	}
	p->func(p->arg);
	pexit("{Tramp}", 0);
	return nil;
}

void
kproc(char *name, void (*func)(void*), void *arg, int flags)
{
	pthread_t thread;
	Proc *p;
	Pgrp *pg;
	Fgrp *fg;
	Egrp *eg;
	pthread_attr_t attr;
	Osdep *os;

	p = newproc();
	if(p == nil)
		panic("kproc: no memory");

	os = malloc(sizeof(*os));
	if(os == nil)
		panic("kproc: no memory");
	osinit(os);
	p->os = os;

	if(flags & KPDUPPG) {
		pg = up->env->pgrp;
		incref(&pg->r);
		p->env->pgrp = pg;
	}
	if(flags & KPDUPFDG) {
		fg = up->env->fgrp;
		incref(&fg->r);
		p->env->fgrp = fg;
	}
	if(flags & KPDUPENVG) {
		eg = up->env->egrp;
		incref(&eg->r);
		p->env->egrp = eg;
	}

	p->env->uid = up->env->uid;
	p->env->gid = up->env->gid;
	kstrdup(&p->env->user, up->env->user);

	strcpy(p->text, name);

	p->func = func;
	p->arg = arg;

	lock(&procs.l);
	if(procs.tail != nil) {
		p->prev = procs.tail;
		procs.tail->next = p;
	} else {
		procs.head = p;
		p->prev = nil;
	}
	procs.tail = p;
	unlock(&procs.l);

	memset(&attr, 0, sizeof(attr));
	if(pthread_attr_init(&attr) == -1)
		panic("pthread_attr_init failed");
	if(flags & KPX11)
		pthread_attr_setstacksize(&attr, 512*1024);	/* could be a parameter */
	else if(KSTACK > 0)
		pthread_attr_setstacksize(&attr, (KSTACK < PTHREAD_STACK_MIN? PTHREAD_STACK_MIN: KSTACK)+1024);
	pthread_attr_setinheritsched(&attr, PTHREAD_INHERIT_SCHED);
	pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
	if(pthread_create(&thread, &attr, tramp, p))
		panic("thr_create failed\n");
	pthread_attr_destroy(&attr);
}

/* called to wake up kproc blocked on a syscall */
void
oshostintr(Proc *p)
{
	Osdep *os;

	os = p->os;
	if(os != nil && os->self != 0)
		pthread_kill(os->self, SIGUSR1);
}

void
osblock(void)
{
	oswait(up, 1);		/* qlock */
}

void
osready(Proc *p)
{
	oswake(p, 1);
}

void
osblockr(void)
{
	oswait(up, 2);		/* Rendez */
}

void
osreadyr(Proc *p)
{
	oswake(p, 2);
}

/*
 * The VM hand-off has its own wait.  Sharing one with qlock and Rendez
 * meant a post meant for acquire() could satisfy a qlock wait (or the
 * reverse), leaving one of the two asleep for ever: that is how a Dis
 * process ended up released and never re-acquired while the rest of the
 * machine kept running.
 */
void
osblocksched(void)
{
	oswait(up, 0);
}

void
osreadysched(Proc *p)
{
	oswake(p, 0);
}

void
kprocinit(Proc *p)
{
	Osdep *os;

	if(pthread_key_create(&prdakey, NULL))
		panic("key_create failed");
	if(pthread_setspecific(prdakey, p))
		panic("set specific thread data failed");
	/* The thread that runs emuinit is a Proc too, and may block
	 * (acquire, qlock, Rendez); it used to have no Osdep at all. */
	if(p->os == nil) {
		os = malloc(sizeof(*os));
		if(os == nil)
			panic("kprocinit: no memory");
		osinit(os);
		p->os = os;
	}
}

void
osyield(void)
{
//	pthread_yield_np();
	/* define pthread_yield to be sched_yield or pthread_yield_np if required */
	pthread_yield();
}

void
ospause(void)
{
	/* main just wants this thread to go away */
	pthread_exit(0);
}

void
oslopri(void)
{
	struct sched_param param;
	int policy;
	pthread_t self;

	self = pthread_self();
	pthread_getschedparam(self, &policy, &param);
	param.sched_priority = sched_get_priority_min(policy);
	pthread_setschedparam(self,  policy, &param);
}
