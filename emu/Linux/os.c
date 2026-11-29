#include	<sys/types.h>
#include	<time.h>
#include	<termios.h>
#include	<signal.h>
#include 	<pwd.h>
#include	<sched.h>
#include	<sys/resource.h>
#include	<sys/wait.h>
#include	<sys/time.h>

#include	<stdint.h>
#include	<unistd.h>
#include	<ucontext.h>

#include	"dat.h"
#include	"fns.h"
#include	"error.h"

#include <semaphore.h>

#include	<raise.h>

/* For dynamic linking init/fini code that needs malloc */
void (*coherence)(void) = nofence;

/* glibc 2.3.3-NTPL messes up getpid() by trying to cache the result, so we'll do it ourselves */
#include	<sys/syscall.h>
#define	getpid()	syscall(SYS_getpid)

enum
{
	DELETE	= 0x7f,
	CTRLC	= 'C'-'@',
	NSTACKSPERALLOC = 16,
	X11STACK=	256*1024
};
char *hosttype = "Linux";

typedef sem_t	Sem;

extern int dflag;

int	gidnobody = -1;
int	uidnobody = -1;
static struct 	termios tinit;

static void
sysfault(char *what, void *addr)
{
	char buf[64];

	snprint(buf, sizeof(buf), "sys: %s%#p", what, addr);
	disfault(nil, buf);
}


/*
 * Debug build only: log the C fault and the interrupted Dis context
 * before disfault() turns it into a Limbo exception.  The frame walk
 * uses the interrupted thread's r11 chain (the build uses
 * -fno-omit-frame-pointer); addresses are raw for addr2line.
 */
/*
 * Our own text range from /proc/self/maps, read with raw syscalls so the
 * signal handler can use it.
 */
static int
emutext(uintptr_t *lo, uintptr_t *hi)
{
	static char buf[4096];
	char perms[8], path[128];
	uintptr_t a, b;
	int fd, n, i, start;

	fd = open("/proc/self/maps", O_RDONLY);
	if(fd < 0)
		return -1;
	n = read(fd, buf, sizeof buf - 1);
	close(fd);
	if(n <= 0)
		return -1;
	buf[n] = 0;
	start = 0;
	for(i = 0; i <= n; i++){
		if(i < n && buf[i] != '\n')
			continue;
		buf[i] = 0;
		if(sscanf(buf + start, "%lx-%lx %7s %*s %*s %*s %127s",
		    (unsigned long *)&a, (unsigned long *)&b, perms,
		    path) == 4 && strcmp(perms, "r-xp") == 0 &&
		    strstr(path, "emu-g") != nil){
			*lo = a;
			*hi = b;
			return 0;
		}
		start = i + 1;
	}
	return -1;
}

static void
faultlog(char *what, siginfo_t *si, void *a)
{
	char buf[256];
	ucontext_t *uc = a;
	uintptr_t pc = 0, lr = 0, sp = 0, fp = 0;
	int n, i;

#if defined(__arm__)
	if(uc != nil){
		pc = uc->uc_mcontext.arm_pc;
		lr = uc->uc_mcontext.arm_lr;
		sp = uc->uc_mcontext.arm_sp;
		fp = uc->uc_mcontext.arm_fp;
	}
#else
	USED(uc);
#endif
	n = snprint(buf, sizeof buf,
		"\nemu fault: %s addr=%#p pc=%#p lr=%#p sp=%#p up=%p type=%d text=%.20s\n",
		what, si != nil ? si->si_addr : nil, (void*)pc, (void*)lr,
		(void*)sp, up, up != nil ? up->type : -1,
		up != nil ? up->text : "?");
	if(n > 0)
		write(2, buf, n);
#if defined(__arm__)
	if(fp != 0 && sp != 0 && fp >= sp && fp < sp + 1024*1024){
		uintptr_t *f = (uintptr_t*)fp;
		for(i = 0; i < 24; i++){
			uintptr_t next, ret;
			if((uintptr_t)f < sp || (uintptr_t)f > sp + 1024*1024)
				break;
			next = f[0];
			ret = f[1];
			n = snprint(buf, sizeof buf, "emu fault: #%d %#p\n", i, (void*)ret);
			if(n > 0)
				write(2, buf, n);
			if(next <= (uintptr_t)f)
				break;
			f = (uintptr_t*)next;
		}
	}
#endif
	/*
	 * When the frame pointer is unusable (a wild jump), scan the stack
	 * for values that fall inside our own text and print them as file
	 * offsets: those are the return addresses of the C callers.
	 */
	if(sp != 0){
		uintptr_t lo = 0, hi = 0;
		if(emutext(&lo, &hi) == 0){
			uintptr_t *w;
			n = snprint(buf, sizeof buf, "emu fault: text %#p-%#p\n",
				(void*)lo, (void*)hi);
			if(n > 0)
				write(2, buf, n);
			for(w = (uintptr_t*)sp; (uintptr_t)w < sp + 64*1024; w++){
				uintptr_t v = *w;
				if(v >= lo && v < hi){
					n = snprint(buf, sizeof buf,
						"emu fault: stack %#p -> off %#x\n",
						(void*)w, (unsigned)(v - lo));
					if(n > 0)
						write(2, buf, n);
				}
			}
		}
	}
}

static void
trapILL(int signo, siginfo_t *si, void *a)
{
	USED(signo);
	faultlog("illegal instruction", si, a);
	sysfault("illegal instruction pc=", si->si_addr);
}

static int
isnilref(siginfo_t *si)
{
	return si != 0 && (si->si_addr == (void*)~(uintptr_t)0 || (uintptr_t)si->si_addr < 512);
}

static void
trapmemref(int signo, siginfo_t *si, void *a)
{
	faultlog(signo == SIGBUS ? "bad address" : "segmentation violation", si, a);
	if(isnilref(si))
		disfault(nil, exNilref);
	else if(signo == SIGBUS)
		sysfault("bad address addr=", si->si_addr);	/* eg, misaligned */
	else
		sysfault("segmentation violation addr=", si->si_addr);
}

static void
trapFPE(int signo, siginfo_t *si, void *a)
{
	char buf[64];

	USED(signo);
	faultlog("fp exception", si, a);
	snprint(buf, sizeof(buf), "sys: fp: exception status=%.4lux pc=%#p", getfsr(), si->si_addr);
	disfault(nil, buf);
}

static void
trapUSR1(int signo)
{
	int intwait;

	USED(signo);

	intwait = up->intwait;
	up->intwait = 0;	/* clear it to let proc continue in osleave */

	if(up->type != Interp)		/* Used to unblock pending I/O */
		return;

	if(intwait == 0)		/* Not posted so it's a sync error */
		disfault(nil, Eintr);	/* Should never happen */
}

void
oslongjmp(void *regs, osjmpbuf env, int val)
{
	USED(regs);
	siglongjmp(env, val);
}

static void
termset(void)
{
	struct termios t;

	tcgetattr(0, &t);
	tinit = t;
	t.c_lflag &= ~(ICANON|ECHO|ISIG);
	t.c_cc[VMIN] = 1;
	t.c_cc[VTIME] = 0;
	tcsetattr(0, TCSANOW, &t);
}

static void
termrestore(void)
{
	tcsetattr(0, TCSANOW, &tinit);
}

void
cleanexit(int x)
{
	USED(x);

	if(up->intwait) {
		up->intwait = 0;
		return;
	}

	if(dflag == 0)
		termrestore();

	kill(0, SIGKILL);
	exit(0);
}

void
osreboot(char *file, char **argv)
{
	if(dflag == 0)
		termrestore();
	execvp(file, argv);
	error("reboot failure");
}

void
libinit(char *imod)
{
	struct sigaction act;
	struct passwd *pw;
	Proc *p;
	char sys[64];

	setsid();

	gethostname(sys, sizeof(sys));
	kstrdup(&ossysname, sys);
	pw = getpwnam("nobody");
	if(pw != nil) {
		uidnobody = pw->pw_uid;
		gidnobody = pw->pw_gid;
	}

	if(dflag == 0)
		termset();

	memset(&act, 0, sizeof(act));
	act.sa_handler = trapUSR1;
	sigaction(SIGUSR1, &act, nil);

	act.sa_handler = SIG_IGN;
	sigaction(SIGCHLD, &act, nil);

	/*
	 * For the correct functioning of devcmd in the
	 * face of exiting slaves
	 */
	signal(SIGPIPE, SIG_IGN);
	if(signal(SIGTERM, SIG_IGN) != SIG_IGN)
		signal(SIGTERM, cleanexit);
	if(signal(SIGINT, SIG_IGN) != SIG_IGN)
		signal(SIGINT, cleanexit);

	if(sflag == 0) {
		act.sa_flags = SA_SIGINFO;
		act.sa_sigaction = trapILL;
		sigaction(SIGILL, &act, nil);
		act.sa_sigaction = trapFPE;
		sigaction(SIGFPE, &act, nil);
		act.sa_sigaction = trapmemref;
		sigaction(SIGBUS, &act, nil);
		sigaction(SIGSEGV, &act, nil);
		act.sa_flags &= ~SA_SIGINFO;
	}

	p = newproc();
	kprocinit(p);

	pw = getpwuid(getuid());
	if(pw != nil)
		kstrdup(&eve, pw->pw_name);
	else
		print("cannot getpwuid\n");

	p->env->uid = getuid();
	p->env->gid = getgid();

	emuinit(imod);
}

int
readkbd(void)
{
	int n;
	char buf[1];

	n = read(0, buf, sizeof(buf));
	if(n < 0)
		print("keyboard close (n=%d, %s)\n", n, strerror(errno));
	if(n <= 0)
		pexit("keyboard thread", 0);

	switch(buf[0]) {
	case '\r':
		buf[0] = '\n';
		break;
	case DELETE:
		buf[0] = 'H' - '@';
		break;
	case CTRLC:
		cleanexit(0);
		break;
	}
	return buf[0];
}

/*
 * Return an abitrary millisecond clock time
 */
long
osmillisec(void)
{
	struct timespec t;

	/* Monotonic, like the kernel's tick counter: never affected by
	 * a wall-clock step, and independent of when it is first called. */
	if(clock_gettime(CLOCK_MONOTONIC, &t) < 0)
		return 0;
	return (long)(t.tv_sec*1000 + t.tv_nsec/1000000);
}

/*
 * Return the time since the epoch in nanoseconds and microseconds
 * The epoch is defined at 1 Jan 1970
 */
vlong
osnsec(void)
{
	struct timeval t;

	gettimeofday(&t, nil);
	return (vlong)t.tv_sec*1000000000L + t.tv_usec*1000;
}

vlong
osusectime(void)
{
	struct timeval t;
 
	gettimeofday(&t, nil);
	return (vlong)t.tv_sec * 1000000 + t.tv_usec;
}

int
osmillisleep(ulong milsec)
{
	struct  timespec time;

	time.tv_sec = milsec/1000;
	time.tv_nsec= (milsec%1000)*1000000;
	nanosleep(&time, NULL);
	return 0;
}

int
limbosleep(ulong milsec)
{
	return osmillisleep(milsec);
}
