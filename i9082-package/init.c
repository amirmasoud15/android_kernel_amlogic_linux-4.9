/*
 * init - Debian rootfs locator for GT-I9082 (freestanding ARM32, no libc)
 *
 * Runs from the boot.img initramfs. Scans MMC partitions for an ext4
 * filesystem carrying our marker file, then pivot_root()s into it and
 * execs the Debian systemd (/sbin/init).
 *
 * Marker layouts accepted:
 *   <part>/.debian_root          -> partition root IS the Debian rootfs
 *   <part>/debian/.debian_root   -> Debian rootfs in subdirectory
 */
typedef unsigned long ulong;

#define NULL ((void *)0)
#define O_RDONLY 0
#define O_WRONLY 1
#define MS_MOVE 512
#define MS_BIND 4096
#define MNT_DETACH 2

#include <asm/unistd.h>

static inline long sys3(long nr, long a, long b, long c)
{
	register long r0 asm("r0") = a;
	register long r1 asm("r1") = b;
	register long r2 asm("r2") = c;
	register long r7 asm("r7") = nr;
	asm volatile("svc #0"
		     : "+r"(r0)
		     : "r"(r7), "r"(r1), "r"(r2)
		     : "memory");
	return r0;
}

static inline long sys6(long nr, long a, long b, long c, long d, long e, long f)
{
	register long r0 asm("r0") = a;
	register long r1 asm("r1") = b;
	register long r2 asm("r2") = c;
	register long r3 asm("r3") = d;
	register long r4 asm("r4") = e;
	register long r5 asm("r5") = f;
	register long r7 asm("r7") = nr;
	asm volatile("svc #0"
		     : "+r"(r0)
		     : "r"(r7), "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5)
		     : "memory");
	return r0;
}

#define sys1(nr, a) sys3((nr), (long)(a), 0, 0)
#define sys2(nr, a, b) sys3((nr), (long)(a), (long)(b), 0)

#define SYS_mount(a, b, c, d, e) \
	sys6(__NR_mount, (long)(a), (long)(b), (long)(c), (long)(d), (long)(e), 0)
#define SYS_umount2(a, b) sys2(__NR_umount2, a, b)
#define SYS_open(a, b) sys3(__NR_open, (long)(a), (long)(b), 0)
#define SYS_close(a) sys1(__NR_close, a)
#define SYS_write(a, b, c) sys3(__NR_write, (long)(a), (long)(b), (long)(c))
#define SYS_mkdir(a, b) sys3(__NR_mkdir, (long)(a), (long)(b), 0)
#define SYS_chdir(a) sys1(__NR_chdir, a)
#define SYS_pivot_root(a, b) sys2(__NR_pivot_root, a, b)
#define SYS_execve(a, b, c) sys3(__NR_execve, (long)(a), (long)(b), (long)(c))
#define SYS_nanosleep(a, b) sys2(__NR_nanosleep, a, b)
#define SYS_exit(a) sys1(__NR_exit, a)

/* compiler may emit these even freestanding */
void *memset(void *s, int c, ulong n)
{
	unsigned char *p = s;

	while (n--)
		*p++ = (unsigned char)c;
	return s;
}

void *memcpy(void *d, const void *s, ulong n)
{
	unsigned char *a = d;
	const unsigned char *b = s;

	while (n--)
		*a++ = *b++;
	return d;
}

static int slen(const char *s)
{
	int n = 0;

	while (s[n])
		n++;
	return n;
}

static void msg(const char *s)
{
	long fd = SYS_open("/dev/console", O_WRONLY);

	if (fd < 0)
		fd = SYS_open("/dev/tty0", O_WRONLY);
	if (fd < 0)
		return;
	SYS_write(fd, s, slen(s));
	SYS_close(fd);
}

static int exists(const char *p)
{
	long fd = SYS_open(p, O_RDONLY);

	if (fd >= 0) {
		SYS_close(fd);
		return 1;
	}
	return 0;
}

static void mkpath(const char *p)
{
	SYS_mkdir(p, 0755);
}

/* no division: build decimal digits of n (0..99) into out[3] */
static void dec2(int n, char *out)
{
	int t = 0;

	while (n >= 10) {
		n -= 10;
		t++;
	}
	out[0] = '0' + t;
	out[1] = '0' + n;
	out[2] = 0;
}

static int try_root(const char *dev, int subdir)
{
	char path[64];
	int i;

	if (SYS_mount(dev, "/newroot", "ext4", 0, NULL) != 0) {
		/* a leftover mountpoint from a previous attempt? ignore */
		if (SYS_mount(dev, "/newroot", "f2fs", 0, NULL) != 0)
			return 0;
	}

	if (!subdir) {
		if (!exists("/newroot/.debian_root")) {
			SYS_umount2("/newroot", MNT_DETACH);
			return 0;
		}
		mkpath("/newroot/.oldroot");
		if (SYS_pivot_root("/newroot", "/newroot/.oldroot") != 0) {
			msg("init: pivot_root failed (root)\n");
			SYS_umount2("/newroot", MNT_DETACH);
			return 0;
		}
	} else {
		if (!exists("/newroot/debian/.debian_root")) {
			SYS_umount2("/newroot", MNT_DETACH);
			return 0;
		}
		/* make the subdir a mountpoint so pivot_root accepts it */
		SYS_mount("/newroot/debian", "/newroot/debian", NULL, MS_BIND, NULL);
		mkpath("/newroot/debian/.oldroot");
		if (SYS_pivot_root("/newroot/debian", "/newroot/debian/.oldroot") != 0) {
			msg("init: pivot_root failed (subdir)\n");
			SYS_umount2("/newroot", MNT_DETACH);
			return 0;
		}
	}

	SYS_chdir("/");
	/* drop the initramfs (now under /.oldroot) lazily */
	SYS_umount2("/.oldroot", MNT_DETACH);

	msg("init: Debian rootfs mounted, starting systemd...\n");
	{
		long argv[2];
		long envp[1];

		argv[0] = (long)"init";
		argv[1] = 0;
		envp[0] = 0;
		sys3(__NR_execve, (long)"/sbin/init", (long)argv, (long)envp);
	}
	msg("init: exec /sbin/init FAILED - rootfs incomplete?\n");
	(void)i;
	SYS_exit(1);
	return 1; /* not reached */
}

void _start(void)
{
	static const char *disks[] = { "/dev/mmcblk0p", "/dev/mmcblk1p",
				       "/dev/mmcblk2p", NULL };
	char dev[32];
	char num[4];
	int d, i;

	/* minimal fs mounts for our own use */
	mkpath("/proc");
	mkpath("/sys");
	mkpath("/dev");
	mkpath("/newroot");
	mkpath("/mnt");
	SYS_mount("proc", "/proc", "proc", 0, NULL);
	SYS_mount("sysfs", "/sys", "sysfs", 0, NULL);
	SYS_mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);

	msg("init: searching for Debian rootfs (.debian_root marker)...\n");

	for (d = 0; disks[d]; d++) {
		for (i = 1; i <= 40; i++) {
			int plen = slen(disks[d]);

			memcpy(dev, disks[d], plen);
			dec2(i, num);
			dev[plen] = num[0];
			dev[plen + 1] = (i >= 10) ? num[1] : 0;
			if (i >= 10) {
				dev[plen + 2] = 0;
			} else {
				/* single digit: num already "\0"-terminated at [1]
				 * but dec2 wrote two chars; for i<10 t==0 -> '0',
				 * so rebuild properly: */
				dev[plen + 1] = '0' + i;
				dev[plen + 2] = 0;
			}
			if (!exists(dev))
				continue;
			msg("init: checking ");
			msg(dev);
			msg("\n");
			if (try_root(dev, 0))
				for (;;)
					; /* not reached */
			if (try_root(dev, 1))
				for (;;)
					;
		}
	}

	msg("init: Debian rootfs NOT FOUND on any ext4 partition.\n");
	msg("init: flash the TWRP zip (with rootfs) first, or re-run install.\n");
	msg("init: system halted - use TWRP to fix the installation.\n");
	for (;;) {
		struct {
			long s;
			long ns;
		} ts = { 5, 0 };

		SYS_nanosleep(&ts, NULL);
	}
}
