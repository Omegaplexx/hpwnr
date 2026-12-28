#if defined(__linux__) && defined(__ARM_ARCH) && __ARM_ARCH < 6
typedef int (*kcas_fn)(unsigned, unsigned, volatile unsigned *);
#define KCAS ((kcas_fn)0xffff0fc0)

/* ARMv5 has no ldrex/strex: zig's atomics use the kernel helper (one core); symbols are named by hand */
unsigned cas4(volatile void *p, unsigned oldv, unsigned newv) __asm__("__sync_val_compare_and_swap_4");
unsigned char cas1(volatile void *p, unsigned char oldv, unsigned char newv) __asm__("__sync_val_compare_and_swap_1");
unsigned char swap1(volatile void *p, unsigned char v) __asm__("__sync_lock_test_and_set_1");

unsigned cas4(volatile void *p, unsigned oldv, unsigned newv)
{
	for (;;) {
		unsigned cur = *(volatile unsigned *)p;
		if (cur != oldv || !KCAS(oldv, newv, p)) return cur;
	}
}

/* a byte is changed inside its aligned word (little endian) */
static unsigned char byte_swap(volatile void *p, int test, unsigned char oldv, unsigned char newv)
{
	volatile unsigned *w = (volatile unsigned *)((unsigned long)p & ~3UL);
	unsigned sh = ((unsigned long)p & 3) * 8, mask = 0xffu << sh;
	for (;;) {
		unsigned cur = *w, was = (cur & mask) >> sh;
		if (test && was != oldv) return (unsigned char)was;
		if (!KCAS(cur, (cur & ~mask) | ((unsigned)newv << sh), w)) return (unsigned char)was;
	}
}

unsigned char cas1(volatile void *p, unsigned char oldv, unsigned char newv)
{
	return byte_swap(p, 1, oldv, newv);
}

unsigned char swap1(volatile void *p, unsigned char v)
{
	return byte_swap(p, 0, 0, v);
}
#else
typedef int armv5_unused;
#endif
