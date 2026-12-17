/*
 * defex_data.c - disable Samsung DEFEX enforcement through writable .bss
 * state, independent of the boot's rodata layout.
 *
 * Why not the A17 "features word"?
 *   This 5.4 sm7325 kernel does not have a single computed features word.
 *   defex_get_features() computes the mask live from two .data bytes,
 *   global_integrity_status (link 0xffffffc012d3ae3c) and
 *   global_immutable_status (link 0xffffffc012d3ae40), which are already 2
 *   (soft/permissive). FEATURE_CHECK_CREDS (bit 0) and FEATURE_SAFEPLACE
 *   (bit 8) are compile-time constants in that function, so zeroing those
 *   status bytes leaves PED and Safeplace fully enforced and would NOT stop
 *   root exec from /data being killed.
 *
 * Why not kprobe/text-patch task_defex_enforce?
 *   That writes kernel text (.text is protected the same way rodata is on
 *   2 MB block boots), and brings CFI/modversion/struct-layout risks.
 *
 * What this writes instead:
 *   DEFEX's rules-load state in normal writable .bss:
 *     load_flags                  = 0   (link 0xffffffc0130897d0)
 *     load_rules_late.in_progress = 1   (link 0xffffffc0130897cc)
 *
 *   With load_flags cleared, rules_lookup() takes the "rules not loaded yet"
 *   path and calls load_rules_late(). With in_progress = 1 that function
 *   returns 0 immediately (it acquires and releases its spinlock cleanly),
 *   so rules_lookup() returns 1 for feature_safeplace_path and
 *   feature_ped_exception on every path. Safeplace and PED violations then
 *   disappear; immutable/integrity lookups return 0 (no violation).
 *
 *   These addresses were derived from /proc/kallsyms (runtime addresses minus
 *   the boot's KASLR slide) and checked against the kernel image disassembly.
 *
 * Build (same flags that reproduce the shipped defex_unlock.ko exactly):
 *   clang -O2 -fno-stack-protector -fno-pic -fno-asynchronous-unwind-tables \
 *         -fno-unwind-tables -faddrsig [-DDRYRUN] -c defex_data.c -o x.o
 *   ld.lld -r x.o -o defex_unlock.ko
 */

typedef unsigned long u64;
typedef unsigned int u32;
typedef unsigned char u8;

extern int printk(const char *fmt, ...);

/* ---- link-time constants, this kernel build ------------------------------ */
#define PRINTK_JT_LINK        0xffffffc011776d88UL  /* printk.cfi_jt */
#define LOAD_FLAGS_LINK       0xffffffc0130897d0UL  /* load_flags (bss) */
#define IN_PROGRESS_LINK      0xffffffc0130897ccUL  /* load_rules_late.in_progress */

#ifndef MODNAME
#if defined(DRYRUN)
#define MODNAME "defexdata_dry"
#else
#define MODNAME "defexoff"
#endif
#endif

#ifndef TAG
#if defined(DRYRUN)
#define TAG "defexdata_dry: "
#else
#define TAG "defexoff: "
#endif
#endif

__attribute__((section(".text"), used, noinline, aligned(4096)))
void __cfi_check(unsigned long long id, void *ptr, void *diag)
{
    (void)id;
    (void)ptr;
    (void)diag;
}

static u32 rd32(u64 a) { return *(volatile u32 *)a; }

static void wr32(u64 a, u32 v)
{
    *(volatile u32 *)a = v;
    asm volatile("dsb ish" ::: "memory");
}

static int defex_data_init(void)
{
    u64 slide, lf, ip;
    u32 lf0, ip0;

    slide = (u64)&printk - PRINTK_JT_LINK;
    if (slide & 0xFFFUL) {
        printk(TAG "bad slide %lx\n", slide);
        return -22;
    }

    lf = LOAD_FLAGS_LINK + slide;
    ip = IN_PROGRESS_LINK + slide;
    lf0 = rd32(lf);
    ip0 = rd32(ip);
    printk(TAG "slide=%lx load_flags@%px=%x in_progress@%px=%x\n",
           slide, (void *)lf, lf0, (void *)ip, ip0);

#ifdef DRYRUN
    printk(TAG "DRY RUN ok: no writes performed\n");
    return -22;
#else
    if (lf0 == 0 && ip0 == 1) {
        printk(TAG "DEFEX OFF ok (data path, already set)\n");
        return 0;
    }

    /* Order matters: stop late rule loading first, then clear the load flags.
     * While in_progress=1 and load_flags still has both bits, lookups keep
     * using the loaded tree (normal enforcement). */
    wr32(ip, 1);
    wr32(lf, 0);

    lf0 = rd32(lf);
    ip0 = rd32(ip);
    printk(TAG "after: load_flags=%x in_progress=%x\n", lf0, ip0);
    if (lf0 == 0 && ip0 == 1) {
        printk(TAG "DEFEX OFF ok (data path)\n");
        return 0;
    }
    printk(TAG "write did not stick\n");
    return -22;
#endif
}

struct modversion_info {
    unsigned long crc;
    char name[56];
};

__attribute__((section("__versions"), used))
static const struct modversion_info mod_versions[] = {
    { 0xd7250e17UL, "module_layout" },
    { 0xc5850110UL, "printk" },
};

__attribute__((section(".modinfo"), used))
static const char mod_info[] =
    "vermagic=5.4.147-qgki-25280849-abA528BXXU1DVK5 "
    "SMP preempt mod_unload modversions aarch64\0"
    "name=" MODNAME "\0"
    "license=GPL\0"
    "description=disable DEFEX via rules-load state (data-only)\0";

__attribute__((section(".plt"), used, aligned(16)))
static const char _plt[1] = { 0 };
__attribute__((section(".init.plt"), used, aligned(4)))
static const char _iplt[1] = { 0 };

struct mod_stub {
    int state;
    unsigned int pad0;
    void *list[2];
    char name[56];
    char pad1[0x178 - 0x18 - 56];
    int (*init)(void);
    char pad2[0x380 - 0x178 - 8];
} __attribute__((aligned(8)));

__attribute__((section(".gnu.linkonce.this_module"), used, aligned(8)))
struct mod_stub __this_module = {
    .name = MODNAME,
    .init = defex_data_init,
};
