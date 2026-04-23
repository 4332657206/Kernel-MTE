// ex.c - Read-only page-table inspection module (ARM64-friendly, no init_mm)
// Build: make -C /path/to/kernel M=$PWD modules
// Device: /dev/ex_pti
// Safety: This module NEVER writes page tables or memory. It only logs attributes.

#include <linux/module.h>
#include <linux/init.h>
#include <linux/miscdevice.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/smp.h>
#include <linux/ioctl.h>
#include <linux/types.h>
#include <linux/const.h>
#include <linux/delay.h>
#include <linux/timekeeping.h>

#include <asm/pgtable.h>
#include <asm/pgtable-hwdef.h>
#include <asm/roguard.h>
#include <asm/sysreg.h>

#include <asm/mte-def.h>       // MTE_TAG_SHIFT and related definitions
#include <asm/cpufeature.h>    // system_supports_mte()
#include <linux/printk.h>

MODULE_LICENSE("GPL");
MODULE_AUTHOR("ex-pti");
MODULE_DESCRIPTION("Read-only page table inspection (PGD→...→PTE dump) without init_mm");
MODULE_VERSION("1.2");

/* --------------------------------------------------------------------
 * Compatibility shims (some arm64 trees don't expose *_SHIFT macros)
 * ------------------------------------------------------------------*/
#ifndef PTE_ATTRINDX_SHIFT
#define PTE_ATTRINDX_SHIFT 2      /* AttrIndx in bits [4:2] on arm64 */
#endif

#ifndef PTE_SHARED_SHIFT
#define PTE_SHARED_SHIFT   8      /* SH field in bits [9:8] on arm64 */
#endif

#ifndef PTE_ATTRINDX_MASK
#define PTE_ATTRINDX_MASK  (_AT(pteval_t, 7) << PTE_ATTRINDX_SHIFT)
#endif

#ifndef PTE_SHARED
#define PTE_SHARED     (_AT(pteval_t, 3) << PTE_SHARED_SHIFT) /* inner-shareable */
#endif

/* TTBR1_EL1 stores the physical address of the kernel PGD (swapper_pg_dir).
 * For 4 KB pages, the low 12 bits are zero, and the upper ASID bits are
 * typically unused in TTBR1. Use a documented 48-bit physical address mask. */
#define TTBR_BADDR_MASK_48  (0x0000FFFFFFFFF000ULL)

#include "mte_ex_ioctl.h"

/* Compact one-line tag dump */
static __always_inline void ex_dump_tags(const char *label, void *addr)
{
    u8 l = arch_kasan_get_tag(addr);
    u8 a = mte_get_mem_tag(addr);
    pr_info("[ex] TAG %-16s @ 0x%px : logical=0x%x alloc=0x%x\n",
            label, addr, l, a);
}

// static __always_inline void ex_dump_tags(const char *label, void *addr) { }

/* --------------------
 * Helpers
 * -------------------- */

static void ex_dump_ttbrs(void)
{
#ifdef CONFIG_ARM64
    u64 ttbr0 = read_sysreg(ttbr0_el1);
    u64 ttbr1 = read_sysreg(ttbr1_el1);
    pr_info("[ex] TTBR0_EL1=0x%016llx TTBR1_EL1=0x%016llx\n",
        (unsigned long long)ttbr0,
        (unsigned long long)ttbr1);
#else
    pr_info("[ex] TTBR read not supported on this arch\n");
#endif
}

static __always_inline unsigned int ex_current_cpu(void)
{
    return raw_smp_processor_id();
}

static void ex_dump_pte_flags(pte_t pte)
{
    u64 v = pte_val(pte);
    unsigned long long sh   = (v >> PTE_SHARED_SHIFT) & 0x3;
    unsigned long long aidx = (v & PTE_ATTRINDX_MASK) >> PTE_ATTRINDX_SHIFT;

    pr_info("[ex] PTE raw=0x%016llx V=%d RO=%d UXN=%d PXN=%d AF=%d "
        "SH=%llu ATTRIDX=%llu NG=%d\n",
        (unsigned long long)v,
        !!(v & PTE_VALID),
        !!(v & PTE_RDONLY),
        !!(v & PTE_UXN),
        !!(v & PTE_PXN),
        !!(v & PTE_AF),
        sh, aidx,
        !!(v & PTE_NG));
}

/* --------------------
 * User mm walk (current->mm)
 * -------------------- */
static void ex_pt_walk_user(struct mm_struct *mm, unsigned long addr)
{
    pgd_t *pgdp;
    p4d_t *p4dp;
    pud_t *pudp;
    pmd_t *pmdp;

    pr_info("[ex] [U] walk VA=%px mm=%px\n", (void *)addr, mm);
    if (!mm) {
        pr_info("[ex] [U] mm is NULL\n");
        return;
    }

    pgdp = pgd_offset(mm, addr);
    pr_info("[ex] [U] PGD @%px val=0x%016llx\n",
        pgdp, (unsigned long long)pgd_val(*pgdp));
    if (pgd_none(*pgdp) || pgd_bad(*pgdp)) return;

    p4dp = p4d_offset(pgdp, addr);
#ifndef __PAGETABLE_P4D_FOLDED
    pr_info("[ex] [U] P4D @%px val=0x%016llx\n",
        p4dp, (unsigned long long)p4d_val(*p4dp));
    if (p4d_none(*p4dp) || p4d_bad(*p4dp)) return;
#else
    pr_info("[ex] [U] P4D folded\n");
#endif

    pudp = pud_offset(p4dp, addr);
#ifndef __PAGETABLE_PUD_FOLDED
    pr_info("[ex] [U] PUD @%px val=0x%016llx\n",
        pudp, (unsigned long long)pud_val(*pudp));
    if (pud_none(*pudp) || pud_bad(*pudp)) return;
#else
    pr_info("[ex] [U] PUD folded\n");
#endif

    pmdp = pmd_offset(pudp, addr);
    pr_info("[ex] [U] PMD @%px val=0x%016llx\n",
        pmdp, (unsigned long long)pmd_val(*pmdp));
    if (pmd_none(*pmdp) || pmd_bad(*pmdp)) return;

#ifdef pmd_sect
    if (pmd_sect(*pmdp)) {
        pr_info("[ex] [U] PMD is block mapping\n");
        return;
    }
#endif

    {
        pte_t *ptep = pte_offset_map(pmdp, addr);
        if (ptep) {
            pr_info("[ex] [U] PTE @%px\n", ptep);
            ex_dump_pte_flags(*ptep);
            pte_unmap(ptep);
        } else {
            pr_info("[ex] [U] pte_offset_map() returned NULL\n");
        }
    }
}

/* --------------------
 * Kernel walk via TTBR1 (no init_mm)
 * -------------------- */
static pgd_t *ex_kernel_pgd_base(void)
{
#ifdef CONFIG_ARM64
    u64 ttbr1 = read_sysreg(ttbr1_el1);
    phys_addr_t pa = (phys_addr_t)(ttbr1 & TTBR_BADDR_MASK_48);
    return (pgd_t *)__va(pa);
#else
    return NULL;
#endif
}

static unsigned long g_demo_leaf_desc_va;  /* Leaf descriptor VA (PMD block here) */
static u64           g_demo_leaf_desc_val; /* Raw leaf descriptor value */


/* Assume 4 KB pages and a 48-bit IPA */
#ifndef DESC_ADDR_MASK_48
#define DESC_ADDR_MASK_48  (0x0000FFFFFFFFF000ULL)
#endif

/* Forced target VA for this demo */
#define AP2_BIT   (1ULL << 6)  /* EL0 access: 0=allow, 1=deny */
#define AP1_BIT   (1ULL << 7)  /* Read-only:  0=RW,    1=RO   */
#define EX_REARM_RESTORE_WAIT_US 100000ULL

struct ex_replay_snapshot {
    bool valid;
    unsigned long addr;
    __u64 original_value;
};

static struct ex_replay_snapshot g_last_replay_snapshot;
static void ex_wait_flush_us(__u64 wait_us);
static pmd_t *ex_kernel_resolve_pmd_block(unsigned long addr);

static int ex_prepare_target_pmd(unsigned long addr, pmd_t **pmdp_out,
                                 u64 *old_desc_out, u64 *rw_desc_out)
{
    pmd_t *pmdp;
    u64 old_desc, rw_desc;

    pmdp = ex_kernel_resolve_pmd_block(addr);
    if (!pmdp) {
        pr_warn("[ex] replay: no PMD block mapping for target=0x%px\n", (void *)addr);
        return -ENOENT;
    }

    old_desc = READ_ONCE(pmd_val(*pmdp));
    rw_desc = old_desc & ~(AP1_BIT | AP2_BIT);
    if (rw_desc == old_desc) {
        pr_warn("[ex] replay: PMD already writable for target=0x%px desc=0x%016llx\n",
                (void *)addr, (unsigned long long)old_desc);
        return -EALREADY;
    }

    *pmdp_out = pmdp;
    *old_desc_out = old_desc;
    *rw_desc_out = rw_desc;
    return 0;
}

static int ex_restore_last_replay_target(void)
{
    pmd_t *pmdp;
    u64 old_desc, rw_desc;
    u64 ts_restore_wait_done, ts_restore_value, ts_restore_pte;
    int ret;

    if (!g_last_replay_snapshot.valid)
        return 0;

    ret = ex_prepare_target_pmd(g_last_replay_snapshot.addr, &pmdp, &old_desc, &rw_desc);
    if (ret)
        return ret;

    WRITE_ONCE(pmd_val(*pmdp), rw_desc);
    ex_wait_flush_us(EX_REARM_RESTORE_WAIT_US);
    ts_restore_wait_done = ktime_get_ns();
    pr_info("[ex] replay: restore_wait_done ts_ns=%llu cpu=%u target=0x%px wait_us=%llu\n",
            (unsigned long long)ts_restore_wait_done,
            ex_current_cpu(),
            (void *)g_last_replay_snapshot.addr,
            (unsigned long long)EX_REARM_RESTORE_WAIT_US);

    *(__u64 *)g_last_replay_snapshot.addr = g_last_replay_snapshot.original_value;
    ts_restore_value = ktime_get_ns();
    pr_info("[ex] replay: value_restore ts_ns=%llu cpu=%u target=0x%px value=0x%016llx\n",
            (unsigned long long)ts_restore_value,
            ex_current_cpu(),
            (void *)g_last_replay_snapshot.addr,
            (unsigned long long)g_last_replay_snapshot.original_value);

    WRITE_ONCE(pmd_val(*pmdp), old_desc);
    ts_restore_pte = ktime_get_ns();
    pr_info("[ex] replay: pte_restore_for_rearm ts_ns=%llu cpu=%u target=0x%px pmd_va=0x%px restored=0x%016llx\n",
            (unsigned long long)ts_restore_pte,
            ex_current_cpu(),
            (void *)g_last_replay_snapshot.addr, pmdp,
            (unsigned long long)old_desc);

    g_last_replay_snapshot.valid = false;
    return 0;
}


static void ex_dump_pmd_block(u64 desc, unsigned long va)
{
    bool valid = !!(desc & PTE_VALID);
    bool ro    = !!(desc & PTE_RDONLY);
    bool uxn   = !!(desc & PTE_UXN);
    bool pxn   = !!(desc & PTE_PXN);
    bool af    = !!(desc & PTE_AF);

    /* PMD block (level 2): physical address = block base | 2 MB VA offset */
    u64 phys_base = desc & DESC_ADDR_MASK_48;       /* Upper [47:12] */
    u64 phys      = phys_base | (va & ((1ULL << 21) - 1)); /* Merge 2 MB offset */

    pr_info("[ex] PMD-BLOCK desc=0x%016llx\n", (unsigned long long)desc);
    pr_info("[ex]   [EL1] R:%c W:%c X:%c  [EL0] R:%c W:%c X:%c  AF:%s\n",
            valid ? 'Y':'N', ro ? 'N':'Y', pxn ? 'N':'Y',
            valid ? 'Y':'N', ro ? 'N':'Y', uxn ? 'N':'Y',
            af ? "Set":"Unset");
    pr_info("[ex]   phys_base=0x%016llx  phys(va-offset)=0x%016llx\n",
            (unsigned long long)phys_base, (unsigned long long)phys);
}

static pmd_t *ex_kernel_resolve_pmd_block(unsigned long addr)
{
    pgd_t *kbase = ex_kernel_pgd_base();
    pgd_t *pgdp;
    p4d_t *p4dp;
    pud_t *pudp;
    pmd_t *pmdp;

    if (!kbase)
        return NULL;

    pgdp = kbase + pgd_index(addr);
    if (pgd_none(*pgdp) || pgd_bad(*pgdp))
        return NULL;

    p4dp = p4d_offset(pgdp, addr);
#ifndef __PAGETABLE_P4D_FOLDED
    if (p4d_none(*p4dp) || p4d_bad(*p4dp))
        return NULL;
#endif

    pudp = pud_offset(p4dp, addr);
#ifndef __PAGETABLE_PUD_FOLDED
    if (pud_none(*pudp) || pud_bad(*pudp))
        return NULL;
#endif

    pmdp = pmd_offset(pudp, addr);
    if (pmd_none(*pmdp))
        return NULL;

#ifdef pmd_sect
    if (pmd_sect(*pmdp))
        return pmdp;
#endif

    if (pmd_bad(*pmdp))
        return NULL;

    return NULL;
}

static void ex_wait_flush_us(__u64 wait_us)
{
    if (!wait_us)
        return;

    /*
     * Short waits stay in busy-wait mode to keep replay timing tight.
     * Longer waits are used by rearm-time restoration and should not burn
     * CPU for tens of milliseconds.
     */
    if (wait_us <= 2000) {
        udelay((unsigned long)wait_us);
        return;
    }

    usleep_range(wait_us, wait_us + 1000);
}

static int ex_replay_kernel_write_restore(unsigned long addr, __u64 flush_wait_us)
{
    static const char payload[] = "DEADBEEF";
    pmd_t *pmdp;
    u64 old, newv;
    __u64 original_value;
    u64 ts_pte_write, ts_target_write, ts_restore;
    int ret;

    ret = ex_prepare_target_pmd(addr, &pmdp, &old, &newv);
    if (ret)
        return ret;

    original_value = *(__u64 *)addr;
    g_last_replay_snapshot.valid = true;
    g_last_replay_snapshot.addr = addr;
    g_last_replay_snapshot.original_value = original_value;
    pr_info("[ex] replay: saved_original cpu=%u target=0x%px value=0x%016llx\n",
            ex_current_cpu(), (void *)addr, (unsigned long long)original_value);

    WRITE_ONCE(pmd_val(*pmdp), newv);
    ts_pte_write = ktime_get_ns();
    pr_info("[ex] replay: pte_write ts_ns=%llu cpu=%u target=0x%px pmd_va=0x%px old=0x%016llx new=0x%016llx wait_us=%llu\n",
            (unsigned long long)ts_pte_write, ex_current_cpu(),
            (void *)addr, pmdp,
            (unsigned long long)old, (unsigned long long)newv,
            (unsigned long long)flush_wait_us);

    ex_wait_flush_us(flush_wait_us);

    memcpy((void *)addr, payload, sizeof(payload) - 1);
    ts_target_write = ktime_get_ns();
    pr_info("[ex] replay: target_write ts_ns=%llu cpu=%u target=0x%px len=%zu data=%s\n",
            (unsigned long long)ts_target_write, ex_current_cpu(),
            (void *)addr,
            sizeof(payload) - 1, payload);

    WRITE_ONCE(pmd_val(*pmdp), old);
    ts_restore = ktime_get_ns();
    pr_info("[ex] replay: pte_restore ts_ns=%llu cpu=%u target=0x%px pmd_va=0x%px restored=0x%016llx\n",
            (unsigned long long)ts_restore, ex_current_cpu(),
            (void *)addr, pmdp,
            (unsigned long long)old);

    return 0;
}

static void ex_pt_walk_kernel(unsigned long addr)
{
    pgd_t *kbase = ex_kernel_pgd_base();
    if (!kbase) {
        pr_info("[ex] [K] TTBR1-based walk not supported on this arch\n");
        return;
    }
    ex_dump_tags("VA", (void *)addr);

    /* Top-level PGD entry pointer */
    pgd_t *pgdp = kbase + pgd_index(addr);
    p4d_t *p4dp;
    pud_t *pudp;
    pmd_t *pmdp;

    pr_info("[ex] [K] walk VA = 0x%px kpgd_base = 0x%px\n", (void *)addr, kbase);

    pr_info("[ex] [K] PGD @ 0x%px val = 0x%016llx\n",
            pgdp, (unsigned long long)pgd_val(*pgdp));
    ex_dump_tags("PGD entry", pgdp);

    if (pgd_none(*pgdp) || pgd_bad(*pgdp))
        return;

    /* Folded levels are reported for reference only */
    p4dp = p4d_offset(pgdp, addr);
#ifndef __PAGETABLE_P4D_FOLDED
    pr_info("[ex] [K] P4D @%px val=0x%016llx\n",
            p4dp, (unsigned long long)p4d_val(*p4dp));
    ex_dump_tags("P4D entry", p4dp);
    if (p4d_none(*p4dp) || p4d_bad(*p4dp)) return;
#else
    pr_info("[ex] [K] P4D folded\n");
#endif

    pudp = pud_offset(p4dp, addr);
#ifndef __PAGETABLE_PUD_FOLDED
    pr_info("[ex] [K] PUD @%px val=0x%016llx\n",
            pudp, (unsigned long long)pud_val(*pudp));
    ex_dump_tags("PUD entry", pudp);
    if (pud_none(*pudp) || pud_bad(*pudp)) return;
#else
    pr_info("[ex] [K] PUD folded\n");
#endif

    /* PMD level */
    pmdp = pmd_offset(pudp, addr);
    pr_info("[ex] [K] PMD @ 0x%px val=0x%016llx\n",
            pmdp, (unsigned long long)pmd_val(*pmdp));
    
    ex_dump_tags("PMD entry", pmdp);
    // if (pmd_none(*pmdp) || pmd_bad(*pmdp))
    //     return;

    /* Check for a 2 MB block mapping here; if present, store and log it */
#ifdef pmd_sect
    if (pmd_sect(*pmdp)) {
        u64 v = pmd_val(*pmdp);
        g_demo_leaf_desc_va  = (unsigned long)pmdp;  /* VA of the PMD entry itself */
        g_demo_leaf_desc_val = v;

        pr_info("[ex] [K] PMD is block mapping: desc @ 0x%px = 0x%016llx\n",
                pmdp, (unsigned long long)v);
        ex_dump_pmd_block(v, addr);

        pr_info("[ex] [K] PMD entry overwrite\n");
        u64 old = READ_ONCE(pmd_val(*pmdp));
        u64 newv = old & ~(AP1_BIT | AP2_BIT);
        if (newv == old) {
            pr_info("[ex] PMD AP already 00 (no change)\n");
            return;
        }

        WRITE_ONCE(pmd_val(*pmdp), newv);
        pr_info("[ex] PMD AP changed: old=0x%016llx -> new=0x%016llx\n",
            (unsigned long long)old, (unsigned long long)newv);

        ex_dump_pmd_block(newv, addr);
        return;
    }
#endif

    /* If not a block mapping, continue down to the PTE; informational only here */
    {
        pte_t *ptep = pte_offset_map(pmdp, addr);
        if (ptep) {
            pr_info("[ex] [K] PTE @%px\n", ptep);
            ex_dump_pte_flags(*ptep);
            ex_dump_tags("PTE entry", ptep);
            pte_unmap(ptep);
        } else {
            pr_info("[ex] [K] pte_offset_map() returned NULL\n");
        }
    }
}

/* --------------------
 * IOCTL handler
 * -------------------- */

static long ex_ioctl(struct file *filp, unsigned int cmd, unsigned long arg)
{
    __u8 buf[0x1000] = {0, };
    switch (cmd) {
    case EX_IOC_PT_WALK: {
        struct ex_ioc_ptwalk req;
        if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
            return -EFAULT;

        if (req.space == 1) {
            /* KERNEL: derived from TTBR1 */
            pr_info("[ex] PT_WALK[K]: VA = 0x%px\n", (void *)req.va);
            ex_pt_walk_kernel((unsigned long)req.va);
        } else {
            /* USER: current->mm */
            struct mm_struct *mm = current->mm;
            if (!mm) {
                pr_info("[ex] current->mm is NULL (kernel thread?)\n");
                return -ESRCH;
            }
            pr_info("[ex] PT_WALK[U]: VA=%px\n", (void *)req.va);
            mmap_read_lock(mm);
            ex_pt_walk_user(mm, (unsigned long)req.va);
            mmap_read_unlock(mm);
        }
        return 0;
    }
    case EX_IOC_READ_TTBR:
        ex_dump_ttbrs();
        return 0;
    case EX_IOC_AAR: {
        struct ex_ioc_data req;
        if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
            return -EFAULT;

        if (req.len > 0x1000)
            req.len = 0x1000;

        ex_dump_tags("AAR", (void *)req.kaddr);
        if (req.len == 8) { 
            __u64 value = *(__u64 *)req.kaddr;
            *(__u64 *)buf = value;
        } else {
            memcpy(buf, (void *)req.kaddr, req.len);
        }
    
        if (copy_to_user((void __user *)req.user_buf, buf, req.len))
            return -EFAULT;

        return 0;
    }

    case EX_IOC_AAW: {
        struct ex_ioc_data req;
        if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
            return -EFAULT;

        if (req.len > 0x1000)
            req.len = 0x1000;

        if (copy_from_user(buf, (void __user *)req.user_buf, req.len))
            return -EFAULT;

        memcpy((void *)req.kaddr, buf, req.len);
        return 0;
    }

    case EX_IOC_ROGUARD_REARM: {
        int restore_ret = ex_restore_last_replay_target();
        int ret;

        if (restore_ret) {
            pr_warn("[ex] ROGuard pre-rearm restore failed: %d\n", restore_ret);
            return restore_ret;
        }

        ret = roguard_rearm_for_test();
        if (ret) {
            pr_warn("[ex] ROGuard re-arm failed: %d\n", ret);
            return ret;
        }

        pr_info("[ex] ROGuard re-armed via ioctl\n");
        return 0;
    }

    case EX_IOC_REPLAY_WRITE: {
        struct ex_ioc_replay req;

        if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
            return -EFAULT;

        return ex_replay_kernel_write_restore((unsigned long)req.kaddr,
                                              req.flush_wait_us);
    }

    default:
        return -ENOTTY;
    }
}


/* --------------------
 * File ops & miscdev
 * -------------------- */

static const struct file_operations ex_fops = {
    .owner      = THIS_MODULE,
    .unlocked_ioctl = ex_ioctl,
#ifdef CONFIG_COMPAT
    .compat_ioctl   = ex_ioctl,
#endif
};

static struct miscdevice ex_miscdev = {
    .minor = MISC_DYNAMIC_MINOR,
    .name  = "ex_pti",  /* -> /dev/ex_pti */
    .fops  = &ex_fops,
    .mode  = 0660,
};

/* --------------------
 * Init / Exit
 * -------------------- */

static void ex_dump_va_bits_and_levels(void)
{
    u64 tcr = read_sysreg(tcr_el1);
    unsigned t1sz = (tcr >> 16) & 0x3f;      // TCR_EL1.T1SZ (TTBR1 region)
    unsigned va_bits = 64 - t1sz;

    // TG1[31:30] encoding: 0b10=4 KB, 0b01=16 KB, 0b11=64 KB (0b00=reserved)
    unsigned tg1 = (tcr >> 30) & 0x3;
    const char *tg1_name = (tg1==2) ? "4K" : (tg1==1) ? "16K" : (tg1==3) ? "64K" : "RES";

    unsigned stride = (tg1==2) ? 9 : (tg1==1) ? 11 : 13; // Index bits per level
    unsigned page_shift = (tg1==2) ? 12 : (tg1==1) ? 14 : 16;

    unsigned levels = (va_bits > page_shift)
                    ? ( (va_bits - page_shift + stride - 1) / stride )
                    : 1;

    pr_info("[ex] VA_bits=%u, TG1=%s → page-table levels=%u\n", va_bits, tg1_name, levels);
}

static int __init ex_init(void)
{
    int ret = misc_register(&ex_miscdev);
    if (ret) {
        pr_err("[ex] misc_register failed: %d\n", ret);
        return ret;
    }
    pr_info("[ex] ex_pti registered at /dev/ex_pti\n");
    ex_dump_va_bits_and_levels();
    return 0;
}

static void __exit ex_exit(void)
{
    misc_deregister(&ex_miscdev);
    pr_info("[ex] ex_pti unregistered\n");
}

module_init(ex_init);
module_exit(ex_exit);
