#ifndef _UAPI_MTE_EX_IOCTL_H_
#define _UAPI_MTE_EX_IOCTL_H_

#include <linux/ioctl.h>
#include <linux/types.h>

#define EX_IOC_MAGIC          'E'

struct ex_ioc_ptwalk {
        __u64 va;      /* virtual address to inspect */
        __u32 space;   /* 0 = user(current->mm), 1 = kernel(init_mm) */
        __u32 _pad;
};

#define EX_IOC_PT_WALK        _IOW(EX_IOC_MAGIC, 0x01, struct ex_ioc_ptwalk)
#define EX_IOC_READ_TTBR      _IO(EX_IOC_MAGIC,  0x02)

struct ex_ioc_data {
    __u64 kaddr;      /* [in] kernel virtual address (must stay within the registered buffer) */
    __u64 len;        /* [in] length (for example <= 4096, not across page boundaries)        */
    __u64 user_buf;   /* [in] user buffer address (void __user *)                              */
};

struct ex_ioc_replay {
    __u64 kaddr;          /* [in] target kernel VA to overwrite */
    __u64 flush_wait_us;  /* [in] delay between PTE write and target write */
};

#define EX_IOC_AAR            _IOW(EX_IOC_MAGIC, 0x03, struct ex_ioc_data)
#define EX_IOC_AAW            _IOW(EX_IOC_MAGIC, 0x04, struct ex_ioc_data)
#define EX_IOC_ROGUARD_REARM  _IO(EX_IOC_MAGIC,  0x05)
#define EX_IOC_REPLAY_WRITE   _IOW(EX_IOC_MAGIC, 0x06, struct ex_ioc_replay)
/* ioctl numbering follows the kernel _IO/_IOR/_IOW guidelines. */
#endif
