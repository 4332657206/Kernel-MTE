/*
 * CVE-2018-9568 Type Confusion Mockup Kernel Module
 * 
 * This module mimics the Android kernel networking stack closely enough
 * to recreate the conditions that can trigger CVE-2018-9568.
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/cdev.h>
#include <linux/device.h>
#include <linux/slab.h>
#include <linux/in.h>
#include <linux/jiffies.h>
#include <linux/uaccess.h>
#include <linux/sched.h>
#include <linux/mutex.h>
#include <linux/atomic.h>
#include <linux/byteorder/generic.h>
#include "module_type_confusion.h.h"

MODULE_LICENSE("GPL");
MODULE_AUTHOR("CVE-2018-9568 Mockup");
MODULE_DESCRIPTION("CVE-2018-9568 Type Confusion Mockup");

#define DEVICE_NAME "cve_mockup"
#define CLASS_NAME "cve_class"

static int major_number;
static struct class *cve_class = NULL;
static struct device *cve_device = NULL;
static DEFINE_MUTEX(cve_mutex);

struct proto_mockup {
    char name[32];
    unsigned int obj_size;
    struct kmem_cache *slab;
    unsigned int offset;
};

struct sock_mockup {
    int sock_id;
    struct proto_mockup *sk_prot;
    struct proto_mockup *sk_prot_creator;
    void *sock_obj;
    int is_active;
};

static struct proto_mockup tcp_prot;
static struct proto_mockup tcpv6_prot;

#define MAX_SOCKETS 256
static struct sock_mockup sockets[MAX_SOCKETS];
static int next_sock_id = 1;

enum proto_mockup_id {
    PROTO_MOCKUP_V4 = 4,
    PROTO_MOCKUP_V6 = 6,
};

#define SOCKOBJ_MAGIC 0x534F434B  /* 'SOCK' */
#define SOCKOBJ_VER   1

struct sock_obj_common {
    u32 magic;        
    u16 version;      
    u16 proto_id;     
    u32 obj_size;     
    u32 flags;        

    u64 alloc_jiffies;
    u32 alloc_pid;
    char alloc_comm[TASK_COMM_LEN];  // 16

    u32 state;
    u32 alloc_cpu;

    char tag_v6[64];
    char tag_v4[32];
    struct tcp_sock_obj *s;
};

struct tcp_sock_obj {
    u64 id;
    __be32 saddr;
    __be32 daddr;
    __be16 sport;
    __be16 dport;

    u32 seq_hint;
    u32 ack_hint;
};
static atomic64_t g_sockobj_id = ATOMIC64_INIT(0);

static inline void pr_tag(const char *prefix, const char *s, size_t maxlen)
{
    size_t n = strnlen(s, maxlen);
    pr_info("%s%.*s\n", prefix, (int)n, s);
}

static inline void tcp_sock_obj_dump(const struct tcp_sock_obj *s)
{
    if (!s) {
        pr_info("[tcpobj] (null)\n");
        return;
    }

    pr_info("[tcpobj] id=%llu %pI4:%u -> %pI4:%u seq=0x%08x ack=0x%08x\n",
            (unsigned long long)s->id,
            &s->saddr, (unsigned)ntohs(s->sport),
            &s->daddr, (unsigned)ntohs(s->dport),
            s->seq_hint, s->ack_hint);
}

static inline void sock_obj_dump_full(const struct sock_obj_common *c)
{
    if (!c) {
        pr_info("[sockobj] (null)\n");
        return;
    }

    pr_info("[sockobj] ptr=%p magic=0x%08x ver=%u proto=%u size=%u flags=0x%x\n",
            c, c->magic, c->version, c->proto_id, c->obj_size, c->flags);

    pr_info("[sockobj] alloc: jiffies=%llu pid=%u comm=%.*s cpu=%u state=%u\n",
            (unsigned long long)c->alloc_jiffies,
            c->alloc_pid,
            (int)sizeof(c->alloc_comm), c->alloc_comm,
            c->alloc_cpu,
            c->state);

    pr_tag("[sockobj] tag_v4= ", c->tag_v4, sizeof(c->tag_v4));
    pr_tag("[sockobj] tag_v6= ", c->tag_v6, sizeof(c->tag_v6));

    // pr_info("[sockobj] s(ptr)=%p\n", c->s);
    tcp_sock_obj_dump(c->s);
}

static int set_tcp_id_by_sockid(int sock_id, __u64 new_id)
{
    int i;
    struct sock_mockup *sk = NULL;
    struct sock_obj_common *c;

    mutex_lock(&cve_mutex);

    for (i = 0; i < MAX_SOCKETS; i++) {
        if (sockets[i].is_active && sockets[i].sock_id == sock_id) {
            sk = &sockets[i];
            break;
        }
    }

    if (!sk || !sk->sock_obj) {
        mutex_unlock(&cve_mutex);
        return -EINVAL;
    }

    c = (struct sock_obj_common *)sk->sock_obj;
    if (c->magic != SOCKOBJ_MAGIC || !c->s) {
        mutex_unlock(&cve_mutex);
        return -EINVAL;
    }

    // pr_info("%px\n", new_id);
    uint64_t v;
    memcpy(&v, &new_id, 8);
    c->s->id = v;

    // sock_obj_dump_full(c);

    mutex_unlock(&cve_mutex);
    return 0;
}

static inline void *sk_prot_alloc_mockup(struct proto_mockup *prot,
                                   gfp_t priority,
                                   const char *tag)
{
    struct sock_obj_common *c = NULL;
    struct tcp_sock_obj *s = NULL;
    u16 proto_id;

    if (prot->slab != NULL)
        c = kmem_cache_alloc(prot->slab, priority);

    if (!c) 
        return NULL;

    s = kzalloc(sizeof(*s), priority);
    if (!s) {
        kmem_cache_free(prot->slab, c);
        return NULL;
    }    
    s->id = (u64)atomic64_inc_return(&g_sockobj_id);

    s->saddr = htonl(0x7F000001);  /* 127.0.0.1 */
    s->daddr = htonl(0x08080808);  /* 8.8.8.8 */
    s->sport = htons(12345);
    s->dport = htons(443);

    s->seq_hint = 0x11111111 ^ (u32)s->id;
    s->ack_hint = 0x22222222 ^ (u32)s->id;

    c->s = s;

    proto_id = (prot == &tcp_prot) ? PROTO_MOCKUP_V4 : PROTO_MOCKUP_V6;
    c->magic = SOCKOBJ_MAGIC;
    c->version = SOCKOBJ_VER;
    c->proto_id = proto_id;
    c->obj_size = prot->obj_size;

    c->alloc_jiffies = get_jiffies_64();
    c->alloc_pid = (u32)current->pid;
    memcpy(c->alloc_comm, current->comm, TASK_COMM_LEN);

    // if (tag)
    //     memcpy((prot == &tcp_prot) ? c->tag_v4, c->tag_v6, tag, prot->obj_size);

    if (tag) {
        if (prot == &tcp_prot)
            memcpy(c->tag_v4, tag, 64); //sizeof(c->tag_v4));
        else
            memcpy(c->tag_v6, tag, sizeof(c->tag_v6));
    }


    sock_obj_dump_full(c);
    return (void *)c;
}


// static void *sk_prot_alloc_mockup(struct proto_mockup *prot, gfp_t priority)
// {
//     void *obj;

    // if (prot->slab != NULL) {
    //     obj = kmem_cache_alloc(prot->slab, priority);
//         pr_info("[CVE-MOCKUP] Allocated from slab '%s' (size=%u, offset=%u)\n",
//                 prot->name, prot->obj_size, prot->offset);
//     } else {
//         obj = kmalloc(prot->obj_size, priority);
//         pr_info("[CVE-MOCKUP] Allocated via kmalloc (size=%u)\n", prot->obj_size);
//     }

//     if (obj)
//         memset(obj, 0, prot->obj_size);

//     return obj;
// }

static void sk_prot_free_mockup(struct proto_mockup *prot, void *obj)
{
    if (prot->slab != NULL) {
        pr_info("[CVE-MOCKUP] Freeing to slab '%s' (offset=%u)\n",
                prot->name, prot->offset);
        kmem_cache_free(prot->slab, obj);
    } else {
        pr_info("[CVE-MOCKUP] Freeing via kfree\n");
        kfree(obj);
    }
}

static void sock_copy_mockup(void *nsk, void *osk, struct proto_mockup *prot)
{
    pr_info("[CVE-MOCKUP] sock_copy: copying %u bytes (prot=%s)\n",
            prot->obj_size, prot->name);
    memcpy(nsk, osk, prot->obj_size);
}

static int sk_clone_lock_mockup(int parent_sock_id, __u8 *buf)
{
    int i, child_i;
    struct sock_mockup *parent_sk = NULL;
    struct sock_mockup *child_sk = NULL;

    mutex_lock(&cve_mutex);

    for (i = 0; i < MAX_SOCKETS; i++) {
        if (sockets[i].is_active && sockets[i].sock_id == parent_sock_id) {
            parent_sk = &sockets[i];
            break;
        }
    }

    if (!parent_sk) {
        mutex_unlock(&cve_mutex);
        pr_err("[CVE-MOCKUP] Parent socket ID %d not found\n", parent_sock_id);
        return -EINVAL;
    }

    for (child_i = 0; child_i < MAX_SOCKETS; child_i++) {
        if (!sockets[child_i].is_active)
            break;
    }

    if (child_i >= MAX_SOCKETS) {
        mutex_unlock(&cve_mutex);
        pr_err("[CVE-MOCKUP] No free socket slots\n");
        return -ENOMEM;
    }

    child_sk = &sockets[child_i];

    pr_info("[CVE-MOCKUP] ========================================\n");
    pr_info("[CVE-MOCKUP] sk_clone_lock: Cloning socket %d\n", parent_sock_id);
    pr_info("[CVE-MOCKUP] Parent: sk_prot=%s, sk_prot_creator=%s\n",
            parent_sk->sk_prot->name, parent_sk->sk_prot_creator->name);

    child_sk->sock_obj = sk_prot_alloc_mockup(parent_sk->sk_prot, GFP_KERNEL, buf);
    if (!child_sk->sock_obj) {
        mutex_unlock(&cve_mutex);
        return -ENOMEM;
    }

    //sock_copy_mockup(child_sk->sock_obj, parent_sk->sock_obj, parent_sk->sk_prot);

    child_sk->sock_id = next_sock_id++;
    child_sk->sk_prot = parent_sk->sk_prot;
    child_sk->sk_prot_creator = parent_sk->sk_prot_creator;
    child_sk->is_active = 1;

    pr_info("[CVE-MOCKUP] Child socket %d created\n", child_sk->sock_id);
    pr_info("[CVE-MOCKUP] Child: allocated with %s (size=%u)\n",
            parent_sk->sk_prot->name, parent_sk->sk_prot->obj_size);
    pr_info("[CVE-MOCKUP] Child: sk_prot=%s, sk_prot_creator=%s\n",
            child_sk->sk_prot->name, child_sk->sk_prot_creator->name);

    if (child_sk->sk_prot->obj_size < child_sk->sk_prot_creator->obj_size) {
        pr_warn("[CVE-MOCKUP] *** VULNERABILITY CONDITION ***\n");
        pr_warn("[CVE-MOCKUP] Allocated size (%u) < sk_prot_creator size (%u)\n",
                child_sk->sk_prot->obj_size, child_sk->sk_prot_creator->obj_size);
        pr_warn("[CVE-MOCKUP] When freed, will use wrong slab offset!\n");
    }
    pr_info("[CVE-MOCKUP] ========================================\n");

    mutex_unlock(&cve_mutex);
    return child_sk->sock_id;
}

static int create_ipv6_socket(__u8 *buf)
{
    int i;
    struct sock_mockup *sk;

    mutex_lock(&cve_mutex);

    for (i = 0; i < MAX_SOCKETS; i++) {
        if (!sockets[i].is_active)
            break;
    }

    if (i >= MAX_SOCKETS) {
        mutex_unlock(&cve_mutex);
        pr_err("[CVE-MOCKUP] No free socket slots\n");
        return -ENOMEM;
    }

    // pr_info("tag: %s\n", buf);
    sk = &sockets[i];

    sk->sock_obj = sk_prot_alloc_mockup(&tcpv6_prot, GFP_KERNEL, buf);
    if (!sk->sock_obj) {
        mutex_unlock(&cve_mutex);
        return -ENOMEM;
    }

    sk->sock_id = next_sock_id++;
    sk->sk_prot = &tcpv6_prot;
    sk->sk_prot_creator = &tcpv6_prot;
    sk->is_active = 1;

    pr_info("[CVE-MOCKUP] Created IPv6 socket (ID=%d)\n", sk->sock_id);
    pr_info("[CVE-MOCKUP]   sk_prot = %s (size=%u)\n",
            sk->sk_prot->name, sk->sk_prot->obj_size);
    pr_info("[CVE-MOCKUP]   sk_prot_creator = %s (size=%u)\n",
            sk->sk_prot_creator->name, sk->sk_prot_creator->obj_size);

    mutex_unlock(&cve_mutex);
    return sk->sock_id;
}

static int create_ipv4_socket(void)
{
    int i;
    struct sock_mockup *sk;

    mutex_lock(&cve_mutex);

    for (i = 0; i < MAX_SOCKETS; i++) {
        if (!sockets[i].is_active)
            break;
    }

    if (i >= MAX_SOCKETS) {
        mutex_unlock(&cve_mutex);
        pr_err("[CVE-MOCKUP] No free socket slots\n");
        return -ENOMEM;
    }

    sk = &sockets[i];

    sk->sock_obj = sk_prot_alloc_mockup(&tcp_prot, GFP_KERNEL, NULL);
    if (!sk->sock_obj) {
        mutex_unlock(&cve_mutex);
        return -ENOMEM;
    }

    sk->sock_id = next_sock_id++;
    sk->sk_prot = &tcp_prot;
    sk->sk_prot_creator = &tcp_prot;
    sk->is_active = 1;

    pr_info("[CVE-MOCKUP] Created IPv4 socket (ID=%d)\n", sk->sock_id);

    mutex_unlock(&cve_mutex);
    return sk->sock_id;
}

static int convert_to_ipv4(int sock_id)
{
    int i;
    struct sock_mockup *sk = NULL;

    mutex_lock(&cve_mutex);

    for (i = 0; i < MAX_SOCKETS; i++) {
        if (sockets[i].is_active && sockets[i].sock_id == sock_id) {
            sk = &sockets[i];
            break;
        }
    }

    if (!sk) {
        mutex_unlock(&cve_mutex);
        pr_err("[CVE-MOCKUP] Socket ID %d not found\n", sock_id);
        return -EINVAL;
    }

    if (sk->sk_prot != &tcpv6_prot) {
        mutex_unlock(&cve_mutex);
        pr_err("[CVE-MOCKUP] Socket %d is not IPv6\n", sock_id);
        return -EINVAL;
    }

    pr_info("[CVE-MOCKUP] Converting socket %d from IPv6 to IPv4\n", sock_id);
    pr_info("[CVE-MOCKUP]   BEFORE: sk_prot=%s, sk_prot_creator=%s\n",
            sk->sk_prot->name, sk->sk_prot_creator->name);

    sk->sk_prot = &tcp_prot;
    // sk->sk_prot->obj_size = sk->sk_prot_creator->obj_size;
    //sk->sock_obj = sk_prot_alloc_mockup(&tcpv6_prot, GFP_KERNEL, NULL);
    sk_prot_free_mockup(sk->sk_prot_creator, sk->sock_obj);
    sk->sock_obj = sk_prot_alloc_mockup(&tcp_prot, GFP_KERNEL, NULL);
    // pr_info("ipv4!!!!!!!!!!!!! %px ", sk->sock_obj);

    pr_info("[CVE-MOCKUP]   AFTER:  sk_prot=%s, sk_prot_creator=%s\n",
            sk->sk_prot->name, sk->sk_prot_creator->name);
    pr_warn("[CVE-MOCKUP] *** TYPE CONFUSION SETUP ***\n");

    mutex_unlock(&cve_mutex);
    return 0;
}

static int free_socket(int sock_id)
{
    int i;
    struct sock_mockup *sk = NULL;

    mutex_lock(&cve_mutex);

    for (i = 0; i < MAX_SOCKETS; i++) {
        if (sockets[i].is_active && sockets[i].sock_id == sock_id) {
            sk = &sockets[i];
            break;
        }
    }

    if (!sk) {
        mutex_unlock(&cve_mutex);
        pr_err("[CVE-MOCKUP] Socket ID %d not found\n", sock_id);
        return -EINVAL;
    }

    pr_info("[CVE-MOCKUP] Freeing socket %d\n", sock_id);
    pr_info("[CVE-MOCKUP]   Allocated with: %s (size=%u, offset=%u)\n",
            sk->sk_prot->name, sk->sk_prot->obj_size, sk->sk_prot->offset);
    pr_info("[CVE-MOCKUP]   Will free to: %s (size=%u, offset=%u)\n",
            sk->sk_prot_creator->name, sk->sk_prot_creator->obj_size,
            sk->sk_prot_creator->offset);

    if (sk->sk_prot != sk->sk_prot_creator) {
        pr_warn("[CVE-MOCKUP] ========================================\n");
        pr_warn("[CVE-MOCKUP] *** TYPE CONFUSION DETECTED ***\n");
        pr_warn("[CVE-MOCKUP] Object size: %u bytes (%s)\n",
                sk->sk_prot->obj_size, sk->sk_prot->name);
        pr_warn("[CVE-MOCKUP] Slab offset: %u (%s)\n",
                sk->sk_prot_creator->offset, sk->sk_prot_creator->name);
        pr_warn("[CVE-MOCKUP] Offset mismatch: %u vs %u\n",
                sk->sk_prot->offset, sk->sk_prot_creator->offset);
        pr_warn("[CVE-MOCKUP] *** FREE LIST CORRUPTION WILL OCCUR ***\n");
        pr_warn("[CVE-MOCKUP] ========================================\n");
    }

    sk_prot_free_mockup(sk->sk_prot_creator, sk->sock_obj);

    sk->is_active = 0;
    sk->sock_obj = NULL;

    mutex_unlock(&cve_mutex);
    return 0;
}

static int get_socket_info(int sock_id, struct socket_info *info)
{
    int i;
    struct sock_mockup *sk = NULL;

    memset(info, 0, sizeof(*info));   // Important: prevents leaking uninitialized values

    mutex_lock(&cve_mutex);

    for (i = 0; i < MAX_SOCKETS; i++) {
        if (sockets[i].is_active && sockets[i].sock_id == sock_id) {
            sk = &sockets[i];
            break;
        }
    }

    if (!sk) {
        mutex_unlock(&cve_mutex);
        return -EINVAL;
    }

    info->sock_id = sk->sock_id;
    info->is_ipv6 = (sk->sk_prot == &tcpv6_prot);
    info->sk_prot_addr = (unsigned long)sk->sk_prot;
    info->sk_prot_creator_addr = (unsigned long)sk->sk_prot_creator;
    info->obj_addr = (unsigned long)sk->sock_obj;
    info->sk_prot_obj_size = sk->sk_prot->obj_size;
    info->sk_prot_creator_obj_size = sk->sk_prot_creator->obj_size;
    strncpy(info->sk_prot_name, sk->sk_prot->name, sizeof(info->sk_prot_name) - 1);
    strncpy(info->sk_prot_creator_name, sk->sk_prot_creator->name,
            sizeof(info->sk_prot_creator_name) - 1);

    if (sk->sock_obj) {
        struct sock_obj_common *c = (struct sock_obj_common *)sk->sock_obj;

        info->obj_magic   = c->magic;
        info->obj_version = c->version;
        info->obj_proto_id = c->proto_id;
        info->obj_size    = c->obj_size;
        info->obj_flags   = c->flags;

        info->obj_alloc_jiffies = c->alloc_jiffies;
        info->obj_alloc_pid     = c->alloc_pid;
        memcpy(info->obj_alloc_comm, c->alloc_comm, sizeof(info->obj_alloc_comm));

        info->obj_state    = c->state;
        info->obj_alloc_cpu = c->alloc_cpu;

        memcpy(info->tag_v4, c->tag_v4, sizeof(info->tag_v4));
        memcpy(info->tag_v6, c->tag_v6, sizeof(info->tag_v6));

        if (c->s) {
            struct tcp_sock_obj *s = c->s;
            info->tcp_id   = s->id;
            info->saddr    = s->saddr;
            info->daddr    = s->daddr;
            info->sport    = s->sport;
            info->dport    = s->dport;
            info->seq_hint = s->seq_hint;
            info->ack_hint = s->ack_hint;
        }
    }

    mutex_unlock(&cve_mutex);
    return 0;
}

static __always_inline void ex_dump_tags(const char *label, void *addr)
{
    u8 l = arch_kasan_get_tag(addr);
    u8 a = mte_get_mem_tag(addr);
    pr_info("[ex] TAG %-16s @ 0x%px : logical=0x%x alloc=0x%x\n",
            label, addr, l, a);
}

static long cve_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
    int ret = 0;
    int sock_id, n;
    struct socket_info info;
    __u8 buf[0x1000] = {0, };

    switch (cmd) {
    case CVE_CREATE_IPV6_SOCKET:
        n = strnlen_user((void __user *)arg, sizeof(buf));
        if (copy_from_user(buf, (void __user *)arg, n))
            return -EFAULT;

        ret = create_ipv6_socket(buf);
        break;

    case CVE_CREATE_IPV4_SOCKET:
        // if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
        //     return -EFAULT;

        // if (req.len > 0x1000)
        //     req.len = 0x1000;

        // if (copy_from_user(buf, (void __user *)req.user_buf, req.len))
        //     return -EFAULT;

        ret = create_ipv4_socket();
        break;

    case CVE_CONVERT_TO_IPV4:
        if (copy_from_user(&sock_id, (int __user *)arg, sizeof(int)))
            return -EFAULT;
        ret = convert_to_ipv4(sock_id);
        break;

    case CVE_FREE_SOCKET:
        if (copy_from_user(&sock_id, (int __user *)arg, sizeof(int)))
            return -EFAULT;
        ret = free_socket(sock_id);
        break;

    case CVE_GET_SOCKET_INFO: {
        struct socket_info info;
        if (copy_from_user(&info, (int __user *)arg, sizeof(int)))
            return -EFAULT;
        ret = get_socket_info(info.sock_id, &info);
        if (ret == 0) {
            if (copy_to_user((void __user *)arg, &info, sizeof(info)))
                return -EFAULT;
        }
        break;
    }
    
    // case EX_IOC_AAR: {
    //     struct ex_ioc_data req;
    //     if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
    //         return -EFAULT;

    //     if (req.len > 0x1000)
    //         req.len = 0x1000;

    //     ex_dump_tags("AAR", (void *)req.kaddr);
    //     if (req.len == 8) { 
    //         __u64 value = *(__u64 *)req.kaddr;
    //         *(__u64 *)buf = value;
    //     } else {
    //         memcpy(buf, (void *)req.kaddr, req.len);
    //     }
    
    //     if (copy_to_user((void __user *)req.user_buf, buf, req.len))
    //         return -EFAULT;

    //     return 0;
    // }

    // case EX_IOC_AAW: {
    //     struct ex_ioc_data req;
    //     if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
    //         return -EFAULT;

    //     if (req.len > 0x1000)
    //         req.len = 0x1000;

    //     if (copy_from_user(buf, (void __user *)req.user_buf, req.len))
    //         return -EFAULT;

    //     memcpy((void *)req.kaddr, buf, req.len);
    //     return 0;
    // }

    case CVE_SET_TCP_ID: {
        struct cve_set_tcp_id_req req;

        if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
            return -EFAULT;

        return set_tcp_id_by_sockid(req.sock_id, req.new_id);
    }

    case CVE_CLONE_SOCKET: {
        struct cve_clone_req req;
        if (copy_from_user(&req, (void __user *)arg, sizeof(req)))
            return -EFAULT;

        ret = sk_clone_lock_mockup(req.sock_id, req.tag);
        break;
    }
    default:
        return -EINVAL;
    }

    return ret;
}

static int cve_open(struct inode *inode, struct file *file)
{
    pr_info("[CVE-MOCKUP] Device opened\n");
    return 0;
}

static int cve_release(struct inode *inode, struct file *file)
{
    pr_info("[CVE-MOCKUP] Device closed\n");
    return 0;
}

static struct file_operations fops = {
    .owner = THIS_MODULE,
    .open = cve_open,
    .release = cve_release,
    .unlocked_ioctl = cve_ioctl,
};

static int __init cve_mockup_init(void)
{
    int ret;

    pr_info("[CVE-MOCKUP] Initializing CVE-2018-9568 mockup module\n");

    strncpy(tcp_prot.name, "TCPv4", sizeof(tcp_prot.name));
    tcp_prot.obj_size = 1024; //sizeof(struct tcp_sock_obj_v4);
    tcp_prot.offset = 32;

    strncpy(tcpv6_prot.name, "TCPv6", sizeof(tcpv6_prot.name));
    tcpv6_prot.obj_size = 1280; //sizeof(struct tcp_sock_obj_v6);
    tcpv6_prot.offset = 64;

    tcp_prot.slab = kmem_cache_create("tcp_sock_mockup",
                                       tcp_prot.obj_size,
                                       0, SLAB_HWCACHE_ALIGN, NULL);
    if (!tcp_prot.slab) {
        pr_err("[CVE-MOCKUP] Failed to create TCPv4 slab cache\n");
        return -ENOMEM;
    }

    tcpv6_prot.slab = kmem_cache_create("tcpv6_sock_mockup",
                                         tcpv6_prot.obj_size,
                                         0, SLAB_HWCACHE_ALIGN, NULL);
    if (!tcpv6_prot.slab) {
        kmem_cache_destroy(tcp_prot.slab);
        pr_err("[CVE-MOCKUP] Failed to create TCPv6 slab cache\n");
        return -ENOMEM;
    }

    pr_info("[CVE-MOCKUP] Created slab caches:\n");
    pr_info("[CVE-MOCKUP]   TCPv4:  size=%u, offset=%u addr=%px\n",
            tcp_prot.obj_size, tcp_prot.offset, tcp_prot.slab);
    pr_info("[CVE-MOCKUP]   TCPv6:  size=%u, offset=%u addr=%px\n",
            tcpv6_prot.obj_size, tcpv6_prot.offset, tcpv6_prot.slab);

    memset(sockets, 0, sizeof(sockets));

    major_number = register_chrdev(0, DEVICE_NAME, &fops);
    if (major_number < 0) {
        pr_err("[CVE-MOCKUP] Failed to register device\n");
        ret = major_number;
        goto fail_cache;
    }

    cve_class = class_create(THIS_MODULE, CLASS_NAME);
    if (IS_ERR(cve_class)) {
        pr_err("[CVE-MOCKUP] Failed to create class\n");
        ret = PTR_ERR(cve_class);
        goto fail_chrdev;
    }

    cve_device = device_create(cve_class, NULL, MKDEV(major_number, 0),
                               NULL, DEVICE_NAME);
    if (IS_ERR(cve_device)) {
        pr_err("[CVE-MOCKUP] Failed to create device\n");
        ret = PTR_ERR(cve_device);
        goto fail_class;
    }

    pr_info("[CVE-MOCKUP] Module loaded successfully\n");
    pr_info("[CVE-MOCKUP] Device: /dev/%s (major=%d)\n",
            DEVICE_NAME, major_number);

    return 0;

fail_class:
    class_destroy(cve_class);
fail_chrdev:
    unregister_chrdev(major_number, DEVICE_NAME);
fail_cache:
    kmem_cache_destroy(tcp_prot.slab);
    kmem_cache_destroy(tcpv6_prot.slab);
    return ret;
}

static void __exit cve_mockup_exit(void)
{
    int i;

    pr_info("[CVE-MOCKUP] Unloading module\n");

    mutex_lock(&cve_mutex);
    for (i = 0; i < MAX_SOCKETS; i++) {
        if (sockets[i].is_active) {
            pr_info("[CVE-MOCKUP] Cleaning up socket %d\n",
                    sockets[i].sock_id);
            sk_prot_free_mockup(sockets[i].sk_prot_creator,
                               sockets[i].sock_obj);
            sockets[i].is_active = 0;
        }
    }
    mutex_unlock(&cve_mutex);

    if (cve_device)
        device_destroy(cve_class, MKDEV(major_number, 0));
    if (cve_class)
        class_destroy(cve_class);
    if (major_number >= 0)
        unregister_chrdev(major_number, DEVICE_NAME);

    if (tcp_prot.slab)
        kmem_cache_destroy(tcp_prot.slab);
    if (tcpv6_prot.slab)
        kmem_cache_destroy(tcpv6_prot.slab);

    pr_info("[CVE-MOCKUP] Module unloaded\n");
}

module_init(cve_mockup_init);
module_exit(cve_mockup_exit);
