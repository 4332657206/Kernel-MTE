#ifndef CVE_2018_9568_MOCKUP_H
#define CVE_2018_9568_MOCKUP_H

#include <linux/types.h>
#include <linux/ioctl.h>

/* ioctl command definitions */
#define CVE_MOCKUP_MAGIC 'C'
#define CVE_CREATE_IPV6_SOCKET    _IO(CVE_MOCKUP_MAGIC, 1)
#define CVE_CREATE_IPV4_SOCKET    _IO(CVE_MOCKUP_MAGIC, 2)
#define CVE_CONVERT_TO_IPV4       _IOW(CVE_MOCKUP_MAGIC, 3, int)
#define CVE_FREE_SOCKET           _IOW(CVE_MOCKUP_MAGIC, 4, int)
#define CVE_GET_SOCKET_INFO       _IOR(CVE_MOCKUP_MAGIC, 5, struct socket_info)
#define CVE_CLONE_SOCKET          _IOW(CVE_MOCKUP_MAGIC, 6, int)  /* accept() simulation */
#define CVE_SET_TCP_ID            _IOW(CVE_MOCKUP_MAGIC, 7, struct cve_set_tcp_id_req)

#define TAG_V6_LEN 64
#define TAG_V4_LEN 32
#define COMM_LEN   16

/* Socket information structure */
struct socket_info {
    int sock_id;
    int is_ipv6;

    unsigned long sk_prot_addr;
    unsigned long sk_prot_creator_addr;
    unsigned long obj_addr;

    size_t sk_prot_obj_size;
    size_t sk_prot_creator_obj_size;

    char sk_prot_name[32];
    char sk_prot_creator_name[32];

    /* ===== Fields extracted from sock_obj_common ===== */
    __u32 obj_magic;
    __u16 obj_version;
    __u16 obj_proto_id;
    __u32 obj_size;
    __u32 obj_flags;

    __u64 obj_alloc_jiffies;
    __u32 obj_alloc_pid;
    char  obj_alloc_comm[COMM_LEN];

    __u32 obj_state;
    __u32 obj_alloc_cpu;

    char tag_v6[TAG_V6_LEN];
    char tag_v4[TAG_V4_LEN];

    /* ===== Fields extracted from tcp_sock_obj ===== */
    __u64 tcp_id;
    __u32 saddr;
    __u32 daddr;
    __u16 sport;
    __u16 dport;
    __u32 seq_hint;
    __u32 ack_hint;
};

struct ex_ioc_data {
    __u64 kaddr;      /* [in] kernel virtual address (must stay within the registered buffer) */
    __u64 len;        /* [in] length (for example <= 4096, not across page boundaries)        */
    __u64 user_buf;   /* [in] user buffer address (void __user *)                              */
};

struct cve_clone_req {
    int sock_id;
    char tag[64];
};

struct cve_set_tcp_id_req {
    int   sock_id;   // target socket whose sock_obj will be modified
    __u64 new_id;    // value to store into tcp_sock_obj->id
};

// #define EX_IOC_AAR            _IOW(CVE_MOCKUP_MAGIC, 0x03, struct ex_ioc_data)
// #define EX_IOC_AAW            _IOW(CVE_MOCKUP_MAGIC, 0x04, struct ex_ioc_data)


#endif /* CVE_2018_9568_MOCKUP_H */
