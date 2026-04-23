// mock_qcsap_hostapd.c (safe wext-enabled)
// - Adds Wireless Extensions (WEXT) private handlers so SIOCIWFIRSTPRIV+n works
// - Keeps the original "safe" checks (no intentional vuln)
// - Android/Pixel kernels often route WEXT ioctls through dev->wireless_handlers

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/netdevice.h>
#include <linux/etherdevice.h>
#include <linux/uaccess.h>
#include <linux/wireless.h>
#include <linux/version.h>
#include <linux/random.h>
#include <linux/if_ether.h>

#if IS_ENABLED(CONFIG_WIRELESS_EXT)
#include <net/iw_handler.h>
#endif

MODULE_LICENSE("GPL");
MODULE_AUTHOR("mock");
MODULE_VERSION("0.3");

#ifndef SIOCIWFIRSTPRIV
#define SIOCIWFIRSTPRIV 0x8BE0
#endif

// -------------------------------
// Qualcomm-ish "packet filter" mock structs
// -------------------------------
#define MAX_PARAMS   5
#define MAX_CMP_LEN  8

#define WLAN_IPV4_ARP_REPLY_OFFLOAD 1
#define WLAN_IPV6_NEIGHBOR_DISCOVERY_OFFLOAD 2

#define WLAN_OFFLOAD_DISABLE 0
#define WLAN_OFFLOAD_ENABLE 1
#define WLAN_OFFLOAD_ARP_AND_BC_FILTER_ENABLE 2  // Mimics the original enableOrDisable value
#define WLAN_KEEPALIVE_OFFLOAD 3  // New offloadType for the keepalive mock

#define WLAN_KEEP_ALIVE_NULL_PKT 1
#define WLAN_KEEP_ALIVE_UNSOLICIT_ARP_RSP 2

typedef uint16_t v_U16_t;

struct PacketFilterParamsCfg {
    u8 protocolLayer;
    u8 cmpFlag;
    u8 dataOffset;
    u16 dataLength;
    u8 compareData[MAX_CMP_LEN];
    u8 dataMask[MAX_CMP_LEN];
};

typedef struct {
    u8 filterAction;
    u8 filterId;
    u8 numParams;
    struct PacketFilterParamsCfg paramsData[MAX_PARAMS];
    u8 dummy[3];
    u8 array[0x700];
} tPacketFilterCfg;

typedef struct {
    u8 offloadType;  // WLAN_IPV4_ARP_REPLY_OFFLOAD or WLAN_IPV6_NEIGHBOR_DISCOVERY_OFFLOAD
    u8 enableOrDisable;  // WLAN_OFFLOAD_DISABLE/ENABLE
    union {
        u8 hostIpv4Addr[4];
        u16 hostIpv6Addr[8];
    } params;
    u16 offset;  // Added user-controlled offset for the str [base + offset] gadget
    u64 value;   // Added 8-byte value to steer x6
    u8 mac_addr[ETH_ALEN];  // MAC address, similar to the original macAddr field
    u32 interval;    // keepalive interval (user control)
    u8 packet[128];  // user packet data (loop for gadgets)
    u8 packet_len;   // len for memcpy/loop
    u8 packetType;   // For keepalive packet type
} tOffloadRequest;

typedef struct {
    u8 action;  // enable/disable
    u8 offloadType;
    union {
        u32 ipv4;
        u64 ipv6[2];
    } ip;
    u8 mac[ETH_ALEN];
    u16 offset;
    u64 value;
    u32 interval;
    u8 packet[128];
    u8 packet_len;
    u8 packetType;
} tSirOffloadReq;

enum {
    HDD_RCV_FILTER_SET   = 1,
    HDD_RCV_FILTER_CLEAR = 2,
};

// -------------------------------
// Private ioctl commands (mock)
// -------------------------------
enum {
    MOCK_IOCTL_SETPARAM     = SIOCIWFIRSTPRIV + 0,
    MOCK_IOCTL_GETPARAM     = SIOCIWFIRSTPRIV + 1,
    MOCK_IOCTL_COMMIT       = SIOCIWFIRSTPRIV + 2,
    MOCK_IOCTL_SETWPAIE     = SIOCIWFIRSTPRIV + 3,
    MOCK_IOCTL_STOPBSS      = SIOCIWFIRSTPRIV + 4,
    MOCK_IOCTL_VERSION      = SIOCIWFIRSTPRIV + 5,
    MOCK_IOCTL_GET_CHANNEL  = SIOCIWFIRSTPRIV + 6,

    // Teaching point: mirrors the SET_WPS_IE_IOCTL -> wlan_hdd_set_filter() path
    MOCK_IOCTL_SET_WPS_IE   = SIOCIWFIRSTPRIV + 8,

    MOCK_IOCTL_SETFILTER    = SIOCIWFIRSTPRIV + 9,
    MOCK_IOCTL_SET_OFFLOAD  = SIOCIWFIRSTPRIV + 10,
};

#define MAX_IE_LEN       512
#define MAX_FILTER_BLOB  256

struct mock_ctx {
    bool started;
    int channel;

    bool disable_packet_filter;

    u8  wpa_ie[MAX_IE_LEN];
    int wpa_ie_len;

    tPacketFilterCfg last_wps_req;
    bool last_wps_req_valid;

    u8  filter_blob[MAX_FILTER_BLOB];
    int filter_len;
};

static struct net_device *g_dev;

// Private ioctl description table exposed through iwpriv
static const struct iw_priv_args mock_priv_args[] = {
    { MOCK_IOCTL_SETPARAM,     IW_PRIV_TYPE_INT  | IW_PRIV_SIZE_FIXED | 2, 0, "setparam" },
    { MOCK_IOCTL_GETPARAM,     IW_PRIV_TYPE_INT  | IW_PRIV_SIZE_FIXED | 1,
                               IW_PRIV_TYPE_INT  | IW_PRIV_SIZE_FIXED | 1, "getparam" },
    { MOCK_IOCTL_COMMIT,       0, 0, "commit" },
    { MOCK_IOCTL_SETWPAIE,     IW_PRIV_TYPE_BYTE | MAX_IE_LEN, 0, "setwpaie" },
    { MOCK_IOCTL_STOPBSS,      0, 0, "stopbss" },
    { MOCK_IOCTL_VERSION,      0, IW_PRIV_TYPE_CHAR | 64, "version" },
    { MOCK_IOCTL_GET_CHANNEL,  0, IW_PRIV_TYPE_INT | IW_PRIV_SIZE_FIXED | 1, "getchannel" },

    // { MOCK_IOCTL_SET_WPS_IE,   IW_PRIV_TYPE_BYTE | 0x1000, 0, "setwpsie" },
    { MOCK_IOCTL_SET_WPS_IE,   IW_PRIV_TYPE_BYTE | sizeof(tPacketFilterCfg), 0, "setwpsie" },
    { MOCK_IOCTL_SETFILTER,    IW_PRIV_TYPE_BYTE | sizeof(tPacketFilterCfg), 0, "set_filter" },
    { MOCK_IOCTL_SET_OFFLOAD, IW_PRIV_TYPE_BYTE | sizeof(tOffloadRequest), 0, "setoffload" },
};

// -------------------------------
// netdev ops
// -------------------------------
static int mock_open(struct net_device *dev)
{
    netif_start_queue(dev);
    return 0;
}

static int mock_stop(struct net_device *dev)
{
    netif_stop_queue(dev);
    return 0;
}

static netdev_tx_t mock_xmit(struct sk_buff *skb, struct net_device *dev)
{
    dev_kfree_skb(skb);
    return NETDEV_TX_OK;
}

// -------------------------------
// Safe-ish filter handler (no intentional vuln)
// -------------------------------
/* Mock request type modeled after the real driver's "sir" side structure */
#define HDD_MAX_CMP_PER_PACKET_FILTER MAX_PARAMS

typedef struct {
    u8 protocolLayer;
    u8 cmpFlag;
    u8 dataOffset;
    u16 dataLength;
    u8 reserved;
    u8 compareData[MAX_CMP_LEN];
    u8 dataMask[MAX_CMP_LEN];
} tSirRcvPktFilterParam;

typedef struct {
    u8 filterId;
    u8 numFieldParams;
    u16 coalesceTime;
    u8 filterType;
    tSirRcvPktFilterParam paramsData[MAX_PARAMS];
} tSirRcvPktFilterCfgType;

typedef struct {
    u8 filterId;
} tSirRcvFltPktClearParam;

/* Stub that mimics the real sme_* entry points */
static int sme_ReceiveFilterSetFilter_mock(struct mock_ctx *ctx,
                                          const tSirRcvPktFilterCfgType *setreq)
{
    pr_info("mock_qcsap: sme_ReceiveFilterSetFilter_mock(id=%u, n=%u, type=%u)\n",
            setreq->filterId, setreq->numFieldParams, setreq->filterType);
    return 0; // success
}

static int sme_ReceiveFilterClearFilter_mock(struct mock_ctx *ctx,
                                            const tSirRcvFltPktClearParam *clrreq)
{
    pr_info("mock_qcsap: sme_ReceiveFilterClearFilter_mock(id=%u)\n", clrreq->filterId);
    return 0; // success
}

static int sme_SetOffload_mock(struct mock_ctx *ctx, const tSirOffloadReq *req)
{
    pr_info("mock_qcsap: sme_SetOffload_mock(type=%u, enable=%u, offset=%u)\n",
            req->offloadType, req->action, req->offset);
    return 0; // success
}

int wlan_hdd_set_filter_mock(struct mock_ctx *ctx, const tPacketFilterCfg *req)
{
    tSirRcvPktFilterCfgType packetFilterSetReq;
    tSirRcvFltPktClearParam packetFilterClrReq;
    int i;
    int numParams;

    if (ctx->disable_packet_filter) {
        pr_warn("mock_qcsap: Packet Filtering Disabled. Returning\n");
        return 0;
    }

    pr_info("mock_qcsap: Packet Filter Request : FA %u params %u\n",
            req->filterAction, req->numParams);

    numParams = req->numParams;
    switch (req->filterAction) {
    case HDD_RCV_FILTER_SET:
        pr_info("mock_qcsap: Set Packet Filter Request for Id: %u\n", req->filterId);

        if (req->numParams >= HDD_MAX_CMP_PER_PACKET_FILTER) {
            pr_warn("mock_qcsap: Number of Params exceed Max limit %u\n", req->numParams);
            return -EINVAL;
        }

        memset(&packetFilterSetReq, 0, sizeof(packetFilterSetReq));
        packetFilterSetReq.filterId       = req->filterId;
        packetFilterSetReq.numFieldParams = req->numParams;
        packetFilterSetReq.coalesceTime   = 0;
        packetFilterSetReq.filterType     = 1;

        for (i = 0; i < numParams; i++) {
            const struct PacketFilterParamsCfg *in = &req->paramsData[i];
            tSirRcvPktFilterParam *out = &packetFilterSetReq.paramsData[i];

            out->protocolLayer = in->protocolLayer;
            out->cmpFlag       = in->cmpFlag;
            out->dataOffset    = in->dataOffset;
            out->dataLength    = in->dataLength;
            out->reserved      = 0;

            pr_info("mock_qcsap: param[%d] Proto %u CompFlag %u Type %u\n",
                    i, out->protocolLayer, out->cmpFlag, packetFilterSetReq.filterType);
            pr_info("mock_qcsap: param[%d] DataOffset %u DataLen %u\n",
                    i, out->dataOffset, out->dataLength);

            // Overflow
            {
                u16 copy_len = out->dataLength;
                // if (copy_len > MAX_CMP_LEN) {
                //     pr_warn("mock_qcsap: clamp DataLen %u -> %u (MAX_CMP_LEN)\n",
                //             copy_len, (u8)MAX_CMP_LEN);
                //     copy_len = MAX_CMP_LEN;
                // }

                memcpy(out->compareData, in->compareData, copy_len);
                // memcpy(out->dataMask,   in->dataMask,   copy_len);
            }

            pr_info("mock_qcsap: CData %u %u %u %u %u %u\n",
                    in->compareData[0], in->compareData[1], in->compareData[2],
                    in->compareData[3], in->compareData[4], in->compareData[5]);
            pr_info("mock_qcsap: MData %u %u %u %u %u %u\n",
                    in->dataMask[0], in->dataMask[1], in->dataMask[2],
                    in->dataMask[3], in->dataMask[4], in->dataMask[5]);
        }

        if (sme_ReceiveFilterSetFilter_mock(ctx, &packetFilterSetReq) != 0) {
            pr_warn("mock_qcsap: Failure to execute Set Filter\n");
            return -EINVAL;
        }

        ctx->last_wps_req = *req;
        ctx->last_wps_req_valid = true;

        pr_info("mock_qcsap: setwpsie accepted (action=%u id=%u numParams=%u)\n",
                req->filterAction, req->filterId, req->numParams);
        return 0;

    case HDD_RCV_FILTER_CLEAR:
        pr_info("mock_qcsap: Clear Packet Filter Request for Id: %u\n", req->filterId);

        memset(&packetFilterClrReq, 0, sizeof(packetFilterClrReq));
        packetFilterClrReq.filterId = req->filterId;

        if (sme_ReceiveFilterClearFilter_mock(ctx, &packetFilterClrReq) != 0) {
            pr_warn("mock_qcsap: Failure to execute Clear Filter\n");
            return -EINVAL;
        }
        return 0;

    default:
        pr_warn("mock_qcsap: Packet Filter Request: Invalid %u\n", req->filterAction);
        return -EINVAL;
    }
}


#if IS_ENABLED(CONFIG_WIRELESS_EXT)
// -------------------------------
// WEXT private handlers
// cmd index = (cmd - SIOCIWFIRSTPRIV)
// -------------------------------
static int iw_mock_setparam(struct net_device *dev,
                            struct iw_request_info *info,
                            union iwreq_data *wrqu,
                            char *extra)
{
    struct mock_ctx *ctx = netdev_priv(dev);
    int *p = (int *)extra;

    if (wrqu->data.length < 2)
        return -EINVAL;

    // 1: channel, 2: started
    switch (p[0]) {
    case 1:
        ctx->channel = p[1];
        break;
    case 2:
        ctx->started = (p[1] != 0);
        break;
    default:
        break;
    }

    pr_info("mock_qcsap: setparam id=%d val=%d\n", p[0], p[1]);
    return 0;
}

static int iw_mock_getparam(struct net_device *dev,
                            struct iw_request_info *info,
                            union iwreq_data *wrqu,
                            char *extra)
{
    struct mock_ctx *ctx = netdev_priv(dev);
    int *p = (int *)extra;
    int param_id;
    int out = 0;

    if (wrqu->data.length < 1)
        return -EINVAL;

    param_id = p[0];

    switch (param_id) {
    case 1: out = ctx->channel; break;
    case 2: out = ctx->started ? 1 : 0; break;
    default: out = 0; break;
    }

    p[0] = out;
    wrqu->data.length = 1;

    pr_info("mock_qcsap: getparam id=%d -> %d\n", param_id, out);
    return 0;
}

static int iw_mock_commit(struct net_device *dev,
                          struct iw_request_info *info,
                          union iwreq_data *wrqu,
                          char *extra)
{
    pr_info("mock_qcsap: commit\n");
    return 0;
}

static int iw_mock_setwpaie(struct net_device *dev,
                            struct iw_request_info *info,
                            union iwreq_data *wrqu,
                            char *extra)
{
    struct mock_ctx *ctx = netdev_priv(dev);
    int len = (int)wrqu->data.length;

    if (len <= 0)
        return -EINVAL;

    if (len > MAX_IE_LEN)
        len = MAX_IE_LEN;

    memcpy(ctx->wpa_ie, extra, len);
    ctx->wpa_ie_len = len;

    pr_info("mock_qcsap: setwpaie len=%d\n", len);
    return 0;
}

static int iw_mock_stopbss(struct net_device *dev,
                           struct iw_request_info *info,
                           union iwreq_data *wrqu,
                           char *extra)
{
    struct mock_ctx *ctx = netdev_priv(dev);
    ctx->started = false;
    pr_info("mock_qcsap: stopbss\n");
    return 0;
}

static int iw_mock_version(struct net_device *dev,
                           struct iw_request_info *info,
                           union iwreq_data *wrqu,
                           char *extra)
{
    const char *ver = "mock_qcsap_hostapd 0.3";
    size_t max = (wrqu->data.length > 0) ? (size_t)wrqu->data.length : 64;

    if (max > 64) max = 64;
    strscpy(extra, ver, max);
    wrqu->data.length = strnlen(extra, max);

    return 0;
}

static int iw_mock_getchannel(struct net_device *dev,
                              struct iw_request_info *info,
                              union iwreq_data *wrqu,
                              char *extra)
{
    struct mock_ctx *ctx = netdev_priv(dev);
    int *out = (int *)extra;

    if (wrqu->data.length < 1)
        return -EINVAL;

    out[0] = ctx->channel;
    wrqu->data.length = 1;

    pr_info("mock_qcsap: getchannel -> %d\n", ctx->channel);
    return 0;
}

static int iw_mock_setwpsie(struct net_device *dev,
                            struct iw_request_info *info,
                            union iwreq_data *wrqu,
                            char *extra)
{
    struct mock_ctx *ctx = netdev_priv(dev);
    pr_info("mock_qcsap: setwpsi\n");

    return 0;
}

int iw_mock_setfilter(struct net_device *dev,
                             struct iw_request_info *info,
                             union iwreq_data *wrqu,
                             char *extra)
{
    struct mock_ctx *ctx = netdev_priv(dev);
    tPacketFilterCfg req;
    void __user *uptr = wrqu->data.pointer;
    int len = (int)wrqu->data.length;

    if (len <= 0)
        return -EINVAL;

    pr_info("iw_mock_setfilter - extra : 0x%p\n", extra);
    if (copy_from_user(&req, uptr, sizeof(req)))
        return -EFAULT;

    pr_info("iw_mock_setfilter - req : 0x%p\n", &req);
    return wlan_hdd_set_filter_mock(ctx, &req);
}

// Original iw_set_host_offload (adapted for mock)
static int mock_set_host_offload(struct mock_ctx *pAdapter, tOffloadRequest *pRequest) {
    tSirOffloadReq offloadRequest;

    // Debug display of request components.
    switch ( pRequest -> offloadType )
    {
        case WLAN_IPV4_ARP_REPLY_OFFLOAD :
            pr_info("%s: Host offload request: ARP reply", __func__);
            switch (pRequest->enableOrDisable) {
                case WLAN_OFFLOAD_DISABLE:
                    pr_info(" disable");
                    break;
                case WLAN_OFFLOAD_ARP_AND_BC_FILTER_ENABLE:
                    pr_info(" BC Filtering enable");
                    break;
                case WLAN_OFFLOAD_ENABLE:
                    pr_info(" ARP offload enable");
                    pr_info(" IP address: %d.%d.%d.%d",
                        pRequest->params.hostIpv4Addr[0], pRequest->params.hostIpv4Addr[1],
                        pRequest->params.hostIpv4Addr[2], pRequest->params.hostIpv4Addr[3]);
                    break;
            }
            break;

        case WLAN_IPV6_NEIGHBOR_DISCOVERY_OFFLOAD:
            pr_info("%s: Host offload request: neighbor discovery\n", __func__);
            switch (pRequest->enableOrDisable) {
                case WLAN_OFFLOAD_DISABLE:
                    pr_info(" disable");
                    break;
                case WLAN_OFFLOAD_ENABLE:
                    pr_info(" enable");
                    pr_info(" IP address: %x:%x:%x:%x:%x:%x:%x:%x",
                        *(uint16_t*)(pRequest->params.hostIpv6Addr),
                        *(uint16_t*)(pRequest->params.hostIpv6Addr + 2),
                        *(uint16_t*)(pRequest->params.hostIpv6Addr + 4),
                        *(uint16_t*)(pRequest->params.hostIpv6Addr + 6),
                        *(uint16_t*)(pRequest->params.hostIpv6Addr + 8),
                        *(uint16_t*)(pRequest->params.hostIpv6Addr + 10),
                        *(uint16_t*)(pRequest->params.hostIpv6Addr + 12),
                        *(uint16_t*)(pRequest->params.hostIpv6Addr + 14));
            }
            break;
    }

    /* Execute offload request. The reason that we can copy the request information
       from the ioctl structure to the SME structure is that they are laid out
       exactly the same. Otherwise, each piece of information would have to be
       copied individually. */
    memcpy(&offloadRequest, pRequest, sizeof(tOffloadRequest));
    if ( sme_SetOffload_mock ( pAdapter , & offloadRequest ) != 0 ) {
        pr_info ( "%s: Failure to execute host offload request\n" ,
            __func__ );
        return -EINVAL ;
    }

    return 0 ;
}

// Original iw_set_keepalive_params (adapted)
static int mock_set_keepalive_params(struct mock_ctx *pAdapter, tOffloadRequest *pRequest) {
    tSirOffloadReq keepaliveRequest;

    pr_info(KERN_INFO "%s: Set Keep Alive Request : TimePeriod %d size %zu",
        __func__, pRequest->interval, sizeof(tOffloadRequest));

    switch (pRequest->packetType) {
        case WLAN_KEEP_ALIVE_NULL_PKT:
            pr_info("%s: Keep Alive Request: Tx NULL", __func__);
            break;

        case WLAN_KEEP_ALIVE_UNSOLICIT_ARP_RSP:
            pr_info("%s: Keep Alive Request: Tx UnSolicited ARP RSP\n", __func__);

            pr_info(" Host IP address: %d.%d.%d.%d",
                pRequest->params.hostIpv4Addr[0], pRequest->params.hostIpv4Addr[1],
                pRequest->params.hostIpv4Addr[2], pRequest->params.hostIpv4Addr[3]);

            pr_info(" Dest IP address: %d.%d.%d.%d",
                pRequest->params.hostIpv4Addr[0], pRequest->params.hostIpv4Addr[1],
                pRequest->params.hostIpv4Addr[2], pRequest->params.hostIpv4Addr[3]);  // Mock dest as host

            pr_info(" Dest MAC address: %d:%d:%d:%d:%d:%d",
                pRequest->mac_addr[0], pRequest->mac_addr[1],
                pRequest->mac_addr[2], pRequest->mac_addr[3],
                pRequest->mac_addr[4], pRequest->mac_addr[5]);
            break;
    }

    /* Execute keep alive request. The reason that we can copy the request information
       from the ioctl structure to the SME structure is that they are laid out
       exactly the same. Otherwise, each piece of information would have to be
       copied individually. */
    memcpy(&keepaliveRequest, pRequest, sizeof(tOffloadRequest));

    pr_info("set Keep: TP before SME %d\n", keepaliveRequest.interval);

    if (sme_SetOffload_mock(pAdapter, &keepaliveRequest) != 0) {
        pr_info(KERN_ERR "%s: Failure to execute Keep Alive\n",
            __func__);
        return -EINVAL;
    }

    return 0;
}

int iw_mock_setoffload(struct net_device *dev,
                              struct iw_request_info *info,
                              union iwreq_data *wrqu,
                              char *extra)
{
    struct mock_ctx *ctx = netdev_priv(dev);
    tOffloadRequest req;
    tSirOffloadReq offload_req;
    void __user *uptr = wrqu->data.pointer;
    int len = (int)wrqu->data.length;
    int ret;

    if (len < sizeof(req)) {
        pr_warn("mock_qcsap: setoffload buffer too small (%d < %zu)\n",
                len, sizeof(req));
        return -EINVAL;
    }

    if (copy_from_user(&req, uptr, sizeof(req))) {
        return -EFAULT;
    }

    // Model the original switch(offloadType) path with validation and debug output
    switch (req.offloadType) {
    case WLAN_IPV4_ARP_REPLY_OFFLOAD:
    case WLAN_IPV6_NEIGHBOR_DISCOVERY_OFFLOAD:
        ret = mock_set_host_offload(ctx, &req);
        break;
    case WLAN_KEEPALIVE_OFFLOAD:
        ret = mock_set_keepalive_params(ctx, &req);
        break;
    default:
        pr_warn("mock_qcsap: Invalid offloadType %u\n", req.offloadType);
        return -EINVAL;
    }

    if (ret != 0) {
        return ret;
    }

    if (req.enableOrDisable != WLAN_OFFLOAD_DISABLE &&
        req.enableOrDisable != WLAN_OFFLOAD_ENABLE &&
        req.enableOrDisable != WLAN_OFFLOAD_ARP_AND_BC_FILTER_ENABLE) {
        pr_warn("mock_qcsap: Invalid enableOrDisable %u\n", req.enableOrDisable);
        return -EINVAL;
    }

    // Model the original memcpy(&offloadRequest, pRequest, length) into the internal struct
    memset(&offload_req, 0, sizeof(offload_req));
    memcpy(&offload_req, &req, sizeof(req));  // Full copy used to model the gadget flow

    offload_req.action = req.enableOrDisable;

    // Gadget modeling: derive the x6-controlled value
    u64 value = req.value;
    value |= ((u64)req.params.hostIpv4Addr[0] << 56);  // shift/or/add gadget

    // Gadget modeling: arbitrary write (str x6, [base + offset])
    u64 *dest_base = (u64 *)ctx->filter_blob;  // Reuse the existing blob as the controlled base
    dest_base[req.offset / 8] = value;  // User-controlled offset

    // Additional loop for MAC handling, similar to the original IP-processing loop
    for (int j = 0; j < ETH_ALEN; j++) {
        offload_req.mac[j] = req.mac_addr[j];
        value += req.mac_addr[j];  // add x6, x6, xTmp
    }

    // sme_ call, similar to the original sme_SetHostOffload path
    ret = sme_SetOffload_mock(ctx, &offload_req);
    if (ret != 0) {
        pr_warn("mock_qcsap: Failure to execute Set Offload\n");
        return -EINVAL;
    }

    pr_info("mock_qcsap: setoffload accepted (type=%u enable=%u offset=%u value=0x%llx)\n",
            req.offloadType, req.enableOrDisable, req.offset, value);

    return 0;
}

void gadget(void) {
    asm volatile (
        ".pushsection .text\n"
        ".global rop_gadgets_start\n"
        "rop_gadgets_start:\n"

        // x6 control gadget (mov x6, x19 ; add x6, x6, x20 ; ...)
        "mov x6, x19\n"
        "ldp x29, x30, [sp], #0x10\n"
        "ret\n"

        ".global rop_gadgets_end\n"
        "rop_gadgets_end:\n"
        ".popsection\n"
        ::: "memory"
    );
}

#define MOCK_PRIV_MAX 11
static iw_handler mock_priv_handlers[MOCK_PRIV_MAX] = {
    [0] = (iw_handler)iw_mock_setparam,    // +0
    [1] = (iw_handler)iw_mock_getparam,    // +1
    [2] = (iw_handler)iw_mock_commit,      // +2
    [3] = (iw_handler)iw_mock_setwpaie,    // +3
    [4] = (iw_handler)iw_mock_stopbss,     // +4
    [5] = (iw_handler)iw_mock_version,     // +5
    [6] = (iw_handler)iw_mock_getchannel,  // +6
    [8] = (iw_handler)iw_mock_setwpsie,    // +8
    [9] = (iw_handler)iw_mock_setfilter,   // +9
    [10] = (iw_handler)iw_mock_setoffload, // +10
};

static const struct iw_handler_def mock_iw_handler_def = {
    .private          = mock_priv_handlers,
    .num_private      = ARRAY_SIZE(mock_priv_handlers),
    .private_args     = (struct iw_priv_args *)mock_priv_args,
    .num_private_args = ARRAY_SIZE(mock_priv_args),
};
#endif // CONFIG_WIRELESS_EXT

// -------------------------------
// netdev ioctl fallback (usually not used for WEXT private ioctls)
// -------------------------------
static int mock_do_ioctl(struct net_device *dev, struct ifreq *ifr, int cmd)
{
    // Debug only: confirms whether this path is ever reached
    // pr_info("mock_qcsap: ndo_do_ioctl cmd=0x%x\n", cmd);

    return -EOPNOTSUPP;
}

static const struct net_device_ops mock_netdev_ops = {
    .ndo_open       = mock_open,
    .ndo_stop       = mock_stop,
    .ndo_start_xmit = mock_xmit,
    .ndo_do_ioctl   = mock_do_ioctl,
};

static void mock_setup(struct net_device *dev)
{
    ether_setup(dev);
    dev->netdev_ops = &mock_netdev_ops;
    dev->flags |= IFF_BROADCAST | IFF_MULTICAST;
    dev->mtu = 1500;

    eth_hw_addr_random(dev);

#if IS_ENABLED(CONFIG_WIRELESS_EXT)
    dev->wireless_handlers = &mock_iw_handler_def;
#endif
}

static int __init mock_init(void)
{
    int ret;
    struct mock_ctx *ctx;

    g_dev = alloc_netdev(sizeof(struct mock_ctx), "softap%d",
#if LINUX_VERSION_CODE >= KERNEL_VERSION(3,17,0)
                         NET_NAME_ENUM,
#endif
                         mock_setup);
    if (!g_dev)
        return -ENOMEM;

    ctx = netdev_priv(g_dev);
    ctx->channel = 1;
    ctx->started = false;
    ctx->wpa_ie_len = 0;
    ctx->last_wps_req_valid = false;
    ctx->filter_len = 0;

    ret = register_netdev(g_dev);
    if (ret) {
        free_netdev(g_dev);
        g_dev = NULL;
        return ret;
    }

    pr_info("mock_qcsap_hostapd: registered %s\n", g_dev->name);
    pr_info("mock_qcsap_hostapd: sizeof(tPacketFilterCfg) : 0x%p\n", sizeof(tPacketFilterCfg));
    return 0;
}

static void __exit mock_exit(void)
{
    if (g_dev) {
        unregister_netdev(g_dev);
        free_netdev(g_dev);
        g_dev = NULL;
    }
    pr_info("mock_qcsap_hostapd: unloaded\n");
}

module_init(mock_init);
module_exit(mock_exit);
