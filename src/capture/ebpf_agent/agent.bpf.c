// SPDX-License-Identifier: GPL-2.0
//
// HumanEntropy eBPF TC agent — kernel-space half.
//
// Attaches to the TC (Traffic Control) egress hook of a network interface.
// Extracts 5-tuple + packet size + nanosecond timestamp for every IPv4/IPv6
// TCP/UDP packet and writes it to a perf ring buffer.  The userspace agent
// (agent.py) reads the ring buffer, aggregates into flow records, and
// publishes to Kafka.
//
// Build:
//   clang -O2 -g -target bpf -D__TARGET_ARCH_x86 \
//     -I/usr/include/bpf -I/usr/include/linux \
//     -c agent.bpf.c -o agent.bpf.o
//
// Load (via agent.py using libbpf-python):
//   ip link set dev <iface> qdisc add dev <iface> clsact
//   tc filter add dev <iface> egress bpf da obj agent.bpf.o sec tc/egress
//   tc filter add dev <iface> ingress bpf da obj agent.bpf.o sec tc/ingress
//
// Privileges:
//   Requires CAP_NET_ADMIN (not full root).  Grant with:
//   setcap cap_net_admin+ep agent_loader
//
// Kernel requirement: Linux 5.8+ (BPF ring buffer, CO-RE).

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <linux/pkt_cls.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_core_read.h>
#include <linux/in.h>     /* IPPROTO_TCP, IPPROTO_UDP */

// ---------------------------------------------------------------------------
// Shared types (must match agent.py PacketEvent struct)
// ---------------------------------------------------------------------------

#define ADDR_LEN 16  // 4 bytes IPv4 (network order, rest zero) or 16 bytes IPv6

struct packet_event {
    __u64  ts_ns;            // ktime_get_ns() — monotonic nanoseconds
    __u8   src_addr[ADDR_LEN];
    __u8   dst_addr[ADDR_LEN];
    __u16  src_port;
    __u16  dst_port;
    __u8   proto;            // IPPROTO_TCP=6, IPPROTO_UDP=17
    __u8   is_ipv6;          // 0 = IPv4, 1 = IPv6
    __u8   direction;        // 0 = ingress, 1 = egress
    __u8   _pad;
    __u32  pkt_len;          // IP total length (bytes, including IP header)
    // First 64 bytes of payload after transport header (for TLS ClientHello detection)
    __u8   payload[64];
    __u8   payload_len;      // actual bytes captured (0–64)
};

// ---------------------------------------------------------------------------
// BPF maps
// ---------------------------------------------------------------------------

// Ring buffer for packet events → userspace
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 64 * 1024 * 1024);  // 64 MB ring buffer
} events SEC(".maps");

// Per-CPU scratch space (avoid stack overflow — packet_event is ~100 bytes)
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct packet_event);
} scratch SEC(".maps");

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

static __always_inline int
parse_and_emit(struct __sk_buff *skb, __u8 direction)
{
    void *data     = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    // -----------------------------------------------------------------------
    // Ethernet header
    // -----------------------------------------------------------------------
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TC_ACT_OK;

    __u16 ether_type = bpf_ntohs(eth->h_proto);
    void *payload    = (void *)(eth + 1);

    // Strip 802.1Q VLAN tags (single-tagged and QinQ)
    if (ether_type == ETH_P_8021Q || ether_type == ETH_P_8021AD) {
        if (payload + 4 > data_end) return TC_ACT_OK;
        ether_type = bpf_ntohs(*(__u16 *)(payload + 2));
        payload   += 4;
        // QinQ second tag
        if (ether_type == ETH_P_8021Q) {
            if (payload + 4 > data_end) return TC_ACT_OK;
            ether_type = bpf_ntohs(*(__u16 *)(payload + 2));
            payload   += 4;
        }
    }

    // -----------------------------------------------------------------------
    // Get scratch event slot
    // -----------------------------------------------------------------------
    __u32 key = 0;
    struct packet_event *ev = bpf_map_lookup_elem(&scratch, &key);
    if (!ev) return TC_ACT_OK;

    ev->ts_ns     = bpf_ktime_get_ns();
    ev->direction = direction;
    ev->is_ipv6   = 0;
    ev->payload_len = 0;
    __builtin_memset(ev->src_addr, 0, ADDR_LEN);
    __builtin_memset(ev->dst_addr, 0, ADDR_LEN);

    // -----------------------------------------------------------------------
    // IP layer
    // -----------------------------------------------------------------------
    __u8 proto;
    void *transport;

    if (ether_type == ETH_P_IP) {
        struct iphdr *iph = payload;
        if ((void *)(iph + 1) > data_end) return TC_ACT_OK;
        if (iph->ihl < 5)               return TC_ACT_OK;

        proto     = iph->protocol;
        transport = payload + (iph->ihl * 4);
        ev->pkt_len = bpf_ntohs(iph->tot_len);

        __builtin_memcpy(ev->src_addr, &iph->saddr, 4);
        __builtin_memcpy(ev->dst_addr, &iph->daddr, 4);

    } else if (ether_type == ETH_P_IPV6) {
        struct ipv6hdr *ip6h = payload;
        if ((void *)(ip6h + 1) > data_end) return TC_ACT_OK;

        proto     = ip6h->nexthdr;
        transport = (void *)(ip6h + 1);
        ev->pkt_len = bpf_ntohs(ip6h->payload_len) + sizeof(*ip6h);
        ev->is_ipv6 = 1;

        __builtin_memcpy(ev->src_addr, &ip6h->saddr, 16);
        __builtin_memcpy(ev->dst_addr, &ip6h->daddr, 16);

    } else {
        return TC_ACT_OK;  // not IP
    }

    ev->proto = proto;

    // -----------------------------------------------------------------------
    // Transport layer — TCP / UDP
    // -----------------------------------------------------------------------
    if (proto == IPPROTO_TCP) {
        struct tcphdr *tcph = transport;
        if ((void *)(tcph + 1) > data_end) return TC_ACT_OK;
        ev->src_port = bpf_ntohs(tcph->source);
        ev->dst_port = bpf_ntohs(tcph->dest);
        // Application payload starts after TCP header
        void *app = transport + (tcph->doff * 4);
        if (app < data_end) {
            __u32 app_len = (__u32)(data_end - app);
            if (app_len > 64) app_len = 64;
            // Safe bounded copy for verifier
            bpf_probe_read_kernel(ev->payload, app_len, app);
            ev->payload_len = (__u8)app_len;
        }
    } else if (proto == IPPROTO_UDP) {
        struct udphdr *udph = transport;
        if ((void *)(udph + 1) > data_end) return TC_ACT_OK;
        ev->src_port = bpf_ntohs(udph->source);
        ev->dst_port = bpf_ntohs(udph->dest);
    } else {
        ev->src_port = 0;
        ev->dst_port = 0;
    }

    // -----------------------------------------------------------------------
    // Emit to ring buffer (reserve + copy + submit)
    // -----------------------------------------------------------------------
    struct packet_event *slot = bpf_ringbuf_reserve(&events, sizeof(*ev), 0);
    if (!slot) return TC_ACT_OK;  // ring buffer full — drop event, pass packet

    __builtin_memcpy(slot, ev, sizeof(*ev));
    bpf_ringbuf_submit(slot, 0);

    return TC_ACT_OK;  // always pass the packet — we're only observing
}

// ---------------------------------------------------------------------------
// TC hook entry points
// ---------------------------------------------------------------------------

SEC("tc/ingress")
int tc_ingress(struct __sk_buff *skb)
{
    return parse_and_emit(skb, 0);
}

SEC("tc/egress")
int tc_egress(struct __sk_buff *skb)
{
    return parse_and_emit(skb, 1);
}

char _license[] SEC("license") = "GPL";
