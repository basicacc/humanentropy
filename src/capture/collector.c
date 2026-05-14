/*
 * collector.c — libpcap packet capture and flow feature extraction.
 *
 * Usage: collector <interface>
 *
 * For each flow window of 50 packets, features are computed and emitted
 * as newline-delimited JSON on stdout. The window then slides by 25
 * packets (50% overlap).
 */

#include "features.h"

#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <signal.h>
#include <time.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <net/ethernet.h>
#include <pcap/sll.h>

#ifndef ETHERTYPE_IPV6
#define ETHERTYPE_IPV6 0x86DD
#endif
#define ETH_P_8021Q 0x8100

/* datalink type selected at open time */
static int g_dlt = DLT_EN10MB;

/* ------------------------------------------------------------------ */
/* Configuration                                                        */
/* ------------------------------------------------------------------ */

#define EMIT_THRESHOLD  10      /* emit when flow reaches this many pkts */
#define SLIDE_KEEP       5      /* packets to retain after sliding       */
#define HT_CAPACITY     65536   /* open-addressing hash table size       */
#define HT_LOAD_MAX     0.7     /* unused — table is fixed-size          */

/* ------------------------------------------------------------------ */
/* Flow entry                                                           */
/* ------------------------------------------------------------------ */

typedef struct {
    FlowKey        key;
    FlowWindow     window;
    struct timeval last_ts;   /* timestamp of last packet in flow       */
    int            occupied;  /* 1 = slot in use                        */
} FlowEntry;

/* ------------------------------------------------------------------ */
/* Open-addressing hash table                                           */
/* ------------------------------------------------------------------ */

static FlowEntry ht[HT_CAPACITY];

static uint32_t flow_hash(const FlowKey *k) {
    /* FNV-1a inspired mix */
    uint32_t h = 2166136261u;
    const uint8_t *p = (const uint8_t *)k;
    for (size_t i = 0; i < sizeof(FlowKey); i++) {
        h ^= p[i];
        h *= 16777619u;
    }
    return h;
}

static int key_equal(const FlowKey *a, const FlowKey *b) {
    return memcmp(a, b, sizeof(FlowKey)) == 0;
}

/* Returns the slot for key; inserts empty entry if not found. */
static FlowEntry *ht_get_or_insert(const FlowKey *key) {
    uint32_t idx = flow_hash(key) % HT_CAPACITY;
    for (uint32_t i = 0; i < HT_CAPACITY; i++) {
        uint32_t slot = (idx + i) % HT_CAPACITY;
        FlowEntry *e = &ht[slot];
        if (!e->occupied) {
            /* New slot — initialise */
            memset(e, 0, sizeof(*e));
            e->key      = *key;
            e->occupied = 1;
            return e;
        }
        if (key_equal(&e->key, key))
            return e;
    }
    /* Table full — should not happen at normal traffic rates */
    return NULL;
}

/* ------------------------------------------------------------------ */
/* JSON emission                                                        */
/* ------------------------------------------------------------------ */

static void emit_json(const FeatureVector *fv, const FlowKey *key) {
    char src_str[INET6_ADDRSTRLEN], dst_str[INET6_ADDRSTRLEN];
    if (key->is_ipv6) {
        inet_ntop(AF_INET6, key->src_addr, src_str, sizeof(src_str));
        inet_ntop(AF_INET6, key->dst_addr, dst_str, sizeof(dst_str));
    } else {
        struct in_addr sa, da;
        memcpy(&sa, key->src_addr, 4);
        memcpy(&da, key->dst_addr, 4);
        inet_ntop(AF_INET, &sa, src_str, sizeof(src_str));
        inet_ntop(AF_INET, &da, dst_str, sizeof(dst_str));
    }

    /* service_port = lower non-zero port, matching Python streamer convention */
    uint16_t svc = 0;
    if (key->src_port > 0 && key->dst_port > 0)
        svc = key->src_port < key->dst_port ? key->src_port : key->dst_port;
    else if (key->src_port > 0)
        svc = key->src_port;
    else
        svc = key->dst_port;

    printf("{\"flow\":\"%s\","
           "\"iat_mean\":%.6f,"
           "\"iat_var\":%.6f,"
           "\"cv\":%.6f,"
           "\"payload_entropy\":%.6f,"
           "\"payload_var\":%.6f,"
           "\"second_order_var\":%.6f,"
           "\"dir_ratio\":%.6f,"
           "\"burst_coeff\":%.6f,"
           "\"destination_entropy\":0.0,"
           "\"new_destination_ratio\":0.0,"
           "\"per_dst_cv\":0.0,"
           "\"metadata\":{"
           "\"peer_a_ip\":\"%s\","
           "\"peer_b_ip\":\"%s\","
           "\"service_port\":%u,"
           "\"ip_proto\":%u}}\n",
           fv->flow_id,
           fv->iat_mean,
           fv->iat_var,
           fv->cv,
           fv->payload_entropy,
           fv->payload_var,
           fv->second_order_var,
           fv->dir_ratio,
           fv->burst_coeff,
           src_str,
           dst_str,
           (unsigned)svc,
           (unsigned)key->proto);
    fflush(stdout);
}

/* ------------------------------------------------------------------ */
/* Window slide: keep the last SLIDE_KEEP packets                       */
/* ------------------------------------------------------------------ */

static void slide_window(FlowWindow *w) {
    int keep = SLIDE_KEEP;
    if (w->count < keep) keep = w->count;
    int src = w->count - keep;

    memmove(w->iats,  w->iats  + src, keep * sizeof(double));
    memmove(w->sizes, w->sizes + src, keep * sizeof(uint32_t));
    w->count = keep;
}

/* ------------------------------------------------------------------ */
/* Packet handler                                                       */
/* ------------------------------------------------------------------ */

static void handle_packet(u_char *user,
                          const struct pcap_pkthdr *hdr,
                          const u_char *pkt)
{
    (void)user;

    uint16_t ether_type;
    const u_char *payload;
    unsigned remaining;

    if (g_dlt == DLT_LINUX_SLL) {
        /* Linux cooked-socket header: 16 bytes, protocol at offset 14 */
        if (hdr->caplen < 16)
            return;
        ether_type = ntohs(*(const uint16_t *)(pkt + 14));
        payload    = pkt + 16;
        remaining  = hdr->caplen - 16;
    } else if (g_dlt == DLT_LINUX_SLL2) {
        /* Linux SLL2 header: 20 bytes, protocol at offset 0 */
        if (hdr->caplen < 20)
            return;
        ether_type = ntohs(*(const uint16_t *)(pkt + 0));
        payload    = pkt + 20;
        remaining  = hdr->caplen - 20;
    } else {
        /* Standard Ethernet (DLT_EN10MB) */
        if (hdr->caplen < (unsigned)sizeof(struct ether_header))
            return;
        const struct ether_header *eth = (const struct ether_header *)pkt;
        ether_type = ntohs(eth->ether_type);
        payload    = pkt + sizeof(struct ether_header);
        remaining  = hdr->caplen - (unsigned)sizeof(struct ether_header);
    }

    /* Strip 802.1Q VLAN tag if present (also handles double-tagged QinQ outer) */
    while (ether_type == ETH_P_8021Q) {
        if (remaining < 4)
            return;
        ether_type = ntohs(*(const uint16_t *)(payload + 2));
        payload   += 4;
        remaining -= 4;
    }

    FlowKey key;
    memset(&key, 0, sizeof(key));

    const u_char *transport = NULL;
    uint32_t payload_size   = 0;
    int      transport_hlen = 0;
    uint8_t  proto          = 0;

    if (ether_type == ETHERTYPE_IP) {
        if (remaining < sizeof(struct ip))
            return;
        const struct ip *iph = (const struct ip *)payload;
        if (iph->ip_v != 4)
            return;
        int ip_hlen = iph->ip_hl * 4;
        if (ip_hlen < 20 || remaining < (unsigned)ip_hlen)
            return;

        memcpy(key.src_addr, &iph->ip_src, 4);
        memcpy(key.dst_addr, &iph->ip_dst, 4);
        key.proto   = iph->ip_p;
        key.is_ipv6 = 0;
        proto       = iph->ip_p;
        transport   = payload + ip_hlen;

        if (proto == IPPROTO_TCP) {
            if (remaining < (unsigned)(ip_hlen + (int)sizeof(struct tcphdr)))
                return;
            const struct tcphdr *tcp = (const struct tcphdr *)transport;
            key.src_port   = ntohs(tcp->th_sport);
            key.dst_port   = ntohs(tcp->th_dport);
            transport_hlen = tcp->th_off * 4;
        } else if (proto == IPPROTO_UDP) {
            if (remaining < (unsigned)(ip_hlen + (int)sizeof(struct udphdr)))
                return;
            const struct udphdr *udp = (const struct udphdr *)transport;
            key.src_port   = ntohs(udp->uh_sport);
            key.dst_port   = ntohs(udp->uh_dport);
            transport_hlen = sizeof(struct udphdr);
        }

        uint32_t ip_total = ntohs(iph->ip_len);
        int overhead = ip_hlen + transport_hlen;
        payload_size = (ip_total > (uint32_t)overhead) ? ip_total - (uint32_t)overhead : 0;

    } else if (ether_type == ETHERTYPE_IPV6) {
        if (remaining < sizeof(struct ip6_hdr))
            return;
        const struct ip6_hdr *ip6h = (const struct ip6_hdr *)payload;

        memcpy(key.src_addr, &ip6h->ip6_src, 16);
        memcpy(key.dst_addr, &ip6h->ip6_dst, 16);
        key.proto   = ip6h->ip6_nxt;
        key.is_ipv6 = 1;
        proto       = ip6h->ip6_nxt;
        transport   = payload + sizeof(struct ip6_hdr);

        if (proto == IPPROTO_TCP) {
            if (remaining < sizeof(struct ip6_hdr) + sizeof(struct tcphdr))
                return;
            const struct tcphdr *tcp = (const struct tcphdr *)transport;
            key.src_port   = ntohs(tcp->th_sport);
            key.dst_port   = ntohs(tcp->th_dport);
            transport_hlen = tcp->th_off * 4;
        } else if (proto == IPPROTO_UDP) {
            if (remaining < sizeof(struct ip6_hdr) + sizeof(struct udphdr))
                return;
            const struct udphdr *udp = (const struct udphdr *)transport;
            key.src_port   = ntohs(udp->uh_sport);
            key.dst_port   = ntohs(udp->uh_dport);
            transport_hlen = sizeof(struct udphdr);
        }

        uint16_t ip6_payload_len = ntohs(ip6h->ip6_plen);
        payload_size = (ip6_payload_len > (uint16_t)transport_hlen)
                       ? ip6_payload_len - (uint16_t)transport_hlen : 0;

    } else {
        return;  /* not IP or IPv6 */
    }

    /* Locate / create flow entry */
    FlowEntry *fe = ht_get_or_insert(&key);
    if (!fe) {
        fprintf(stderr, "hash table full — dropping packet\n");
        return;
    }

    /* Compute IAT in seconds */
    double iat = 0.0;
    if (fe->window.count > 0) {
        double dt = (double)(hdr->ts.tv_sec  - fe->last_ts.tv_sec) +
                    (double)(hdr->ts.tv_usec - fe->last_ts.tv_usec) * 1e-6;
        iat = (dt < 0.0) ? 0.0 : dt;
    }
    fe->last_ts = hdr->ts;

    /* Append to window (guard against overflow — should not happen after slide) */
    if (fe->window.count < MAX_WINDOW) {
        fe->window.iats [fe->window.count] = iat;
        fe->window.sizes[fe->window.count] = payload_size;
        fe->window.count++;
    }

    /* Emit when threshold reached */
    if (fe->window.count >= EMIT_THRESHOLD) {
        FeatureVector fv;
        memset(&fv, 0, sizeof(fv));

        /* Build flow_id string: "src:sport->dst:dport/proto" */
        char src_str[INET6_ADDRSTRLEN], dst_str[INET6_ADDRSTRLEN];
        if (key.is_ipv6) {
            inet_ntop(AF_INET6, key.src_addr, src_str, sizeof(src_str));
            inet_ntop(AF_INET6, key.dst_addr, dst_str, sizeof(dst_str));
        } else {
            struct in_addr sa, da;
            memcpy(&sa, key.src_addr, 4);
            memcpy(&da, key.dst_addr, 4);
            inet_ntop(AF_INET, &sa, src_str, sizeof(src_str));
            inet_ntop(AF_INET, &da, dst_str, sizeof(dst_str));
        }
        snprintf(fv.flow_id, sizeof(fv.flow_id),
                 "%s:%u->%s:%u/%u",
                 src_str, key.src_port,
                 dst_str, key.dst_port,
                 (unsigned)key.proto);

        compute_features(&fe->window, &fv);
        emit_json(&fv, &key);

        /* Slide window */
        slide_window(&fe->window);
    }
}

/* ------------------------------------------------------------------ */
/* Signal handling                                                      */
/* ------------------------------------------------------------------ */

static pcap_t *g_pcap = NULL;

static void sig_handler(int sig) {
    (void)sig;
    if (g_pcap)
        pcap_breakloop(g_pcap);
}

/* ------------------------------------------------------------------ */
/* main                                                                 */
/* ------------------------------------------------------------------ */

int main(int argc, char *argv[]) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <interface>\n", argv[0]);
        return EXIT_FAILURE;
    }

    const char *dev = argv[1];
    char errbuf[PCAP_ERRBUF_SIZE];

    g_pcap = pcap_open_live(dev, 65535, 1 /* promiscuous */, 100, errbuf);
    if (!g_pcap) {
        fprintf(stderr, "pcap_open_live(%s): %s\n", dev, errbuf);
        return EXIT_FAILURE;
    }

    g_dlt = pcap_datalink(g_pcap);
    fprintf(stderr, "Datalink type: %d (%s)\n", g_dlt, pcap_datalink_val_to_name(g_dlt));

    /* Capture IPv4 and IPv6 (VLAN-tagged packets pass through automatically) */
    struct bpf_program fp;
    if (pcap_compile(g_pcap, &fp, "ip or ip6", 1, PCAP_NETMASK_UNKNOWN) == 0) {
        pcap_setfilter(g_pcap, &fp);
        pcap_freecode(&fp);
    }

    signal(SIGINT,  sig_handler);
    signal(SIGTERM, sig_handler);

    memset(ht, 0, sizeof(ht));

    fprintf(stderr, "Capturing on %s — press Ctrl-C to stop\n", dev);

    pcap_loop(g_pcap, -1, handle_packet, NULL);

    pcap_close(g_pcap);
    fprintf(stderr, "Capture stopped.\n");
    return EXIT_SUCCESS;
}
