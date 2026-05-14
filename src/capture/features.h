#ifndef FEATURES_H
#define FEATURES_H

#include <stdint.h>

#define MAX_WINDOW 100

typedef struct {
    uint8_t  src_addr[16]; /* 4 bytes (network order) for IPv4; 16 for IPv6 */
    uint8_t  dst_addr[16];
    uint16_t src_port;
    uint16_t dst_port;
    uint8_t  proto;
    uint8_t  is_ipv6;      /* 0 = IPv4, 1 = IPv6 */
    uint8_t  _pad[2];
} FlowKey;

typedef struct {
    double   iats[MAX_WINDOW];
    uint32_t sizes[MAX_WINDOW];
    int      count;
} FlowWindow;

typedef struct {
    char   flow_id[128]; /* 128 bytes: enough for full IPv6 src:port->dst:port/proto */
    double iat_mean;
    double iat_var;
    double cv;
    double payload_entropy;
    double payload_var;
    double second_order_var;
    double dir_ratio;
    double burst_coeff;
} FeatureVector;

/* features.c */
double variance(double *arr, int n);
double entropy(uint32_t *sizes, int n);
double second_order_variance(double *iats, int n, int sub_window);
void   compute_features(FlowWindow *w, FeatureVector *out);

#endif /* FEATURES_H */
