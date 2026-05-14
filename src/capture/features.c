#include "features.h"

#include <math.h>
#include <string.h>
#include <stdint.h>

/*
 * Population variance of arr[0..n-1].
 * Returns 0.0 if n < 2.
 */
double variance(double *arr, int n) {
    if (n < 1) return 0.0;

    double sum = 0.0;
    for (int i = 0; i < n; i++)
        sum += arr[i];
    double mean = sum / n;

    double sq = 0.0;
    for (int i = 0; i < n; i++) {
        double d = arr[i] - mean;
        sq += d * d;
    }
    return sq / n;
}

/*
 * Shannon entropy over a histogram of payload sizes.
 * Bins are 64-byte wide; 256 bins covers up to ~16 KB.
 * H = -sum(p * log2(p)) in bits.
 */
#define ENTROPY_BINS  256
#define BIN_WIDTH     64

double entropy(uint32_t *sizes, int n) {
    if (n <= 0) return 0.0;

    unsigned long hist[ENTROPY_BINS];
    memset(hist, 0, sizeof(hist));

    for (int i = 0; i < n; i++) {
        int bin = (int)(sizes[i] / BIN_WIDTH);
        if (bin >= ENTROPY_BINS) bin = ENTROPY_BINS - 1;
        hist[bin]++;
    }

    double h = 0.0;
    for (int b = 0; b < ENTROPY_BINS; b++) {
        if (hist[b] == 0) continue;
        double p = (double)hist[b] / n;
        h -= p * log2(p);
    }
    return h;
}

/*
 * Divide iats[0..n-1] into chunks of sub_window elements,
 * compute the population variance of each chunk,
 * then return the population variance of those per-chunk variances.
 */
double second_order_variance(double *iats, int n, int sub_window) {
    if (n <= 0 || sub_window <= 0) return 0.0;

    /* Upper bound: ceil(n / sub_window) chunks */
    int max_chunks = (n + sub_window - 1) / sub_window;
    double chunk_vars[max_chunks];
    int num_chunks = 0;

    for (int start = 0; start < n; start += sub_window) {
        int end = start + sub_window;
        if (end > n) end = n;
        int len = end - start;
        chunk_vars[num_chunks++] = variance(iats + start, len);
    }

    return variance(chunk_vars, num_chunks);
}

/*
 * Fill all 8 statistical features from the flow window into *out.
 * out->flow_id must already be set by the caller.
 * dir_ratio is set to 0.0 (placeholder; computed at flow level).
 */
void compute_features(FlowWindow *w, FeatureVector *out) {
    int n = w->count;

    /* iat_mean */
    double iat_sum = 0.0;
    for (int i = 0; i < n; i++)
        iat_sum += w->iats[i];
    double iat_mean = (n > 0) ? iat_sum / n : 0.0;
    out->iat_mean = iat_mean;

    /* iat_var */
    out->iat_var = variance(w->iats, n);

    /* cv = stddev / mean  (coefficient of variation) */
    if (iat_mean > 0.0)
        out->cv = sqrt(out->iat_var) / iat_mean;
    else
        out->cv = 0.0;

    /* payload_entropy */
    out->payload_entropy = entropy(w->sizes, n);

    /* payload_var — treat sizes as doubles */
    double size_d[MAX_WINDOW];
    for (int i = 0; i < n; i++)
        size_d[i] = (double)w->sizes[i];
    out->payload_var = variance(size_d, n);

    /* second_order_var with sub_window = 3 (needs only 9 IATs = window_size 10) */
    out->second_order_var = second_order_variance(w->iats, n, 3);

    /* dir_ratio: placeholder — computed at flow level */
    out->dir_ratio = 0.0;

    /* burst_coeff = max_iat / mean_iat */
    if (n > 0 && iat_mean > 0.0) {
        double max_iat = w->iats[0];
        for (int i = 1; i < n; i++)
            if (w->iats[i] > max_iat) max_iat = w->iats[i];
        out->burst_coeff = max_iat / iat_mean;
    } else {
        out->burst_coeff = 0.0;
    }
}
