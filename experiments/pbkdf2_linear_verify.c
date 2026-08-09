/* pbkdf2_linear_verify.c
 *
 * Independent, native-C verification that PBKDF2-HMAC-SHA256 latency scales
 * linearly with the iteration count, i.e. that per-guess throughput is
 * inversely proportional to iterations. This validates the linear
 * extrapolation used to fill the two 7-digit PBKDF2 iso-latency points
 * (1.2M, 2.0M) that hashcat's mode-10900 parser rejects.
 *
 * Uses OpenSSL's PKCS5_PBKDF2_HMAC directly (libcrypto), single-threaded, so
 * the measured cost is the cryptographic primitive itself with no interpreter
 * overhead. PBKDF2 is sequentially HMAC-bound and touches no large working
 * set, so if scaling is linear here, cache/bandwidth effects do not distort
 * the iteration-inverse law at large iteration depths.
 *
 * Build: gcc -O3 -march=native -o pbkdf2_linear_verify pbkdf2_linear_verify.c -lcrypto
 */
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <openssl/evp.h>

#define KEY_LEN 32
#define SALT_LEN 16

static double now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1e9 + (double)ts.tv_nsec;
}

static double bench(int iterations, int trials) {
    const char *pw = "ExtrapolationVerification2026!";
    unsigned char salt[SALT_LEN] = {0x53,0x61,0x6C,0x74,0x79,0x53,0x61,0x6C,
                                    0x74,0x79,0x53,0x61,0x6C,0x74,0x79,0x00};
    unsigned char out[KEY_LEN];
    double best = 1e30;  /* report the min over trials: least noise, most repeatable */

    /* warm-up: load icache, raise CPU P-state */
    PKCS5_PBKDF2_HMAC(pw, (int)strlen(pw), salt, SALT_LEN, 100000,
                      EVP_sha256(), KEY_LEN, out);

    for (int t = 0; t < trials; t++) {
        double a = now_ns();
        int rc = PKCS5_PBKDF2_HMAC(pw, (int)strlen(pw), salt, SALT_LEN,
                                   iterations, EVP_sha256(), KEY_LEN, out);
        double b = now_ns();
        if (rc != 1) { fprintf(stderr, "PBKDF2 failed\n"); return -1.0; }
        double ms = (b - a) / 1e6;
        if (ms < best) best = ms;
    }
    return best;
}

int main(void) {
    int pts[] = {100000, 600000, 1000000, 1200000, 2000000};
    int n = (int)(sizeof(pts) / sizeof(pts[0]));
    int trials = 15;

    printf("iterations,min_ms,ms_per_1e6_iters,ratio_vs_100k\n");
    double base_ms = 0.0;
    for (int i = 0; i < n; i++) {
        double ms = bench(pts[i], trials);
        if (i == 0) base_ms = ms;
        double per_million = ms / (pts[i] / 1e6);
        double ratio = ms / base_ms;
        printf("%d,%.4f,%.4f,%.4f\n", pts[i], ms, per_million, ratio);
    }
    return 0;
}
