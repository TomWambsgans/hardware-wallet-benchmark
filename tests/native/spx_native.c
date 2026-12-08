// The device's scheme code (ledger-app/src/crypto, portable C paths) on the host.
//   spx_native <blake2s|sha256|keccak256> <seed hex> <message hex>  ->  "P root signature"
// Built with crypto-ext/hash_ext.c instead of hash.c and -DHASH_EXT (spx_native_ext), it also
// takes sha256-padded, and sha256-padded-platform (the same hash through the platform hook,
// here the compression function over the whole input); it then appends the keygen's and the
// signature's counters: compressions, H calls, padded blocks.

#include <stdio.h>
#include <string.h>

#include "hash.h"
#include "sphincs.h"
#ifdef HASH_EXT
#include "hash_ext.h"
#endif

static void unhex(uint8_t *out, const char *s, size_t n) {
    for (size_t i = 0; i < n; i++) {
        sscanf(s + 2 * i, "%2hhx", &out[i]);
    }
}

static void puthex(const void *p, size_t n) {
    for (size_t i = 0; i < n; i++) {
        printf("%02x", ((const uint8_t *) p)[i]);
    }
}

int main(int argc, char **argv) {
    static spx_key_t key;
    static uint8_t   sig[SPX_SIG_BYTES];
    uint8_t          seed[32], msg[32];
    spx_sign_stats_t stats;

    if (argc != 4) {
        fprintf(stderr, "usage: %s <blake2s|sha256|keccak256> <seed hex> <message hex>\n", argv[0]);
        return 2;
    }
    g_hash = strcmp(argv[1], "sha256") == 0      ? HASH_SHA256
             : strcmp(argv[1], "keccak256") == 0 ? HASH_KECCAK256
                                                 : HASH_BLAKE2S;
#ifdef HASH_EXT
    if (strncmp(argv[1], "sha256-padded", 13) == 0) {
        g_hash = HASH_SHA256_PADDED;
        if (strcmp(argv[1], "sha256-padded-platform") == 0) {
            g_sha256_platform = sha256_padded_sw;
        }
    }
    uint32_t kc, kt, kp;
#endif
    unhex(seed, argv[2], 32);
    unhex(msg, argv[3], 32);
    spx_keygen(&key, seed);
#ifdef HASH_EXT
    kc = g_compressions, kt = g_th_calls, kp = g_padded_blocks;
    g_compressions = g_th_calls = g_padded_blocks = 0;
#endif
    if (!spx_sign(&key, msg, sig, &stats)) {
        return 1;
    }
#ifdef HASH_EXT
    if (g_hash_ext_error) {
        return 3;
    }
#endif
    puthex(key.pp, 16);
    printf(" ");
    puthex(key.root, 16);
    printf(" ");
    puthex(sig, sizeof(sig));
#ifdef HASH_EXT
    printf(" %u %u %u %u %u %u", (unsigned) kc, (unsigned) kt, (unsigned) kp, (unsigned) g_compressions,
           (unsigned) g_th_calls, (unsigned) g_padded_blocks);
#endif
    printf("\n");
    return 0;
}
