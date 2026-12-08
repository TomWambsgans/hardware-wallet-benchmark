// Native harness of the final-set signer (ledger-app-final/src/crypto/lsf_dev.c) over a byte-array
// store. Reads commands from stdin, one per line, and answers one line each:
//   keygen SEED BUDGET RESTART   key generation in steps of BUDGET permutations; RESTART 1: the device
//                                state is dropped and re-read from the store after every step (a reset)
//                                -> "pk HEX perms N steps S"
//   sign M BUDGET RESTART        -> "sig HEX perms N steps S phases g f c t top v"  or "err CODE"
//                                RESTART 1: re-reads the store (lsf_dev_init) before signing
//   verify PK M SIG              -> "verify 1|0"
//   init                         -> "init status S load L count C op O kg K"
//   poke OFF XOR                 store[OFF] ^= XOR
//   reset                        lsf_dev_reset
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "keccak.h"
#include "lsf_dev.h"

static uint8_t   store[LSF_STORE_BYTES];
static lsf_dev_t G;

void lsf_store_read(uint32_t off, uint8_t *dst, uint32_t len) {
    if (off > LSF_STORE_BYTES || len > LSF_STORE_BYTES - off) {
        fprintf(stderr, "store read out of range %u %u\n", off, len);
        abort();
    }
    memcpy(dst, store + off, len);
}

void lsf_store_write(uint32_t off, const uint8_t *src, uint32_t len) {
    if (off > LSF_STORE_BYTES || len > LSF_STORE_BYTES - off) {
        fprintf(stderr, "store write out of range %u %u\n", off, len);
        abort();
    }
    if (src == NULL) {
        memset(store + off, 0, len);
    } else {
        memcpy(store + off, src, len);
    }
}

static int unhex(const char *s, uint8_t *out, size_t len) {
    if (strlen(s) != 2 * len) {
        return -1;
    }
    for (size_t i = 0; i < len; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1) {
            return -1;
        }
        out[i] = (uint8_t) v;
    }
    return 0;
}

static void hex(const uint8_t *p, size_t len) {
    for (size_t i = 0; i < len; i++) {
        printf("%02x", p[i]);
    }
}

static char line[40000];

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);  // one line per answer, also after `continue`
    keccak_setup();  // the round constants to RAM (device code path); a no-op on the host
    lsf_dev_init(&G);
    while (fgets(line, sizeof(line), stdin)) {
        char     cmd[16], a[16000], b[200], c[12000];
        unsigned budget = 0, restart = 0;
        int      n = sscanf(line, "%15s %15999s %199s %11999s", cmd, a, b, c);
        if (n < 1) {
            continue;
        }
        if (strcmp(cmd, "keygen") == 0) {
            uint8_t seed[32];
            int     r, steps = 1;
            budget = (unsigned) strtoul(b, NULL, 10);
            restart = (unsigned) strtoul(c, NULL, 10);
            if (unhex(a, seed, 32)) {
                printf("err bad seed\n");
                continue;
            }
            r = lsf_dev_keygen_begin(&G, seed);
            while (r == LSF_MORE) {
                if (restart) {
                    uint32_t total = G.perms_total;
                    lsf_dev_init(&G);
                    G.perms_total = total;
                }
                r = lsf_dev_keygen_step(&G, budget);
                steps++;
            }
            if (r != LSF_OK) {
                printf("err %d\n", r);
                continue;
            }
            printf("pk ");
            hex(G.key.P, LSF_N);
            hex(G.key.root, LSF_N);
            printf(" perms %u steps %d\n", G.perms_total, steps);
        } else if (strcmp(cmd, "sign") == 0) {
            uint8_t m[LSF_MSG_BYTES];
            int     r, steps = 1;
            budget = (unsigned) strtoul(b, NULL, 10);
            restart = (unsigned) strtoul(c, NULL, 10);
            if (unhex(a, m, LSF_MSG_BYTES)) {
                printf("err bad message\n");
                continue;
            }
            if (restart) {
                lsf_dev_init(&G);
            }
            r = lsf_dev_sign_begin(&G, m);
            while (r == LSF_MORE) {
                r = lsf_dev_sign_step(&G, budget);
                steps++;
            }
            if (r != LSF_OK || lsf_dev_signature(&G) == NULL) {
                printf("err %d\n", r);
                continue;
            }
            printf("sig ");
            hex(lsf_dev_signature(&G), LSF_SIG_BYTES);
            printf(" perms %u steps %d phases", G.perms_total, steps);
            for (int i = 0; i < LSF_PH_N; i++) {
                printf(" %u", G.perms_phase[i]);
            }
            printf(" count %u\n", G.count);
        } else if (strcmp(cmd, "verify") == 0) {
            static uint8_t sig[LSF_SIG_BYTES];
            uint8_t        pk[LSF_PK_BYTES], m[LSF_MSG_BYTES];
            if (n != 4 || unhex(a, pk, sizeof(pk)) || unhex(b, m, sizeof(m)) || unhex(c, sig, sizeof(sig))) {
                printf("verify 0\n");
                continue;
            }
            g_lsf_perms = 0;
            int ok = lsf_verify(pk, m, sig);
            printf("verify %d perms %u\n", ok, g_lsf_perms);
        } else if (strcmp(cmd, "init") == 0) {
            lsf_dev_init(&G);
            printf("init status %u load %u count %u op %u kg %u\n", G.key_status, G.load_error, G.count, G.op, G.kg_pages);
        } else if (strcmp(cmd, "poke") == 0) {
            unsigned long off = strtoul(a, NULL, 10), x = strtoul(b, NULL, 10);
            if (off < LSF_STORE_BYTES) {
                store[off] ^= (uint8_t) x;
            }
            printf("ok\n");
        } else if (strcmp(cmd, "reset") == 0) {
            lsf_dev_reset(&G);
            printf("ok\n");
        } else {
            printf("err unknown\n");
        }
        fflush(stdout);
    }
    return 0;
}
