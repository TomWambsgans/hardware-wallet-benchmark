// Command-line driver of the device signer library (ledger-app/src/crypto/ls_dev.c) for the
// native tests: storage is a byte array, a "power cut" is a longjmp out of a storage write.
// Reads one command per line from the file argv[1] (or stdin), prints "key value" lines.
// tests/native/ls_dev_check.py feeds it the vectors and compares.
//
//   fill BYTE                      fill the storage with a byte (stale flash)
//   init                           reload from storage (a restart)
//   keygen SEEDHEX EPOCH BUDGET [CUT ...]   key generation in slices; each CUT is a number of
//                                  storage writes after which the power is cut, then init, resume
//   keygen_stop SEEDHEX EPOCH BUDGET N      begin and N slices, then stop (the key generation stays resumable)
//   hashes                         Keccak-256 of the kept table, the leaf cache, the levels, the cache
//   preload S                      test mode: the state with S bits (SPEC 6.2)
//   sign MSGHEX RNDHEX|- BUDGET    a signature in steps of BUDGET permutations
//   sign_cut MSGHEX RNDHEX|- BUDGET N   the same with the power cut after N storage writes, then init
//   xor OFFSET BYTE                flip bits of one storage byte (a fault)
//   set OFFSET LEN BYTE            overwrite a storage range (a page of zeros, an erased page)
//   resume BUDGET                  step a key generation in progress to its end
//   rotate BUDGET                  the stored seed at the next epoch (ls_dev_next_epoch), whole key generation
//   fault fors|skip|chain          arm one fault for the next signature (LS_FAULT_INJECT builds)
//   reset                          ls_dev_reset

#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "keccak.h"
#include "ls_dev.h"
#include "ls_verify.h"

static uint8_t  g_store[LS_STORE_BYTES];
static uint8_t  g_saved[LS_STORE_BYTES];  // "save" / "restore": a copy of the storage
static ls_dev_t g_dev;
static jmp_buf  g_cut;
static long     g_writes_left = -1;  // -1: no cut armed
static unsigned long g_writes, g_write_bytes, g_write_pages;
static uint32_t g_rand_state = 0x12345678u;
#ifdef LS_FAULT_INJECT
extern uint32_t g_ls_fault_fors, g_ls_fault_skip_counter, g_ls_fault_chain_stop;
#endif

void ls_store_read(uint32_t off, uint8_t *dst, uint32_t len) {
    if (off > LS_STORE_BYTES || len > LS_STORE_BYTES - off) {
        fprintf(stderr, "storage read out of range: %u + %u\n", off, len);
        exit(3);
    }
    memcpy(dst, g_store + off, len);
}

void ls_store_write(uint32_t off, const uint8_t *src, uint32_t len) {
    if (off > LS_STORE_BYTES || len > LS_STORE_BYTES - off) {
        fprintf(stderr, "storage write out of range: %u + %u\n", off, len);
        exit(3);
    }
    if (g_writes_left == 0) {
        g_writes_left = -1;
        longjmp(g_cut, 1);
    }
    if (g_writes_left > 0) {
        g_writes_left--;
    }
    if (src == NULL) {
        memset(g_store + off, 0, len);
    } else {
        memcpy(g_store + off, src, len);
    }
    g_writes++;
    g_write_bytes += len;
    if (len > 0) {
        g_write_pages += (off + len - 1) / LS_DEV_PAGE - off / LS_DEV_PAGE + 1;
    }
}

// Not a TRNG: a fixed xorshift stream, so that device-mode runs are reproducible here.
void ls_platform_random(uint8_t *out, uint32_t len) {
    for (uint32_t i = 0; i < len; i++) {
        g_rand_state ^= g_rand_state << 13;
        g_rand_state ^= g_rand_state >> 17;
        g_rand_state ^= g_rand_state << 5;
        out[i] = (uint8_t) (g_rand_state >> 11);
    }
}

static int unhex(uint8_t *out, size_t n, const char *s) {
    if (strlen(s) != 2 * n) {
        return 0;
    }
    for (size_t i = 0; i < n; i++) {
        unsigned x;
        if (sscanf(s + 2 * i, "%2x", &x) != 1) {
            return 0;
        }
        out[i] = (uint8_t) x;
    }
    return 1;
}

static void print_hex(const char *name, const uint8_t *b, size_t n) {
    printf("%s ", name);
    for (size_t i = 0; i < n; i++) {
        printf("%02x", b[i]);
    }
    printf("\n");
}

static void print_perms(void) {
    printf("perms");
    for (unsigned i = 0; i < LS_PH_COUNT; i++) {
        printf(" %u", g_dev.perms[i]);
    }
    printf("\nperms_total %u\n", ls_dev_perms_total(&g_dev));
}

static void keccak_region(uint8_t out[32], uint32_t off, uint32_t len) {
    ls_keccak_t c;
    ls_keccak_init(&c);
    ls_keccak_update(&c, g_store + off, len);
    ls_keccak_final(&c, out);
}

static void cmd_hashes(void) {
    uint8_t h[32];
    keccak_region(h, LS_OFF_KEPT, LS_KEPT_BYTES);
    print_hex("kept_table_keccak", h, 32);
    keccak_region(h, LS_OFF_LEAF, LS_LEAF_BYTES);
    print_hex("leaf_values_keccak", h, 32);
    keccak_region(h, LS_OFF_LEAF, LS_LEAF_BYTES + LS_LEVELS_BYTES);
    print_hex("cache_keccak", h, 32);
    for (uint32_t z = LS_DEV_CACHE_LEVEL; z < LS_H; z++) {
        char name[32];
        keccak_region(h, LS_OFF_LEVELS + LS_N * ((1u << 13) - (1u << (25 - z))), LS_N << (LS_H - z));
        snprintf(name, sizeof(name), "level_keccak %u", z);
        print_hex(name, h, 32);
    }
    print_hex("first_leaf_value", g_store + LS_OFF_LEAF, LS_N);
    print_hex("checkpoint_page", g_store + LS_OFF_CKPT, LS_CKPT_BYTES);
}

static void cmd_info(void) {
    printf("key_status %u state_ok %u op %u epoch %u count %u popcount %u\n", g_dev.key_status, g_dev.state_ok,
           g_dev.op, g_dev.epoch, g_dev.count, ls_dev_popcount(&g_dev));
    print_hex("pk", g_dev.pk, LS_PK_BYTES);
    print_hex("state", g_store + LS_OFF_STATE, LS_DEV_BITMAP_BYTES);
    print_hex("state_tail", g_store + LS_OFF_STATE + LS_DEV_BITMAP_BYTES, 6);
    print_hex("state_page", g_store + LS_OFF_STATE, LS_STATE_BYTES);
    print_hex("header", g_store + LS_OFF_HEADER, LS_HDR_BYTES);
    printf("load_error %u\n", g_dev.load_error);
    // The non-empty tag slots, "rank:hex" each.
    printf("tags");
    for (uint32_t r = 0; r < LS_DEV_KEPT; r++) {
        const uint8_t *t = g_store + LS_OFF_TAGS + LS_TAG_BYTES * r;
        uint8_t        any = 0;
        for (uint32_t i = 0; i < LS_TAG_BYTES; i++) {
            any |= t[i];
        }
        if (any) {
            printf(" %u:", r);
            for (uint32_t i = 0; i < LS_TAG_BYTES; i++) {
                printf("%02x", t[i]);
            }
        }
    }
    printf(" .\n");
}

// keygen with optional power cuts. cuts[i] = storage writes allowed before cut i.
static void cmd_keygen(const uint8_t seed[32], uint32_t epoch, uint32_t budget, const long *cuts, int n_cuts) {
    volatile int  cut = 0, first = 1, resumes = 0;
    volatile int  result = LS_DEV_MORE;
    unsigned long w0 = g_writes, p0 = g_write_pages;
    uint32_t      p_before = g_ls_permutations;

    printf("slices");
    if (setjmp(g_cut) != 0) {
        // Power cut: RAM is lost, the storage keeps what was written.
        memset(&g_dev, 0xEE, sizeof(g_dev));
        ls_dev_init(&g_dev);
        resumes++;
        printf(" cut(status=%u,next=%u)", g_dev.key_status,
               g_dev.key_status == LS_DEV_KEY_KEYGEN ? g_dev.u.kg.next_rank : 0);
    }
    if (cut < n_cuts) {
        g_writes_left = cuts[cut];
        cut++;
    } else {
        g_writes_left = -1;
    }
    if (first || g_dev.op != LS_DEV_OP_KEYGEN) {
        // The first call, or a cut inside begin (then there is no key: begin again, as a host would).
        first = 0;
        result = ls_dev_keygen_begin(&g_dev, seed, epoch);
    }
    while (g_dev.op == LS_DEV_OP_KEYGEN) {
        result = ls_dev_keygen_step(&g_dev, budget);
        if (result == LS_DEV_MORE) {
            // "vN": a slice of the re-check (phase V); plain N: a slice of the tree.
            printf(g_dev.u.kg.recheck_slices > 0 ? " v%u" : " %u", g_dev.u.kg.last_slice_perms);
        } else {
            printf(" last");
        }
    }
    g_writes_left = -1;
    printf("\nkeygen result %d resumes %d writes %lu pages %lu perms_all %u\n", result, resumes, g_writes - w0,
           g_write_pages - p0, g_ls_permutations - p_before);
    print_hex("pk", g_dev.pk, LS_PK_BYTES);
    print_perms();
}

static void cmd_sign(const uint8_t msg[32], const uint8_t *rnd, uint32_t budget) {
    int           result = ls_dev_sign_begin(&g_dev, msg, rnd);
    uint32_t      steps = 0, max_step = 0;
    unsigned long w0 = g_writes;
    uint8_t       stage_seen[8] = {0};
    while (result == LS_DEV_MORE) {
        uint32_t before = g_ls_permutations;
        stage_seen[g_dev.u.sg.stage & 7]++;
        result = ls_dev_sign_step(&g_dev, budget);
        steps++;
        if (g_ls_permutations - before > max_step) {
            max_step = g_ls_permutations - before;
        }
    }
    printf("sign result %d steps %u max_step %u writes %lu steps_from_stage %u %u %u %u\n", result, steps, max_step,
           g_writes - w0, stage_seen[LS_SG_GRIND], stage_seen[LS_SG_FORS], stage_seen[LS_SG_SEARCH],
           stage_seen[LS_SG_FINISH]);
    print_perms();
    printf("count %u popcount %u\n", g_dev.count, ls_dev_popcount(&g_dev));
    print_hex("state", g_store + LS_OFF_STATE, LS_DEV_BITMAP_BYTES);
    if (result == LS_DEV_OK) {
        const ls_dev_sign_t *sg = &g_dev.u.sg;
        const uint8_t       *sig = ls_dev_signature(&g_dev);
        printf("stats attempts %u kept_hits %u used_hits %u coin_draws %u reused %u idx %u rank %u counter %u rng_used %u "
               "tagless_skips %u\n",
               sg->attempts, sg->kept_hits, sg->used_hits, sg->coin_draws, sg->reused, sg->idx, sg->rank, sg->counter,
               sg->rng_used, sg->tagless_skips);
        printf("verify %d\n", sig != NULL && ls_verify(g_dev.pk, msg, sig, NULL));
        if (sig != NULL) {
            print_hex("sig", sig, LS_SIG_BYTES);
        }
    } else {
        printf("signature_available %d\n", ls_dev_signature(&g_dev) != NULL);
    }
}

// A signature with the power cut after `cut` storage writes; then a restart.
static void cmd_sign_cut(const uint8_t msg[32], const uint8_t *rnd, uint32_t budget, long cut) {
    volatile int result = LS_DEV_MORE;
    if (setjmp(g_cut) != 0) {
        memset(&g_dev, 0xEE, sizeof(g_dev));
        ls_dev_init(&g_dev);
        printf("sign_cut cut 1 result -1\n");
        cmd_info();
        return;
    }
    g_writes_left = cut;
    result = ls_dev_sign_begin(&g_dev, msg, rnd);
    while (result == LS_DEV_MORE) {
        result = ls_dev_sign_step(&g_dev, budget);
    }
    g_writes_left = -1;
    printf("sign_cut cut 0 result %d\n", (int) result);
    cmd_info();
}

int main(int argc, char **argv) {
    static char line[1024];
    FILE       *in = stdin;
    if (argc > 1) {
        in = fopen(argv[1], "r");
        if (in == NULL) {
            fprintf(stderr, "cannot open %s\n", argv[1]);
            return 2;
        }
    }
    keccak_setup();
    printf("build layout %d never_reuse %d test_mode %d sizeof_dev %u\n", LS_DEV_LAYOUT, LS_NEVER_REUSE, LS_TEST_MODE,
           (unsigned) sizeof(ls_dev_t));
    ls_dev_init(&g_dev);
    while (fgets(line, sizeof(line), in) != NULL) {
        char    *tok[16];
        int      n = 0;
        uint8_t  a[32], b[32];
        for (char *t = strtok(line, " \r\n"); t != NULL && n < 16; t = strtok(NULL, " \r\n")) {
            tok[n++] = t;
        }
        if (n == 0 || tok[0][0] == '#') {
            continue;
        }
        printf("> %s\n", tok[0]);
        if (strcmp(tok[0], "fill") == 0 && n == 2) {
            memset(g_store, (int) strtoul(tok[1], NULL, 0), sizeof(g_store));
        } else if (strcmp(tok[0], "init") == 0) {
            memset(&g_dev, 0xEE, sizeof(g_dev));
            ls_dev_init(&g_dev);
            cmd_info();
        } else if (strcmp(tok[0], "info") == 0) {
            cmd_info();
        } else if (strcmp(tok[0], "keygen") == 0 && n >= 4 && unhex(a, 32, tok[1])) {
            long cuts[12];
            int  n_cuts = 0;
            for (int i = 4; i < n && n_cuts < 12; i++) {
                cuts[n_cuts++] = strtol(tok[i], NULL, 0);
            }
            cmd_keygen(a, (uint32_t) strtoul(tok[2], NULL, 0), (uint32_t) strtoul(tok[3], NULL, 0), cuts, n_cuts);
        } else if (strcmp(tok[0], "keygen_stop") == 0 && n == 5 && unhex(a, 32, tok[1])) {
            int result = ls_dev_keygen_begin(&g_dev, a, (uint32_t) strtoul(tok[2], NULL, 0));
            for (long i = strtol(tok[4], NULL, 0); i > 0 && result == LS_DEV_MORE; i--) {
                result = ls_dev_keygen_step(&g_dev, (uint32_t) strtoul(tok[3], NULL, 0));
            }
            printf("keygen_stop result %d next %u\n", result, g_dev.op == LS_DEV_OP_KEYGEN ? g_dev.u.kg.next_rank : 0);
        } else if (strcmp(tok[0], "hashes") == 0) {
            cmd_hashes();
        } else if (strcmp(tok[0], "sign") == 0 && n == 4 && unhex(a, 32, tok[1])) {
            const uint8_t *rnd = NULL;
            if (strcmp(tok[2], "-") != 0) {
                if (!unhex(b, 32, tok[2])) {
                    printf("error bad rnd\n");
                    continue;
                }
                rnd = b;
            }
            cmd_sign(a, rnd, (uint32_t) strtoul(tok[3], NULL, 0));
        } else if (strcmp(tok[0], "sign_cut") == 0 && n == 5 && unhex(a, 32, tok[1])) {
            const uint8_t *rnd = NULL;
            if (strcmp(tok[2], "-") != 0) {
                if (!unhex(b, 32, tok[2])) {
                    printf("error bad rnd\n");
                    continue;
                }
                rnd = b;
            }
            cmd_sign_cut(a, rnd, (uint32_t) strtoul(tok[3], NULL, 0), strtol(tok[4], NULL, 0));
        } else if (strcmp(tok[0], "xor") == 0 && n == 3) {
            g_store[strtoul(tok[1], NULL, 0) % LS_STORE_BYTES] ^= (uint8_t) strtoul(tok[2], NULL, 0);
        } else if (strcmp(tok[0], "set") == 0 && n == 4) {
            unsigned long off = strtoul(tok[1], NULL, 0), len = strtoul(tok[2], NULL, 0);
            if (off <= LS_STORE_BYTES && len <= LS_STORE_BYTES - off) {
                memset(g_store + off, (int) strtoul(tok[3], NULL, 0), len);
            }
        } else if (strcmp(tok[0], "save") == 0) {
            memcpy(g_saved, g_store, sizeof(g_store));
        } else if (strcmp(tok[0], "restore") == 0) {
            memcpy(g_store, g_saved, sizeof(g_store));
        } else if (strcmp(tok[0], "nonzero") == 0 && n == 3) {
            // The offset of the first non-zero byte in a storage range (a slot that was written).
            unsigned long off = strtoul(tok[1], NULL, 0), len = strtoul(tok[2], NULL, 0), i = 0;
            while (i < len && off + i < LS_STORE_BYTES && g_store[off + i] == 0) {
                i++;
            }
            printf("nonzero %lu\n", off + i);
        } else if (strcmp(tok[0], "resume") == 0 && n == 2) {
            int result = LS_DEV_MORE;
            while (g_dev.op == LS_DEV_OP_KEYGEN && result == LS_DEV_MORE) {
                result = ls_dev_keygen_step(&g_dev, (uint32_t) strtoul(tok[1], NULL, 0));
            }
            printf("resume result %d\n", result);
            cmd_info();
        } else if (strcmp(tok[0], "rotate") == 0 && n == 2) {
            uint32_t epoch = 0;
            int      result = ls_dev_next_epoch(a, &epoch);
            printf("rotate result %d epoch %u\n", result, epoch);
            if (result == LS_DEV_OK) {
                cmd_keygen(a, epoch, (uint32_t) strtoul(tok[1], NULL, 0), NULL, 0);
            }
            cmd_info();
#ifdef LS_FAULT_INJECT
        } else if (strcmp(tok[0], "fault") == 0 && n == 2) {
            g_ls_fault_fors = strcmp(tok[1], "fors") == 0;
            g_ls_fault_skip_counter = strcmp(tok[1], "skip") == 0;
            g_ls_fault_chain_stop = strcmp(tok[1], "chain") == 0;
            printf("fault fors %u skip %u chain %u\n", g_ls_fault_fors, g_ls_fault_skip_counter, g_ls_fault_chain_stop);
#endif
        } else if (strcmp(tok[0], "reset") == 0) {
            ls_dev_reset(&g_dev);
            cmd_info();
#if LS_TEST_MODE
        } else if (strcmp(tok[0], "preload") == 0 && n == 2) {
            printf("preload result %d\n", ls_dev_set_state_preload(&g_dev, (uint32_t) strtoul(tok[1], NULL, 0)));
#endif
        } else {
            printf("error unknown command or arguments: %s\n", tok[0]);
        }
        fflush(stdout);
    }
    return 0;
}
