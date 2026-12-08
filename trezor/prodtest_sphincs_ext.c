/*
 * SPHINCS+ benchmark commands, Trezor Safe 7 (T3W1) build: those of prodtest_sphincs.c (the
 * Safe 3's), with two more hashes and two more commands, from
 * github.com/TomWambsgans/hardware-wallet-benchmark (sources in cmd/sphincs/). Timings are
 * CPU cycles from systick_cycles(), printed as two 32-bit halves <hi> <lo>.
 *
 *   sphincs-bench <hash> <count>    count compressions (Keccak: permutations; sha256-padded
 *                                   and sha256-padded-hw: one-block SHA-256 hashes, 48 bytes)
 *     -> OK <cycles hi> <cycles lo> <count>
 *   sphincs-keygen <hash> <seed>    32-byte seed (hex); key kept in RAM
 *     -> OK <P hex> <root hex> <cycles hi> <cycles lo> <compressions> <H calls> <padded blocks>
 *   sphincs-sign <hash> <message>   32-byte message (hex)
 *     -> PROGRESS sig <offset> <hex> ... (the 4924-byte signature)
 *     -> OK <cycles hi> <cycles lo> <compressions> <randomizer trials> <c0> <c1> <c2>
 *           <H calls> <padded blocks>
 *   sphincs-cycles <hash>           DWT cycles per Th call, loop overhead subtracted, x10:
 *     -> OK <chain step (48 B) x10> <tree node (64 B) x10> <loop overhead x10> <calls>
 *   sphincs-selftest                the HASH peripheral and the software padded SHA-256
 *                                   against trezor-crypto's SHA-256
 *     -> OK <lengths checked>
 *
 * <hash> is "blake2s", "sha256", "keccak256", "sha256-padded" (standard SHA-256 with the
 * Thumb-2 compression) or "sha256-padded-hw" (standard SHA-256 on the STM32U5 HASH
 * peripheral). <compressions> is in bare-compression units for every hash (hash_ext.h);
 * <padded blocks> counts real SHA-256 compressions and is meaningful for the sha256-padded
 * hashes only. Every command on sha256-padded-hw runs the self-test first and fails on a
 * mismatch.
 *
 * The HASH peripheral is driven by xsha256.c (trezor-firmware branch
 * andrewkozlik/slh-dsa-hw-sha, fetched by trezor/build.sh): xsha256_oneshot() for inputs of
 * at most 64 bytes (every Th but the WOTS leaves, FORS roots, randomizer and message
 * digest), xsha256_init() + xsha256_final() for the longer ones. Nothing else in prodtest
 * uses the peripheral outside its own commands (bootloader update, image checks).
 */

#include <trezor_bsp.h>
#include <trezor_rtl.h>

#include <rtl/cli.h>
#include <sys/systick.h>

#include "sha2.h"  // trezor-crypto: the self-test's reference

#include "sphincs/blake2s.h"
#include "sphincs/hash_ext.h"
#include "sphincs/keccak.h"
#include "sphincs/sha256.h"
#include "sphincs/sphincs.h"

#ifdef USE_HASH_PROCESSOR
#include <sec/xsha256.h>
#define HAVE_HW_SHA256 1
#endif

typedef struct {
  const char* name;
  hash_id_t id;
  bool hw;
} variant_t;

static const variant_t VARIANTS[] = {
    {"blake2s", HASH_BLAKE2S, false},
    {"sha256", HASH_SHA256, false},
    {"keccak256", HASH_KECCAK256, false},
    {"sha256-padded", HASH_SHA256_PADDED, false},
#ifdef HAVE_HW_SHA256
    {"sha256-padded-hw", HASH_SHA256_PADDED, true},
#endif
};
#define N_VARIANTS (sizeof(VARIANTS) / sizeof(VARIANTS[0]))

static spx_key_t g_keys[N_VARIANTS];
static bool g_have_key[N_VARIANTS];
static uint8_t g_sig[SPX_SIG_BYTES];

// Once: the assembly's tables to RAM (the Thumb-2 compressions read them from there).
static void ensure_setup(void) {
  static bool done;
  if (!done) {
    hash_setup();
    done = true;
  }
}

#ifdef HAVE_HW_SHA256
// g_sha256_platform for sha256-padded-hw. Inputs are word-aligned word arrays (a Th block
// on the caller's stack, or hash_ext.c's stream buffer) of whole words, so the driver
// never reads past them: xsha256_oneshot() reads exactly len bytes, and xsha256_final()
// writes whole 64-byte blocks straight from in and buffers the rest in its context, whose
// word-granular write (the "reads beyond block_size" note in xsha256.c) stays inside
// ctx.q. No staging copy is needed, and none is made, since it would be timed.
static void sha256_hw(uint8_t out[32], const uint32_t* in, uint32_t len) {
  if (len <= XSHA256_ONESHOT_MAX_BYTES) {
    xsha256_oneshot(out, (const uint8_t*)in, len);
    return;
  }
  xsha256_ctx_t ctx;
  xsha256_init(&ctx);
  xsha256_final(&ctx, out, (const uint8_t*)in, len);
}
#endif

// Every length 0..64 (the one-shot path; unaligned tails included), then multi-block
// lengths up to a WOTS leaf (the streamed path): HASH peripheral and software padded
// SHA-256 against trezor-crypto. Returns the number of lengths checked, 0 on a mismatch.
static uint32_t selftest(cli_t* cli) {
  static uint32_t data[HASH_EXT_STREAM_BYTES / 4];
  static const uint32_t long_lengths[] = {68, 72, 96, 120, 124, 128, 132, 192, 256, 260, 700, 704};
  uint8_t* bytes = (uint8_t*)data;
  uint32_t checked = 0;
  ensure_setup();
  for (size_t i = 0; i < sizeof(data); i++) {
    bytes[i] = (uint8_t)(0x5a ^ (i * 37) ^ (i >> 8));
  }
  for (uint32_t k = 0; k <= 64 + sizeof(long_lengths) / sizeof(long_lengths[0]); k++) {
    uint32_t len = k <= 64 ? k : long_lengths[k - 65];
    uint8_t ref[32], got[32];
    sha256_Raw(bytes, len, ref);
    if (len % 4 == 0) {
      sha256_padded_sw(got, data, len);
      if (memcmp(got, ref, 32) != 0) {
        cli_error(cli, CLI_ERROR_FATAL, "software padded SHA-256 mismatch at length %u", (unsigned)len);
        return 0;
      }
    }
#ifdef HAVE_HW_SHA256
    sha256_hw(got, data, len);
    if (memcmp(got, ref, 32) != 0) {
      cli_error(cli, CLI_ERROR_FATAL, "HASH peripheral mismatch at length %u", (unsigned)len);
      return 0;
    }
#endif
    checked++;
  }
  return checked;
}

static bool parse_hash(cli_t* cli, size_t* variant) {
  const char* name = cli_arg(cli, "hash");
  size_t v = 0;
  while (v < N_VARIANTS && strcmp(name, VARIANTS[v].name) != 0) {
    v++;
  }
  if (v == N_VARIANTS) {
#ifdef HAVE_HW_SHA256
    cli_error_arg(cli, "Expecting hash blake2s, sha256, keccak256, sha256-padded or sha256-padded-hw.");
#else
    cli_error_arg(cli, "Expecting hash blake2s, sha256, keccak256 or sha256-padded.");
#endif
    return false;
  }
  ensure_setup();
  g_sha256_platform = NULL;
#ifdef HAVE_HW_SHA256
  if (VARIANTS[v].hw) {
    if (selftest(cli) == 0) {
      return false;
    }
    g_sha256_platform = sha256_hw;
  }
#endif
  g_hash = VARIANTS[v].id;
  g_compressions = g_th_calls = g_padded_blocks = g_hash_ext_error = 0;
  *variant = v;
  return true;
}

#define HI(x) ((unsigned long)((x) >> 32))
#define LO(x) ((unsigned long)((x) & 0xFFFFFFFFu))

static void to_hex(char* out, const uint8_t* data, size_t len) {
  static const char digits[] = "0123456789abcdef";
  for (size_t i = 0; i < len; i++) {
    out[2 * i] = digits[data[i] >> 4];
    out[2 * i + 1] = digits[data[i] & 15];
  }
  out[2 * len] = 0;
}

static bool check_ext_error(cli_t* cli) {
  if (g_hash_ext_error != 0) {
    cli_error(cli, CLI_ERROR_FATAL, "hash_ext misuse %lu", (unsigned long)g_hash_ext_error);
    return false;
  }
  return true;
}

typedef struct {
  hash_id_t hash;
  uint32_t count;
  uint64_t cycles;
} bench_job_t;

static void bench_job(void* arg) {
  bench_job_t* j = arg;
  uint32_t h[50] = {0}, m[16] = {0};
  uint64_t start = systick_cycles();
  for (uint32_t i = 0; i < j->count; i++) {
    if (j->hash == HASH_SHA256_PADDED) {
      th_oneblock(h, m, 48);  // one padded block, the whole Th path
      m[8] = h[0];
    } else if (j->hash == HASH_SHA256) {
      sha256_compress(h, m);
    } else if (j->hash == HASH_KECCAK256) {
      keccak_permute(h);
    } else {
      blake2s_compress(h, m, 64, 0xFFFFFFFFu);
    }
  }
  j->cycles = systick_cycles() - start;
}

typedef struct {
  spx_key_t* key;
  const uint8_t* seed;
  const uint8_t* msg;
  spx_sign_stats_t* stats;
  bool ok;
  uint64_t cycles;
} spx_job_t;

static void keygen_job(void* arg) {
  spx_job_t* j = arg;
  uint64_t start = systick_cycles();
  spx_keygen(j->key, j->seed);
  j->cycles = systick_cycles() - start;
}

static void sign_job(void* arg) {
  spx_job_t* j = arg;
  uint64_t start = systick_cycles();
  j->ok = spx_sign(j->key, j->msg, g_sig, j->stats);
  j->cycles = systick_cycles() - start;
}

static void prodtest_sphincs_bench(cli_t* cli) {
  size_t v;
  uint32_t count;
  if (cli_arg_count(cli) != 2) {
    cli_error_arg_count(cli);
    return;
  }
  if (!parse_hash(cli, &v)) {
    return;
  }
  if (!cli_arg_uint32(cli, "count", &count)) {
    cli_error_arg(cli, "Expecting count.");
    return;
  }
  bench_job_t j = {VARIANTS[v].id, count, 0};
  bench_job(&j);
  cli_ok(cli, "%lu %lu %lu", HI(j.cycles), LO(j.cycles), (unsigned long)count);
}

static void prodtest_sphincs_keygen(cli_t* cli) {
  size_t v;
  uint8_t seed[32];
  size_t len = 0;
  if (cli_arg_count(cli) != 2) {
    cli_error_arg_count(cli);
    return;
  }
  if (!parse_hash(cli, &v)) {
    return;
  }
  if (!cli_arg_hex(cli, "seed", seed, sizeof(seed), &len) || len != sizeof(seed)) {
    cli_error_arg(cli, "Expecting a 32-byte seed in hex.");
    return;
  }
  spx_job_t j = {.key = &g_keys[v], .seed = seed};
  keygen_job(&j);
  uint64_t cycles = j.cycles;
  if (!check_ext_error(cli)) {
    return;
  }
  g_have_key[v] = true;
  char pp[33], root[33];
  to_hex(pp, (const uint8_t*)g_keys[v].pp, 16);
  to_hex(root, (const uint8_t*)g_keys[v].root, 16);
  cli_ok(cli, "%s %s %lu %lu %lu %lu %lu", pp, root, HI(cycles), LO(cycles), (unsigned long)g_compressions,
         (unsigned long)g_th_calls, (unsigned long)g_padded_blocks);
}

static void prodtest_sphincs_sign(cli_t* cli) {
  size_t v;
  uint8_t msg[32];
  size_t len = 0;
  spx_sign_stats_t stats;
  if (cli_arg_count(cli) != 2) {
    cli_error_arg_count(cli);
    return;
  }
  if (!parse_hash(cli, &v)) {
    return;
  }
  if (!g_have_key[v]) {
    cli_error(cli, CLI_ERROR_FATAL, "No key for this hash: run sphincs-keygen first.");
    return;
  }
  if (!cli_arg_hex(cli, "message", msg, sizeof(msg), &len) || len != sizeof(msg)) {
    cli_error_arg(cli, "Expecting a 32-byte message in hex.");
    return;
  }
  spx_job_t j = {.key = &g_keys[v], .msg = msg, .stats = &stats};
  sign_job(&j);
  uint64_t cycles = j.cycles;
  if (!check_ext_error(cli)) {
    return;
  }
  if (!j.ok) {
    cli_error(cli, CLI_ERROR_FATAL, "Hypertree walk did not reach the root.");
    return;
  }
  static char line[2 * 256 + 1];
  for (size_t off = 0; off < SPX_SIG_BYTES; off += 256) {
    size_t n = SPX_SIG_BYTES - off < 256 ? SPX_SIG_BYTES - off : 256;
    to_hex(line, g_sig + off, n);
    cli_progress(cli, "sig %u %s", (unsigned)off, line);
  }
  cli_ok(cli, "%lu %lu %lu %lu %lu %lu %lu %lu %lu", HI(cycles), LO(cycles), (unsigned long)g_compressions,
         (unsigned long)stats.digest_trials, (unsigned long)stats.counters[0], (unsigned long)stats.counters[1],
         (unsigned long)stats.counters[2], (unsigned long)g_th_calls, (unsigned long)g_padded_blocks);
}

// ---------------------------------------------------------------------------
// Per-call cycles (DWT CYCCNT), after trezor-firmware's bench-slhdsa
// (andrewkozlik/slh-dsa-hw-sha): each loop feeds its output into its next input, so calls
// cannot overlap or be optimized out; an empty loop with the same feedback is subtracted.

#define CYCLE_CALLS 10000

#define CYCLE_LOOP(cycles_var, body)                  \
  do {                                                \
    uint32_t _t0 = DWT->CYCCNT;                       \
    for (uint32_t _i = 0; _i < CYCLE_CALLS; _i++) {   \
      body;                                           \
    }                                                 \
    cycles_var = DWT->CYCCNT - _t0;                   \
  } while (0)

static uint32_t per_call_x10(uint32_t cycles, uint32_t overhead) {
  uint32_t net = cycles > overhead ? cycles - overhead : 0;
  return (uint32_t)(((uint64_t)net * 10 + CYCLE_CALLS / 2) / CYCLE_CALLS);
}

typedef struct {
  uint32_t overhead, chain, node;
} cycles_job_t;

static void cycles_job(void* arg) {
  cycles_job_t* j = arg;
  // A chain step's block (tw || P || v, 48 bytes) and a tree node's (tw || P || l || r).
  uint32_t blk[16], out[4] = {0};
  for (unsigned i = 0; i < 16; i++) {
    blk[i] = 0x9e3779b9u * (i + 1);
  }
  uint32_t overhead, chain, node;
  CYCLE_LOOP(overhead, {
    blk[8] ^= out[0];
    __asm__ volatile("" ::: "memory");
  });
  CYCLE_LOOP(chain, {
    blk[8] ^= out[0];
    th_oneblock(out, blk, 48);
  });
  CYCLE_LOOP(node, {
    blk[8] ^= out[0];
    th_oneblock(out, blk, 64);
  });
  j->overhead = overhead;
  j->chain = chain;
  j->node = node;
}

static void prodtest_sphincs_cycles(cli_t* cli) {
  size_t v;
  if (cli_arg_count(cli) != 1) {
    cli_error_arg_count(cli);
    return;
  }
  if (!parse_hash(cli, &v)) {
    return;
  }
  CoreDebug->DEMCR |= CoreDebug_DEMCR_TRCENA_Msk;
  DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk;
  cycles_job_t j;
  cycles_job(&j);
  if (!check_ext_error(cli)) {
    return;
  }
  cli_ok(cli, "%lu %lu %lu %lu", (unsigned long)per_call_x10(j.chain, j.overhead),
         (unsigned long)per_call_x10(j.node, j.overhead), (unsigned long)per_call_x10(j.overhead, 0),
         (unsigned long)CYCLE_CALLS);
}

static void prodtest_sphincs_selftest(cli_t* cli) {
  if (cli_arg_count(cli) != 0) {
    cli_error_arg_count(cli);
    return;
  }
  uint32_t checked = selftest(cli);
  if (checked > 0) {
    cli_ok(cli, "%lu", (unsigned long)checked);
  }
}

// clang-format off

PRODTEST_CLI_CMD(
  .name = "sphincs-bench",
  .func = prodtest_sphincs_bench,
  .info = "Time <count> compressions of <hash> (sha256-padded*: one-block hashes)",
  .args = "<hash> <count>"
);

PRODTEST_CLI_CMD(
  .name = "sphincs-keygen",
  .func = prodtest_sphincs_keygen,
  .info = "SPHINCS+ key generation from a 32-byte hex seed",
  .args = "<hash> <seed>"
);

PRODTEST_CLI_CMD(
  .name = "sphincs-sign",
  .func = prodtest_sphincs_sign,
  .info = "SPHINCS+ signature of a 32-byte hex message",
  .args = "<hash> <message>"
);

PRODTEST_CLI_CMD(
  .name = "sphincs-cycles",
  .func = prodtest_sphincs_cycles,
  .info = "DWT cycles per chain-step and tree-node Th of <hash>",
  .args = "<hash>"
);

PRODTEST_CLI_CMD(
  .name = "sphincs-selftest",
  .func = prodtest_sphincs_selftest,
  .info = "HASH peripheral and software padded SHA-256 against trezor-crypto",
  .args = ""
);
