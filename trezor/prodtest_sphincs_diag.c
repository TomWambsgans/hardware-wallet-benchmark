/*
 * sphincs-diag: why the Thumb-2 compressions take more cycles on the Trezor Safe 7 (T3W1)
 * than on the Safe 3 (T3B1), with the same code, core and clock. The Safe 3's prodtest keeps
 * its stack and data in SRAM1; the Safe 7's in SRAM5 (AUX1_RAM above 0x301A0000), with the
 * display's framebuffers in SRAM1 and SRAM3.
 *
 * Prints the RAM wait-state, flash, cache and display registers, then the cycles per call of
 * the three assembly compressions with their state, message, tables *and stack* in each SRAM
 * that prodtest's MPU maps (SRAM2 = MAIN_RAM, unused by prodtest; SRAM3 = the deep end of
 * the stack area; SRAM5 = .bss), with interrupts enabled and disabled, and the instruction
 * cache's misses during the SRAM5 runs.
 *
 *   sphincs-diag  -> # lines, then OK
 */

#include <trezor_bsp.h>
#include <trezor_model.h>
#include <trezor_rtl.h>

#include <rtl/cli.h>

#include "sphincs/hash.h"

void b2s_compress_asm(uint32_t h[8], const uint32_t m[16], uint32_t t, uint32_t f, const uint8_t* table);
void sha256_compress_asm(uint32_t h[8], const uint32_t block[16], const uint32_t* k);
void keccakf1600_asm(uint32_t s[50], const uint32_t* rc);
extern const uint8_t b2s_sigma_ofs[176];
extern const uint32_t sha256_k[65];
extern const uint32_t keccak_rc[48];

typedef struct {
  uint32_t h[50];
  uint32_t m[16];
  uint32_t k[65];
  uint32_t sigma[44];
  uint32_t rc[48];
} arena_t;

#define STACK_BYTES 8192

// Calls fn(arg) with the stack pointer at new_sp (8-byte aligned), stack limits cleared.
__attribute__((naked, noinline)) static void call_on_stack(void (*fn)(void*), void* arg, void* new_sp) {
  __asm__ volatile(
      "push {r4, r5, r6, r7, r8, lr}\n"
      "mrs r4, msplim\n"
      "mrs r7, psplim\n"
      "mov r5, sp\n"
      "movs r6, #0\n"
      "msr msplim, r6\n"
      "msr psplim, r6\n"
      "mov sp, r2\n"
      "mov r6, r0\n"
      "mov r0, r1\n"
      "blx r6\n"
      "mov sp, r5\n"
      "msr msplim, r4\n"
      "msr psplim, r7\n"
      "pop {r4, r5, r6, r7, r8, pc}\n");
}

typedef struct {
  arena_t* a;
  int which;  // 0 BLAKE2s, 1 SHA-256, 2 Keccak-f
  uint32_t calls;
  bool irq_off;
  uint32_t cycles;
} job_t;

static void run_job(void* p) {
  job_t* j = p;
  arena_t* a = j->a;
  uint32_t primask = __get_PRIMASK();
  if (j->irq_off) {
    __disable_irq();
  }
  uint32_t t0 = DWT->CYCCNT;
  for (uint32_t i = 0; i < j->calls; i++) {
    if (j->which == 0) {
      b2s_compress_asm(a->h, a->m, 64, 0xFFFFFFFFu, (const uint8_t*)a->sigma);
    } else if (j->which == 1) {
      sha256_compress_asm(a->h, a->m, a->k);
    } else {
      keccakf1600_asm(a->h, a->rc);
    }
  }
  j->cycles = DWT->CYCCNT - t0;
  __set_PRIMASK(primask);
}

static arena_t g_arena5;
static uint64_t g_stack5[STACK_BYTES / 8];

static void arena_init(arena_t* a) {
  memset(a, 0, sizeof(*a));
  memcpy(a->k, sha256_k, sizeof(a->k));
  memcpy(a->sigma, b2s_sigma_ofs, sizeof(a->sigma));
  memcpy(a->rc, keccak_rc, sizeof(a->rc));
}

static const char* sram_of(uintptr_t addr) {
  addr &= 0x0FFFFFFF;  // secure / non-secure alias
  if (addr < 0x000C0000) return "SRAM1";
  if (addr < 0x000D0000) return "SRAM2";
  if (addr < 0x001A0000) return "SRAM3";
  if (addr < 0x00270000) return "SRAM5";
  return "SRAM6?";
}

static void prodtest_sphincs_diag(cli_t* cli) {
  if (cli_arg_count(cli) != 0) {
    cli_error_arg_count(cli);
    return;
  }
  CoreDebug->DEMCR |= CoreDebug_DEMCR_TRCENA_Msk;
  DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk;

  // Registers
  __HAL_RCC_RAMCFG_CLK_ENABLE();
  RAMCFG_TypeDef* const ramcfg[] = {RAMCFG_SRAM1, RAMCFG_SRAM2, RAMCFG_SRAM3, RAMCFG_SRAM4, RAMCFG_SRAM5,
                                    RAMCFG_SRAM6};
  for (int i = 0; i < 6; i++) {
    cli_trace(cli, "RAMCFG SRAM%d CR=%08lx (WSC=%lu)", i + 1, (unsigned long)ramcfg[i]->CR,
              (unsigned long)((ramcfg[i]->CR & RAMCFG_CR_WSC_Msk) >> RAMCFG_CR_WSC_Pos));
  }
  cli_trace(cli, "FLASH ACR=%08lx  ICACHE CR=%08lx SR=%08lx  SystemCoreClock=%lu", (unsigned long)FLASH->ACR,
            (unsigned long)ICACHE->CR, (unsigned long)ICACHE->SR, (unsigned long)SystemCoreClock);
  cli_trace(cli, "LTDC GCR=%08lx (enabled=%lu)  L1 CFBAR=%08lx  L2 CFBAR=%08lx", (unsigned long)LTDC->GCR,
            (unsigned long)(LTDC->GCR & LTDC_GCR_LTDCEN_Msk), (unsigned long)LTDC_Layer1_S->CFBAR,
            (unsigned long)LTDC_Layer2_S->CFBAR);
  uint32_t here;
  cli_trace(cli, "sp=%08lx (%s)  .bss arena=%08lx (%s)  MSPLIM=%08lx CONTROL=%08lx", (unsigned long)&here,
            sram_of((uintptr_t)&here), (unsigned long)&g_arena5, sram_of((uintptr_t)&g_arena5),
            (unsigned long)__get_MSPLIM(), (unsigned long)__get_CONTROL());

  // Placements: arena and stack in the same SRAM.
  struct {
    const char* name;
    arena_t* arena;
    uint8_t* stack_top;
  } places[] = {
      {"SRAM2", (arena_t*)(MAIN_RAM_START + 0x100), (uint8_t*)(MAIN_RAM_START + 0x100 + sizeof(arena_t) + STACK_BYTES)},
      {"SRAM3", (arena_t*)(AUX1_RAM_START + 0x1000), (uint8_t*)(AUX1_RAM_START + 0x1000 + sizeof(arena_t) + STACK_BYTES)},
      {"SRAM5", &g_arena5, (uint8_t*)g_stack5 + sizeof(g_stack5)},
  };
  static const char* const names[] = {"BLAKE2s", "SHA-256", "Keccak-f"};
  static const uint32_t calls[] = {2000, 2000, 300};

  for (size_t p = 0; p < sizeof(places) / sizeof(places[0]); p++) {
    arena_t* a = places[p].arena;
    uint8_t* top = (uint8_t*)((uintptr_t)places[p].stack_top & ~(uintptr_t)7);
    arena_init(a);
    for (int w = 0; w < 3; w++) {
      uint32_t c[2];
      for (int irq_off = 0; irq_off < 2; irq_off++) {
        job_t j = {a, w, calls[w], irq_off != 0, 0};
        if (w == 0 && irq_off == 0 && p == 2) {
          ICACHE->CR |= ICACHE_CR_HITMRST | ICACHE_CR_MISSMRST;
          ICACHE->CR |= ICACHE_CR_HITMEN | ICACHE_CR_MISSMEN;
        }
        call_on_stack(run_job, &j, top);
        c[irq_off] = j.cycles;
      }
      uint32_t x10_on = (uint32_t)(((uint64_t)c[0] * 10 + calls[w] / 2) / calls[w]);
      uint32_t x10_off = (uint32_t)(((uint64_t)c[1] * 10 + calls[w] / 2) / calls[w]);
      cli_trace(cli, "%s data+stack %s (%08lx/%08lx): %-8s %6lu.%lu cycles, irq off %6lu.%lu", places[p].name,
                sram_of((uintptr_t)a), (unsigned long)(uintptr_t)a, (unsigned long)(uintptr_t)top, names[w],
                (unsigned long)(x10_on / 10), (unsigned long)(x10_on % 10), (unsigned long)(x10_off / 10),
                (unsigned long)(x10_off % 10));
    }
    if (p == 2) {
      cli_trace(cli, "ICACHE during the SRAM5 runs: hits %lu, misses %lu", (unsigned long)ICACHE->HMONR,
                (unsigned long)ICACHE->MMONR);
      ICACHE->CR &= ~(ICACHE_CR_HITMEN | ICACHE_CR_MISSMEN);
    }
  }
  memset((void*)MAIN_RAM_START, 0, 0x100 + sizeof(arena_t) + STACK_BYTES);
  cli_ok(cli, "");
}

// clang-format off

PRODTEST_CLI_CMD(
  .name = "sphincs-diag",
  .func = prodtest_sphincs_diag,
  .info = "Cycles of the Thumb-2 compressions per SRAM, RAM/cache registers",
  .args = ""
);
