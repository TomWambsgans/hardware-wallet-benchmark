# SPHINCS+ on a Trezor Safe 3

The same scheme and code as the Ledger app (`ledger-app/src/crypto`: the C scheme and the
Thumb-2 BLAKE2s and SHA-256 compressions and Keccak-f[1600]), run on a Trezor Safe 3 (T3B1: STM32U585,
Cortex-M33 at 160 MHz) as three commands added to Trezor's production-test firmware
(prodtest, C, a text command line over USB serial):

| command | |
|---|---|
| `sphincs-bench <hash> <count>` | time `count` compressions |
| `sphincs-keygen <hash> <seed>` | key generation (with the layer-0 cache) from a 32-byte hex seed |
| `sphincs-sign <hash> <message>` | sign a 32-byte hex message; the signature comes back as `PROGRESS` lines |

`<hash>` is `blake2s`, `sha256` or `keccak256`; timings are CPU cycles (`systick_cycles()`).

## Build

```sh
trezor/build.sh
```

It fetches trezor-firmware at a pinned commit into `trezor/trezor-firmware/`, adds
`prodtest_sphincs.c`, the crypto and `prodtest-build.patch`, and runs Trezor's reproducible
Docker build. The image is non-production: signed with Trezor's public development keys under
the "unsafe" vendor header. The first build sets up Trezor's Nix environment and takes a while.

## Install and run

> [!CAUTION]
> Installing this firmware requires **permanently unlocking the Safe 3's bootloader**. Unlocking
> is irreversible: the device can never again prove it is genuine, and it loses its secure
> element's attestation for good. **Use a test device only.** The full procedure and every
> consequence are in the [top README, "Reproduce", section 2](../README.md#2-trezor-safe-3).

In short:
1. `trezor/build.sh`
2. Bootloader mode, then `trezorctl device unlock-bootloader` (**irreversible**).
3. Bootloader mode, then `trezorctl firmware update -f <prodtest.bin>`.
4. Press a button on the "UNSAFE" screen.
5. `.venv/bin/python trezor/bench.py`

## Results

`results/trezor-safe3.json` (bootloader 2.1.16, prodtest 0.3.10 at trezor-firmware 3227ea8):

| | BLAKE2s | SHA-256 | Keccak-256 |
|---|---|---|---|
| cycles per compression (permutation) | 1,865 | 2,691 | 10,469 |
| hashes/s in a loop | 85.8K/s | 59.5K/s | 15.3K/s |
| hashes/s during signing | **80.7K/s** | **56.2K/s** | **14.4K/s** |

## Notes

- The commands run inside prodtest, not Trezor's wallet firmware: no Trezor logic is on the
  path, and the key stays in RAM until the next reboot.
- `prodtest-build.patch` changes two files. `build.rs` compiles our sources.
  `build-docker.sh` skips the fingerprints Trezor computes for its signing ceremony, which
  have no label for the unsafe vendor header.
- T3B1 enables no watchdog, so a long command (a keygen takes up to 25 s) is not interrupted.

## Trezor Safe 7 (T3W1)

> [!NOTE]
> **The hardware SHA-256 numbers are for a different instantiation of the scheme.** The STM32U5
> HASH peripheral computes standard SHA-256 (FIPS 180-4, with its length padding), not the bare
> compression of the `sha256` hash above, so the Safe 7 adds `sha256-padded`:
> Th(P, tw, M) = SHA-256(tw ‖ P ‖ M)[:16], the message digest as before. It is what the EVM's
> SHA-256 precompile and every hardware SHA engine compute. Its signatures differ from
> `vectors/sha256.json`; its vectors are `vectors/sha256-padded.json`. A Th of L bytes costs
> ceil((L + 9) / 64) compressions instead of ceil(L / 64): chain steps (48 bytes) and FORS leaves
> stay one, but tree nodes and PRFs (64 bytes) take two, so a key generation does 1.126x the
> compressions and a signature 1.18-1.22x (`host/sphincs_ref.py --accounting sha256-padded`).
> Its rate is still reported in **bare-compression units** (the operation's ceil(L / 64) count
> over its measured time), the units of sphincs.art's cost model, so it drops into
> `rates["Trezor Safe 7"]["SHA-256"]` with no change to that model, **labeled as the padded
> instantiation**.

The same commands on the Safe 7 (T3W1: STM32U5G, Cortex-M33 at 160 MHz), from
`prodtest_sphincs_ext.c`, with two more hashes and two more commands:

| `<hash>` | |
|---|---|
| `blake2s`, `sha256`, `keccak256` | as on the Safe 3 |
| `sha256-padded` | standard SHA-256 with the Thumb-2 compression and padding (`crypto-ext/hash_ext.c`): the software control |
| `sha256-padded-hw` | the same hash on the HASH peripheral: Th of at most 64 bytes in one FIFO fill (`xsha256_oneshot`), longer inputs (WOTS leaves, FORS roots, randomizer, message digest) collected and hashed in one call (`xsha256_init` + `xsha256_final`) |

| command | |
|---|---|
| `sphincs-cycles <hash>` | DWT cycles per chain-step Th (48 bytes) and tree-node Th (64 bytes), loop overhead subtracted |
| `sphincs-selftest` | the HASH peripheral and the software padded SHA-256 against trezor-crypto's SHA-256: every length 0..64 and multi-block lengths up to a WOTS leaf (704 bytes). Every command on `sha256-padded-hw` runs it first and fails on a mismatch |

`sphincs-keygen` and `sphincs-sign` also return H calls and real (padded) SHA-256 blocks;
`sphincs-bench` on the padded hashes times one-block hashes (a 48-byte Th) instead of bare
compressions. The HASH driver, `xsha256.{c,h}`, is Andrew Kozlik's, from trezor-firmware's
branch `andrewkozlik/slh-dsa-hw-sha` (commit `0ddffe14`): `build.sh` fetches it at that commit,
nothing of it is copied into this repository.

### Build

```sh
MODEL=T3W1 trezor/build.sh                  # Docker, as for the Safe 3
MODEL=T3W1 BUILDER=native trezor/build.sh   # or with trezor-firmware's own nix-shell (faster where Nix is installed)
```

trezor-firmware is pinned at `335a9a46` (main, the base of Andrew's branch), not at the Safe 3's
`3227ea8`, so the driver builds against the tree it was written for; the Safe 3 stays at
`3227ea8`, so its build does not change. The image is prodtest, signed with Trezor's public
development keys under the "unsafe" vendor header, as on the Safe 3: what an unlocked
production bootloader accepts.

Check the image offline: `trezorctl firmware verify <prodtest.bin>` must say `T3W1 firmware image`
and `Vendor header from UNSAFE, DO NOT USE!`.

### Install and run

> [!CAUTION]
> **The Safe 3's caution applies in full** ([top README](../README.md#2-trezor-safe-3)):
> unlocking the bootloader is **irreversible**, erases the device and permanently ends its
> ability to prove it is genuine. Do not do this to a Safe 7 you want to use as a wallet.

The Safe 3's steps with `MODEL=T3W1`:

1. `MODEL=T3W1 trezor/build.sh`, then check the image (above).
2. Bootloader mode: from official firmware, `trezorctl device reboot-to-bootloader`.
3. ⚠️ **IRREVERSIBLE:** `trezorctl device unlock-bootloader`, confirming on the device.
4. Bootloader mode again, then `trezorctl firmware update -f <prodtest.bin>`, confirming on the
   device.
5. Prodtest starts and shows up as a USB serial port (`/dev/ttyACM*` on Linux: your user needs
   access to it, e.g. the `dialout` group). After an install, `reboot-to-bootloader` on that
   port returns to bootloader mode.
6. `.venv/bin/python trezor/bench.py --model T3W1` (writes `results/trezor-safe7.json`). On top
   of the Safe 3's checks, it runs the self-test, checks every keygen's and signature's counters
   against `host/sphincs_ref.py`'s accounting, verifies the `sha256-padded-hw` signatures with
   the Python reference and compares its vector signatures to `vectors/sha256-padded.json`.

We have run this on a development unit only (bootloader 2.1.14, built with
`BOOTLOADER_DEVEL=1`, which trusts the development keys without an unlock), with the same
image under prodtest's development vendor header; not yet the unlock on a retail Safe 7. The
vendor header does not change the code that runs.

### Results

`results/trezor-safe7.json` (development unit, prodtest 0.3.10 at trezor-firmware 335a9a4):

| | BLAKE2s | SHA-256 | Keccak-256 | SHA-256, padded | SHA-256, padded, HW |
|---|---|---|---|---|---|
| cycles per compression (permutation; padded: one-block hash, 48 B) | 2,494 | 3,115 | 14,524 | 4,022 | 513 |
| hashes/s in a loop | 64.2K/s | 51.4K/s | 11.0K/s | 39.8K/s | 311.9K/s |
| hashes/s during signing (bare-compression units) | **59.9K/s** | **48.5K/s** | **10.5K/s** | **33.3K/s** | **247.3K/s** |
| keygen | 23.2 s | 28.8 s | 132.2 s | 39.7 s | 5.2 s |
| signature (mean of 5) | 3.13 s | 4.31 s | 20.5 s | 5.83 s | 0.83 s |

Cycles per Th call (`sphincs-cycles`, DWT, loop overhead subtracted):

| | chain step (48 B, 1 block) | tree node (64 B, 2 blocks) |
|---|---|---|
| `sha256-padded` (Thumb-2) | 4,005 | 7,112 |
| `sha256-padded-hw` (HASH peripheral) | 497 | 602 |

The peripheral signs 7.4x faster than the same hash in software and 5.1x faster than the bare
`sha256` in software (rates in the same units); the second block of a tree node costs it 105
cycles instead of ~3,100.

### Notes

- **Software hashes run 16-39% more cycles than on the Safe 3** (BLAKE2s 2,494 vs 1,865,
  SHA-256 3,115 vs 2,691, Keccak-f 14,524 vs 10,469), with the same code, core and 160 MHz
  clock (checked against the host clock). Two causes, measured with `sphincs-diag`
  (`prodtest_sphincs_diag.c`: the three assembly compressions with their data *and* stack moved
  into each SRAM prodtest maps, interrupts on and off):

  | cycles per call | BLAKE2s | SHA-256 | Keccak-f |
  |---|---|---|---|
  | Safe 3 (SRAM1, interrupts on) | 1,865 | 2,691 | 10,469 |
  | Safe 7, SRAM2 or SRAM3, interrupts off | 1,807 | 2,638 | 10,272 |
  | Safe 7, SRAM2 or SRAM3, interrupts on | 1,974-2,017 | 2,899-2,911 | 11,529-11,578 |
  | Safe 7, SRAM5, interrupts off | 2,213 | 2,794 | 13,132 |
  | Safe 7, SRAM5, interrupts on (the benchmark's conditions) | 2,428 | 3,095 | 14,718 |

  - **SRAM5 is slower to load from and store to**: +22% for BLAKE2s, +6% for SHA-256, +28% for
    Keccak-f, which matches how memory-heavy each one is. T3W1 prodtest places its stack and
    `.bss` (AUX1_RAM above `0x301A0000`) in SRAM5; T3B1's are in SRAM1. Every SRAM is
    configured with zero wait states (`RAMCFG WSC = 0`), and SRAM3, which holds a framebuffer
    the display controller reads continuously, runs at full speed, so the cost is in SRAM5's
    path, not in wait states or display traffic.
  - **Interrupts take 9-13% of the CPU** in T3W1 prodtest (power management, PMIC, charger,
    BLE, nRF, display line events, USB), against about 3% on the Safe 3.

  In SRAM2 or SRAM3 with interrupts off, the Safe 7 matches the Safe 3 to within 3%. The
  instruction cache and flash are configured identically on both (`ICACHE CR = EN`,
  `FLASH ACR` 4 wait states).
- **Firmware would land in between.** The T3W1 firmware (with its secure monitor,
  `memory_secmon.ld`) puts the core app's 32 KB stack in SRAM3 and its `.bss` and heap mostly
  in SRAM5. A trial run with the scheme's data and stack moved to SRAM3 signed at 72.0K/s
  (BLAKE2s), 51.6K/s (SHA-256), 13.1K/s (Keccak-256), 36.0K/s (padded) and 272.3K/s (padded,
  HW): the upper bound for this code under prodtest's interrupt load.
- **T3W1 prodtest does not interrupt a long command.** No watchdog runs: the bootloader arms the
  IWDG only for images whose vendor header limits run time, and the unsafe header does not.
  Power management, charging, BLE and the nRF run from timer interrupts, which keep running; on
  USB power nothing shuts the device down (on battery alone, a critical battery would). Only
  main-loop work (button handling) waits for the command to finish.
- **Nothing else in prodtest uses the HASH peripheral concurrently**: only the bootloader-update
  and image-check commands, synchronously. The driver writes the peripheral's control register
  whole at every hash.
- Stack protection (`-fstack-protector-all`) stays on, as on the Safe 3 and unlike in Andrew's
  SLH-DSA measurement, which turned it off for prodtest.
