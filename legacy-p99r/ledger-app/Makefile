ifeq ($(BOLOS_SDK),)
$(error Environment variable BOLOS_SDK is not set)
endif

include $(BOLOS_SDK)/Makefile.target

# Build switches of the signer (SPEC.md; src/crypto/ls_dev.h). They can be set in the environment.
#   LS_TEST_MODE=0    DEVICE mode, the default: seed and randomness from the device, no signing
#                     statistics, no host-chosen step budget. App name "leanSPHINCS PoC".
#   LS_TEST_MODE=1    TEST build, app name "leanSPHINCS TEST": the host chooses the seed and the
#                     randomness and preloads the state (known-answer tests, the measurements at
#                     the cap). It refuses to make a key from the device's random generator.
#                     NOT for a real key.
#   LS_NEVER_REUSE=1  a used leaf is never accepted (no acceptance coin)
#   LS_DEV_LAYOUT     3 (default since app 0.3.0): eight secrets per PRF call (SPEC 3.4, D20; another
#                     key for the same seed than layout 2; measured on the device on 2026-11-12:
#                     key generation 90.8 s, 50 signatures in 11.29 s mean); 2: two secrets per PRF
#                     call (the default of 0.1 to 0.2.x, still built: dist/*-layout2.*); 1: one PRF
#                     per secret (leanVM's)
#   LS_DEV_KEPT_FILTER=0  no RAM filter in front of the grind's kept-table lookup (default 1)
#   LS_HASH_FAST=0    the generic hash paths only (src/crypto/ls_hash_fast.h); 1 (default): the
#                     single-block fast paths
#   KECCAK_PERM=1     the base app's Keccak-f (keccak_thumb2.S); 2 (default): the second version
#                     (keccak_v2_thumb2.S, the device-proven one). Both are linked; BENCH times both.
#                     (App 0.2.2 also had 3 and 4, the keccak-v3 permutation: slower on the device,
#                     167.0 against 162.5 us, and removed in 0.3.0.)
# scripts/build-dist.sh builds both modes and both layouts 3 and 2 into dist/ under distinct names.
LS_TEST_MODE ?= 0
LS_NEVER_REUSE ?= 0
LS_DEV_LAYOUT ?= 3
LS_HASH_FAST ?= 1
KECCAK_PERM ?= 2
LS_DEV_KEPT_FILTER ?= 1

ifeq ($(LS_TEST_MODE),1)
APPNAME = "leanSPHINCS TEST"
else
APPNAME = "leanSPHINCS PoC"
endif
APPVERSION_M = 0
APPVERSION_N = 3
APPVERSION_P = 0
APPVERSION = "$(APPVERSION_M).$(APPVERSION_N).$(APPVERSION_P)"

APP_SOURCE_PATH += src

DEFINES += LS_TEST_MODE=$(LS_TEST_MODE) LS_NEVER_REUSE=$(LS_NEVER_REUSE) LS_DEV_LAYOUT=$(LS_DEV_LAYOUT)
DEFINES += LS_HASH_FAST=$(LS_HASH_FAST) KECCAK_PERM=$(KECCAK_PERM) LS_DEV_KEPT_FILTER=$(LS_DEV_KEPT_FILTER)
# A .su file per object (frame sizes), read by scripts/stack-estimate.py. No effect on the code.
CFLAGS += -fstack-usage

ICON_NANOSP = icons/pqbench_14px.gif
# Nano home-screen icon, generated from the app icon by the SDK.
ICON_HOME_NANO = glyphs/home_pqbench_14px.gif
ENABLE_NBGL_FOR_NANO_DEVICES = 1

include $(BOLOS_SDK)/Makefile.standard_app

# The SDK builds apps at -Oz; the crypto (src/crypto) at -O3. App objects live under
# $(OBJ_DIR)/app/<path from the git root>/.
CRYPTO_OBJ_DIR = $(OBJ_DIR)/app/$(patsubst $(APP_DIR)/%,%,$(CURDIR))/src/crypto
$(CRYPTO_OBJ_DIR)/%.o: CFLAGS += -O3
