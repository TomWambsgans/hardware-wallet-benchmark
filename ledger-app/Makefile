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
#   LS_DEV_LAYOUT     2: two secrets per PRF call (the spec's default); 1: one PRF per secret;
#                     3: eight secrets per PRF call (SPEC 3.4; another key for the same seed)
#   LS_DEV_KEPT_FILTER=0  no RAM filter in front of the grind's kept-table lookup (default 1)
#   LS_HASH_FAST=0    the generic hash paths only (src/crypto/ls_hash_fast.h); 1 (default): the
#                     single-block fast paths
#   KECCAK_PERM=1     the base app's Keccak-f (keccak_thumb2.S); 2 (default): the second version
#                     (keccak_v2_thumb2.S). Both are linked; BENCH times both.
#                     3, 4: v3a, v3b (keccak_v3_thumb2.S, scripts/gen_keccak_v3.py: the rho rotations
#                     folded into operands; the prepared states are in the v3 representation). Only
#                     the selected one is linked in a device-mode build; a test build links both and
#                     the timing probes (BENCH 33 and 35). scripts/build-dist.sh of this copy
#                     builds dist/ with 4. Not measured on a device yet.
# scripts/build-dist.sh builds both modes into dist/ under distinct file names.
LS_TEST_MODE ?= 0
LS_NEVER_REUSE ?= 0
LS_DEV_LAYOUT ?= 2
LS_HASH_FAST ?= 1
KECCAK_PERM ?= 2
LS_DEV_KEPT_FILTER ?= 1

ifeq ($(LS_TEST_MODE),1)
APPNAME = "leanSPHINCS TEST"
else
APPNAME = "leanSPHINCS PoC"
endif
APPVERSION_M = 0
APPVERSION_N = 2
APPVERSION_P = 2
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
