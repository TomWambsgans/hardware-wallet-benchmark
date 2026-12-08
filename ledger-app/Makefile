ifeq ($(BOLOS_SDK),)
$(error Environment variable BOLOS_SDK is not set)
endif

include $(BOLOS_SDK)/Makefile.target

# The signer of leanSphincs at its final parameter set (src/crypto/lsf.h, lsf_dev.h), with the fault
# countermeasures of lsf_dev.h (LSF_CM_*, all on).
#   LSF_TEST_MODE=0   DEVICE mode, the default: the seed from the device's random generator, no counts
#                     in the answers, no host-chosen step budget. App name "leanSPHINCS final".
#   LSF_TEST_MODE=1   TEST build, app name "leanSPHINCS final TEST": the host gives the seed (known-answer
#                     tests, the measurements), counts in the answers. NOT for a real key.
# Keccak-f is the second version of the PoC's permutation (KECCAK_PERM=2, keccak_v2_thumb2.S, the
# device-proven one); the first version is linked too (keccak.c needs it) but not called.
# scripts/build.sh builds both modes into dist/.
#   LSF_FAULT_HOOK=1  with LSF_TEST_MODE=1 only, app name "leanSPHINCS final FAULT": the test build plus a
#                     fault injector (APDU 0B) for the countermeasure tests under Speculos. For the
#                     emulator only: scripts/build.sh fault puts it outside dist/, and scripts/load.sh
#                     loads from dist/ only.
LSF_TEST_MODE ?= 0
LSF_FAULT_HOOK ?= 0
KECCAK_PERM = 2

ifeq ($(LSF_FAULT_HOOK),1)
ifneq ($(LSF_TEST_MODE),1)
$(error LSF_FAULT_HOOK=1 needs LSF_TEST_MODE=1)
endif
APPNAME = "leanSPHINCS final FAULT"
else ifeq ($(LSF_TEST_MODE),1)
APPNAME = "leanSPHINCS final TEST"
else
APPNAME = "leanSPHINCS final"
endif
APPVERSION_M = 0
APPVERSION_N = 5
APPVERSION_P = 0
APPVERSION = "$(APPVERSION_M).$(APPVERSION_N).$(APPVERSION_P)"

APP_SOURCE_PATH += src

DEFINES += LSF_TEST_MODE=$(LSF_TEST_MODE) LSF_FAULT_HOOK=$(LSF_FAULT_HOOK) KECCAK_PERM=$(KECCAK_PERM)
# A .su file per object (frame sizes), read by scripts/stack-estimate.py. No effect on the code.
CFLAGS += -fstack-usage

ICON_NANOSP = icons/pqbench_14px.gif
ICON_HOME_NANO = glyphs/home_pqbench_14px.gif
ENABLE_NBGL_FOR_NANO_DEVICES = 1

include $(BOLOS_SDK)/Makefile.standard_app

# The SDK builds apps at -Oz; the crypto (src/crypto) at -O3.
CRYPTO_OBJ_DIR = $(OBJ_DIR)/app/$(patsubst $(APP_DIR)/%,%,$(CURDIR))/src/crypto
$(CRYPTO_OBJ_DIR)/%.o: CFLAGS += -O3
