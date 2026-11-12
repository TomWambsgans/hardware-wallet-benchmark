"""Memory budget of a built Nano S Plus app.elf against the SDK's limits (linker symbols only).

    env/venv/bin/python scripts/elf-budget.py [ledger-app/build/nanos2/bin/app.elf]

Limits (pinned SDK, .sdk/target/nanos2/script.ld lines 27-32): flash window 400 KB at 0xc0de0000,
RAM 40 KB at 0xda7a0000, NVM page 512 bytes. The stack is what the globals leave of the 40 KB
(.sdk/target/common.ld lines 101-127); the linker only requires 1500 bytes (line 25, 132).
This reports the space left for the stack, not the depth the code uses.
"""

import pathlib
import sys

from elftools.elf.elffile import ELFFile

FLASH, RAM, PAGE = 400 * 1024, 40 * 1024, 512

path = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else
                    pathlib.Path(__file__).resolve().parents[1] / "ledger-app/build/nanos2/bin/app.elf")
with open(path, "rb") as f:
    symtab = ELFFile(f).get_section_by_name(".symtab")
    s = {n: symtab.get_symbol_by_name(n)[0]["st_value"] for n in
         ("_text", "_etext", "_nvram_data", "_envram_data", "_envram", "_ram", "_ebss", "_stack", "_estack")}

code = s["_etext"] - s["_text"]
nvm = s["_envram_data"] - s["_nvram_data"]
flash = s["_envram"] - s["_text"]
bss = s["_ebss"] - s["_ram"]
stack = s["_estack"] - s["_stack"]
print(path)
print(f"flash  {flash:7,} of {FLASH:,} bytes ({100 * flash / FLASH:.1f}%): code and constants {code:,}, "
      f"NVM data {nvm:,} ({nvm // PAGE} pages of {PAGE}), install parameters {s['_envram'] - s['_envram_data']}")
print(f"RAM    {bss:7,} of {RAM:,} bytes for globals (with the 4-byte stack-protector word); "
      f"{stack:,} left for the stack")
assert s["_estack"] - s["_ram"] == RAM and flash <= FLASH
