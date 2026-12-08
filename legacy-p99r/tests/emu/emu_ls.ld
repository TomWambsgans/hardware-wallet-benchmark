/* Flat layout for running the leanSPHINCS signer under Unicorn (tests/emu/run_ls.py): the storage
   (171.5 KB) lives in RAM here, so the RAM is larger than a device's. */
MEMORY
{
  FLASH (rx)  : ORIGIN = 0x00010000, LENGTH = 256K
  SRAM  (rwx) : ORIGIN = 0x20000000, LENGTH = 512K
}
SECTIONS
{
  .text : { *(.text*) *(.rodata*) } > FLASH
  .data : { _sb = .; *(.data*) *(.bss*) *(COMMON) } > SRAM
}
