"""Loop body sizes and instruction mix of the permutations, from objdump -d of the assembled
objects (tests/native/keccak_v3_check.sh): for each function with a backward conditional branch
that closes a loop of more than 200 instructions, the bytes and instructions from the loop head
to that branch (inclusive), and how many of them are 16-bit.

    python3 -I tests/native/keccak_v3_sizes.py keccak_v2_thumb2.dis keccak_v3_thumb2.dis
"""
import re
import sys


def functions(path):
    cur, out = None, {}
    for line in open(path):
        m = re.match(r"^([0-9a-f]+) <(\w+)>:", line)
        if m:
            cur = m.group(2)
            out[cur] = []
            continue
        m = re.match(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{4} ?)+)\s+(\S+)\s*(.*)$", line)
        if m and cur:
            addr = int(m.group(1), 16)
            size = 2 * len(m.group(2).split())
            out[cur].append((addr, size, m.group(3), m.group(4)))
    return out


def main():
    for path in sys.argv[1:]:
        for name, ins in functions(path).items():
            for k, (addr, size, mn, ops) in enumerate(ins):
                m = re.match(r"([0-9a-f]+) <", ops)
                if mn.startswith("bne") and m and int(m.group(1), 16) < addr:
                    head = int(m.group(1), 16)
                    body = [i for i in ins if head <= i[0] <= addr]
                    if len(body) < 200:
                        continue
                    nbytes = addr + size - head
                    n16 = sum(i[1] == 2 for i in body)
                    ror = sum(i[2].startswith("ror") or (i[2].startswith("mov") and "ror #" in i[3]) for i in body)
                    rot = sum(", ror #" in i[3] for i in body) - ror
                    print(f"{name}: loop body {nbytes} bytes, {len(body)} instructions ({n16} of 16 bits, "
                          f"{len(body) - n16} of 32 bits), {rot} with a rotated operand, {ror} standalone rotations, "
                          f"loop head at offset {head:#x} of the object")


if __name__ == "__main__":
    main()
