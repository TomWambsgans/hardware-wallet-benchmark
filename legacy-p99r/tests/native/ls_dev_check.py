#!/usr/bin/env python3
"""Native tests of the device signer library (ledger-app/src/crypto/ls_dev.c) against the known
answers of vectors/leansphincs-p99r/vectors.json and against the Python reference
(host/leansphincs_ref.py). Drives tests/native/ls_dev_cli (built by ls_dev_check.sh).

    python3 tests/native/ls_dev_check.py --cli BIN --variant main|san|layout1|never_reuse|notest|thumb2
                                         [--run "qemu-arm-static -cpu cortex-m33"]

Every check prints one line; the exit status is 1 if any failed.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import shlex
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "host"))

PHASES = ("keygen_seed", "keygen_kept", "keygen_leaves", "keygen_nodes", "keygen_surrogates",
          "prf_msg", "grind", "fors", "wots_counter", "wots_secrets", "wots_chains", "path",
          "check_digest", "check_verify", "test_rng", "tag", "keygen_recheck")
OFF_HEADER, OFF_STATE, OFF_LEAF, OFF_LEVELS, OFF_TAGS = 0, 1024, 7680, 40448, 171520
HDR_OFF_PK, HDR_OFF_MODE = 43, 75
R_OK, R_NO_KEY, R_EXHAUSTED, R_STATE, R_FAULT, R_PARAM, R_EPOCH = 0, 2, 3, 4, 5, 8, 9

FAILS = []
CHECKS = 0


def check(name: str, ok: bool, detail: str = ""):
    global CHECKS
    CHECKS += 1
    print(f"{'PASS' if ok else 'FAIL'}  {name}{(': ' + detail) if detail else ''}", flush=True)
    if not ok:
        FAILS.append(name)


class Cli:
    """One process per script: storage and RAM live for the whole script."""

    def __init__(self, cli: str, run: str):
        self.cli, self.run = cli, shlex.split(run)

    def script(self, lines: list[str]) -> list[dict]:
        """Returns one dict per command: {"cmd": name, key: rest-of-line, ...}; repeated keys
        become lists."""
        d = os.path.dirname(os.path.abspath(self.cli))
        with tempfile.NamedTemporaryFile("w", suffix=".txt", prefix="c", dir=d, delete=False) as f:
            f.write("\n".join(lines) + "\n")
            name = f.name
        try:
            # a short relative name: newlib's semihosting start-up has a small argument buffer
            out = subprocess.run(self.run + ["./" + os.path.basename(self.cli), os.path.basename(name)], cwd=d,
                                 capture_output=True, text=True, timeout=3600)
        finally:
            os.unlink(name)
        if out.returncode != 0:
            raise RuntimeError(f"ls_dev_cli exited {out.returncode}: {out.stderr[-2000:]}")
        res, cur = [], None
        for ln in out.stdout.splitlines():
            if ln.startswith("> "):
                cur = {"cmd": ln[2:]}
                res.append(cur)
                continue
            if cur is None:
                self.banner = ln
                continue
            k, _, v = ln.partition(" ")
            if k == "level_keccak":
                z, _, h = v.partition(" ")
                cur.setdefault("levels", {})[z] = h
            else:
                cur[k] = v
        return res


def kv(s: str) -> dict:
    t = s.split()
    return {t[i]: int(t[i + 1]) for i in range(0, len(t) - 1, 2)}


def info(r: dict) -> dict:
    return kv("key_status " + r["key_status"])


def tags_of(r: dict) -> dict:
    """The non-empty tag slots an `info` printed, as the vectors give them ({rank: hex})."""
    return dict(t.split(":") for t in r["tags"].split()[:-1])


def perms_of(r: dict) -> dict:
    return {p: int(x) for p, x in zip(PHASES, r["perms"].split()) if int(x)}


def check_sign(name: str, r: dict, v: dict, never_reuse_build: bool = False):
    """One `sign` result against a vector signature (bytes, state, statistics, counts)."""
    t = v["trace"]
    res = kv(r["sign"])
    ok = res["result"] == R_OK and r.get("verify") == "1"
    ok_sig = ok and r["sig"] == v["signature"]
    check(f"{name}: signature byte for byte ({len(v['signature']) // 2} B)", ok_sig, f"steps {res['steps']}")
    if not ok:
        return
    st = kv(r["stats"])
    want = {"attempts": t["attempts"], "kept_hits": t["kept_hits"], "used_hits": t["used_hits"],
            "coin_draws": t["coin_draws"], "reused": int(t["reused_leaf"]), "idx": t["idx"], "rank": t["rank"],
            "counter": t["wots_counter"], "rng_used": t["rng_bytes_used"], "tagless_skips": t["tagless_skips"]}
    check(f"{name}: attempts {st['attempts']}, kept hits {st['kept_hits']}, used hits {st['used_hits']}, "
          f"coin draws {st['coin_draws']}, reused {st['reused']}, idx, rank, counter {st['counter']}, DRBG bytes",
          st == want, "" if st == want else f"got {st} want {want}")
    check(f"{name}: state after (count {t['state_count_after']})",
          r["state"] == v["state_after"] and kv("count " + r["count"]) == {"count": t["state_count_after"],
                                                                 "popcount": t["state_count_after"]})
    got = perms_of(r)
    check(f"{name}: permutations per phase, total {sum(x for p, x in got.items() if p != 'test_rng'):,}",
          got == t["perms"], "" if got == t["perms"] else f"got {got} want {t['perms']}")


def state_cmds(v: dict, prev_after: str | None) -> list[str]:
    """Commands that put the state of the vector's state_before in place (preload rule), or
    nothing if it is the previous signature's state_after."""
    if prev_after is not None and v["state_before"] == prev_after:
        return []
    return [f"preload {v['trace']['state_count_before']}"]


def ref_slices(ref, key_seed: bytes, epoch: int, layout: int):
    """The reference's key and its slice list (ref.keygen's rule, the costs from its counters)."""
    marks = []
    orig = ref.wots_public_leaf

    def hooked(key, leaf):
        marks.append(sum(ref.KC.counts.values()))
        return orig(key, leaf)

    ref.wots_public_leaf = hooked
    try:
        key, info = ref.make_key(key_seed, epoch, layout)
    finally:
        ref.wots_public_leaf = orig
    marks.append(sum(ref.KC.counts.values()) - info["keygen_recheck_perms"])
    slices, used = [], 0
    for a, b in zip(marks, marks[1:]):
        if used + (b - a) > 11600:
            slices.append(used)
            used = 0
        used += b - a
    slices.append(used)
    assert len(slices) == info["slices"] and max(slices) == info["max_slice"]
    return key, info, slices


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", required=True)
    ap.add_argument("--variant", default="main", choices=["main", "san", "layout1", "never_reuse", "notest", "thumb2"])
    ap.add_argument("--full", action="store_true", help="the main variant's full set of cuts and slice checks")
    ap.add_argument("--run", default="")
    ap.add_argument("--vectors", default=str(ROOT / "vectors/leansphincs-p99r/vectors.json"))
    args = ap.parse_args()
    vec = json.loads(pathlib.Path(args.vectors).read_text())
    cli = Cli(args.cli, args.run)
    key = vec["key"]
    sigs = {v["name"]: v for v in vec["signatures"]}
    seed = key["seed"]
    KEYGEN = f"keygen {seed} 0 11600"
    full = args.variant == "main" or args.full

    if args.variant == "layout1":
        k1, s1 = vec["layout_one_prf"]["key"], vec["layout_one_prf"]["signature"]
        r = cli.script(["fill 0x5A", KEYGEN, "hashes", f"sign {s1['message']} {s1['test_rnd_seed']} 11600"])
        print(cli.banner)
        check("layout 1: public key", r[1]["pk"] == k1["public_key"], r[1]["pk"])
        check("layout 1: kept table and cache hashes",
              r[2]["kept_table_keccak"] == k1["kept_table_keccak"] and r[2]["cache_keccak"] == k1["cache_keccak"])
        got = perms_of(r[1])
        check(f"layout 1: key generation permutations per phase, total {sum(got.values()):,}",
              got == k1["keygen_perms"] and sum(got.values()) == k1["keygen_perms_total"], str(got))
        check_sign("layout 1, layout1_s0", r[3], s1)
        return

    if args.variant == "never_reuse":
        v = sigs["s512_never_reuse"]
        r = cli.script([KEYGEN, "preload 512", "info", f"sign {v['message']} {v['test_rnd_seed']} 11600",
                        "preload 2047", "sign " + v["message"] + " " + v["test_rnd_seed"] + " 100000000"])
        print(cli.banner)
        check("never-reuse: public key", r[0]["pk"] == key["public_key"])
        check("never-reuse: preloaded state = the vector's state_before", r[2]["state"] == v["state_before"])
        check_sign("never-reuse, s512_never_reuse", r[3], v)
        check("never-reuse: refusal at 2,047 used leaves too (count >= 1,024)", kv(r[5]["sign"])["result"] == R_EXHAUSTED)
        # a used leaf is never accepted: s1023b's grind meets one used leaf and draws no coin
        v = sigs["s1023b"]
        r = cli.script([KEYGEN, "preload 1023", f"sign {v['message']} {v['test_rnd_seed']} 11600"])
        st = kv(r[2]["stats"])
        check("never-reuse: s1023b's message meets a used leaf, draws no coin, same signature",
              st["used_hits"] == 1 and st["coin_draws"] == 0 and st["rng_used"] == 16 and r[2]["sig"] == v["signature"],
              str(st))
        return

    if args.variant == "notest":
        v = sigs["s0"]
        r = cli.script([KEYGEN, f"sign {v['message']} {v['test_rnd_seed']} 11600", f"sign {v['message']} - 11600",
                        "preload 5"])
        print(cli.banner)
        check("device-mode build: public key", r[0]["pk"] == key["public_key"])
        check("device-mode build: host randomness refused", kv(r[1]["sign"])["result"] == R_PARAM)
        check("device-mode build: a signature with platform randomness verifies",
              kv(r[2]["sign"])["result"] == R_OK and r[2]["verify"] == "1" and "test_rng" not in perms_of(r[2]))
        check("device-mode build: no preload command", "error" in r[3])
        return

    # ---- main, san, thumb2 ----
    # 1. Key generation over stale storage.
    r = cli.script(["fill 0xA5", KEYGEN, "hashes", "info"])
    print(cli.banner)
    kg, hs = r[1], r[2]
    plain_writes = kv(kg["keygen"])["writes"]
    plain_pages = kv(kg["keygen"])["pages"]
    toks = kg["slices"].split()[:-1]
    slices = [int(x) for x in toks if not x.startswith("v")]
    vslices = [int(x[1:]) for x in toks if x.startswith("v")]
    got = perms_of(kg)
    check("key generation: public key = the vector's", kg["pk"] == key["public_key"], kg["pk"])
    check("key generation: kept table hash", hs["kept_table_keccak"] == key["kept_table_keccak"])
    check("key generation: leaf cache hash, first leaf value",
          hs["leaf_values_keccak"] == key["leaf_values_keccak"] and hs["first_leaf_value"] == key["first_leaf_value"])
    check("key generation: cache hash (leaf cache | levels 12..23, unused slots zero)",
          hs["cache_keccak"] == key["cache_keccak"])
    check("key generation: hash of each cached level (12)", hs["levels"] == key["cache_level_keccak"])
    check(f"key generation: permutations per phase {got}, total {sum(got.values()):,}",
          got == key["keygen_perms"] and sum(got.values()) == key["keygen_perms_total"])
    tree = sum(got[p] for p in ("keygen_leaves", "keygen_nodes", "keygen_surrogates"))
    n_sl = len(slices)
    check(f"key generation: {n_sl} tree slices, largest {max(slices):,} permutations",
          n_sl == key["keygen_slices_at_11600"] and max(slices) == key["keygen_max_slice"] and sum(slices) == tree)
    vs = vslices + [got["keygen_recheck"] - sum(vslices)]
    check(f"key generation: the re-check of the stored caches, {got['keygen_recheck']:,} permutations in "
          f"{len(vs)} slices, as the reference's", vs == key["keygen_recheck_slice_list"])
    print(f"      storage writes of one key generation: {plain_writes} calls, {plain_pages} page writes")
    if full:
        import leansphincs_ref as ref
        _, _, want_slices = ref_slices(ref, bytes.fromhex(seed), 0, key["layout"])
        check("key generation: every slice's permutation count = the reference's",
              slices == want_slices, f"{len(want_slices)} slices")

    # 2. The vector signatures, in the vectors' order of states. After s1022: the reuse of the
    # leaf it signed (tag matches: released), then the same reuse under each fault (refused).
    order = ["s0", "s1", "s2", "s512", "s1023b", "s1022", "s1023_reuse_tagged", "FAULTS", "s1023"]
    refused = {v["name"]: v for v in vec["refused"]}
    # A vector file without the searched reuse vectors (vectors_layout3.json): the planned ones only.
    has_reuse = "s1023_reuse_tagged" in sigs
    if not has_reuse:
        order = [n for n in order if n not in ("s1023_reuse_tagged", "FAULTS")]
    fault_cmd = {"s1023_reuse_fors_fault": "fault fors", "s1023_reuse_skip_counter": "fault skip"}
    cmds, plan, prev, i_faults = [KEYGEN], [], None, {}
    for n in order:
        if n == "FAULTS":
            for fn in fault_cmd:
                v = refused[fn]
                cmds += [fault_cmd[fn], f"sign {v['message']} {v['test_rnd_seed']} 11600", "info"]
                i_faults[fn] = len(cmds) - 2
            continue
        v = sigs[n]
        for c in state_cmds(v, prev):
            cmds.append(c)
        cmds.append("info")
        plan.append((n, len(cmds) - 1, len(cmds)))
        cmds.append(f"sign {v['message']} {v['test_rnd_seed']} 11600")
        cmds.append("info")
        prev = v["state_after"]
    rf = vec["refusal"]
    i_ref = len(cmds)
    cmds += [f"sign {rf['message']} {rf['test_rnd_seed']} 11600", "info"]
    i_reuse = len(cmds)
    if has_reuse:
        v = sigs["s1023_tagless_skip"]
        cmds += ["preload 1023", "info", f"sign {v['message']} {v['test_rnd_seed']} 11600", "info"]
    r = cli.script(cmds)
    apdus = {}
    for n, i_info, i_sign in plan:
        v = sigs[n]
        check(f"{n}: state and tags before = the vector's",
              r[i_info]["state"] == v["state_before"] and tags_of(r[i_info]) == v["tags_before"])
        check_sign(n, r[i_sign], v)
        after = r[i_sign + 1]
        want_writes = 0 if v["trace"]["reused_leaf"] else 2
        check(f"{n}: tags after ({len(v['tags_after'])} stored), state page with magic and check word, "
              f"{want_writes} storage writes (state page, tag)",
              tags_of(after) == v["tags_after"] and after["state_page"] == v["state_page_after"]
              and kv(r[i_sign]["sign"])["writes"] == want_writes and info(after)["state_ok"] == 1)
        apdus[n] = kv(r[i_sign]["sign"])["steps"]
    v = sigs.get("s1023_reuse_tagged")
    if has_reuse:
      check("s1023_reuse_tagged: the coin accepts the leaf s1022 signed, the tag matches, released; same counter and "
          "chain values as s1022",
          v["trace"]["reused_leaf"] and v["trace"]["rank"] == sigs["s1022"]["trace"]["rank"]
          and r[[p for p in plan if p[0] == "s1023_reuse_tagged"][0][2]]["sig"][2 * 3008:2 * 4036]
          == sigs["s1022"]["signature"][2 * 3008:2 * 4036])
    for fn, i in i_faults.items():
        v = refused[fn]
        res = kv(r[i]["sign"])
        got = perms_of(r[i])
        check(f"{fn}: REFUSED (FAULT) after all three earlier checks ran ({got.get('check_verify')} verify "
              f"permutations, tag {got.get('tag')}); nothing released; state and tags unchanged",
              res["result"] == R_FAULT and r[i]["signature_available"] == "0" and got.get("check_verify") == 289
              and got.get("tag") == 1 and r[i + 1]["state"] == v["state_after"] and tags_of(r[i + 1]) == v["tags_after"]
              and res["writes"] == 0)
    res = kv(r[i_ref]["sign"])
    check("refusal at 1,024: result EXHAUSTED, no permutation, no signature, state unchanged",
          res["result"] == R_EXHAUSTED and r[i_ref]["perms_total"] == "0" and r[i_ref]["signature_available"] == "0"
          and r[i_ref]["state"] == rf["state"] == rf["state_after"] and info(r[i_ref + 1])["count"] == 1024)
    if has_reuse:
        v = sigs["s1023_tagless_skip"]
        check("s1023_tagless_skip: state before = the vector's, no tag stored (a preload writes none)",
              r[i_reuse + 1]["state"] == v["state_before"] and tags_of(r[i_reuse + 1]) == {})
        check_sign("s1023_tagless_skip (the coin accepts a used leaf WITHOUT a tag: skipped, the grind moves on)",
                   r[i_reuse + 2], v)
        check("s1023_tagless_skip: one tagless skip, a fresh leaf signed, its tag stored",
              kv(r[i_reuse + 2]["stats"])["tagless_skips"] == 1 and tags_of(r[i_reuse + 3]) == v["tags_after"])
    print(f"      steps of 11,600 per signature: {apdus}")

    # 3. A signature cut into other slices gives the same bytes and counts.
    v = sigs["s1023b"]
    budgets = [1, 2559, 5000, 100000000] if args.variant != "thumb2" else [5000, 100000000]
    cmds = [KEYGEN]
    for b in budgets:
        cmds += ["preload 1023", f"sign {v['message']} {v['test_rnd_seed']} {b}"]
    r = cli.script(cmds)
    for k, b in enumerate(budgets):
        rr = r[2 + 2 * k]
        res = kv(rr["sign"])
        check(f"signature in steps of {b:,} permutations ({res['steps']} steps, largest {res['max_step']:,}): "
              "same bytes, same counts", rr["sig"] == v["signature"] and perms_of(rr) == v["trace"]["perms"])

    # 4. Interrupted key generation: power cuts at storage-write boundaries, then restart and resume.
    w = plain_writes
    if full:
        cut_sets = [[0], [1], [2], [3], [4], [20], [w // 3], [w // 2, 17], [w - 30, 5, 5], [w - 6], [w - 5], [w - 4],
                    [w - 3], [w - 2], [w - 1], [60, 0, 1, 2, 3, 50, 200]]
    else:
        cut_sets = [[2], [w // 2, 17], [w - 2]]
    v = sigs["s0"]
    for cuts in cut_sets:
        r = cli.script(["fill 0x3C", KEYGEN + " " + " ".join(map(str, cuts)), "hashes", "info",
                        f"sign {v['message']} {v['test_rnd_seed']} 11600"])
        n_res = kv(r[1]["keygen"])["resumes"]
        ok = (r[1]["pk"] == key["public_key"] and r[2]["cache_keccak"] == key["cache_keccak"]
              and r[2]["kept_table_keccak"] == key["kept_table_keccak"] and r[2]["levels"] == key["cache_level_keccak"]
              and r[4].get("sig") == v["signature"] and n_res == len(cuts))
        check(f"key generation cut after {cuts} storage writes, {n_res} restarts: same key, same cache, signs s0", ok)

    # 5. Restart: the key and the state come back from storage.
    v0, v1 = sigs["s0"], sigs["s1"]
    r = cli.script([KEYGEN, f"sign {v0['message']} {v0['test_rnd_seed']} 11600", "init",
                    f"sign {v1['message']} {v1['test_rnd_seed']} 11600"])
    check("restart after one signature: key ready, count 1",
          info(r[2]) == {"key_status": 2, "state_ok": 1, "op": 0, "epoch": 0, "count": 1, "popcount": 1})
    check_sign("s1 after a restart", r[3], v1)

    # 6. Fault checks and fail-closed paths.
    t = v0["trace"]
    slot = OFF_LEVELS + 16 * ((t["idx"] >> 12) ^ 1)  # the path node at level 12 (level 12 starts the level cache)
    r = cli.script([KEYGEN, f"xor {slot} 0x10", f"sign {v0['message']} {v0['test_rnd_seed']} 11600", "info",
                    f"xor {slot} 0x10", f"sign {v0['message']} {v0['test_rnd_seed']} 11600",
                    f"xor {OFF_STATE + 256 + 1} 0x01", "init", f"sign {v1['message']} {v1['test_rnd_seed']} 11600",
                    "reset", f"sign {v1['message']} {v1['test_rnd_seed']} 11600"])
    res = kv(r[2]["sign"])
    check("a flipped bit in a cached path node: FAULT at verify-before-release, nothing released, the leaf stays "
          "used and gets no tag",
          res["result"] == R_FAULT and r[2]["signature_available"] == "0" and r[2]["state"] == v0["state_after"]
          and tags_of(r[3]) == {})
    st = kv(r[5]["stats"])
    check("the same message again (cache repaired): the used leaf meets the coin, another leaf signs",
          kv(r[5]["sign"])["result"] == R_OK and r[5]["verify"] == "1" and st["used_hits"] >= 1
          and st["attempts"] > t["attempts"])
    check("count != popcount in the state page: loaded as inconsistent, signing refused (STATE)",
          info(r[7])["state_ok"] == 0 and kv(r[8]["sign"])["result"] == R_STATE)
    check("reset: no key, signing refused (NO_KEY), header and kept table erased",
          info(r[9])["key_status"] == 0 and kv(r[10]["sign"])["result"] == R_NO_KEY
          and set(r[9]["header"]) == {"0"})

    # 6b. The state page (review R5 / F1): zeros, erased, torn, any flipped field: refused.
    SIGN1 = f"sign {v1['message']} {v1['test_rnd_seed']} 11600"
    cases = [("a page of zeros (epoch-0 key)", [f"set {OFF_STATE} 512 0"]),
             ("an erased page (0xFF)", [f"set {OFF_STATE} 512 0xFF"]),
             ("a torn page: the second half zero", [f"set {OFF_STATE + 143} 369 0"]),
             ("a torn page: the first 200 bytes zero", [f"set {OFF_STATE} 200 0"]),
             ("an older bitmap under the new count", [f"xor {OFF_STATE + t['rank'] // 8} {1 << (t['rank'] % 8)}"]),
             ("one more bit in the bitmap, the count adjusted", [f"xor {OFF_STATE + 200} 0x40", f"xor {OFF_STATE + 257} 0x03"]),
             ("the epoch field changed", [f"xor {OFF_STATE + 261} 0x01"]),
             ("the magic changed", [f"xor {OFF_STATE + 262} 0x20"]),
             ("the stored root changed", [f"xor {OFF_STATE + 270} 0x01"]),
             ("the check word changed", [f"xor {OFF_STATE + 285} 0x80"])]
    cmds = [KEYGEN, f"sign {v0['message']} {v0['test_rnd_seed']} 11600", "info"]
    at = {}
    for name, edit in cases:
        cmds += ["save"] + edit + ["init", SIGN1, "restore"]
        at[name] = len(cmds) - 3
    cmds += ["init", SIGN1]
    r = cli.script(cmds)
    good = r[2]["state_page"]
    check("the state page after one signature = the reference's (magic LSS1, root, check word)",
          good == v0["state_page_after"])
    for name, _ in cases:
        i = at[name]
        check(f"state page, {name}: loaded as inconsistent, signing refused (STATE), nothing written",
              info(r[i])["key_status"] == 2 and info(r[i])["state_ok"] == 0 and kv(r[i + 1]["sign"])["result"] == R_STATE
              and kv(r[i + 1]["sign"])["writes"] == 0)
    check("the untouched state page loads and signs s1", info(r[-2])["state_ok"] == 1 and r[-1].get("sig") == v1["signature"])

    # 6c. The header (review R6 / part F): the stored root is checked at load; the build mode is recorded.
    r = cli.script([KEYGEN, "info",
                    "save", f"xor {OFF_HEADER + HDR_OFF_PK + 16} 0x01", "init", SIGN1, "restore",
                    "save", f"xor {OFF_HEADER + HDR_OFF_PK + 3} 0x01", "init", "restore",
                    "save", f"xor {OFF_LEVELS + 131008 + 5} 0x01", "init", "restore",
                    "save", f"xor {OFF_HEADER + HDR_OFF_MODE} 0x10", "init", SIGN1, "rotate 11600", "restore",
                    "init"])
    check("the header records the build mode (T = test)", r[1]["header"][2 * HDR_OFF_MODE:2 * HDR_OFF_MODE + 2] == "54")
    check("a flipped PK.root in the header: not loaded (load error 2), no public key, signing refused (NO_KEY)",
          info(r[4])["key_status"] == 0 and r[4]["load_error"] == "2" and set(r[4]["pk"]) == {"0"}
          and kv(r[5]["sign"])["result"] == R_NO_KEY)
    check("a flipped PK.seed in the header: not loaded", info(r[9])["key_status"] == 0 and r[9]["load_error"] == "2")
    check("a flipped level-23 node in the cache: the header root no longer matches, not loaded",
          info(r[13])["key_status"] == 0 and r[13]["load_error"] == "2")
    check("a header of the other build mode (D = device): not loaded (load error 1), not signed with, not rotated",
          info(r[17])["key_status"] == 0 and r[17]["load_error"] == "1" and kv(r[18]["sign"])["result"] == R_NO_KEY
          and kv(r[19]["rotate"])["result"] == R_NO_KEY)
    check("the untouched header loads", info(r[21])["key_status"] == 2 and r[21]["load_error"] == "0")

    # 6d. Key generation re-checks the stored caches before the key becomes usable (review R6).
    for name, off in (("a leaf value", OFF_LEAF + 16 * 3 + 2), ("a level-12 node", None), ("a level-20 node", None)):
        if off is None:
            lvl = 12 if "12" in name else 20
            base = OFF_LEVELS + 16 * ((1 << 13) - (1 << (25 - lvl)))
            r = cli.script([f"keygen_stop {seed} 0 11600 {key['keygen_slices_at_11600']}", "nonzero %d %d" % (base, 16 << (24 - lvl))])
            off = int(r[1]["nonzero"])
        r = cli.script([f"keygen_stop {seed} 0 11600 {key['keygen_slices_at_11600']}", f"xor {off} 0x08", "resume 11600",
                        f"sign {v0['message']} {v0['test_rnd_seed']} 11600", KEYGEN])
        check(f"key generation with {name} damaged in flash after the tree was written: the re-check refuses the key "
              "(FAULT, no key, no public key); a new key generation is the vector's",
              kv(r[2]["resume"])["result"] == R_FAULT and info(r[2])["key_status"] == 0
              and kv(r[3]["sign"])["result"] == R_NO_KEY and r[4]["pk"] == key["public_key"])

    # 6e. The digit-sum check counts the chain steps actually walked (review R8.4): one skipped step.
    r = cli.script([KEYGEN, "fault chain", f"sign {v0['message']} {v0['test_rnd_seed']} 11600", "info"])
    got = perms_of(r[2])
    check(f"one chain step skipped: FAULT at check 1 ({got.get('wots_chains')} of 127 steps walked), before the "
          "digest and verify checks; nothing released, no tag",
          kv(r[2]["sign"])["result"] == R_FAULT and got.get("wots_chains", 0) < 127 and "check_verify" not in got
          and "check_digest" not in got and r[2]["signature_available"] == "0" and tags_of(r[3]) == {})

    # 6f. A fault on the FIRST signature of a leaf: released (it verifies), and its tag is the
    # faulted codeword's, so the honest one can never follow it.
    r = cli.script([KEYGEN, "fault skip", f"sign {v0['message']} {v0['test_rnd_seed']} 11600", "info"])
    stt = kv(r[2]["stats"])
    check("a skipped least counter on a fresh leaf: one codeword released, its tag (not the honest one's) stored",
          kv(r[2]["sign"])["result"] == R_OK and r[2]["verify"] == "1" and stt["counter"] > t["wots_counter"]
          and stt["rank"] == t["rank"] and tags_of(r[3]) not in ({}, v0["tags_after"]))

    # 6g. Interruptions of a signature (SPEC 4.6): what each one leaves behind.
    r = cli.script([KEYGEN, f"sign_cut {v0['message']} {v0['test_rnd_seed']} 11600 0",
                    f"sign_cut {v0['message']} {v0['test_rnd_seed']} 11600 1",
                    f"sign {v0['message']} {v0['test_rnd_seed']} 11600", "info"])
    check("power cut during the state write: nothing recorded (count 0, no tag)",
          kv(r[1]["sign_cut"])["cut"] == 1 and info(r[1])["count"] == 0 and tags_of(r[1]) == {} and info(r[1])["state_ok"] == 1)
    check("power cut between the state write and the tag write: the leaf is used and has no tag",
          kv(r[2]["sign_cut"])["cut"] == 1 and info(r[2])["count"] == 1 and r[2]["state"] == v0["state_after"]
          and tags_of(r[2]) == {} and info(r[2])["state_ok"] == 1)
    stt = kv(r[3]["stats"])
    check("the same message and randomness after that cut: the used leaf is not signed again, another leaf signs",
          kv(r[3]["sign"])["result"] == R_OK and r[3]["verify"] == "1" and stt["used_hits"] >= 1 and stt["rank"] != t["rank"]
          and info(r[4])["count"] == 2 and str(t["rank"]) not in tags_of(r[4]) and len(tags_of(r[4])) == 1)

    # A torn checkpoint write is not taken for a checkpoint: no key, the host starts again.
    r = cli.script([f"keygen_stop {seed} 0 11600 7", "init", "xor 600 0x04", "init", KEYGEN])
    r2 = cli.script([f"keygen_stop {seed} 0 11600 {key['keygen_slices_at_11600'] + 2}", "init", "resume 11600", "hashes"])
    check("key generation stopped inside the re-check: a restart begins the re-check again and ends with the vector's key",
          info(r2[1])["key_status"] == 1 and kv(r2[0]["keygen_stop"])["next"] == 2048
          and kv(r2[2]["resume"])["result"] == R_OK and r2[2]["pk"] == key["public_key"]
          and r2[3]["cache_keccak"] == key["cache_keccak"])
    check("key generation stopped after 7 slices: a restart finds it resumable; with one flipped checkpoint bit: no key",
          info(r[1])["key_status"] == 1 and info(r[1])["op"] == 1 and info(r[3])["key_status"] == 0
          and r[4]["pk"] == key["public_key"])

    # 6h. A damaged kept table must not overrun the walk's stack (safety review 2026-11-11, finding F4).
    # The reviewer's shape: N entries next to the signing leaf's rank all hold the leaf's sibling
    # index (the table stays sorted). path_node(0, sibling) then pushes N - 1 entries on its 12-entry
    # local stack: before the capacity check, N = 14 read through a corrupted pointer, 40 returned to a
    # garbage address and 200 stored past the end of the RAM on the test ELF. Now the walk stops, the
    # signer answers FAULT and releases nothing. Under the sanitizer variant an overrun aborts the
    # process, which fails the script.
    OFF_KEPT = 1536
    v = sigs["s0"]
    SIGN0 = f"sign {v['message']} {v['test_rnd_seed']} 11600"
    r = cli.script([KEYGEN, SIGN0])
    st0 = kv(r[1]["stats"])
    leaf, rank, sig0 = st0["idx"], st0["rank"], r[1]["sig"]
    sib = leaf ^ 1
    shapes = (8, 12, 13, 14, 40, 200)
    cmds, at = [KEYGEN, "save"], {}
    for n_eq in shapes:
        lo = rank + 1 if sib > leaf else rank - n_eq
        assert 0 <= lo and lo + n_eq <= 2048, (rank, n_eq)
        cmds += ["restore", "init"]
        for e in range(lo, lo + n_eq):
            cmds += [f"set {OFF_KEPT + 3 * e + k} 1 {(sib >> (16 - 8 * k)) & 255}" for k in range(3)]
        at[n_eq] = len(cmds)
        cmds += [SIGN0, "info"]
    i_clean = len(cmds) + 2
    cmds += ["restore", "init", SIGN0]
    r = cli.script(cmds)
    for n_eq in shapes:
        rr = r[at[n_eq]]
        res = kv(rr["sign"])
        check(f"kept table with {n_eq} equal entries next to the signing leaf (rank {rank}): FAULT, nothing released, "
              f"no access outside the walk's stack ({'the stack check stops the walk' if n_eq >= 14 else 'fits the 12 entries: refused by the fault checks'})",
              res["result"] == R_FAULT and rr["signature_available"] == "0" and "sig" not in rr
              and info(r[at[n_eq] + 1])["op"] == 0, f"result {res['result']}")
    check("after the six damaged tables: the intact table signs the same message to the same bytes",
          kv(r[i_clean]["sign"])["result"] == R_OK and r[i_clean]["sig"] == sig0 == v["signature"])
    # The same check on key generation's 24-entry stack: 40 equal entries ahead of the walk.
    first = 300
    cmds2 = [f"keygen_stop {seed} 0 11600 2"]
    for e in range(first, first + 40):
        cmds2 += [f"set {OFF_KEPT + 3 * e + k} 1 {(0x123456 >> (16 - 8 * k)) & 255}" for k in range(3)]
    r = cli.script(cmds2 + ["resume 11600", "init"])
    check("key generation over a kept table with 40 equal entries: FAULT when the 24-entry stack is full, no key, "
          "and none after a restart",
          kv(r[-2]["resume"])["result"] == R_FAULT and info(r[-2])["key_status"] == 0 and info(r[-2])["op"] == 0
          and info(r[-1])["key_status"] == 0, f"result {kv(r[-2]['resume'])['result']}")
    if full:
        # 7. Platform randomness instead of the test DRBG.
        r = cli.script([KEYGEN, f"sign {v0['message']} - 11600", f"sign {v0['message']} - 11600"])
        check("platform randomness: two signatures of one message verify and differ",
              r[1]["verify"] == "1" and r[2]["verify"] == "1" and r[1]["sig"] != r[2]["sig"]
              and "test_rng" not in perms_of(r[1]))
        # 8. Rotation: the same seed at epoch 1, generated over the old key's storage.
        import leansphincs_ref as ref
        k1, _ = ref.make_key(bytes.fromhex(seed), 1, key["layout"])
        r = cli.script([KEYGEN, f"sign {v0['message']} {v0['test_rnd_seed']} 11600", f"keygen {seed} 1 11600", "hashes",
                        "info"])
        check("epoch 1 over the old key's storage: public key and cache = the reference's, state and tags cleared",
              r[2]["pk"] == k1.pk_bytes().hex() != key["public_key"]
              and r[3]["cache_keccak"] == ref.keccak256(ref.cache_bytes(k1)).hex()
              and info(r[4])["count"] == 0 and info(r[4])["epoch"] == 1 and tags_of(r[4]) == {})
        r = cli.script([KEYGEN, f"sign {v0['message']} {v0['test_rnd_seed']} 11600", "rotate 11600"])
        check("rotation (the stored seed at epoch + 1): the reference's epoch-1 key, state and tags cleared",
              kv(r[2]["rotate"]) == {"result": R_OK, "epoch": 1} and r[2]["pk"] == k1.pk_bytes().hex()
              and info(r[2])["count"] == 0 and tags_of(r[2]) == {})
        r = cli.script([f"keygen {seed} 4294967295 11600", "rotate 11600"])
        check("the epoch limit: a key at epoch 2^32 - 1 is not rotated (EPOCH), it stays",
              kv(r[1]["rotate"])["result"] == R_EPOCH and info(r[1])["key_status"] == 2
              and info(r[1])["epoch"] == 4294967295)


if __name__ == "__main__":
    main()
    print(f"{CHECKS - len(FAILS)} of {CHECKS} checks passed")
    if FAILS:
        print("FAILED: " + "; ".join(FAILS))
        sys.exit(1)
