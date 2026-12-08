"""The leanSPHINCS PoC app (test-mode build) under Speculos, against the known answers of
vectors/leansphincs-p99r/vectors.json: key generation in slices, the vector signatures through
SIGN and GET_SIG byte for byte, GET_STATS against the vectors' counts, the refusal at 1,024, and
the key, the state and an interrupted key generation surviving a restart of the emulator with
the same NVM image.

    tests/emu/speculos_poc.sh                 # the whole sequence: three emulator runs, one NVM image
    SPECULOS_APDU_PORT=<port> python tests/emu/speculos_poc.py --phase 1|2|3 [--json FILE]

  phase 1  fresh NVM: INFO, RESET, key generation begun and stopped after 10 slices (then the
           emulator is restarted)
  phase 2  INFO shows the key generation running; it resumes from its NVM checkpoint and ends
           with the vector's public key; signatures s0 and s1 (then a restart)
  phase 3  INFO shows the key and count 2; s2 continues the state; the preloaded vectors, the
           refusal at 1,024, the reuse vector, refusals of bad sequences

Times are emulation wall-clock on this host, never device times; the counts are the app's own.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "host"))
TOP = ROOT.parent  # the repository root: the shared host/ledger_hid.py and tests/emu/speculos_apdu.py
sys.path.append(str(TOP / "host"))
sys.path.append(str(TOP / "tests" / "emu"))

from poc_app import (APP_NAME_TEST, BENCH_NVM, FLAG_TEST_MODE, INS_BENCH, INS_GET_PUBKEY, INS_GET_SIG,  # noqa: E402
                     INS_GET_STATS, INS_INFO, INS_KEYGEN, INS_NOP, INS_RESET, INS_SET_STATE, INS_SIGN, PocApp,
                     SW_EXHAUSTED, SW_NO_KEY, SW_NOT_TEST_MODE, SW_SEQUENCE, SW_STATE, SW_WRONG_LENGTH, SW_WRONG_P1P2)
from speculos_apdu import ApduError, Speculos  # noqa: E402

# POC_VECTORS: the vector file of the build's secret layout. Default: vectors_layout3.json (layout 3,
# the default of the app builds since 0.3.0); vectors.json for a layout-2 build.
VEC = json.loads(pathlib.Path(os.environ.get("POC_VECTORS", ROOT / "vectors/leansphincs-p99r/vectors_layout3.json")).read_text())
HAS_REUSE = any(v["name"] == "s1023_reuse_tagged" for v in VEC["signatures"])  # the searched reuse vectors (layout 2 only)
KEY = VEC["key"]
SIGS = {v["name"]: v for v in VEC["signatures"]}
CUT_AFTER_SLICES = 10
N_CHECKS = 0


def check(name: str, ok: bool, detail: str = ""):
    global N_CHECKS
    N_CHECKS += 1
    print(f"{'PASS' if ok else 'FAIL'}  {name}{(': ' + detail) if detail else ''}", flush=True)
    if not ok:
        raise SystemExit(f"FAILED: {name}")


def sw_of(f) -> int:
    try:
        f()
    except ApduError as e:
        return e.sw
    return 0x9000


def run_sign(app: PocApp, name: str, record: dict, preload: int | None = None):
    """One vector signature: optional preload, SIGN, GET_SIG, GET_STATS, all compared."""
    v = SIGS[name]
    t = v["trace"]
    if preload is not None:
        app.set_state(preload)
    check(f"{name}: state before (count {t['state_count_before']}, Keccak of the bitmap)",
          app.info()["state_count"] == t["state_count_before"] and app.stats()["state_keccak"] == t["state_before_hash"])
    t0 = time.perf_counter()
    r = app.sign(bytes.fromhex(v["message"]), bytes.fromhex(v["test_rnd_seed"]))
    dt = time.perf_counter() - t0
    st = app.stats()
    steps = len(r["apdus"]) - 1
    check(f"{name}: signature through SIGN and GET_SIG, byte for byte", r["signature"].hex() == v["signature"],
          f"1 begin + {steps} steps + {r['get_sig_apdus']} GET_SIG, largest step {max(a['perms'] for a in r['apdus']):,}")
    perms = {p: c for p, c in st["perms"].items() if c}
    check(f"{name}: GET_STATS permutations per phase = the vector's, total {st['perms_total']:,}", perms == t["perms"],
          "" if perms == t["perms"] else f"{perms} != {t['perms']}")
    got = (st["attempts"], st["kept_hits"], st["used_hits"], st["coin_draws"], st["reused"], st["wots_counter"], st["rank"])
    want = (t["attempts"], t["kept_hits"], t["used_hits"], t["coin_draws"], int(t["reused_leaf"]), t["wots_counter"], t["rank"])
    check(f"{name}: attempts {st['attempts']}, kept and used hits, coin draws {st['coin_draws']}, reused {st['reused']}, "
          "counter, rank", got == want, "" if got == want else f"{got} != {want}")
    check(f"{name}: state after (count {t['state_count_after']}, Keccak of the bitmap), tagless skips "
          f"{st['tagless_skips']}",
          app.info()["state_count"] == t["state_count_after"] and st["state_keccak"] == t["state_after_hash"]
          and st["tagless_skips"] == t["tagless_skips"])
    record.setdefault("signatures", []).append({
        "name": name, "state_before": t["state_count_before"], "permutations": st["perms_total"],
        "perms": perms, "apdus_sign": 1 + steps, "apdus_get_sig": r["get_sig_apdus"],
        "largest_step_permutations": max(a["perms"] for a in r["apdus"]), "emulated_wall_s": round(dt, 2)})


def strict_apdus(app: PocApp):
    """P1, P2 and the length are checked on every command (review F7); nothing changes."""
    before = (app.info(), app.stats()["state_keccak"])
    cases = [("INFO P2 = FF", INS_INFO, 0, 0xFF, b"", SW_WRONG_P1P2), ("INFO with data", INS_INFO, 0, 0, b"\x00", SW_WRONG_LENGTH),
             ("NOP with 255 bytes", INS_NOP, 0, 0, bytes(255), SW_WRONG_LENGTH), ("NOP P1 = 1", INS_NOP, 1, 0, b"", SW_WRONG_P1P2),
             ("GET_PUBKEY P1 = 1", INS_GET_PUBKEY, 1, 0, b"", SW_WRONG_P1P2),
             ("GET_PUBKEY with data", INS_GET_PUBKEY, 0, 0, bytes(5), SW_WRONG_LENGTH),
             ("GET_STATS P2 = 1", INS_GET_STATS, 0, 1, b"", SW_WRONG_P1P2),
             ("GET_STATS with data", INS_GET_STATS, 0, 0, bytes(255), SW_WRONG_LENGTH),
             ("GET_SIG P2 = FF", INS_GET_SIG, 0, 0xFF, b"", SW_WRONG_P1P2), ("GET_SIG with data", INS_GET_SIG, 0, 0, bytes(5), SW_WRONG_LENGTH),
             ("GET_SIG chunk 19", INS_GET_SIG, 19, 0, b"", SW_WRONG_P1P2),
             ("SIGN begin P2 = 1", INS_SIGN, 0, 1, bytes(32), SW_WRONG_P1P2), ("SIGN step P2 = 1", INS_SIGN, 1, 1, b"", SW_WRONG_P1P2),
             ("SIGN P1 = 2", INS_SIGN, 2, 0, bytes(32), SW_WRONG_P1P2), ("SIGN begin 33 bytes", INS_SIGN, 0, 0, bytes(33), SW_WRONG_LENGTH),
             ("KEYGEN begin with a seed and P2 = 1", INS_KEYGEN, 0, 1, bytes(36), SW_WRONG_LENGTH),
             ("KEYGEN begin P2 = 2", INS_KEYGEN, 0, 2, b"", SW_WRONG_P1P2), ("KEYGEN begin 35 bytes", INS_KEYGEN, 0, 0, bytes(35), SW_WRONG_LENGTH),
             ("KEYGEN step P2 = 1", INS_KEYGEN, 1, 1, b"", SW_WRONG_P1P2), ("KEYGEN status with data", INS_KEYGEN, 2, 0, b"\x00", SW_WRONG_LENGTH),
             ("KEYGEN status P2 = 1", INS_KEYGEN, 2, 1, b"", SW_WRONG_P1P2), ("KEYGEN P1 = 3", INS_KEYGEN, 3, 0, b"", SW_WRONG_P1P2),
             ("SET_STATE P1 = 1", INS_SET_STATE, 1, 0, b"\x00\x01", SW_WRONG_P1P2), ("SET_STATE 3 bytes", INS_SET_STATE, 0, 0, bytes(3), SW_WRONG_LENGTH),
             ("RESET P2 = 1", INS_RESET, 0, 1, b"RESET", SW_WRONG_P1P2), ("RESET wrong word", INS_RESET, 0, 0, b"XESET", SW_WRONG_LENGTH),
             ("BENCH permutations with P2 = 1", INS_BENCH, 0, 1, bytes(4), SW_WRONG_P1P2), ("BENCH mode 21", INS_BENCH, 21, 0, bytes(4), SW_WRONG_P1P2),
             ("BENCH mode 18 with P2 = 1", INS_BENCH, 18, 1, bytes(4), SW_WRONG_P1P2), ("BENCH mode 19 with P2 = 3", INS_BENCH, 19, 3, bytes(4), SW_WRONG_P1P2),
             ("BENCH mode 6 (no generic path) with P2 = 1", INS_BENCH, 6, 1, bytes(4), SW_WRONG_P1P2),
             ("BENCH mode 9 (no generic path) with P2 = 1", INS_BENCH, 9, 1, bytes(4), SW_WRONG_P1P2),
             ("BENCH F with P2 = 2", INS_BENCH, 1, 2, bytes(4), SW_WRONG_P1P2),
             ("BENCH NVM size class 3", INS_BENCH, 4, 3, bytes(4), SW_WRONG_P1P2), ("BENCH 3 bytes", INS_BENCH, 0, 0, bytes(3), SW_WRONG_LENGTH)]
    bad = [(n, f"{sw_of(lambda: app.apdu(ins, p1, p2, data)):04X}") for n, ins, p1, p2, data, want in cases
           if sw_of(lambda: app.apdu(ins, p1, p2, data)) != want]
    check(f"strict P1 / P2 / length on every command: {len(cases)} malformed APDUs refused with 6A86 or 6700, "
          "the key and the state unchanged", not bad and (app.info(), app.stats()["state_keccak"]) == before, str(bad))
    out = [app.bench(BENCH_NVM, 3, p2)[0] for p2 in (0, 1, 2)]
    check("BENCH NVM writes (1, 512, 16,384 bytes) answer the count and no byte of flash; the key and the state unchanged",
          all(o == (3).to_bytes(4, "big") + bytes(12) for o in out) and (app.info(), app.stats()["state_keccak"]) == before,
          str([o.hex() for o in out]))


def phase4(app: PocApp, record: dict):
    """The state page of the NVM image was overwritten with zeros (speculos_poc.sh): review R5 / F1."""
    info = app.info()
    check("state page all zero (epoch-0 key): the key loads, the state is NOT consistent",
          info["key_status"] == 2 and not info["state_ok"] and app.pubkey().hex() == KEY["public_key"])
    v = SIGS["s0"]
    check("state page all zero: SIGN begin is refused with B002, with host randomness or the app's own",
          sw_of(lambda: app.apdu(INS_SIGN, 0, 0, bytes.fromhex(v["message"]) + bytes.fromhex(v["test_rnd_seed"]))) == SW_STATE
          and sw_of(lambda: app.apdu(INS_SIGN, 0, 0, bytes.fromhex(v["message"]))) == SW_STATE
          and sw_of(lambda: app.apdu(INS_GET_SIG, 0)) == SW_SEQUENCE)
    record["zeroed_state_page"] = {"state_ok": info["state_ok"], "sign": "B002"}


def phase1(app: PocApp, record: dict):
    info = app.info()
    print(f"INFO: {info}")
    check(f"INFO: version, P99r parameters, test-mode build, layout {KEY['layout']}",
          info["params_hex"] == KEY["enc"][:32] and info["test_mode"] and info["params"]["secret_layout"] == KEY["layout"])
    app.reset()
    info = app.info()
    check("after RESET: no key", info["key_status"] == 0 and info["state_count"] == 0)
    check("no key: GET_PUBKEY and SIGN are refused (6985)",
          sw_of(app.pubkey) == SW_NO_KEY and sw_of(lambda: app.apdu(INS_SIGN, 0, 0, bytes(32))) == SW_NO_KEY)
    check("a test build refuses to make a key from the device's random generator (B006): still no key",
          sw_of(lambda: app.apdu(INS_KEYGEN, 0, 0)) == SW_NOT_TEST_MODE and app.info()["key_status"] == 0)
    first = app.keygen_begin(bytes.fromhex(KEY["seed"]), KEY["epoch"])
    log = app.keygen_run(first, max_steps=CUT_AFTER_SLICES - 1)
    check(f"key generation begun: {len(log)} slices done, still running at kept leaf {log[-1]['next_rank']}",
          log[-1]["more"] and len(log) == CUT_AFTER_SLICES and app.info()["keygen_running"])
    record["keygen_part1"] = {"apdus": len(log), "permutations": log[-1]["perms_total"],
                              "next_rank": log[-1]["next_rank"], "slice_permutations": [x["perms"] for x in log]}
    print("      (the emulator is stopped here, in the middle of the key generation)")


def phase2(app: PocApp, record: dict):
    info = app.info()
    p1 = record["keygen_part1"]
    check(f"after the restart: key generation running, checkpoint at kept leaf {info['keygen_next_rank']}",
          info["key_status"] == 1 and info["keygen_running"] and info["keygen_next_rank"] == p1["next_rank"])
    t0 = time.perf_counter()
    log = app.keygen_run(app.keygen_status())[1:]
    dt = time.perf_counter() - t0
    pk = app.pubkey()
    check("key generation resumed from the NVM checkpoint: public key = the vector's", pk.hex() == KEY["public_key"])
    slices = p1["slice_permutations"] + [x["perms"] for x in log]
    # The first APDU holds phase A (208) and the first slice; a resume derives the key again (3).
    tree = sum(slices) - 208
    want_tree = sum(KEY["keygen_perms"][p] for p in ("keygen_leaves", "keygen_nodes", "keygen_surrogates",
                                                     "keygen_recheck"))
    n_recheck = KEY["keygen_recheck_slices_at_11600"]
    check(f"key generation: {len(slices)} APDUs ({len(slices) - n_recheck} tree slices, {n_recheck} of the re-check "
          f"of the stored caches), {sum(slices):,} permutations, largest APDU {max(slices):,}",
          len(slices) == KEY["keygen_slices_at_11600"] + n_recheck and tree == want_tree
          and slices[-n_recheck:] == KEY["keygen_recheck_slice_list"]
          and max(slices[1:]) == KEY["keygen_max_slice"] and sum(slices) == KEY["keygen_perms_total"])
    info = app.info()
    check("key ready: epoch 0, state count 0, state consistent",
          info["key_status"] == 2 and info["epoch"] == 0 and info["state_count"] == 0 and info["state_ok"])
    record["keygen"] = {"apdus": len(slices), "permutations": sum(slices), "largest_apdu_permutations": max(slices),
                        "interrupted_after_apdus": len(p1["slice_permutations"]), "emulated_wall_s_part2": round(dt, 2)}
    run_sign(app, "s0", record)
    run_sign(app, "s1", record)
    print("      (the emulator is stopped here, with a key and two used leaves)")


def phase3(app: PocApp, record: dict):
    info = app.info()
    check("after the restart: key ready, state count 2 (the state survived)",
          info["key_status"] == 2 and info["state_count"] == 2 and info["state_ok"]
          and app.pubkey().hex() == KEY["public_key"])
    check("GET_SIG without a signature is refused", sw_of(lambda: app.apdu(INS_GET_SIG, 0)) == SW_SEQUENCE)
    check("SIGN step without begin is refused", sw_of(lambda: app.apdu(INS_SIGN, 1)) == SW_SEQUENCE)
    run_sign(app, "s2", record)
    run_sign(app, "s512", record, preload=512)
    run_sign(app, "s1023b", record, preload=1023)
    run_sign(app, "s1022", record, preload=1022)
    # The leaf s1022 signed has a tag: the coin accepts it, the tag matches, the signature is released.
    if HAS_REUSE:
        run_sign(app, "s1023_reuse_tagged", record)
        check("s1023_reuse_tagged: a reused leaf, the counter and chain values of s1022 again",
              SIGS["s1023_reuse_tagged"]["trace"]["reused_leaf"] and app.stats()["reused"] == 1
              and app.stats()["rank"] == SIGS["s1022"]["trace"]["rank"])
    run_sign(app, "s1023", record)
    rf = VEC["refusal"]
    before = app.stats()["state_keccak"]
    sw = sw_of(lambda: app.apdu(INS_SIGN, 0, 0, bytes.fromhex(rf["message"]) + bytes.fromhex(rf["test_rnd_seed"])))
    check("refusal at 1,024: SIGN begin answers B001, the state is unchanged, the old signature is gone",
          sw == SW_EXHAUSTED and app.info()["state_count"] == 1024 and app.stats()["state_keccak"] == before
          and sw_of(lambda: app.apdu(INS_GET_SIG, 0)) == SW_SEQUENCE)
    record["refusal"] = {"state_count": 1024, "status_word": f"{sw:04X}"}
    # A preloaded leaf has no tag: the coin accepts it, it is skipped, the grind moves on.
    if HAS_REUSE:
        run_sign(app, "s1023_tagless_skip", record, preload=1023)
    strict_apdus(app)
    # A signature begun and abandoned leaves no signature to read; a new begin starts over.
    v = SIGS["s1023b"]
    app.set_state(1023)
    app.apdu(INS_SIGN, 0, 0, bytes.fromhex(v["message"]) + bytes.fromhex(v["test_rnd_seed"]))
    app.apdu(INS_SIGN, 1)
    check("GET_SIG during signing is refused", sw_of(lambda: app.apdu(INS_GET_SIG, 0)) == SW_SEQUENCE)
    if app.info()["state_count"] != 1023:
        # The abandoned step already accepted a leaf and wrote the state (a short grind: the
        # layout-3 key's s1023b takes 1,044 attempts): the preload again, as before that step.
        app.set_state(1023)
    r = app.sign(bytes.fromhex(v["message"]), bytes.fromhex(v["test_rnd_seed"]), budget=5000)
    check("a signature abandoned after one step, then signed again in steps of 5,000: the vector's bytes",
          r["signature"].hex() == v["signature"], f"{len(r['apdus']) - 1} steps")
    check("the test-mode flag is set in INFO (a test build must not hold a real key)",
          bool(app.info()["flags"] & FLAG_TEST_MODE))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--phase", type=int, choices=[1, 2, 3, 4], required=True)
    ap.add_argument("--json", default=None, help="record file, read and extended by each phase")
    ap.add_argument("--port", type=int, default=None)
    args = ap.parse_args()
    path = pathlib.Path(args.json) if args.json else None
    record = json.loads(path.read_text()) if path and path.exists() and args.phase > 1 else {}
    dev = Speculos(args.port)
    app = PocApp(dev, timeout_s=3600)
    name, version = dev.running_app()
    print(f"== phase {args.phase}: app '{name}' {version}")
    check("the app's name is the test build's (\"leanSPHINCS TEST\")", name == APP_NAME_TEST, name)
    {1: phase1, 2: phase2, 3: phase3, 4: phase4}[args.phase](app, record)
    dev.close()
    record["note"] = "Speculos on a host CPU: permutation and APDU counts are the app's; seconds are NOT device times"
    if path:
        path.write_text(json.dumps(record, indent=1) + "\n")
    print(f"speculos_poc phase {args.phase}: {N_CHECKS} checks passed")


if __name__ == "__main__":
    main()
