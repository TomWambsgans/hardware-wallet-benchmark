# Device results (Ledger Nano S+, firmware 1.6.1, USB)

Every file here was measured on the user's device; nothing here comes from an emulator. Which
binary each run used, and what it showed:

- `../../results/nanosp.json`, `../../results/usb-nanosp.json` (at the repository root): the base app
  (before this PoC): Keccak-256 rate and the USB round trip.
- `../../results/trezor-safe3.json`: the Trezor Safe 3 comparison of the base app.
- `poc-nanosp.json` (2026-11-11, 14:46 and 15:21; earlier run in `meta_earlier_runs`): app 0.2.0,
  TEST build, secret layout 2, second version of the permutation (the uncapped 0.2.0 build, no
  longer loadable): bare permutation 162.5 us, key generation 102.3 s in 51 APDUs, 50 signatures
  at s = 1,023 in 11.91 s mean (5,836 permutations/s in signing), NVM 2.5 ms a page, one APDU of
  63.9 s answered (M1), and after the reinstall the key and state were erased (M5).
- `poc-perm-nanosp.json` (2026-11-11, 17:20): the WITHDRAWN test build of 15:28 (BENCH modes 33 to
  60): permutation variants (none faster than the second version's 162.7 us except the state in a
  global, 159.5 us) and the cycle probes; its last row, mode 48 (code run from RAM), failed with a
  USB read error, and the device then wiped itself (SAFETY.md, "Incident"). Kept as a record only.
- `session-0.2.2/` (2026-11-12, `scripts/device-session.sh` of app 0.2.2; three logs, the second
  is the load prompt answered with something other than "yes", which stopped the session before
  anything was sent):
  - `v3a-layout3.json`: app 0.2.2, TEST build, layout 3, signer on the keccak-v3a permutation
    (`dist/leansphincs-poc-test-layout3-v3a.apdu`, `2114076d...`): v3a 167.0 us against the
    second version's 162.5 us in the same app (v3b 159.5 us, base 163.0 us), the probes (a
    rotated operand written by the previous instruction costs one cycle), key generation 93.5 s,
    50 signatures in 11.61 s mean (5,795/s), M1 up to 31.9 s at the app's cap. Conclusion: v3a
    is slower than the second version; v3 was removed in 0.3.0.
  - `v2-layout3.json`: app 0.2.2, TEST build, layout 3, second version
    (`dist/leansphincs-poc-test-layout3.apdu`, `b207386b...`): key generation 90.8 s (47 APDUs,
    528,874 permutations), 50 signatures at s = 1,023 in 11.29 s mean (p99 and max 22.28 s),
    5,957 permutations/s in signing, every signature verified. The winning configuration:
    app 0.3.0 is this code minus v3, with layout 3 as the default.

New sessions of app 0.3.0 write to `session-0.3.0/` (DEVICE-SESSION.md).
