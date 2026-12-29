[English](S17-tfy-cold-run-adjust0-tagsweep0.md) | [简体中文](S17-tfy-cold-run-adjust0-tagsweep0_ZH.md)

# S17 device gate: cold run with corrected model adjust=0 and tag_sweep=0 (select_stack), FAIL

Run 2026-11-15 ~22:10. ID proposed 2026-11-15: no local gate history in this
clone (see S16). Commit `5f6d604` (`profiles: add 6.1.138-android14-11-g7b9e94e37cfa-mi (Xiaomi Pad 7 Pro) (#857)`)
plus three uncommitted working-tree series (TFY patches 1–9,
`futex_hash_initval_adjust`, `kernelsnitch_leak_tag_sweep`). Binary anchor:
`data/gate4_binary.elf`, md5 `dc407394391d41a26e0b588b4b27bafe` (the current
`build/native/ghostlock`, persisted before any rebuild). Profile
`tfy-profile.bin` md5 `7e19af8bfd1410688e2ed13053505db3`, regenerated for this
boot; byte-diff vs the pre-gate profile (`data/tfy-profile-preGate4.bin`, md5
`d9f75cc0…`) is exactly 3 bytes at `0x3d6` — only the low bytes of
`kernel_phys_load` (`a8 76 14` → `48 77 1d`, i.e. `0x1476a80000` →
`0x1d77480000`); `adjust=0`, `tag_sweep=0`, T=2048 byte-identical.

## Device and entry point

- Honor X8 (TFY-LX3), kernel `4.19.157-perf+`.
- Cold boot 2026-11-15 ~22:07 by the user (uptime 57 s verified at setup;
  `boot_ms=168395` at exploit start). Single route select_stack, KernelSU
  absent from `/proc/modules`.
- Slide re-measured on this boot (mandatory per boot): `slide_leak` ip-only →
  `analyze_slide.py` → X=`0xffffff9cf7480000` (fit 98/122 = 80%, +13 pp over
  the second candidate; top clusters resolve to vendor symbols), S=`0x1cef400000`
  (≡0 mod 2 MiB). `kernel_phys_load=0x1d77480000`,
  `slide_logger=0xffffff9cf9b01e70`, `init_cred` alias `0xffffff9cf9b1a750`,
  W1 target `0xffffff9cfa481000`.
- Native `ghostlock` binary from adb shell, uid 2000 (`u:r:shell:s0`), SELinux
  Enforcing, NoNewPrivs=0, seccomp=0. Home `/data/local/tmp` (no
  `GHOSTLOCK_HOME`, so the root script went to `/data/local/tmp/.ghostlock_root.sh`;
  cosmetic — the script never ran).
- Profile params `adjust=0`, `tag_sweep=0` verified by md5 on both ends plus
  the byte-diff above. The params line does not print in this build:
  `verbose=0` is hardcoded in `KernelSnitchOwner::create`
  (`src/core/support/util.cpp:521`).

## Result

FAIL (clean). rc=1. No panic, no route_done, no root child, no handoff.

- 4/4 `prepare_kernel_page` attempts in ~107 s, then `heap spray failed` →
  `W1: SELinux attempt 1 route failed; backing off` → `Write 1 failed`.
  - Attempt 1: pass-1 mm leak `-1`.
  - Attempt 2: **pass-1 leaked `0xf2ffff9ad5a2e180`** (pass-2 disabled:
    `tag_sweep=0`, no tag-sweep value in the log) → `payload ready` →
    rejected by the pipeline's own page validation: `page ffffff9ad5a28000
    stores an even byte over selinux_state.initialized; taking another`.
    The pipeline normalizes the high byte (`0xf2` → candidate
    `0xffffff9ad5a2e180`, page `0xffffff9ad5a28000` = a plausible direct-map
    VA of this boot).
  - Attempts 3 and 4: mm leak `-1`.
- Impact: no panic, no reboot; device alive with uptime continuous,
  `/sys/fs/pstore` empty, `tainted=0`, SELinux still Enforcing. Duration
  ~2 min. `g4dump/` empty — expected: the dump is written by the root script
  at handoff, and no handoff occurred.
- Root cause: OPEN. The statically verified model (T=2048; `adjust=0`; hash
  family A ≡ upstream, disasm ×2; key layout mm@0 / address@8 / offset@16;
  `+0x610=offsetof(task_struct, mm)`; PAGE_OFFSET `0xffffffc000000000`
  in-binary; search spaces exhausted in v3 and reproduced first-hand in v5;
  data lineage md5-clean) does not deliver a functional mm at runtime. Two
  live hypotheses:
  - (b1) the runtime leak predicate differs from the static model — the
    rejected candidate carries the same high byte `0xf2` as the gate#3
    pass-2 poison (`0xf2ffff8f10839e00`), and the pipeline normalizes that
    byte instead of constraining it;
  - (b2) probe/oracle semantics differ from the runtime table structure.
  The mixed outcome (1/4 attempts leaked a candidate that the pipeline's own
  validation rejected) does not classify into the previous decision tree;
  the discriminant is runtime instrumentation.
- Action items:
  1. Runtime instrumentation (L-level, plan + approval before code):
     probe + leak in the same binary, same process, same mm — scan → leak →
     test the leaked mm directly against its own oracle (e.g. `/proc/self/`
     or the process pgd). It must answer: (a) does the pass-1 predicate ever
     fire on the real mm? (b) what is the candidate's `0xf2` high byte (tag
     encoding vs garbage — why it matches the pass-2 poison)? (c) does the
     probe→oracle semantics match what the leak assumes at runtime?
  2. Re-measure `table_probe2` (live stack, THRESH×8, md5 on stdout,
     drain/repile same-run) in the current boot — all prior probe/oracle/
     sweep data is from the 14-Nov boot slide.
  3. No gate #5 before the instrumentation closes the model question. If
     the direct test shows the leak gets the real mm but the walk/alias
     fails, the bug is in `prepare_kernel_page`, not in kernelsnitch.

## Logs

- `data/gate4.log` (5070 B), `data/gate4.rc` (`rc=1`), pulled from
  `/data/local/tmp/gl-home/`. `data/ips-gate4.txt` (4003 lines, ip-only) is
  this boot's slide measurement. No `Download/ghostlock-debug-log/<time>/`
  run: this gate ran the native binary directly, not through the app.

## Change description

Cold-boot full run under the v4 gate protocol (cold machine, fixed CPU pair,
single route, KernelSU unloaded). Verifies:

1. The `kernelsnitch_leak_tag_sweep` batch: `tag_sweep=0` disables pass-2 —
   no tag-sweep value anywhere in the log and no poison-driven payload
   acceptance. Gate#3's failure mode (pass-2 poison → panic) is closed.
2. The corrected model `adjust=0` plus the per-boot slide re-measurement
   protocol: the profile regenerated for this boot carries only the
   `kernel_phys_load` delta (3 bytes at `0x3d6`), and the run shows the new
   slide live (`kernel_phys_load=0x1d77480000`, aliases consistent with the
   re-measured X/S).
3. The runtime consequence: pass-1 now yields a candidate (1/4) that the
   pipeline's page validation rejects ⇒ the statically verified model does
   not yield a functional mm at runtime ⇒ opens the runtime-instrumentation
   track (v5 TODO #2, ratified here).

## Post-gate analysis note (2026-11-15, handoff v7)

Point 1 above is superseded: pass-2 DID run in this gate. The `0xf2…` leak is
a pass-2 tag-2 false positive (pass-1 forces bits 56-59 to `0xf`, so its
results always end in `0xff`; a tagged top byte is `0xf0|tag`). The profile
file carries `kernelsnitch_leak_tag_sweep=0` (parser verified on host), but
the accessor `profile::kernelsnitch_leak_tag_sweep()` routes through
`symbol_u64` (`runtime_struct_offsets.h:27`), which collapses an explicit 0
to the fallback 1, so `context_scan` armed pass-2 at runtime. The gate
exists in this binary (verified in `data/gate4-context-scan.disasm`:
conditional at `0x60754` on the field at offset `0x3c`); what reached it
was 1, not 0. Point 3 stands, sharpened: pass-1 with the corrected model
did not fire in any of the 4 attempts, which is the open question the
runtime instrumentation (ks_probe) must answer. The rejected-page byte
parity check is what kept this gate from panicking like S16.