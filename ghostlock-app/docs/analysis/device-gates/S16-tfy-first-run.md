[English](S16-tfy-first-run.md) | [简体中文](S16-tfy-first-run_ZH.md)

# S16 device gate: first TFY run of the futex initval adjust batch (select_stack), FAIL

Run 2026-11-14 ~19:00. ID proposed 2026-11-15: this clone has no local gate
history (upstream chain S04–S15 / CPP00–CPP17 / U01 / NSFUNC / NSMOD / NSMOD2 /
PROFILE-\* is not in this clone), so S16 continues the S family as a fresh ID.
Commit `5f6d604` (`profiles: add 6.1.138-android14-11-g7b9e94e37cfa-mi (Xiaomi Pad 7 Pro) (#857)`)
plus uncommitted working-tree series (TFY patches 1–9 and the
`futex_hash_initval_adjust` batch; the `kernelsnitch_leak_tag_sweep` batch did
not exist yet — that is 3 series uncommitted as of 2026-11-15). Binary anchor:
`data/gate3_binary.elf`, md5 `7952e42da8b45524d347d8b6f2d4c4b5`, pulled from the
phone.

## Device and entry point

- Honor X8 (TFY-LX3), kernel `4.19.157-perf+`.
- Native `ghostlock` binary from adb shell, uid 2000 (`u:r:shell:s0`),
  SELinux Enforcing (`enforce=1`), NoNewPrivs=0, seccomp=0. Home
  `/data/local/tmp/gl-home`; root script `/data/local/tmp/gl-home/.ghostlock_root.sh`.
- Profile `tfy-profile.bin` (T=2048) with `futex_hash_initval_adjust=16` —
  the wrong value (vendor family A equals upstream, so the correct value is 0).
- Boot slide `S=0x13eea00000`, `kernel_phys_load=0x1476a80000`; boot uptime
  ~7.2 days (`boot_ms=621662392`) — not a cold boot.

## Result

FAIL. No route_done, no root child, no handoff.

- `prepare_kernel_page` attempt 1/4: pass-1 mm leak `-1` — expected with the
  rotten hash model `adjust=16`.
- Attempt 2/4: pass-2 tag-sweep accepted garbage `0xf2ffff8f10839e00` (tag 2)
  → `payload ready` → `prepare_kernel_page ok attempt=2` → heap spray done at
  T+45379 ms → **panic on the first W1 write** → reboot (~19:00).
- Impact: kernel panic + reboot; run ~46 s up to the panic.
- Root cause: the pass-2 tag-sweep (upstream helper for VA48/x86, where tags
  `d14 != f`) is poison on VA39: with pass-1 failing, it accepts garbage at
  ~1–6 % per attempt → payload over an invalid address → panic on the first
  write. The rotten `adjust=16` profile value made pass-1 fail, which armed
  pass-2. Not an environment/timing panic (`KERNEL-PANIC-01`): the garbage
  value is present in the log.
- Action items:
  1. L-amendment `kernelsnitch_leak_tag_sweep` (default 1 = upstream, 0 on
     TFY) to gate the second `__run_mm_leak_pass(ks, 0, 1)` of `context_scan`.
     Implemented and verified after this gate.
  2. Regenerate the profile with `adjust=0` (family A ≡ upstream, disasm
     verified twice). Done, md5 `d9f75cc0…`.
  3. Treat any pass-2 value as garbage on this device.

## Logs

- `data/gate3.log` (4130 B; pulled from `/data/local/tmp/gl-home/gate3.log`).
  Ends at "heap spray done": the panic cut the capture, so the W1 route lines
  are not in the log.
- No `Download/ghostlock-debug-log/<time>/` run: this gate ran the native
  binary directly, not through the app.

## Change description

First device run of the TFY-patched binary (patches 1–9 +
`futex_hash_initval_adjust`). Verified working: profile load, slide handling
(`kernel_phys_load=0x1476a80000`), CPU pair pinning (main=0 consumer=1), mm
spray + kernelsnitch readiness, and real futex collisions (`futex collisions
found`, screen 6–7/3 at 37%). Failed: the leak stage — pass-1 with the rotten
hash model, then pass-2 poison. This gate produced the pass-2 poison finding
that gated the `kernelsnitch_leak_tag_sweep` L-amendment.