[English](S18-tfy-gate5-accessor-fix.md) | [简体中文](S18-tfy-gate5-accessor-fix_ZH.md)

# S18 device gate: gate #5 with the presence-aware tag-sweep accessor fix — pass-2 poison closed, pass-1 open

Run 2026-11-16 ~01:05 (boot #5; cold power-cycle by the user ~00:55,
uptime 65 s verified at setup). Commit `5f6d604` plus three uncommitted
working-tree series and the accessor-fix batch. Binary:
`build/native/ghostlock` md5 `a5db3b41cff586441c0370c6d049e9d5` (the
accessor-fix build; the pre-fix anchor is `data/gate4_binary.elf` md5
`dc407394…`; `cmp_disasm` vs that anchor is 6/6 shape-identical, only
annotation shifts — the `multicast_{owner,waiter}_worker` pair is inlined
in every available binary so `cmp_disasm` prints `MISSING×2`/`FAIL` by
construction, judged on the 6 comparable functions).

Profile `tfy-profile.bin` md5 `79062da86448ae7c4195443895dd515c`,
regenerated for this boot after re-measuring the slide:
`data/ips-gate5.txt` (4003 lines ip-only, md5 `729be980…`),
`analyze_slide.py` → X=`0xffffff94cd080000` fit 101/124 (81%, +10 pp over
the second candidate), S=`0x14c5000000` (≡0 mod 2 MiB),
`kernel_phys_load=0x154d080000`. Byte-diff vs the pre-gate profile
(`data/tfy-profile-preGate5.bin`, md5 `7e19af8b…`) is exactly 3 bytes at
`0x3d6` — the low bytes of `kernel_phys_load` (`1d 77 14` → `15 4d 08`,
i.e. `0x1d77480000` → `0x154d080000`); `adjust=0`, `tag_sweep=0`,
T=2048 byte-identical, verified with `profile_dump` on both ends (raw 0,
present=1 for all three TFY fields).

## Device and entry point

- Honor X8 (TFY-LX3), kernel `4.19.157-perf+`, SELinux Enforcing,
  `perf_event_paranoid=-1`, uid 2000 (`u:r:shell:s0`), NoNewPrivs=0,
  seccomp=0, KernelSU absent from `/proc/modules`, `/sys/fs/pstore` empty
  before and after.
- Native binary from adb shell: `./ghostlock --load-prebuilt-profile
  tfy-profile.bin` (home `/data/local/tmp`; no `GHOSTLOCK_HOME` — cosmetic,
  as in S17).

## Result

FAIL (clean). rc=1. No panic, no reboot (uptime continuous 65 s → 148 s
across the run), pstore empty, SELinux still Enforcing. Duration ~16 s
(4 attempts, `heap spray failed` → `W1 … route failed; backing off` →
`Write 1 failed`).

**Accessor-fix prediction: CONFIRMED.** All 4 attempts leak
`mm_struct leaked=0xffffffffffffffff` (pass-1 miss) — and the whole log
contains **zero** leaks with a non-`0xff` top byte (`grep -c 0xf2` → 0):
pass-2 stayed disarmed with profile `tag_sweep=0`, exactly what the
presence-aware read (`TargetProfile::kernelsnitch_leak_tag_sweep()`,
bypassing `symbol_u64`'s 0-collapse) was built to guarantee. The gate #3/#4
`0xf2…` pass-2 poison symptom is gone. Item 7 of the v10 handoff
(accessor 0-collapse armed pass-2) is closed by this gate.

**Pass-1: OPEN — the model question is now the only question.** The
runtime found fresh colliders on this boot (early collision screen
`3/3`, `7/3`, `5/3`, `7/3` at 37%) — the collision oracle works — yet
the pass-1 sweep missed in 4/4, replicating gate #4 on a fresh boot with
the fixed binary. This is the runtime arm of the v10 three-way
contradiction (device causal ∧ binary audit ×3 ∧ solver UNSAT): the same
session's runtime instrumentation (`ks_probe` P3 0 hits/330.3 M,
`mini_check` P5b UNSAT over the full 288 GB identity window, positive
path re-validated end-to-end) says no `mm` in the window satisfies the
13-restriction conjunction that the device's drain/repile evidence says
the real one does. Next discriminator per plan: implementation-level —
the repo leak's sweep lattice/geometry (dense-64/stride) vs the
`ks_probe` simulation, same oracle, same process.

## Logs

- `data/gate5.log` (4963 B, 82 lines), `data/gate5.rc` (`1`), pulled from
  `/data/local/tmp/gl-home/`.
- `data/ips-gate5.txt` (76066 B) — this boot's slide measurement.
- `data/tfy-profile-preGate5.bin` — pre-gate profile anchor (byte-diff
  source). No `Download/ghostlock-debug-log/<time>/` run: native entry,
  not the app.

## Change description

Gate #5 under the v4 gate protocol (cold power-cycle, fixed CPU pair,
single route, KernelSU unloaded). Validates the accessor-fix batch
(presence-aware `kernelsnitch_leak_tag_sweep` profile read: 0 is a real
value, not "unset") end to end on the device:

1. Pass-2 stays disarmed at runtime with profile `tag_sweep=0` — no
   tag-sweep pass, no tagged leak, no `0xf2` top byte, no poison-driven
   payload acceptance, no panic.
2. The pre-gate ↔ gate log deltas are exactly the per-boot slide
   (`kernel_phys_load` 3 bytes) — the profile regeneration protocol
   holds on a second boot.
3. Pass-1 miss (4/4, `-1`) reproduces on a fresh boot — the open
   question narrows to the pass-1 sweep implementation vs the runtime
   oracle (v10 TODO discriminators; implementation-level next).

Post-gate verification: `make -C src native-host-tests` (all passing
except the pre-existing x86 `tcp_zerocopy_route_test`), NDK build 0
warnings, `make -C src lint-tidy` rc=0, 0 findings (same tree as the v10
session, re-run same day); logs `data/host-tests-gate5.log`,
`data/lint-tidy-gate5.log`.