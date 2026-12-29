[English](kernelsnitch-leak-tag-sweep-plan.md) | [简体中文](kernelsnitch-leak-tag-sweep-plan_ZH.md)

# Plan for the `kernelsnitch_leak_tag_sweep` profile field (2026-11-15)

## Current state and baseline

- Branch `main` at `5f6d604` ("profiles: add 6.1.138-android14-11-g7b9e94e37cfa-mi
  (Xiaomi Pad 7 Pro)"), worktree dirty with two uncommitted series: the
  TFY-LX3 port (patches 1–9) and the `futex_hash_initval_adjust` batch
  (plan: `futex-hash-initval-adjust-plan.md`). No binary of this series has
  passed a device gate yet.
- Triggering device: HONOR TFY-LX3 (TFY-L33CQ), SM6225, `4.19.157-perf+`,
  SELinux Enforcing, uid 2000 shell. Boot measured 14-Nov ~19:06; uptime
  re-checked 2026-11-15 (same boot, no reboot).
- v4 session results (recorded in `<repo>/handoff.md`):
  vendor hash = family A = upstream EXACT, re-verified twice against fresh
  disasm (the v3 "vendor drops the jhash2 length term" theory was a constant
  misread: `movz 0xbeff + movk 0xdead` = `0xdeadbeff` = `0xdeadbeef + 16`
  = upstream exact); key.mm stored raw; `+0x610 = offsetof(task_struct,
  mm)`; `PAGE_OFFSET = 0xffffffc000000000` in-binary; table size T = 2048.
  The TFY profile `futex_hash_initval_adjust` was corrected `16 → 0` this
  session (2026-11-15), closing the v4 TODO #2.
- Host solver repro (this session, first hand; logs
  `<repo>/data/fit2_abcd.log`, `fit2_p.log`, `mini64.log`,
  `mini8.log`): `oracle_fit2` A/B/C/D 196/196 variants and P-mode 48/48
  permutations produce no solution; `mini_check` stride 64 and stride 8
  produce no solution; oracle lineage verified clean (phone `md5` == local,
  `b49c8eab…`). The phase-2 void is real and reproducible.
- Device gate #3 autopsy (`<repo>/data/gate3.log`):
  attempt 1 `mm_struct leaked=0xffffffffffffffff` (the v3 profile hashed with
  `adjust = 16`, so every predicted bucket was wrong and the real `mm`
  could not match); attempt 2 `mm_struct leaked=0xf2ffff8f10839e00` — a
  pass-2 tag-sweep false positive (top-nibble tag 2) — then "payload ready",
  panic.

## Evidence and root cause

- `context_scan` runs two leak passes: pass 1 (`try_canonical`, top nibble
  `0xf`) and pass 2 (`sweep_tags`, top nibbles `0x0`–`0xe`) over the same
  identity window, both capped at `min(g_direct_map_end, IDENTITY_END)`.
- On this kernel an `mm_struct` is allocated from the `mm_struct` slab
  cache (HW cache-line aligned) and therefore direct-mapped: its top nibble
  is already canonical, and pass 1 covers the entire ceiling. Pass 2 can
  add no true positive on this device.
- A pass-2 "hit" is by construction a false positive of the bucket
  predicate: window ≈ 6 GB / `mm_struct_sz` ≈ 960 → ~6.7M candidates × 14
  tags ≈ 94M, each matching `collisions−1 = 3` independent 11-bit bucket
  checks ≈ 2^-33 ⇒ ≈ 1–6% garbage per attempt. Gate #3 attempt 2 drew one
  within a single attempt and stored it as `ks->mm_struct`.
- The poison then flows into `prepare_kernel_page` (page-table manipulation
  at the garbage address) and panics. Pass 2 is pure poison on TFY.

## Goals and constraints

1. Add `kernel.kernelsnitch_leak_tag_sweep` (GLK1 v2 `kernel` section,
   u64; absent ⇒ `1` = upstream semantics): `0` skips the tag-sweep pass in
   `context_scan`.
2. Set the TFY profile (`gen_tfy_profile.py`) to `0`.
3. Record the v4 `adjust = 0` finding in the native comments that still
   state the dead v3 theory (comment-only, no behavior change).

Non-goals:

- No wire/version change (v2 keys are additive, presence-by-key).
- No Kotlin change: `kernel` section keys are native-only today, same as
  `futex_hash_table_size`.
- No change to collision discovery, pass-1 semantics, waiter/PI/race
  logic, or the 8 attack functions.

Constraints:

- `kernelsnitch/` is upstream-ported code: the change is one branch around
  an existing pass, behind an explicit profile field, defaulting to
  upstream behavior.
- The field must live in the mmap-shared `kernelsnitch_shared_state`
  (parent runs `context_init`, forked leak child runs `context_scan`; both
  processes come from the same binary, so the layout change is internal to
  one build).

## Change list

| File | Change | Reason |
|---|---|---|
| `src/core/kernelsnitch/kernelsnitch.h` | shared state member `uint32_t kernelsnitch_leak_tag_sweep`; `context_init` parameter `size_t __kernelsnitch_leak_tag_sweep = 1` (stored, default 1 = upstream); verbose parameter print gains the value; `context_scan` gate `if (!ks->found && ks->kernelsnitch_leak_tag_sweep)` around the pass-2 call; `KernelSnitchOwner::create` forwarding parameter; docstrings; replace the stale `adjust = 16` docstring claim with the v4 finding | gate the poison pass; document the truth |
| `src/core/profile/model.h` | `KernelMisc` gains `std::optional<uint64_t> kernelsnitch_leak_tag_sweep;`; replace the stale `16 on this device` comment | profile key |
| `src/core/profile/binary.cpp` | `OPT("kernelsnitch_leak_tag_sweep", misc.kernelsnitch_leak_tag_sweep)` beside `futex_hash_initval_adjust` | decode |
| `src/core/profile/accessors.hpp` | `kernelsnitch_leak_tag_sweep()` returning `value_or(1)` (absent ⇒ upstream) | default |
| `src/core/support/util.cpp` | pass `ghostlock::profile::kernelsnitch_leak_tag_sweep()` to `KernelSnitchOwner::create` | wiring |
| `src/core/tests/profile_test.cpp` | range/default vectors: key absent ⇒ accessor returns 1; key set to 0 ⇒ 0 | range test |
| `gen_tfy_profile.py` (host tooling, outside the repo) | add `kernelsnitch_leak_tag_sweep: 0` to `kernel_misc` + evidence comment | TFY profile |

## Data-flow/control-flow differences

Leak phase (`context_scan`), before and after:

```mermaid
flowchart LR
  subgraph before["before (upstream)"]
    A1["pass 1: canonical (tag 0xf)"] --> B1{"found?"}
    B1 -- "no" --> C1["pass 2: sweep tags 0x0–0xe"] --> D1[("mm / −1")]
    B1 -- "yes" --> D1
  end
  subgraph after["after (this batch)"]
    A2["pass 1: canonical (tag 0xf)"] --> B2{"found?"}
    B2 -- "no" --> E2{"leak_tag_sweep?"}
    E2 -- "1 (upstream, absent)" --> C2["pass 2: sweep tags 0x0–0xe"] --> D2[("mm / −1")]
    E2 -- "0 (TFY)" --> D2
    B2 -- "yes" --> D2
  end
```

Invariants: key absent ⇒ byte-identical upstream behavior; collision
discovery, pass-1 range, and the found/not-found state machine unchanged;
`context_scan` return contract unchanged.

## Compatibility and rollback

All existing profiles lack the key ⇒ behavior unchanged. Rollback = revert
the field, accessor, gate, and the profile value; no wire migration. The
shared-state layout change is internal to one build (owner + leak child are
the same binary).

## Verification matrix

| Check | Method | Pass condition |
|---|---|---|
| Host fixed vectors | `make -C src native-host-tests` | all tests pass, including the new default/range vectors |
| Lint | `make -C src lint-tidy` | 0 findings |
| NDK build | `make -C src ghostlock` | 0 warnings |
| Attack-shape proof | regenerate the clean-HEAD baseline (git worktree at `5f6d604` → build → save outside `build/`; `build/native/ghostlock` of 2026-11-14 already contains the futex batch, so it is NOT pre-batch), then `python3 tools/cmp_disasm.py <baseline> build/native/ghostlock` | 8/8 IDENTICAL (strict) or reviewed annotated differences; none of the 8 call kernelsnitch |
| Device gate #4 | cold boot, per `<repo>/handoff.md` TODO | leak `mm ≠ −1` with tag sweep skipped, W1 `getenforce`=Permissive, W2 `.ghostlock_root.log` uid=0 |

## Results (2026-11-15)

- NDK build `rc=0`, 0 warnings; `lint-tidy` `rc=0`, 0 findings.
- Host tests: 26/26 runnable tests pass (`make -k` + manual run). `native-host-tests` fails to BUILD `tcp_zerocopy_route_test` on the x86 host — PRE-EXISTING on clean HEAD `5f6d604` (aarch64 `yield` asm in `tcp_zerocopy_route.cpp:47`; confirmed identical in the baseline worktree). Not a regression of this batch; do not chase.
- Attack shape: this batch was isolated by comparing against the gate #3 binary (futex batch, pre-tag-sweep; pulled from the phone to `data/gate3_binary.elf`, md5 `7952e42d…`) AND the clean-HEAD baseline (`data/baseline_5f6d604.elf`, md5 `0e593008…`). All 6 present functions: identical instruction counts, zero SHAPE-DIFF, LAYOUT-SHIFT only (annotated absolute address operands differing: 1/19/8/8/9/3). Operand-level review of `owner_thread`: pure relocation — intra-branch `+offset` annotations identical on both sides, PLT stubs uniformly shifted, globals/string literals relocated, no instruction added/removed/reordered. This is a reviewed annotated difference per the AGENTS.md standard, not a strict-IDENTICAL pass.
- The 2 multicast workers report MISSING in BOTH binaries (not emitted in this configuration); not a regression.
- TFY profile regenerated with the field: `data/tfy-profile.bin`, md5 `d9f75cc0…` (field `kernelsnitch_leak_tag_sweep = 0`, `futex_hash_initval_adjust = 0`).

## Explicit preservation

- `kernelsnitch/` upstream logic: the gate wraps `__run_mm_leak_pass`; no
  rewrite, no renames, no reordering.
- Collision discovery (`find_collisions`), pass-1, `context_result`, and
  cleanup APIs unchanged.
- Kotlin v1 conversion (`LegacyProfileConverter.kt`) untouched.
- `futex_hash` semantics untouched by this batch (the adjust VALUE comes
  from the profile, already corrected to 0 in `gen_tfy_profile.py`).

## Progress

- [x] Plan approved by the user
- [x] Native field + gate + docstring corrections
- [x] Profile plumbing + test vectors
- [x] `gen_tfy_profile.py` value
- [x] host-tests / lint / NDK build
- [x] `cmp_disasm` vs baseline: reviewed annotated differences (relocation-only; see Results)
- [ ] Device gate #4 (cold)