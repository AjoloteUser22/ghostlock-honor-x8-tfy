[English](futex-hash-initval-adjust-plan.md) | [简体中文](futex-hash-initval-adjust-plan_ZH.md)

# Plan for the `futex_hash_initval_adjust` profile field, vendor futex hash base (2026-11-14)

## Status and baseline

- Branch `main` (clone of YuKongA/ghostlock-app), worktree dirty with the
  uncommitted TFY-LX3 port series (patches 1–9: 4.19 waiter layout, VA39 window,
  `KernelMisc.futex_hash_table_size` plumbing). None of it is compiled into a
  device-tested binary yet; `build/native/ghostlock` is the pre-patch-4–9 binary
  that ran device gates #1/#2 (both failed clean, no panic).
- Triggering device: HONOR TFY-LX3 (TFY-L33CQ), Snapdragon 680 (SM6225),
  kernel `4.19.157-perf+` (matches the OTA `boot.img` byte-for-byte on `uname`).
- Device state: SELinux Enforcing, uid 2000 shell, KASLR active
  (`RANDOMIZE_BASE=y`, measured slide per boot via perf IP sampling).

## Evidence and root cause

Device gates #1/#2 leak `mm_struct` as `-1` (no candidate matches) while the
collision discovery itself finds real, drain/repile-verifiable colliders.
Three independent measurements close the case:

1. **Vendor table size T = 2048 (static, binary).** `futex_init`
   (`ffffff800a2abb24`) computes `hint = roundup_pow_of_two(256 ×
   hweight8(__cpu_possible_mask[0]))` = 2048 (8 possible CPUs) and passes it as
   `numentries` to `alloc_large_system_hash` (`ffffff800a2b3aa4`), which is
   instruction-for-instruction upstream for these arguments
   (`numentries != 0` skips the adaptive block; `low_limit = high_limit = 2048`
   makes both clamps no-ops; `log2qty = ilog2(2048) = 11`). Runtime
   `futex_wake` masks with the same `__futex_data.1` (`ffffff800a6fdcc0`)
   that `futex_init` stores: `hash & (hashsize − 1)`.
2. **Vendor table size T = 2048 (empirical, device).** Recalibrated
   `table_probe` (pile 256 waiters, threshold ×4): 133 slow uaddrs out of
   262,144 scanned (expected 128 at T=2048), 16/16 confirmed by
   drain/repile, zero false positives. The previous session's
   "1 collider / 262k ⇒ T≈2^18" was a threshold artifact: real colliders walk
   a 96-waiter pile at ≈×8 base, below the old ×10 cutoff.
3. **Vendor hash base drops the length term (root cause).** Upstream
   `hash_futex` is `jhash2((u32 *)key, 4, key->both.offset)` and `jhash.h`
   initializes `a = b = c = JHASH_INITVAL + (length << 2) + initval`. The
   vendor `futex_wake` (`ffffff800818e3f0+0x60..0x130`) inlines the Jenkins
   mix with base `0xdeadbeef + key->both.offset` and **no `(length<<2)` term**
   (verified at all 7 futex call sites that materialize the constant:
   `futex_wake`, `do_futex`, `futex_wait_setup`, `futex_requeue`,
   `futex_lock_pi`, `exit_pi_state_list`). Control positive in the same
   image: `rhashtable_jhash2+0x4` (`add w9, w2, w1, lsl #2`) and `jhash+0x10`
   (`add w8, w1, w2`) both keep the length term, so clang-10 does not fold it
   away — this is a vendor source patch to `hash_futex`, not codegen.

Since `jhash2` is additive in `initval` (mod 2^32), the vendor hash is exactly
upstream computed with `initval = key->both.offset − 16`:

```
vendor_base = 0xdeadbeef + offset
upstream    = 0xdeadbeef + (4 << 2) + (offset − 16) = vendor_base  (mod 2^32)
```

Because every predicted bucket used the `+16` base, the mm-correlation
(`__mm_candidate_matches`) matched no candidate for any real mm, and the leak
returned `-1`. The table-size override added in patches 4–9 is correct plumbing
but the wrong value for this device; the hash base was the actual defect.

## Goals and constraints

1. Add `kernel.futex_hash_initval_adjust` (GLK1 v2 `kernel` section, u64,
   default absent = `0` = upstream semantics): the constant subtracted from
   `key->both.offset` before hashing, wrapping mod 2^32.
2. Set the TFY profile (`gen_tfy_profile.py`) to
   `futex_hash_table_size = 2048` (measured) and
   `futex_hash_initval_adjust = 16`.
3. Keep everything else byte-identical for devices that do not set the field.

Non-goals:

- No wire/version change (v2 keys are additive; presence-by-key as before).
- No Kotlin/UI change: `kernel` section keys are native-only today
  (`futex_hash_table_size` has no Kotlin counterpart either); the profile
  editor does not display these technical discovery parameters.
- No change to waiter/PI/race logic, payload layout, or the 8 attack
  functions; the hash is used only in setup and the mm-leak correlation.

Constraints:

- `kernelsnitch/` is ported upstream code; the change is the minimum needed to
  model the vendor hash, behind an explicit profile field, defaulting to the
  upstream behavior.
- `FutexHashContext` sits inside the mmap-shared `kernelsnitch_shared_state`;
  both processes using it come from the same binary, so the layout change is
  internal to one build.

## Design

Native (all under `src/core/`):

- `kernelsnitch/futex_hash.h`:
  - `FutexHashContext` gains `uint32_t initval_adjust;` (default 0 = upstream).
  - `futex_hash_no_trunc(key, adjust)` and `__futex_hash(key, hashsize, adjust)`
    take the adjust; `futex_hash_context_key` passes `context->initval_adjust`.
    The hashed initval becomes
    `key->both.offset - adjust` in `uint32_t` wraparound.
  - `futex_hash_context_init(context, table_size, initval_adjust)`:
    new third parameter; `table_size` validation unchanged; the adjust must
    fit `uint32_t` (reject larger, `errno = EINVAL`, context untouched).
- `kernelsnitch/kernelsnitch.h`:
  - `kernelsnitch_shared_state` gains `uint32_t futex_hash_initval_adjust;`
    next to `futex_hash_table_size`.
  - `context_init(...)` gains `uint32_t __futex_initval_adjust = 0`, stored in
    the shared state and passed to `futex_hash_context_init`; the verbose
    parameter print gains the value.
  - `KernelSnitchOwner::create(...)` forwards the new parameter.
- `profile/model.h`: `KernelMisc` gains
  `std::optional<uint64_t> futex_hash_initval_adjust;`.
- `profile/binary.cpp`: `OPT("futex_hash_initval_adjust", ...)` beside the
  existing `futex_hash_table_size` entry.
- `profile/accessors.hpp`: `futex_hash_initval_adjust()` returning
  `value_or(0)` (absent ⇒ upstream semantics).
- `support/util.cpp`: pass
  `ghostlock::profile::futex_hash_initval_adjust()` to
  `KernelSnitchOwner::create` after the table-size argument.
- `tests/futex_hash_test.cpp`: update `futex_hash_context_init` call sites;
  add vectors with `adjust = 16` asserting (a) exact bucket values computed
  by a host-side reimplementation of the vendor base
  (`0xdeadbeef + offset`, no length term), and (b) the equivalence
  `bucket(adjust=16) == bucket(adjust=0 recomputed with offset-16)` for the
  same key, proving the additive identity.

Host tooling (outside the repo tree, `<repo>/`):

- `gen_tfy_profile.py`: `futex_hash_table_size: 262144 → 2048` (measured);
  add `futex_hash_initval_adjust: 16`; correct the comment to record the
  threshold artifact and the measured evidence.

Invariants:

- With the key absent (all existing profiles), behavior is byte-identical to
  upstream `hash_futex` — enforced by the existing fixed vectors (unchanged
  expected values) plus `cmp_disasm` below.
- Discovery thresholds are unaffected: the discovery piles
  `APPENDED_FUTEXES = 1024` waiters, so true colliders walk at ≈×30 base,
  clearing `KERNELSNITCH_THRESHOLD_MULT = 10` (measured: 256-waiter pile ⇒
  ≈×8 per collider on this device).
- `total_futexes = 2048 × collisions(4) × MULITPLE(4) = 32,768` — the scan
  budget shrinks 128× versus the wrong 2^18 assumption; no discovery
  redesign needed.

## Verification matrix

| Check | Method | Pass condition |
|---|---|---|
| Host fixed vectors | `make -C src native-host-tests` | all tests pass, including new adjust=16 vectors |
| Lint | `make -C src lint-tidy` | 0 findings |
| NDK build | `make -C src ghostlock API=29` | 0 warnings |
| Attack-shape proof | copy stale baseline first, then `tools/cmp_disasm.py <baseline> <new>` | 8/8 IDENTICAL (strict); none of the 8 call the hash — discovery and leak run in setup/child phases |
| Device gate #3 | push binary+profile, `--dump-kernel-log`, per `handoff.md` | `mm_struct leaked=0x…` inside the VA39 window; then W1 `getenforce`=Permissive, W2 `.ghostlock_root.log` `uid=0` |
| Panic policy | `KERNEL-PANIC-01` discipline | a single panic is not attributed without same-build cold rerun |
| Table size (already done) | `table_probe` run 2026-11-14 | 133/262,144 slow, 16/16 verified ⇒ T=2048 (recorded here) |

Archive: device gate results go to `docs/analysis/device-gates/` format per the
documentation standards; this plan records the pre-change evidence.

## Rollback

Single batch: revert the field, accessors, and gen-script values; profiles
without the key keep working unchanged, so rollback needs no wire migration.