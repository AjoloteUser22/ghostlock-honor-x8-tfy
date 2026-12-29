# data_alias linear-map KASLR fix plan (2026-12-23)

Status: DRAFT — awaiting owner approval. No code written yet.
Spanish version for the owner: `root_port/data/plan_data_alias_kaslr_ES.md`
(zh translation pending until approval).

## Current state and baseline

- Branch `main` @ `18ad763` (8 local commits over `5f6d604`, no push), tree clean.
- Binary anchor: `build/native/ghostlock` md5 `9051a8c0…` (post-v14 window fix).
- `ResolvedAddresses::data_alias_checked`
  (`src/core/memory/address_space.cpp:118-130`) translates an image VA to its
  linear-map alias as `(physical − phys_offset) | P0_PAGE_OFFSET`, i.e. it
  assumes the linear map starts exactly at `PAGE_OFFSET` (KASLR shift X = 0).
- The vendor kernel (verified in `kernel_tfy.elf`, `arm64_memblock_init`
  @ `ffffff800a297924`, 2026-12-23) preserves vanilla 4.19
  `init.c:449-456`: `memstart_addr -= 1GB · ((range/1GB · seed) >> 16)`,
  with `seed` = `memstart_offset_seed` (u16, random per boot,
  `kaslr.c:133`), `range = 256GB − DRAM span`, `ARM64_MEMSTART_ALIGN = 1GB`
  (PUD_SHIFT, VA39/4K pages). Real alias:
  `linear = LINEAR_BASE + X + (phys − phys_offset)`, `X = 1GB · ((range/1GB · seed) >> 16)`.
- **Base correction (2026-12-23, second opinion + gate#6 mm ground truth):**
  the 4.19 vendor kernel runs the pre-5.4 non-flipped VA layout, so the
  linear-map base is `0xffffffc000000000` (top half of the 512GB kernel VA
  space), NOT `P0_PAGE_OFFSET` (`0xffffff8000000000` = modules/vmalloc base).
  The gate#6 slab pointers are only reachable with this base under the
  X ≤ 247GB seed bound (F1 would need X ≈ 424–431GB). 5.4+ flipped kernels
  use `P0_PAGE_OFFSET`; the base is selected from the `uname_r` generation.
- **`kernel_phys_load` semantics correction (2026-12-23):** the profile value
  `0x88080000 + S` (72GiB on boot#7) is physically impossible on a 6GB DRAM
  device (MemTotal 5.8GiB). It was a carrier for the runtime image VA — the
  generator defines it so `data_alias(0) == S` (image VA in the vmalloc
  region, `0xffffff8008000000 + S + 0x80000`). True physical load is fixed
  `0x80080000` (vendor KASLR is VA-only; `kaslr_early_init` in the ELF does
  not touch the physical load; memstart seed = bits 48-63 of the same entropy
  word that feeds the image-VA shift, so X is NOT derivable from S).
  Profiles MUST be regenerated: `kernel_phys_load = 0x80080000` plus a
  measured `linear_kaslr` before any gate.
- Consequence (gate#6, boot #7, 2026-12-23): pass-2 writes landed at a linear
  alias displaced by −X ≈ −172 GB ⇒ wrong physical page. `rc=1` ×2
  (`data/gate6-run{1,2}.log`), no panic, but this is a kernel-memory
  corruption risk. All further runtime writes are frozen until this is fixed.

Known X data points (1 GB-aligned): boot #7 `0x2bc0000000` (172 GB),
boot #4 ≈ `0x2880000000` (162 GB). Bound sanity: 8 GB DRAM ⇒
`range/1GB ≈ 248` ⇒ X ∈ [0, 247 GB]; boot #7 ⇒ seed ≈ 45470 < 65535 ✓.

Note on mm-derived bounds: one leaked mm VA gives X ≤ ⌊(mm − PAGE_OFFSET)⌋
and X > mm_off − DRAM span. The two gate#6 mms (`…e98630c0`, `…c13b83c0`)
bound X to {0x2b7…0x2bc} (≤ 6 candidates with 8 GB DRAM) — the handoff v16
claim "both mm in the first DRAM GB" holds only for X = `0x2bc0000000`.

## Goals and constraints

- Goal: pass-2 write targets resolve to the true linear alias, with the
  per-boot KASLR shift X supplied at runtime, restoring gate#6 pass-2.
- Constraint: until X is measured for the running boot, pass-2 stays frozen.
- Constraint (AGENTS.md): no new mutable globals — X lives in
  `ResolvedAddresses` (already owned by `g_exploit_session.addresses`).
- Non-goals: no change to `kernelsnitch/` (upstream), pass-1 leak logic,
  profile format version (v2 stays; only an optional field), or route catalog.

## Change list (stage 1, host — this batch)

| File | Change | Reason |
|---|---|---|
| `src/core/kernel/target_constants.hpp` + `target.h` | Add `kLinearMapBase`/`P0_LINEAR_MAP_BASE` = `0xffffffc000000000` | Non-flipped 4.x PAGE_OFFSET (linear-map base), distinct from `P0_PAGE_OFFSET` (modules/vmalloc base, misnamed) |
| `src/core/memory/address_space.h` | Add `linear_map_base` + `linear_map_kaslr` to `ResolvedAddresses` | Base from uname generation; per-boot X; no new globals |
| `src/core/memory/address_space.cpp` | `init_for_soc`: validate X (1GB-aligned, < 2^38), pick base by kernel generation (≥5 → flipped); `data_alias_checked`: `direct = linear_map_base + X + (physical − phys_offset)`, guarded | Matches verified kernel formula on both layouts |
| `src/core/profile/model.h` + `binary.cpp` | Optional `misc.linear_kaslr` field (`linear_kaslr`) | Per-boot plumbing, same flow as `kernel_phys_load` |
| `profile-core/.../NativeProfile.kt` | Same field: property, emit, parse, build | Dual-side consistency |
| `src/core/tests/address_space_test.cpp` | Vectors: TFY boot#7 shape (X=`0x2bc0000000`, phys `0x80080000` → alias `0xffffffebc0080000+off`), X=0 on 4.19, 5.x flipped + X, misaligned X rejected, oversized X rejected | Regression both ways |
| `root_port/gen_tfy_profile.py` + `profile_dump.cpp` (port tooling, outside repo) | `linear_kaslr` field + hard refusal to build a profile without measured X; `kernel_phys_load` = `0x80080000` | Prevents wild-write profiles |

Batch order: one commit for the alias fix + tests, one for profile plumbing
(only if the field lands).

## Data-flow differences

Before: image VA → `+kernel_phys_load` → `−phys_offset` → `| PAGE_OFFSET` → alias (wrong by −X).
After: image VA → `+kernel_phys_load` → `−phys_offset` → `+ X + PAGE_OFFSET` → alias, guarded to the 256 GB linear region.

Invariants: pass-1 untouched; with `linear_map_kaslr == 0` all outputs are
bit-identical to `18ad763`. `in_direct_map()` keeps its superset semantics
(X unknown at that stage); unchanged on purpose.

```mermaid
flowchart LR
  A[image VA] --> B[+ kernel_phys_load] --> C[physical]
  C --> D{"data_alias_checked"}
  D -- "before: (phys-offset) OR PAGE_OFFSET (X=0)" --> E[wrong page]
  D -- "after: (phys-offset) + X + PAGE_OFFSET" --> F[true alias]
```

## Compatibility and rollback

- Absent `linear_kaslr` field ⇒ X = 0 ⇒ byte-identical to `18ad763`
  behavior (v2 presence-aware fields make this free). Rollback: use a
  profile without the field, or revert the commits.

## Verification matrix

1. Host: `make -C src lint-tidy` → 0 findings. `make -C src native-host-tests`
   (`-k`, known x86 `tcp_zerocopy` failure) + run all `build/host-test/`
   binaries by hand → 25/25 PASS including the new vectors.
2. Disasm (`cmp_disasm` vs anchor `9051a8c0`): RESULT FAIL as predicted —
   annotated 2026-12-23: the only logic delta is the intended alias formula
   (`waiter_thread` +9 = +12 inserted [X load, `adds`+`b.hs` overflow guard,
   `lsr #38`+`cbnz` region guard, base load, final add] − 3 removed
   [`orr #0xffffff8000000000` old base]); every other difference is mechanical
   re-addressing from the two new `ResolvedAddresses` members (+0x10 struct
   offsets, +0x60 string pool). No control-flow restructuring.
3. Device gate (separate batch, owner-gated): measure X on the running boot
   (candidates [168,175]GB from the gate#6 mms), bake `kernel_phys_load =
   0x80080000` + `linear_kaslr` into `tfy-profile.bin`, run the gate once →
   expected pass-1 ✓ and pass-2 ✓, archive the gate record. Old profiles are
   incompatible: `gen_tfy_profile.py` refuses to build without `linear_kaslr`.

## Explicit preservation

- `kernelsnitch/`, pass-1, window constants from `b0d0325`, wire format v2,
  component catalog, `LegacyProfileConverter.kt` — untouched.

## Progress

- [x] Residual C closed: vendor ELF preserves the vanilla memstart formula;
      `ARM64_MEMSTART_ALIGN` = 1 GB; seed per-boot (host-incognizable).
- [x] Owner approval: stage 1 (host) approved 2026-12-23; second opinion
      (Gemini) confirmed the non-flipped base `0xffffffc000000000` and flagged
      the `kVmemmapStart = 0xfffffffe00000000` constant as suspect (4.19 VA39
      vmemmap is `0xffffffbf00000000`) — flagged for review, inert (no
      consumers outside target.h), untouched in this batch.
- [x] Stage 1 code: constants, ResolvedAddresses fields, guarded formula,
      profile field (native + Kotlin), port tooling guard.
- [x] Stage 1 verification: lint-tidy 0 findings; host tests 25/25; NDK build
      0 warnings (`build/native/ghostlock` md5 `24e5d03f…`); cmp_disasm FAIL
      annotated (only the intended alias delta + mechanical data-layout
      shifts, see matrix §2).
- [ ] Stage 2: measure X on the running boot (candidates [168,175]GB from the
      gate#6 mms; discriminator option a or b, owner decision); regenerate
      `tfy-profile.bin` with `kernel_phys_load = 0x80080000` + measured X.
- [ ] Device gate + gate record (old profiles incompatible).

## Open decision (stage 2 — how to measure X per boot)

- (a) Derive candidate set from pass-1 leaked mms (≤ 6 candidates, 8 GB DRAM
  bound) and discriminate. Discriminating by writing is a wild-write risk per
  wrong candidate; if chosen, restrict to a benign, adb-verifiable first
  target (e.g. boot id string) and order candidates by likelihood.
- (b) Dedicated read-style discriminator in the snitch/drain-repile family
  that pins X before any write. More instrument work, no wild writes.
- Handoff v16 already ruled out (c): the seed is per-boot random and
  host-incognizable (now confirmed in the ELF, see above).
