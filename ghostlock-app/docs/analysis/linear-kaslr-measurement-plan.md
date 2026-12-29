# linear-map KASLR (X) measurement plan — Stage 2 (2026-12-23)

Status: DRAFT — the owner approved the read-only direction ("(a-safe) lectura,
no escritura", 2026-12-23); this document fixes the concrete mechanism.
**No instrument code is written or run until the owner signs off on it.**

## Problem

`ResolvedAddresses::data_alias_checked` now computes
`linear = LINEAR_BASE + X + (phys − phys_offset)` (stage 1, commit `ed0aea3`),
but `X` (the per-boot 1GB-aligned `memstart_addr` shift, from
`memstart_offset_seed >> 16`) is host-unknowable. Boot #7 constraints:

- gate#6 run1 mm `0xffffffebe98630c0`, run2 mm `0xffffffebc13b83c0` (same boot).
- DRAM = 6GB (MemTotal 5,845,196 kB) ⇒ physical `p(X) ∈ [0x80000000, 0x1E0000000)`.
- Intersecting both mm constraints with the 1GB grid:
  **X ∈ {0x2ac0000000, 0x2b00000000, 0x2b40000000, 0x2bc0000000}
  = {172, 173, 174, 175} GB (4 candidates)** — narrower than the 8 values
  quoted in handoff v17, which assumed 8GB DRAM.

## Why the literal "(a-safe) alias read" is impossible

The exploit primitive (`Cve2026_43499Policy::attack_write`) is **write-only**:
a PI-futex waiter relink stores `*(target) := value`. There is no kernel-read
path in the binary; `perf_find_task` only passively harvests register values.
A "read the alias and compare with boot id" verifier cannot be built from this
primitive, so the read-only requirement is met differently (below) — same
safety property (zero kernel writes), different observation channel.

## Design — passive pointer census + kallsyms classification

### Instrument: `x_census.c` (new standalone device tool, root_port/)

Clone of the proven `slide_leak.c` skeleton (unprivileged, `paranoid=-1`):

- `perf_event_open`: `PERF_TYPE_SOFTWARE / PERF_COUNT_SW_CPU_CLOCK`,
  `sample_period ≈ 50K`, `sample_type = IP | REGS_INTR`
  (`sample_regs_intr = (1<<32)-1`, exactly as the shipping `perf_find_task`),
  `exclude_user = 1, exclude_hv = 1`.
- Workload: the same syscall mix loop slide_leak uses (getpid, futex WAKE on
  our own memory, clock_gettime, pread, pipe, sched_yield, ~10 s).
- Output: every sampled register value that falls in the linear window
  `[0xffffffc000000000, 0xffffffffc0000000)` plus the image window
  `[0xffffff8008000000 + S, +image size)` — one value per line, plus a footer.
- **Safety**: pure observation. No kernel writes, no futex on kernel-state,
  no spray. The only kernel interaction is perf sampling of our own process.

### Host analysis: `analyze_x.py`

Inputs: census dump, `kallsyms.txt` (148k symbols), image bounds from
`kernel_tfy.elf`, candidate set above, DRAM range.

Signals per candidate `X_k`:

1. **DRAM intersection (hard bound):** every leaked linear pointer
   `V` implies `p = (V − 0xffffffc000000000) − X_k + 0x80000000 ∈ [0x80000000,
   0x1E0000000)`; candidates violating any pointer are eliminated.
2. **Image-alias votes (positive, decisive):** a leaked pointer `V` with
   `off = (V − base) − X_k − 0x80000 ∈ [0, image_size)` aliases the kernel
   image physical pages; the image VA `0xffffff8008080000 + off` must then hit
   a real kallsyms symbol range (data/bss/percpu-adjacent preferred). Each
   pointer votes for **at most one** candidate (the 21MB windows are disjoint,
   1GB apart). The true X accumulates symbol-consistent votes from the .data
   objects kernel code references constantly; wrong candidates get none from
   those pointers.
3. **Geometry cross-checks:** 960-stride slab alignment (mm/task objects),
   16KB stack alignment (only meaningful if VMAP_STACK were off — it is `y`,
   so stacks must NOT appear in the linear window; their absence is itself a
   sanity check), page-level cluster structure.

Decision rule: exactly one candidate survives signal 1 AND carries
signal-2 votes while the others carry none → X measured. Otherwise → stop and
escalate to the owner (fallback options: write-discriminator on boot id with
the documented wild-write/panic risk, or gate#7 W1 itself as verifier).

### Anti-false-positive guard for signal 2

A wrong candidate's 21MB image window can be crossed by a *cluster* of slab
pointers (heap locality), manufacturing votes. Guards:

- every vote must land inside a kallsyms symbol range, and the offset
  distribution must not concentrate at a single slab-phase (slab clusters are
  960-phase; image .data references are not);
- votes must span ≥ 2 distinct symbols before a candidate is accepted;
- cross-check: the accepted X must be compatible with mm1/mm2 p-values
  (`0xa98630c0`, `0x813b83c0`) — both must land in plausible early-DRAM slab
  territory.

## Verification

- Analyzer unit-checked on synthetic dumps (one per candidate, plus a
  decoy-cluster case exercising the guard above).
- Device: run `x_census` ×2 (background, per protocol), compare votes.
- Result archived in `root_port/data/x-census-boot7.{log,txt}`; X then feeds
  TODO #2 (profile regeneration) and gate#7.

## Explicitly out of scope / untouched

- `kernelsnitch/` (upstream), wire format, route catalog.
- No gate, no write pass, no profile change until X is decided.
