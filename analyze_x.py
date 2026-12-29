#!/usr/bin/env python3
"""analyze_x.py — pin the per-boot linear-map KASLR shift X from an x_census dump.

Read-only instrument (docs/analysis/linear-kaslr-measurement-plan.md, stage 2).
Method:
  - Phase A of x_census learned (file_offset_page, phys_page) pairs for the
    page-cache pages of the tool binary (/proc/self/exe).
  - Phase B harvested kernel registers during pread() loops over exactly those
    offsets; the copy path holds the linear-map alias of those pages.
  - For candidate X_k the expected alias of a known page p is
        A_k = 0xffffffc000000000 + X_k + (p - 0x80000000)
    A kernel pointer's page matches A_k exactly -> vote for X_k. Wrong
    candidates get zero votes unless an unrelated kernel object happens to
    live exactly (X_true - X_k) bytes above a probed page AND gets sampled in
    the same window; requiring agreement across several independent pages
    collapses that probability to ~0.

Usage: analyze_x.py <census.log> [--selftest]
Exit 0 and "VERDICT X=<val>" on a unique answer; exit 3 if ambiguous;
exit 4 if no candidate survives.
"""
import sys
from collections import defaultdict

LINEAR_BASE = 0xFFFFFFC000000000
LINEAR_HI = 0xFFFFFFFFC0000000
PHYS_OFFSET = 0x80000000
DRAM_LO = PHYS_OFFSET
# 6GB DRAM (owner-confirmed: 6GB RAM + 2GB swap = HONOR RAM Turbo zRAM inside
# the same 6GB). DRAM physical window = [0x80000000, 0x200000000): all census
# phys observations fit (3.49GB, 4.06GB, 4.37GB absolute; anon 7.06GB absolute
# = 5.06GB into DRAM). An earlier 8GB inference here was an arithmetic slip.
DRAM_HI = PHYS_OFFSET + 6 * (1 << 30)          # [0x80000000, 0x200000000)
DRAM_PAGE = (1 << 30)                          # candidates are 1GB-aligned
# boot#7 candidates (handoff v17, 6GB DRAM): mm p-values within the first GB
# above the image => X ∈ [168,175]GB, 1GB-aligned (8 values).
CANDIDATES = [0x2A00000000, 0x2A40000000, 0x2A80000000, 0x2AC0000000,
              0x2B00000000, 0x2B40000000, 0x2B80000000, 0x2BC0000000]
MIN_PAGES = 3          # distinct known pages with votes for a positive verdict
MIN_VOTES = 2          # pointers per page
MAX_X = 1 << 40        # auto mode: X upper bound (1TB)
X_ALIGN = 1 << 30      # linear-map KASLR slides at 1GB granularity


def parse(path):
    known = {}          # file_offset_page -> phys_page
    moved = set()       # pages whose phys changed mid-run: discard
    ptrs = []           # kernel linear-window values (regs + kernel ips)
    for line in open(path, errors="replace"):
        line = line.strip()
        if line.startswith("# PHYS off="):
            off = int(line.split("off=")[1].split()[0], 16)
            phys = int(line.split("phys=")[1].split()[0], 16)
            known[off] = phys
        elif line.startswith("# PHYS-MOVED off="):
            off = int(line.split("off=")[1].split()[0], 16)
            moved.add(off)
        elif line.startswith("# KREG "):
            toks = line.split()[2:]
            for tok in toks:
                tok = tok[3:] if tok.startswith("ip=") else tok
                v = int(tok, 16)
                if LINEAR_BASE <= v < LINEAR_HI:
                    ptrs.append(v)
    for off in moved:
        known.pop(off, None)
    return known, ptrs


def analyze_auto(known, ptrs, verbose=True):
    """Data-driven mode (2026-12-24, boot#27): the per-boot CANDIDATES list kept
    going stale (it was boot#7's 168-176GB window while X is per-boot random:
    #25=31GB, #26=111GB). Instead of enumerating candidates, invert the vote:
    every (pointer, known page) pair implies an exact X; accept only 1GB-aligned
    values inside the direct map. Same verdict thresholds as the manual mode."""
    votes = defaultdict(lambda: defaultdict(int))
    for v in ptrs:
        vpage = v & ~0xFFF
        for off, phys in known.items():
            x = vpage - LINEAR_BASE - (phys - PHYS_OFFSET)
            if 0 <= x <= MAX_X and x % X_ALIGN == 0:
                votes[x][off] += 1
    results = {}
    for x, per_page in votes.items():
        pages = {off: n for off, n in per_page.items() if n >= 1}
        strong = {off: n for off, n in pages.items() if n >= MIN_VOTES}
        results[x] = (len(pages), sum(pages.values()), strong)
        if verbose and strong:
            print(f"cand X={x:#x}: pages={len(pages)} votes={sum(pages.values())} "
                  f"strong={len(strong)}")
            for off, n in sorted(pages.items()):
                print(f"    off={off:#x} votes={n} phys={known[off]:#x}")
    alive = [x for x, r in results.items() if len(r[2]) >= MIN_PAGES]
    if len(alive) == 1:
        x = alive[0]
        print(f"VERDICT X={x:#x} (auto)")
        return "unique", x
    if alive:
        print(f"AMBIGUOUS survivors={[f'{x:#x}' for x in alive]}")
        return "ambiguous", None
    print("NO CANDIDATE SURVIVES")
    return "none", None


def analyze(known, ptrs, candidates=CANDIDATES, verbose=True):
    votes = defaultdict(lambda: defaultdict(int))   # cand -> off_page -> count
    elim = defaultdict(list)                        # cand -> elimination reasons
    outlier = defaultdict(int)                      # cand -> pointers out of the map
    for v in ptrs:
        vpage = v & ~0xFFF
        for x in candidates:
            # implied phys p = PO + (v - base - x); below the map start
            # (memstart = PO - x) nothing can be mapped: hard outlier
            if v - LINEAR_BASE < x:
                outlier[x] += 1
            for off, phys in known.items():
                expect = LINEAR_BASE + x + (phys - PHYS_OFFSET)
                if vpage == (expect & ~0xFFF):
                    votes[x][off] += 1
    # DRAM sanity as a coarse fraction: garbage register values (negative
    # counters etc.) fall in the capture window under EVERY candidate and do
    # not discriminate; a truly wrong X maps MOST real pointers out of DRAM.
    # Eliminate only when real-pointer outliers dominate (empirical: ~25% of
    # captured values are copy-path pointers, garbage is a small minority).
    for x in candidates:
        if ptrs and outlier[x] > 0.5 * len(ptrs):
            elim[x].append(("dram", outlier[x]))
    results = {}
    for x in candidates:
        pages = {off: n for off, n in votes.get(x, {}).items() if n >= 1}
        strong = {off: n for off, n in pages.items() if n >= MIN_VOTES}
        results[x] = (len(pages), sum(pages.values()), strong)
        if verbose:
            print(f"cand X={x:#x}: pages={len(pages)} votes={sum(pages.values())} "
                  f"strong={len(strong)} elim_dram={len(elim.get(x, []))}")
            for off, n in sorted(pages.items()):
                print(f"    off={off:#x} votes={n} phys={known[off]:#x}")
    alive = [x for x in candidates
             if len(results[x][2]) >= MIN_PAGES and not elim[x]]
    if len(alive) == 1:
        print(f"VERDICT X={alive[0]:#x}")
        return "unique", alive[0]
    if alive:
        print(f"AMBIGUOUS survivors={[f'{x:#x}' for x in alive]}")
        return "ambiguous", None
    print("NO CANDIDATE SURVIVES")
    return "none", None


def selftest():
    truth = 0x2B40000000
    # synthetic known pages: 5 pages inside DRAM, aliases under truth
    known = {}
    ptrs = []
    for i in range(5):
        phys = PHYS_OFFSET + 0x400000 + i * 0x2b000
        off = 0x1000 * (0x30 + i)
        known[off] = phys
        alias = LINEAR_BASE + truth + (phys - PHYS_OFFSET)
        ptrs.append(alias + 0x30)       # pointer inside the page
        ptrs.append(alias + 0x1a8)
    # noise: generic heap pointers far from every probed alias
    for i in range(200):
        ptrs.append(LINEAR_BASE + truth + 0x22000000 + (i * 0x1000) % 0x40000000)
    verdict, x = analyze(known, ptrs, verbose=False)
    assert x == truth, f"selftest FAILED: got {x:#x}"
    # decoy cluster: many pointers that (under the wrong candidate) exactly
    # match ONE known page — the multi-page guard must keep the wrong
    # candidate out and the verdict must stay on truth.
    wrong = 0x2B80000000   # above truth: decoy VAs must be real DRAM pointers
    ptrs2 = list(ptrs)
    ptrs2 += [LINEAR_BASE + wrong + (known[0x1000 * 0x30] - PHYS_OFFSET) + 8] * 6
    verdict2, x2 = analyze(known, ptrs2, verbose=False)
    assert x2 == truth, f"decoy selftest FAILED: got {x2:#x} ({verdict2})"
    # adversarial: decoys strong enough to fake ALL 5 pages for the wrong
    # candidate, added on top of the realistic dump — the DRAM fraction rule
    # (real pointers become outliers under the wrong X) must keep truth.
    ptrs3 = list(ptrs) + [
        LINEAR_BASE + wrong + (known[o] - PHYS_OFFSET) + 8
        for o in known for _ in range(6)]
    verdict3, x3 = analyze(known, ptrs3, verbose=False)
    assert x3 == truth, f"adversarial selftest FAILED: verdict={verdict3} x={x3}"
    # weak-signal guard: no page matches at all -> NO CANDIDATE (escalate).
    verdict4, x4 = analyze(known, [], verbose=False)
    assert x4 is None and verdict4 == "none", \
        f"weak-signal selftest FAILED: verdict={verdict4}"
    print("SELFTEST OK (truth, decoy-cluster, adversarial-flood, weak-signal)")


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        selftest()
        sys.exit(0)
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(2)
    cands = CANDIDATES
    args = [a for a in sys.argv[1:] if a not in ("--full", "--auto")]
    if "--full" in sys.argv:
        # unknown boot: sweep the whole seed range, X < 248GB, 1GB-aligned
        cands = [k << 30 for k in range(0, 248)]
    k, p = parse(args[0])
    print(f"known pages={len(k)} linear pointers={len(p)}")
    if "--auto" in sys.argv:
        # data-driven: vote the implied X of every (pointer, page) pair
        verdict, _ = analyze_auto(k, p)
    else:
        verdict, _ = analyze(k, p, candidates=cands)
    sys.exit(0 if verdict == "unique" else (3 if verdict == "ambiguous" else 4))
