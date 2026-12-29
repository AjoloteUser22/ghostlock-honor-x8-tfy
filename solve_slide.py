#!/usr/bin/env python3
"""solve_slide.py — recover the per-boot kernel image VA slide S from a census log.

The x_census phase-B "# KREG ip=..." lines carry real kernel text instruction
pointers (software CPU-clock perf samples, exclude_user=1). The boot-time KASLR
slide S (2 MB aligned, in [64 GiB, 192 GiB) per arch/arm64/kernel/kaslr.c:
offset = BIT(VA_BITS-3) + (seed & mask), VA_BITS=39) shifts the whole text
image: runtime_ip = _text_link + S + f, f in [0, _etext - _text).

Because the sampled instructions span almost the full .text extent, exactly one
2 MB slide fits all unique IPs inside [0, etext_rel). Outliers from unrelated
mappings are tolerated by picking the slide with the maximum in-text vote.

Output (machine-readable):
  SLIDE S=0x... XIMG=0x... in_text=<n>/<u> second=<m> ties=<t>
Exit 0 when the top slide is unique and clearly ahead; 3 otherwise.
"""
import argparse
import bisect
import collections
import gzip
import os
import re
import subprocess
import sys

_REPO_ROOT = os.path.dirname(os.path.abspath(__file__))
SYMS = os.environ.get("TFY_KERNEL_SYMS") or os.path.join(_REPO_ROOT, "firmware", "tfy-symbols.txt.gz")
DEFAULT_ELF = os.environ.get("TFY_KERNEL_ELF") or (SYMS if os.path.exists(SYMS) else
              os.path.expanduser("~/honor_x8_firmware/payload_extract/boot_out/kernel_tfy.elf"))

def read_symbols(path):
    """Read `nm` output from a symbol list (.txt/.gz) or directly from an ELF."""
    if path.endswith(".gz"):
        with gzip.open(path, "rt", errors="replace") as f:
            return f.read()
    if path.endswith((".txt", ".sym", ".symbols")):
        with open(path, errors="replace") as f:
            return f.read()
    return subprocess.run(["nm", path], capture_output=True, text=True).stdout
S_MIN = 0x1000000000          # BIT(36): 64 GiB
S_MAX = 0x2fffe00000          # BIT(36) + (BIT(37)-1 & ~2M-1)
STEP = 0x200000               # 2 MiB KASLR alignment


def load_symbols(elf):
    out = read_symbols(elf)
    syms = []
    names = {}
    for line in out.splitlines():
        p = line.split()
        if len(p) == 3:
            try:
                addr = int(p[0], 16)
            except ValueError:
                continue
            if p[1] in ("t", "T"):
                syms.append((addr, p[2]))
                names.setdefault(addr, p[2])
            names.setdefault(addr, p[2])
    syms.sort()
    return syms, names, out


def parse_ips(path):
    freq = collections.Counter()
    re_ip = re.compile(r"ip=([0-9a-fA-F]+)")
    with open(path, errors="replace") as f:
        for line in f:
            if not line.startswith("# KREG "):
                continue
            m = re_ip.search(line)
            if m:
                freq[int(m.group(1), 16)] += 1
    return freq


def solve(ips, link, etext_rel):
    if not ips:
        return None
    n = (S_MAX - S_MIN) // STEP + 1
    diff = [0] * (n + 1)
    for v in ips:
        # need 0 <= v - link - S < etext_rel  =>  v-link-etext_rel < S <= v-link
        lo = v - link - etext_rel + 1
        hi = v - link
        if hi < S_MIN or lo > S_MAX:
            continue
        klo = max(0, (lo - S_MIN + STEP - 1) // STEP)
        khi = min(n - 1, (hi - S_MIN) // STEP)
        if klo <= khi:
            diff[klo] += 1
            diff[khi + 1] -= 1
    counts = [0] * n
    cur = 0
    for k in range(n):
        cur += diff[k]
        counts[k] = cur
    best = max(counts)
    best_ks = [k for k, c in enumerate(counts) if c == best]
    second = max((c for c in counts if c < best), default=0)
    slides = [S_MIN + k * STEP for k in best_ks]
    return best, second, slides


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("log")
    ap.add_argument("--elf", default=DEFAULT_ELF)
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args()

    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    out = read_symbols(args.elf)
    text = etext = None
    sym_starts = []
    sym_names = {}
    for line in out.splitlines():
        p = line.split()
        if len(p) != 3:
            continue
        try:
            addr = int(p[0], 16)
        except ValueError:
            continue
        if p[1] in ("t", "T"):
            sym_starts.append((addr, p[2]))
        sym_names.setdefault(addr, p[2])
        if p[2] == "_text":
            text = addr
        elif p[2] == "_etext":
            etext = addr
    if text is None or etext is None:
        sys.exit("FATAL: _text/_etext not found in symbol source")
    sym_starts.sort()

    def sym_at_offset(off):
        # sym_starts are link VAs; f = runtime_ip - runtime_text = link offset.
        va = text + off
        i = bisect.bisect_right(sym_starts, (va, "\uffff")) - 1
        return sym_starts[i][1] if i >= 0 else "?"

    freq = parse_ips(args.log)
    ips = set(freq)
    if len(ips) < 100:
        print(f"# too few unique KREG IPs ({len(ips)}) for a unique slide")
        sys.exit(3)
    res = solve(ips, text, etext - text)
    if res is None:
        sys.exit(3)
    best, second, slides = res
    ok = (len(slides) == 1 and best >= len(ips) - 10 and
          (best == len(ips) or best - second >= max(10, len(ips) // 200)))
    if not args.quiet:
        print(f"# log={args.log} unique_kreg_ips={len(ips)} link_text={text:#x} etext_rel={etext - text:#x}")
        if len(slides) <= 8:
            print(f"# best_in_text={best} second={second} ties={len(slides)} "
                  f"candidates={[hex(s) for s in slides]}")
        else:
            print(f"# best_in_text={best} second={second} ties={len(slides)}")
    if not ok:
        print(f"# NOT UNIQUE: best={best}/{len(ips)} second={second} ties={len(slides)}")
        sys.exit(3)
    s = slides[0]
    x_img = text + s
    print(f"SLIDE S={s:#x} XIMG={x_img:#x} in_text={best}/{len(ips)} second={second} ties=1")
    if not args.quiet:
        print("# top sampled kernel IPs (symbol check):")
        for ip, n in freq.most_common(6):
            off = ip - x_img
            print(f"   {ip:#x} hits={n} f={off:#x} {sym_at_offset(off)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
