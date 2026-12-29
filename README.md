# GhostLock + KernelSU Next — Honor X8 TFY-LX3

**English** | [Español](README_ES.md)

Runtime root and KernelSU Next v3.4.0 (33294-4) on the Honor X8 TFY-LX3
(kernel `4.19.157-perf+`), using GhostLock (`CVE-2026-43499`) and a
TFY-adapted `kernelsu.ko`.

It does not patch `boot.img` or partitions. Root is lost on reboot; run
`bash data/root_again.sh` again after each boot.

> Experimental work for your own Honor X8 TFY-LX3. Offsets and profiles are
> specific to this device/kernel build; do not run it on other models.

## Requirements and compatibility

- **Exact device:** Honor X8 **TFY-LX3** (`HNTFY-Q`). Other Honor X8 variants
  (X8a, X8b, X8 5G, etc.) are not supported.
- **Exact kernel:** stock vendor `4.19.157-perf+` matching the symbol table in
  `firmware/tfy-symbols.txt.gz`. Updated firmware with a different kernel
  build will not match these offsets.
- USB debugging enabled and ADB authorized.
- Linux host with `adb`, `python3` and `nm` (`binutils`) in `PATH`.
- Prebuilt binaries from `artifacts/` (included).

Before running, confirm both values:

```bash
adb shell getprop ro.product.model   # TFY-LX3
adb shell uname -r                   # 4.19.157-perf+
```

If either differs, **do not run it**. `data/root_again.sh` also checks them
and aborts on mismatch (`SKIP_MODEL_CHECK=1` skips only the model check).

## First run and re-root after reboot

```bash
git clone https://github.com/AjoloteUser22/ghostlock-honor-x8-tfy.git
cd ghostlock-honor-x8-tfy

# One time: install the KernelSU Next manager
adb install -r artifacts/KernelSU_Next_v3.4.0_33294-release.apk

# Root the current boot (repeat this after every reboot)
bash data/root_again.sh
```

The script measures the per-boot KASLR values, finds valid pages, generates a
profile, runs GhostLock, loads `kernelsu.ko` through `ksud late-load`, and
returns SELinux to Enforcing. On success it prints:

```text
>>> ROOT + KERNELSU NEXT LISTOS
```

Check the result:

```bash
adb shell getenforce                              # Enforcing
adb shell 'grep "^kernelsu " /proc/modules'       # kernelsu ...
adb shell 'ps -A -o PID,PPID,NAME,USER | grep -i rifsxd'
```

Open KernelSU Next (`com.rifsxd.ksunext`). It should show **Working**
(`v3.4.0 (33294-4)`). `Superuser 0` is normal until you authorize an app.

## Repository contents

```text
artifacts/          Prebuilt runtime binaries and md5sums
  ghostlock-select      Patched GhostLock binary
  kernelsu.ko           KernelSU Next module for TFY 4.19.157
  ksud-3.4.0            ksud userspace (UAPI 4)
  KernelSU_Next_v3.4.0_33294-release.apk
data/               Runtime scripts and helper binaries
  root_again.sh         Main re-root script
  recensus_roll_gen.sh  KASLR census step
  roll_v_ksu.sh         Page selection step
  finish_ksu_boot.sh    Profile generation, exploit and late-load
  x_census_hold3/4      Census/holder binaries (+ x_census_fast.c)
  parse_check_w2va      Profile checker (+ sources)
firmware/
  tfy-symbols.txt.gz    Kernel symbol table used to compute offsets
docs/
  OPERATIONS.md         Runbook, build notes and troubleshooting
  LLM_METHOD.md         Technical explanation of the full method
  HISTORY.md            Project history and discarded approaches
ghostlock-app/      Patched GhostLock source (Apache-2.0)
kernel/
  ksunext_tfy/          TFY-adapted KernelSU Next module source (GPL-2.0)
  ksunext-userspace/    KernelSU Next userspace / ksud source (GPL-3.0)
scripts/
  build_ghostlock.sh    Builds ghostlock-select with the Android NDK
  build_kernelsu.sh     Builds kernelsu.ko with an external kernel tree
analyze_x.py, gen_tfy_profile.py, solve_slide.py
```

## Firmware and builds

Vendor firmware images are not included. The Linux 4.19.157 kernel source tree
for the Honor X8 TFY-LX3 is published separately in
[honor-x8-tfy-kernel-4.19.157](https://github.com/AjoloteUser22/honor-x8-tfy-kernel-4.19.157).
Clone it as `kernel/kernel_tfy_build` to build `kernelsu.ko`:

```bash
git clone https://github.com/AjoloteUser22/honor-x8-tfy-kernel-4.19.157.git kernel/kernel_tfy_build
# needs proton-clang in $PROTON_CLANG (default ~/proton-clang/bin)
bash scripts/build_kernelsu.sh
```

`TFY_KERNEL_BUILD` can point to another matching tree instead.
`solve_slide.py` and `gen_tfy_profile.py` work directly from
`firmware/tfy-symbols.txt.gz`; to use an ELF extracted from your own OTA
instead, set `TFY_KERNEL_ELF=/path/to/kernel_tfy.elf`.
`build_ghostlock.sh` needs Android NDK r28b (`NDK_ROOT`).

## Documentation

- [`docs/OPERATIONS.md`](docs/OPERATIONS.md) — re-root steps, manual flow, builds, common failures.
- [`docs/LLM_METHOD.md`](docs/LLM_METHOD.md) — how the exploit chain, profile and module work.
- [`docs/HISTORY.md`](docs/HISTORY.md) — project history and approaches that were discarded.
- [`CREDITS.md`](CREDITS.md) — upstream projects and licenses.

## Scope and safety

- Only for the owner's Honor X8 TFY-LX3, running the stock vendor kernel
  `4.19.157-perf+`.
- No permanent changes: `boot.img` and partitions are untouched.
- Rooting can void warranty or leave the device unbootable if misused. Use at
  your own risk.
- Do not call external `/system/bin` tools after Enforcing is restored inside
  the root script; use shell builtins and `ksud`.

## Credits and license

Root documentation, scripts and original code are under [Apache-2.0](LICENSE).
Bundled components keep their own licenses; see [CREDITS.md](CREDITS.md).
