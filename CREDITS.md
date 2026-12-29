# Credits and licenses

| Component | Location | License | Notes |
|---|---|---|---|
| GhostLock app (patched) | `ghostlock-app/` | Apache-2.0 | Based on NebuSec/CyberMeowfia, JoinChang/ghostlock-oneplus and x-spy/CVE-2026-43499-popsicle. |
| KernelSU Next kernel module | `kernel/ksunext_tfy/` | GPL-2.0 | Adapted to Honor TFY 4.19.157. KernelSU Next by rifsxd, based on KernelSU by tiann and contributors. |
| KernelSU Next userspace | `kernel/ksunext-userspace/` | GPL-3.0 | Source for `ksud` 3.4.0. |
| TFY Root Android app | `tfy-root-app/` | Apache-2.0 | Uses AndroidX Compose Material 3 Expressive, Shizuku API (Apache-2.0) and reuses the GhostLock/KernelSU binaries from `artifacts/` and `data/`. |

Root-level scripts and documentation are Apache-2.0, copyright 2026
AjoloteUser22. Bundled components keep their own licenses as listed above
(license files are in each component directory).

`firmware/tfy-symbols.txt.gz` is a plain symbol/address list generated from
the target kernel for offset calculation. No vendor firmware images are
included in this repository. The Linux 4.19.157 kernel source tree for the
Honor X8 TFY-LX3 (GPL-2.0) lives in a separate repository:
[honor-x8-tfy-kernel-4.19.157](https://github.com/AjoloteUser22/honor-x8-tfy-kernel-4.19.157).
