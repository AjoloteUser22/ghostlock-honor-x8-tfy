[English](S16-tfy-first-run.md) | [简体中文](S16-tfy-first-run_ZH.md)

# S16 device gate: TFY 上 futex initval adjust 批次首次真机运行（select_stack），FAIL

运行时间 2026-11-14 ~19:00。ID 于 2026-11-15 提出新方案：本克隆没有本地门禁
历史（上游证据链 S04–S15 / CPP00–CPP17 / U01 / NSFUNC / NSMOD / NSMOD2 /
PROFILE-\* 不在本克隆中），因此 S16 作为新 ID 延续 S 系列。Commit `5f6d604`
（`profiles: add 6.1.138-android14-11-g7b9e94e37cfa-mi (Xiaomi Pad 7 Pro) (#857)`）
加未提交的工作树系列（TFY 补丁 1–9 与 `futex_hash_initval_adjust` 批次；
`kernelsnitch_leak_tag_sweep` 批次当时尚不存在——截至 2026-11-15 共 3 个系列
未提交）。二进制锚点：`data/gate3_binary.elf`，md5
`7952e42da8b45524d347d8b6f2d4c4b5`，从手机 pull 回。

## Device and entry point

- HONOR X8（TFY-LX3），kernel `4.19.157-perf+`。
- 经 adb shell 直接运行 native `ghostlock` 二进制，uid 2000
  （`u:r:shell:s0`），SELinux Enforcing（`enforce=1`），NoNewPrivs=0，
  seccomp=0。Home `/data/local/tmp/gl-home`；root 脚本
  `/data/local/tmp/gl-home/.ghostlock_root.sh`。
- Profile `tfy-profile.bin`（T=2048），`futex_hash_initval_adjust=16`——
  错误值（厂商 family A 与 upstream 完全一致，正确值为 0）。
- Boot slide `S=0x13eea00000`，`kernel_phys_load=0x1476a80000`；boot 已运行
  ~7.2 天（`boot_ms=621662392`）——非冷启动。

## Result

FAIL。无 route_done，无 root child，无 handoff。

- `prepare_kernel_page` 第 1/4 次：pass-1 mm leak 为 `-1`——哈希模型
  `adjust=16` 已坏，此为预期结果。
- 第 2/4 次：pass-2 tag-sweep 接受了垃圾值 `0xf2ffff8f10839e00`（tag 2）
  → `payload ready` → `prepare_kernel_page ok attempt=2` → T+45379 ms
  heap spray done → **W1 第一次写入即 panic** → 重启（~19:00）。
- 影响：kernel panic + 重启；运行到 panic 约 46 s。
- 根因：pass-2 tag-sweep（upstream 为 VA48/x86 设计的辅助，该处 tag
  `d14 != f`）在 VA39 上是毒药：pass-1 失败时它以每 attempt 约 1–6 % 的
  概率接受垃圾值 → payload 落在无效地址 → 首次写入即 panic。坏的
  `adjust=16` profile 值导致 pass-1 失败，从而把 pass-2 上了膛。不属于
  环境/时序类 panic（`KERNEL-PANIC-01`）：垃圾值就在日志里。
- 行动项：
  1. L-amendment `kernelsnitch_leak_tag_sweep`（default 1 = upstream，
     TFY 为 0），用于 gate `context_scan` 的第二个
     `__run_mm_leak_pass(ks, 0, 1)`。本 gate 之后已实现并验证。
  2. 用 `adjust=0` 重新生成 profile（family A ≡ upstream，disasm 两次
     验证）。已完成，md5 `d9f75cc0…`。
  3. 在本设备上任何 pass-2 值一律按垃圾值处理。

## Logs

- `data/gate3.log`（4130 B；从 `/data/local/tmp/gl-home/gate3.log` pull 回）。
  止于 "heap spray done"：panic 截断了采集，W1 route 的日志行不在其中。
- 没有 `Download/ghostlock-debug-log/<time>/` 目录：本 gate 直接运行 native
  二进制，未经过 app。

## Change description

TFY 补丁二进制（补丁 1–9 + `futex_hash_initval_adjust`）的首次真机运行。
验证可用：profile 加载、slide 处理（`kernel_phys_load=0x1476a80000`）、
CPU 对绑定（main=0 consumer=1）、mm spray + kernelsnitch 就绪、真实 futex
碰撞（`futex collisions found`，screen 6–7/3 @37%）。失败在 leak 阶段——
pass-1 因哈希模型已坏失败，随后 pass-2 中毒。本 gate 产出了 pass-2 毒药
结论，并由此 gate 了 `kernelsnitch_leak_tag_sweep` L-amendment。