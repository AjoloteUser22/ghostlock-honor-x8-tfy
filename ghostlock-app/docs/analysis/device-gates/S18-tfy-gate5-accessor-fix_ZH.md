[English](S18-tfy-gate5-accessor-fix.md) | [简体中文](S18-tfy-gate5-accessor-fix_ZH.md)

# S18 真机门禁：修复 presence-aware tag-sweep 读取后的第 5 次门禁 —— pass-2 毒化关闭，pass-1 仍开放

运行时间 2026-11-16 ~01:05（boot #5；用户 ~00:55 冷电源循环，setup 时
uptime 65 s 已验证）。提交 `5f6d604` 加三个未提交工作树系列与 accessor 修复
批次。二进制：`build/native/ghostlock` md5
`a5db3b41cff586441c0370c6d049e9d5`（accessor 修复构建；修复前锚点为
`data/gate4_binary.elf` md5 `dc407394…`；相对该锚点的 `cmp_disasm` 为
6/6 形状一致、仅注解位移 —— `multicast_{owner,waiter}_worker` 一对在所有
可用二进制中都被内联，`cmp_disasm` 因此必然打印 `MISSING×2`/`FAIL`，
按 6 个可比函数判定）。

Profile `tfy-profile.bin` md5 `79062da86448ae7c4195443895dd515c`，本次
boot 重新测量 slide 后再生成：`data/ips-gate5.txt`（4003 行 ip-only，
md5 `729be980…`）、`analyze_slide.py` → X=`0xffffff94cd080000`
fit 101/124（81%，领先第二名 +10 pp）、S=`0x14c5000000`（≡0 mod 2 MiB）、
`kernel_phys_load=0x154d080000`。与门禁前 profile
（`data/tfy-profile-preGate5.bin`，md5 `7e19af8b…`）的字节差恰好是
`0x3d6` 起 3 字节 —— `kernel_phys_load` 的低位
（`1d 77 14` → `15 4d 08`，即 `0x1d77480000` → `0x154d080000`）；
`adjust=0`、`tag_sweep=0`、T=2048 逐字节一致，两端均经 `profile_dump`
验证（三个 TFY 字段 raw 0、present=1）。

## 设备与入口

- Honor X8（TFY-LX3），内核 `4.19.157-perf+`，SELinux Enforcing，
  `perf_event_paranoid=-1`，uid 2000（`u:r:shell:s0`），NoNewPrivs=0，
  seccomp=0，KernelSU 不在 `/proc/modules`，运行前后 `/sys/fs/pstore`
  为空。
- adb shell 直跑原生二进制：`./ghostlock --load-prebuilt-profile
  tfy-profile.bin`（home `/data/local/tmp`；无 `GHOSTLOCK_HOME` ——
  同 S17，仅外观影响）。

## 结果

FAIL（干净）。rc=1。无 panic、无重启（运行期间 uptime 65 s → 148 s 连续），
pstore 为空，SELinux 仍 Enforcing。总时长 ~16 s（4 次尝试后
`heap spray failed` → `W1 … route failed; backing off` →
`Write 1 failed`）。

**Accessor 修复预测：已证实。** 4/4 次尝试均 leak
`mm_struct leaked=0xffffffffffffffff`（pass-1 未命中），且整份日志中
**不存在**任何顶字节非 `0xff` 的 leak（`grep -c 0xf2` → 0）：profile
`tag_sweep=0` 时 pass-2 保持关闭，正是 presence-aware 读取
（`TargetProfile::kernelsnitch_leak_tag_sweep()`，绕开 `symbol_u64`
的 0 坍缩）要保证的语义。门禁 #3/#4 的 `0xf2…` pass-2 毒化症状消失。
v10 handoff 第 7 条（accessor 0 坍缩武装了 pass-2）由本次门禁关闭。

**Pass-1：开放 —— 模型问题成为唯一问题。** 运行时在本 boot 找到了新鲜
collider（early collision screen `3/3`、`7/3`、`5/3`、`7/3` @ 37%）
—— 碰撞 oracle 正常工作 —— 但 pass-1 扫描 4/4 未命中，在全新 boot、
修复后的二进制上复现了门禁 #4。这是 v10 三向矛盾的运行时臂（设备因果
∧ 二进制审计 ×3 ∧ solver UNSAT）：同一会话的运行时插桩（`ks_probe`
P3 0 hits/330.3 M、`mini_check` P5b 在完整 288 GB 身份窗口 UNSAT、
正向路径端到端复验通过）说窗口内没有任何 `mm` 满足设备 drain/repile
证据所指向的 13 约束合取。按计划的下一个判别器：实现层 —— repo leak
的扫描 lattice/几何（dense-64/stride）对比 `ks_probe` 仿真，同一
oracle、同进程。

## 日志

- `data/gate5.log`（4963 B，82 行）、`data/gate5.rc`（`1`），取自
  `/data/local/tmp/gl-home/`。
- `data/ips-gate5.txt`（76066 B）—— 本 boot 的 slide 测量。
- `data/tfy-profile-preGate5.bin` —— 门禁前 profile 锚点（字节差来源）。
  无 `Download/ghostlock-debug-log/<time>/`：原生入口，不经 app。

## 变更说明

v4 门禁协议（冷电源循环、固定 CPU 对、单 route、KernelSU 未加载）下的
第 5 次门禁。在设备上端到端验证 accessor 修复批次（presence-aware
`kernelsnitch_leak_tag_sweep` profile 读取：0 是真实值，不是"未设置"）：

1. profile `tag_sweep=0` 时运行时 pass-2 保持关闭 —— 无 tag-sweep pass、
   无带 tag 的 leak、无 `0xf2` 顶字节、无毒化驱动的 payload 接受、无 panic。
2. 门禁前 ↔ 门禁日志差异恰好是 per-boot slide（`kernel_phys_load`
   3 字节）—— profile 再生成协议在第二个 boot 上成立。
3. pass-1 未命中（4/4，`-1`）在全新 boot 复现 —— 开放问题收窄为
   pass-1 扫描实现 vs 运行时 oracle（v10 TODO 判别器；下一步为实现层）。

门禁后验证：`make -C src native-host-tests`（除既有的 x86
`tcp_zerocopy_route_test` 外全部通过）、NDK 构建 0 警告、
`make -C src lint-tidy` rc=0、0 findings（与 v10 会话同一棵树，当日重跑）；
日志 `data/host-tests-gate5.log`、`data/lint-tidy-gate5.log`。