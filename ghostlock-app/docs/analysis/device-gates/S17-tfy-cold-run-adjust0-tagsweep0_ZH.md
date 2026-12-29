[English](S17-tfy-cold-run-adjust0-tagsweep0.md) | [简体中文](S17-tfy-cold-run-adjust0-tagsweep0_ZH.md)

# S17 device gate: 修正模型 adjust=0 + tag_sweep=0 的冷机运行（select_stack），FAIL

运行时间 2026-11-15 ~22:10。ID 于 2026-11-15 提出新方案：本克隆没有本地门禁
历史（见 S16）。Commit `5f6d604`（`profiles: add 6.1.138-android14-11-g7b9e94e37cfa-mi (Xiaomi Pad 7 Pro) (#857)`）
加三个未提交的工作树系列（TFY 补丁 1–9、`futex_hash_initval_adjust`、
`kernelsnitch_leak_tag_sweep`）。二进制锚点：`data/gate4_binary.elf`，md5
`dc407394391d41a26e0b588b4b27bafe`（即当前 `build/native/ghostlock`，已在任何
rebuild 之前持久化）。Profile `tfy-profile.bin` md5
`7e19af8bfd1410688e2ed13053505db3`，为本 boot 重新生成；与 gate 前 profile
（`data/tfy-profile-preGate4.bin`，md5 `d9f75cc0…`）的字节差异恰好 3 字节，
位于 `0x3d6`——只有 `kernel_phys_load` 的低位字节（`a8 76 14` → `48 77 1d`，
即 `0x1476a80000` → `0x1d77480000`）；`adjust=0`、`tag_sweep=0`、T=2048
逐字节一致。

## Device and entry point

- HONOR X8（TFY-LX3），kernel `4.19.157-perf+`。
- 用户于 2026-11-15 ~22:07 冷重启（启动时验证 uptime 57 s；exploit 开始时
  `boot_ms=168395`）。单 route select_stack，`/proc/modules` 中无 KernelSU。
- 本 boot 重新测量 slide（每个 boot 必做）：`slide_leak` ip-only →
  `analyze_slide.py` → X=`0xffffff9cf7480000`（fit 98/122 = 80%，领先第二名
  +13 pp；顶部簇可解析到厂商符号），S=`0x1cef400000`（≡0 mod 2 MiB）。
  `kernel_phys_load=0x1d77480000`，
  `slide_logger=0xffffff9cf9b01e70`，`init_cred` 别名
  `0xffffff9cf9b1a750`，W1 target `0xffffff9cfa481000`。
- 经 adb shell 直接运行 native `ghostlock` 二进制，uid 2000
  （`u:r:shell:s0`），SELinux Enforcing，NoNewPrivs=0，seccomp=0。Home
  `/data/local/tmp`（未设 `GHOSTLOCK_HOME`，root 脚本落在
  `/data/local/tmp/.ghostlock_root.sh`；属表面问题——该脚本从未执行）。
- Profile 参数 `adjust=0`、`tag_sweep=0` 以两端 md5 加上述字节差异验证。
  本 build 不打印参数行：`KernelSnitchOwner::create` 中 `verbose=0` 硬编码
  （`src/core/support/util.cpp:521`）。

## Result

FAIL（干净）。rc=1。无 panic，无 route_done，无 root child，无 handoff。

- ~107 s 内 4/4 次 `prepare_kernel_page` 尝试用尽，随后 `heap spray
  failed` → `W1: SELinux attempt 1 route failed; backing off` →
  `Write 1 failed`。
  - 第 1 次：pass-1 mm leak `-1`。
  - 第 2 次：**pass-1 leak 出 `0xf2ffff9ad5a2e180`**（pass-2 已禁用：
    `tag_sweep=0`，日志中无任何 tag-sweep 值）→ `payload ready` → 被管线
    自身的页面校验拒绝：`page ffffff9ad5a28000 stores an even byte over
    selinux_state.initialized; taking another`。管线对高字节做了归一化
    （`0xf2` → 候选 `0xffffff9ad5a2e180`，页面 `0xffffff9ad5a28000` = 本
    boot 可信的 direct-map VA）。
  - 第 3、4 次：mm leak `-1`。
- 影响：无 panic、无重启；设备存活且 uptime 连续，`/sys/fs/pstore` 为空，
  `tainted=0`，SELinux 仍 Enforcing。历时约 2 分钟。`g4dump/` 为空——符合
  预期：dump 由 root 脚本在 handoff 时写出，而 handoff 未发生。
- 根因：开放。静态验证过的模型（T=2048；`adjust=0`；哈希 family A ≡
  upstream，disasm ×2；key 布局 mm@0 / address@8 / offset@16；
  `+0x610=offsetof(task_struct, mm)`；PAGE_OFFSET `0xffffffc000000000`
  在二进制内；搜索空间 v3 全部排空、v5 第一手复现；数据谱系 md5 干净）
  在 runtime 交不出可用的 mm。两个存活的假设：
  - (b1) runtime leak 谓词与静态模型不同——被拒候选带着与 gate#3 pass-2
    毒药（`0xf2ffff8f10839e00`）相同的高字节 `0xf2`，而管线对该字节做
    归一化而非约束；
  - (b2) probe/oracle 的语义与 runtime 的表结构不同。
  混合结果（4 次 attempt 中 1 次 leak 出候选、但被管线自身校验拒绝）在
  既有决策树里没有干净落点；判别量是 runtime instrumentation。
- 行动项：
  1. Runtime instrumentation（L 级，先出计划文档并经批准再写代码）：
     同一二进制、同一进程、同一 mm 内做 probe + leak——scan → leak →
     把 leak 出的 mm 直接对着它自己的 oracle 测试（如 `/proc/self/` 或
     进程 pgd）。必须能回答：(a) pass-1 谓词是否曾对真实 mm 触发？
     (b) 候选的 `0xf2` 高字节是什么（tag 编码还是垃圾——为何与 pass-2
     毒药一致）？(c) probe→oracle 的语义与 leak 在 runtime 的假设是否
     一致？
  2. 在当前 boot 重新测量 `table_probe2`（活跃栈、THRESH×8、stdout 出
     md5、drain/repile 同轮）——之前全部 probe/oracle/sweep 数据都来自
     14-Nov boot 的 slide。
  3. 在 instrumentation 关掉模型问题之前不做 gate #5。如果直测显示 leak
     拿到了真实 mm 而 walk/alias 失败，则 bug 在 `prepare_kernel_page`，
     不在 kernelsnitch。

## Logs

- `data/gate4.log`（5070 B）、`data/gate4.rc`（`rc=1`），pull 自
  `/data/local/tmp/gl-home/`。`data/ips-gate4.txt`（4003 行，ip-only）是本
  boot 的 slide 测量。没有 `Download/ghostlock-debug-log/<time>/` 目录：
  本 gate 直接运行 native 二进制，未经过 app。

## Change description

按 v4 gate 协议（冷机、固定 CPU 对、单 route、不加载 KernelSU）的完整真机
运行。验证了：

1. `kernelsnitch_leak_tag_sweep` 批次：`tag_sweep=0` 关闭 pass-2——日志中
   无任何 tag-sweep 值、无毒药驱动的 payload 接受。gate#3 的失败模式
   （pass-2 毒药 → panic）已关闭。
2. 修正模型 `adjust=0` 加每-boot slide 重测协议：本 boot 重生成的 profile
   只携带 `kernel_phys_load` 增量（`0x3d6` 起 3 字节），且运行日志显示新
   slide 生效（`kernel_phys_load=0x1d77480000`，别名与重测的 X/S 一致）。
3. runtime 后果：pass-1 交出了候选（1/4），但被管线页面校验拒绝 ⇒ 静态
   验证过的模型在 runtime 交不出可用的 mm ⇒ 开启 runtime instrumentation
   赛道（v5 TODO #2，本次得到批准确认）。

## Post-gate analysis note (2026-11-15, handoff v7)

上文第 1 点已失效：本 gate 中 pass-2 确实运行了。`0xf2…` leak 是 pass-2
tag-2 的假阳性（pass-1 强制 bits 56-59 为 `0xf`，因此其结果必然以 `0xff`
结尾；tagged 的最高字节形如 `0xf0|tag`）。profile 文件本身携带
`kernelsnitch_leak_tag_sweep=0`（已用 host 端 parser 验证），但访问器
`profile::kernelsnitch_leak_tag_sweep()` 经过 `symbol_u64`
（`runtime_struct_offsets.h:27`）——它把显式 0 折叠为 fallback 1，于是
`context_scan` 在 runtime 重新武装了 pass-2。本二进制中 gate 确实存在
（见 `data/gate4-context-scan.disasm`：`0x60754` 处对 offset `0x3c` 字段的
条件分支）；只是传进去的是 1 而不是 0。第 3 点保持成立并更明确：修正模型
后的 pass-1 在全部 4 次 attempt 中均未触发，这正是 runtime instrumentation
（ks_probe）必须回答的未决问题。本次没有像 S16 那样 panic，正是被拒页面
的字节奇偶校验挡在了写入之前。