[English](kernelsnitch-leak-tag-sweep-plan.md) | [简体中文](kernelsnitch-leak-tag-sweep-plan_ZH.md)

# `kernelsnitch_leak_tag_sweep` profile 字段计划（2026-11-15）

## 现状与基线

- 分支 `main` 于 `5f6d604`（"profiles: add 6.1.138-android14-11-g7b9e94e37cfa-mi
  (Xiaomi Pad 7 Pro)"），工作区带两个未提交系列：TFY-LX3 移植（补丁 1–9）与
  `futex_hash_initval_adjust` 批次（计划见
  `futex-hash-initval-adjust-plan.md`）。该系列尚无任何二进制通过真机门禁。
- 目标设备：HONOR TFY-LX3（TFY-L33CQ），SM6225，`4.19.157-perf+`，
  SELinux Enforcing，uid 2000 shell。启动时间实测 11-14 ~19:06；
  2026-11-15 复查 uptime（同一 boot，未重启）。
- v4 会话结论（记录于 `<repo>/handoff.md`）：vendor 哈希 =
  家族 A = upstream 完全一致，对新导出的反汇编二次复核（v3 的 "vendor 删除
  jhash2 长度项" 理论是常数误读：`movz 0xbeff + movk 0xdead` = `0xdeadbeff` =
  `0xdeadbeef + 16` = upstream 精确值）；key.mm 原样存储；
  `+0x610 = offsetof(task_struct, mm)`；
  `PAGE_OFFSET = 0xffffffc000000000`（二进制内验证）；表大小 T = 2048。
  TFY profile 的 `futex_hash_initval_adjust` 本会话（2026-11-15）已由 16 改为
  0，关闭 v4 TODO #2。
- 宿主机 solver 复现（本会话，第一手；日志在
  `<repo>/data/fit2_abcd.log`、`fit2_p.log`、`mini64.log`、
  `mini8.log`）：`oracle_fit2` A/B/C/D 共 196/196 个变体与 P 模式 48/48 个
  排列均无解；`mini_check` stride 64 与 stride 8 均无解；oráculo 血缘验证干净
  （手机端 `md5` == 本地，`b49c8eab…`）。第二阶段的空结果是真实且可复现的。
- 真机门禁 #3 尸检（`<repo>/data/gate3.log`）：第 1 次尝试
  `mm_struct leaked=0xffffffffffffffff`（v3 profile 以 `adjust = 16` 做哈希，
  预测桶全错，真实 `mm` 必然无法匹配）；第 2 次尝试
  `mm_struct leaked=0xf2ffff8f10839e00` —— pass-2 标签扫描的假阳性（高半字节
  标签 2）—— 随后 "payload ready"、panic。

## 证据与根因

- `context_scan` 运行两个 leak pass：pass 1（`try_canonical`，高半字节
  `0xf`）与 pass 2（`sweep_tags`，高半字节 `0x0`–`0xe`），扫描同一 identity
  窗口，均以 `min(g_direct_map_end, IDENTITY_END)` 封顶。
- 本内核的 `mm_struct` 由 `mm_struct` slab cache 分配（HW cache line 对齐），
  因此位于直接映射区：高半字节本来就是规范形式，pass 1 已覆盖整个上界。
  pass 2 在本设备上不可能产生真阳性。
- pass-2 的 "命中" 按构造只可能是桶谓词的假阳性：窗口 ≈ 6 GB /
  `mm_struct_sz` ≈ 960 → ~6.7M 个候选 × 14 个标签 ≈ 94M，每个需匹配
  `collisions−1 = 3` 个独立 11 位桶检查 ≈ 2^-33 ⇒ 每次尝试 ≈ 1–6% 垃圾。
  门禁 #3 第 2 次尝试单次命中一个垃圾，并存入 `ks->mm_struct`。
- 毒物随后流入 `prepare_kernel_page`（在垃圾地址上做页表操作）并 panic。
  pass 2 在 TFY 上是纯毒物。

## 目标与约束

1. 新增 `kernel.kernelsnitch_leak_tag_sweep`（GLK1 v2 `kernel` 节，u64；
   缺省 ⇒ `1` = upstream 语义）：`0` 跳过 `context_scan` 中的标签扫描 pass。
2. TFY profile（`gen_tfy_profile.py`）设为 `0`。
3. 在仍残留 v3 死理论的 native 注释中记录 v4 `adjust = 0` 结论（仅注释，
   无行为变化）。

非目标：

- 不改 wire/版本号（v2 键为增量式，按键存在性表达）。
- 不改 Kotlin：`kernel` 节键今日仅 native 侧使用，与
  `futex_hash_table_size` 相同。
- 不改碰撞发现、pass-1 语义、waiter/PI/race 逻辑与 8 个攻击函数。

约束：

- `kernelsnitch/` 是原样移植的上游代码：改动是在显式 profile 字段后面，
  对既有 pass 加一个分支，缺省为上游行为。
- 字段必须放在 mmap 共享的 `kernelsnitch_shared_state` 内（父进程跑
  `context_init`，fork 出的 leak 子进程跑 `context_scan`；两进程来自同一
  二进制，布局变化只属于一次构建内部）。

## 变更清单

| 文件 | 变更 | 理由 |
|---|---|---|
| `src/core/kernelsnitch/kernelsnitch.h` | 共享状态成员 `uint32_t kernelsnitch_leak_tag_sweep`；`context_init` 参数 `size_t __kernelsnitch_leak_tag_sweep = 1`（存储，缺省 1 = upstream）；verbose 参数打印加入该值；`context_scan` 以 `if (!ks->found && ks->kernelsnitch_leak_tag_sweep)` 门控 pass-2 调用；`KernelSnitchOwner::create` 透传参数；文档注释；将过时的 `adjust = 16` 注释替换为 v4 结论 | 门控毒物 pass；记录真相 |
| `src/core/profile/model.h` | `KernelMisc` 增加 `std::optional<uint64_t> kernelsnitch_leak_tag_sweep;`；替换过时的 "16 on this device" 注释 | profile 键 |
| `src/core/profile/binary.cpp` | `OPT("kernelsnitch_leak_tag_sweep", misc.kernelsnitch_leak_tag_sweep)` 紧邻 `futex_hash_initval_adjust` | 解码 |
| `src/core/profile/accessors.hpp` | `kernelsnitch_leak_tag_sweep()` 返回 `value_or(1)`（缺省 ⇒ upstream） | 缺省值 |
| `src/core/support/util.cpp` | 把 `ghostlock::profile::kernelsnitch_leak_tag_sweep()` 传给 `KernelSnitchOwner::create` | 接线 |
| `src/core/tests/profile_test.cpp` | 范围/缺省向量：键缺省 ⇒ 访问器返回 1；键设 0 ⇒ 0 | 范围测试 |
| `gen_tfy_profile.py`（宿主工具，仓库外） | `kernel_misc` 增加 `kernelsnitch_leak_tag_sweep: 0` + 证据注释 | TFY profile |

## 数据流/控制流差异

leak 阶段（`context_scan`），改动前后：

```mermaid
flowchart LR
  subgraph before["改动前（upstream）"]
    A1["pass 1: 规范形式（标签 0xf）"] --> B1{"found?"}
    B1 -- "否" --> C1["pass 2: 扫描标签 0x0–0xe"] --> D1[("mm / −1")]
    B1 -- "是" --> D1
  end
  subgraph after["改动后（本批次）"]
    A2["pass 1: 规范形式（标签 0xf）"] --> B2{"found?"}
    B2 -- "否" --> E2{"leak_tag_sweep?"}
    E2 -- "1（upstream，缺省）" --> C2["pass 2: 扫描标签 0x0–0xe"] --> D2[("mm / −1")]
    E2 -- "0（TFY）" --> D2
    B2 -- "是" --> D2
  end
```

不变量：键缺省 ⇒ 与上游行为逐字节一致；碰撞发现、pass-1 范围与
found/not-found 状态机不变；`context_scan` 返回契约不变。

## 兼容与回滚

所有现存 profile 无此键 ⇒ 行为不变。回滚 = 还原字段、访问器、门控与
profile 数值；无需 wire 迁移。共享状态布局变化只属于一次构建内部（owner 与
leak 子进程为同一二进制）。

## 验证矩阵

| 检查 | 方法 | 通过条件 |
|---|---|---|
| 宿主固定向量 | `make -C src native-host-tests` | 全部通过，含新的缺省/范围向量 |
| Lint | `make -C src lint-tidy` | 0 findings |
| NDK 构建 | `make -C src ghostlock` | 0 警告 |
| 攻击形状证明 | 重建干净 HEAD 基线（`5f6d604` 建 git worktree → 构建 → 存到 `build/` 之外；2026-11-14 的 `build/native/ghostlock` 已含 futex 批次，故不是 pre-batch），然后 `python3 tools/cmp_disasm.py <baseline> build/native/ghostlock` | 8/8 IDENTICAL（strict）或已复核的注解差异；8 个函数均不调用 kernelsnitch |
| 真机门禁 #4 | 冷启动，按 `<repo>/handoff.md` TODO #6 | 跳过标签扫描后 leak `mm ≠ −1`，W1 `getenforce`=Permissive，W2 `.ghostlock_root.log` uid=0 |

## 结果（2026-11-15）

- NDK 构建 `rc=0`、0 警告；`lint-tidy` `rc=0`、0 findings。
- 宿主测试：26/26 个可执行测试通过（`make -k` + 手动运行）。`native-host-tests` 在 x86 宿主上无法 *构建*
  `tcp_zerocopy_route_test` —— 在干净 HEAD `5f6d604` 上即已存在
  （`tcp_zerocopy_route.cpp:47` 的 aarch64 `yield` asm；在 baseline worktree 中复现一致）。
  不是本批次的回归，不要追查。
- 攻击形状：本批次通过与门禁 #3 二进制（futex 批次、pre-tag-sweep；从手机拉回
  `data/gate3_binary.elf`，md5 `7952e42d…`）和干净 HEAD 基线
  （`data/baseline_5f6d604.elf`，md5 `0e593008…`）双重对比隔离。6 个存在函数全部：
  指令数一致、零 SHAPE-DIFF、仅 LAYOUT-SHIFT（带注解的绝对地址操作数差异：
  1/19/8/8/9/3）。对 `owner_thread` 做操作数级复核：纯重定位 —— 函数内分支
  `+offset` 注解两侧一致、PLT 桩统一位移、全局变量/字符串重定位、无指令增删重排。
  按 AGENTS.md 标准这属于已复核的注解差异，不是 strict-IDENTICAL 通过。
- 2 个 multicast worker 在两个二进制中都 MISSING（该配置下未发射）；不是回归。
- TFY profile 已带新字段重生成：`data/tfy-profile.bin`，md5 `d9f75cc0…`
  （字段 `kernelsnitch_leak_tag_sweep = 0`、`futex_hash_initval_adjust = 0`）。

## 明确保留

- `kernelsnitch/` 上游逻辑：门控包住 `__run_mm_leak_pass`；不重写、不改名、
  不重排。
- 碰撞发现（`find_collisions`）、pass-1、`context_result` 与清理 API 不变。
- Kotlin v1 转换（`LegacyProfileConverter.kt`）不动。
- 本批次不动 `futex_hash` 语义（adjust 数值来自 profile，
  `gen_tfy_profile.py` 已改为 0）。

## 进度

- [x] 计划获用户认可
- [x] Native 字段 + 门控 + 注释修正
- [x] Profile 接线 + 测试向量
- [x] `gen_tfy_profile.py` 数值
- [x] host-tests / lint / NDK 构建
- [x] `cmp_disasm` 对比基线：已复核的注解差异（纯重定位；见"结果"）
- [ ] 真机门禁 #4（冷机）