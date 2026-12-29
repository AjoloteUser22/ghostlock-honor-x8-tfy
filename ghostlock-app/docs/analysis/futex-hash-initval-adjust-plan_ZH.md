[English](futex-hash-initval-adjust-plan.md) | [简体中文](futex-hash-initval-adjust-plan_ZH.md)

# `futex_hash_initval_adjust` profile 字段计划：厂商 futex 哈希基址（2026-11-14）

## 状态与基线

- 分支 `main`（YuKongA/ghostlock-app 克隆），工作树带有未提交的 TFY-LX3
  移植系列（补丁 1–9：4.19 waiter 布局、VA39 窗口、
  `KernelMisc.futex_hash_table_size` 布线）。均未编译进任何过真机门禁的
  二进制；`build/native/ghostlock` 是补丁 4–9 之前、跑过真机门禁 #1/#2
  （两次都干净失败，无 panic）的二进制。
- 触发设备：HONOR TFY-LX3（TFY-L33CQ），Snapdragon 680（SM6225），
  内核 `4.19.157-perf+`（与 OTA `boot.img` 的 `uname` 逐字节一致）。
- 设备状态：SELinux Enforcing，uid 2000 shell，KASLR 开启
  （`RANDOMIZE_BASE=y`，每次开机用 perf IP 采样测 slide）。

## 证据与根因

真机门禁 #1/#2 的 `mm_struct` 泄漏结果为 `-1`（无候选匹配），而碰撞发现
本身能找到真实的、经 drain/repile 验证的 collider。三项独立测量结案：

1. **厂商表大小 T = 2048（静态，二进制）。** `futex_init`
   （`ffffff800a2abb24`）计算 `hint = roundup_pow_of_two(256 ×
   hweight8(__cpu_possible_mask[0]))` = 2048（8 个 possible CPU），并作为
   `numentries` 传给 `alloc_large_system_hash`（`ffffff800a2b3aa4`）；后者
   对这组参数与上游逐指令一致（`numentries != 0` 跳过自适应块；
   `low_limit = high_limit = 2048` 使两个 clamp 均为 no-op；
   `log2qty = ilog2(2048) = 11`）。运行时 `futex_wake` 用
   `futex_init` 写入的同一个 `__futex_data.1`（`ffffff800a6fdcc0`）做掩码：
   `hash & (hashsize − 1)`。
2. **厂商表大小 T = 2048（实测，真机）。** 重新标定的 `table_probe`
   （堆 256 个 waiter、阈值 ×4）：262,144 个扫描 uaddr 中 133 个慢
   （T=2048 期望 128），16/16 经 drain/repile 确认，零误报。上一会话的
   "262k 才 1 个 collider ⇒ T≈2^18" 是阈值伪影：真实 collider 只以
   ≈×8 基准走过 96-waiter 的堆，低于旧的 ×10 阈值。
3. **厂商哈希基址去掉了 length 项（根因）。** 上游 `hash_futex` 是
   `jhash2((u32 *)key, 4, key->both.offset)`，而 `jhash.h` 初始化
   `a = b = c = JHASH_INITVAL + (length << 2) + initval`。厂商
   `futex_wake`（`ffffff800818e3f0+0x60..0x130`）内联的 Jenkins mix 以
   `0xdeadbeef + key->both.offset` 为基址，**没有 `(length<<2)` 项**
   （在全部 7 个物质化该常数的 futex 调用点验证过：`futex_wake`、
   `do_futex`、`futex_wait_setup`、`futex_requeue`、`futex_lock_pi`、
   `exit_pi_state_list`）。同镜像内的阳性对照：`rhashtable_jhash2+0x4`
   （`add w9, w2, w1, lsl #2`）与 `jhash+0x10`（`add w8, w1, w2`）都保留
   length 项，说明 clang-10 不会把它折叠掉——这是厂商对 `hash_futex`
   的源码补丁，不是代码生成。

由于 `jhash2` 对 `initval` 是可加的（mod 2^32），厂商哈希恰等于以
`initval = key->both.offset − 16` 计算的上游哈希：

```
vendor_base = 0xdeadbeef + offset
upstream    = 0xdeadbeef + (4 << 2) + (offset − 16) = vendor_base  (mod 2^32)
```

因为所有预测 bucket 都用 `+16` 基址，mm 关联（`__mm_candidate_matches`）
对任何真实 mm 都无匹配，泄漏返回 `-1`。补丁 4–9 加的表大小覆盖是正确的
布线，但对本设备是错误的值；哈希基址才是真正的缺陷。

## 目标与约束

1. 新增 `kernel.futex_hash_initval_adjust`（GLK1 v2 `kernel` 节，u64，
   缺省 = `0` = 上游语义）：哈希前从 `key->both.offset` 减去的常数，
   mod 2^32 回绕。
2. TFY profile（`gen_tfy_profile.py`）设
   `futex_hash_table_size = 2048`（实测）与
   `futex_hash_initval_adjust = 16`。
3. 其余一切对不设置该字段的设备逐字节不变。

非目标：

- 不改 wire/版本号（v2 键为增量式；仍按键存在性表达）。
- 不改 Kotlin/UI：`kernel` 节键今天就是 native-only
  （`futex_hash_table_size` 同样没有 Kotlin 对应）；profile 编辑器不展示
  这些发现阶段的技术参数。
- 不改 waiter/PI/race 逻辑、payload 布局与 8 个攻击函数；哈希只在
  建立阶段与 mm 泄漏关联中使用。

约束：

- `kernelsnitch/` 是上游移植代码；改动以显式 profile 字段为界、缺省上游
  行为，是建模厂商哈希所需的最小改动。
- `FutexHashContext` 位于 mmap 共享的 `kernelsnitch_shared_state` 内；
  使用它的两个进程来自同一二进制，布局改动仅限单次构建内部。

## 设计

Native（均在 `src/core/` 下）：

- `kernelsnitch/futex_hash.h`：
  - `FutexHashContext` 增加 `uint32_t initval_adjust;`（缺省 0 = 上游）。
  - `futex_hash_no_trunc(key, adjust)` 与 `__futex_hash(key, hashsize, adjust)`
    接收 adjust；`futex_hash_context_key` 传 `context->initval_adjust`。
    参与哈希的 initval 变为 `key->both.offset - adjust`（uint32 回绕）。
  - `futex_hash_context_init(context, table_size, initval_adjust)`：
    新增第三参；`table_size` 校验不变；adjust 必须落在 `uint32_t` 内
    （超出则拒绝，`errno = EINVAL`，context 不动）。
- `kernelsnitch/kernelsnitch.h`：
  - `kernelsnitch_shared_state` 在 `futex_hash_table_size` 旁增加
    `uint32_t futex_hash_initval_adjust;`。
  - `context_init(...)` 增加 `uint32_t __futex_initval_adjust = 0`，存入
    共享态并传给 `futex_hash_context_init`；详细日志打印该值。
  - `KernelSnitchOwner::create(...)` 透传新参数。
- `profile/model.h`：`KernelMisc` 增加
  `std::optional<uint64_t> futex_hash_initval_adjust;`。
- `profile/binary.cpp`：在现有 `futex_hash_table_size` 条目旁增加
  `OPT("futex_hash_initval_adjust", ...)`。
- `profile/accessors.hpp`：`futex_hash_initval_adjust()` 返回
  `value_or(0)`（缺省 ⇒ 上游语义）。
- `support/util.cpp`：在表大小参数之后把
  `ghostlock::profile::futex_hash_initval_adjust()` 传给
  `KernelSnitchOwner::create`。
- `tests/futex_hash_test.cpp`：更新 `futex_hash_context_init` 调用点；
  增加 `adjust = 16` 的向量，断言 (a) 与主机侧复刻的厂商基址
  （`0xdeadbeef + offset`，无 length 项）一致的精确 bucket 值，(b)
  同一 key 下 `bucket(adjust=16) == bucket(adjust=0 且 offset−16 重算)`
  的等价性，证明可加恒等式。

宿主工具（仓库树外，`<repo>/`）：

- `gen_tfy_profile.py`：`futex_hash_table_size: 262144 → 2048`（实测）；
  增加 `futex_hash_initval_adjust: 16`；注释更正为记录阈值伪影与实测
  证据。

不变量：

- 键缺省（所有现存 profile）时行为与上游 `hash_futex` 逐字节一致——由
  现有固定向量（期望值不变）加下述 `cmp_disasm` 共同保证。
- 发现阶段阈值不受影响：发现堆 `APPENDED_FUTEXES = 1024` 个 waiter，
  真实 collider 以 ≈×30 基准走过，稳超 `KERNELSNITCH_THRESHOLD_MULT = 10`
  （实测：本设备 256-waiter 堆 ⇒ 每 collider ≈×8）。
- `total_futexes = 2048 × collisions(4) × MULITPLE(4) = 32,768`——扫描
  预算比错误的 2^18 假设缩小 128 倍；发现机制无需重新设计。

## 验证矩阵

| 检查 | 方法 | 通过条件 |
|---|---|---|
| 宿主固定向量 | `make -C src native-host-tests` | 全部通过，含新增 adjust=16 向量 |
| Lint | `make -C src lint-tidy` | 0 findings |
| NDK 构建 | `make -C src ghostlock API=29` | 0 警告 |
| 攻击形状证明 | 先复制旧基线二进制，再 `tools/cmp_disasm.py <baseline> <new>` | 8/8 IDENTICAL（strict）；8 个函数都不调用哈希——发现与泄漏在建立/子进程阶段运行 |
| 真机门禁 #3 | 推送二进制+profile，`--dump-kernel-log`，按 `handoff.md` | `mm_struct leaked=0x…` 落在 VA39 窗口内；随后 W1 `getenforce`=Permissive、W2 `.ghostlock_root.log` `uid=0` |
| Panic 纪律 | `KERNEL-PANIC-01` 流程 | 单次 panic 未经同构建冷机复跑不得归因 |
| 表大小（已完成） | 2026-11-14 `table_probe` 运行 | 133/262,144 慢、16/16 验证 ⇒ T=2048（记录在此） |

归档：真机门禁结果按文档规范的 `docs/analysis/device-gates/` 格式归档；
本计划记录改动前证据。

## 回滚

单批次回滚：撤销字段、访问器与 gen 脚本取值即可；不含该键的 profile
继续照常工作，回滚无需 wire 迁移。