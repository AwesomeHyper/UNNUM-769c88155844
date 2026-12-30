<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- Copyright (C) 2026 UNNUM-769c88155844 research contributors -->

# 769c 最快完整链路（fast769c）—— 设计与复核记录

- 日期：2026-12-30
- 设备：OnePlus 16（PYB110），Android 17，`6.18.21-android17-5-g5489049a8442-ab16881216-4k`，4 KiB 页，VA_BITS=39，SELinux Enforcing，`panic_on_oops=1`，`panic_on_rcu_stall=1`
- 状态：**已验证**。干净 boot 完整链路（Shell → uid 0 → KernelSU Live → 修复/清理）`fail_count=0`：进程内门控（旧 33168 模块）总耗时 **273 ms**（其中 769c 利用段到 uid 0 仅 **14.5 ms**，`init_module` 占 193 ms，清理 71 ms）；UMH 并行门控在 live boot 验证通过（**129 ms**，`init_module` 走 EEXIST 分支），并在干净 boot（`14760fc2`）以 **2.2.3 kg5 模块**实测通过：总 **456.9 ms**（利用到 uid 0 21.0 ms，helper 启动 +35.4 ms，keys 恢复/修复 36.5 ms，清理完成 117.5 ms，helper `init_module rc=0 live=1 ok=1` 于 456.4 ms 完成，模块自身 init ~350–420 ms 为主导开销）；FinaSU v2.2.3（33475-7）显示「工作中 · 越狱模式」，内核完整版本 `v2.2.3-b044a462@HEAD`，「需要更新内核」警告已消除。
- 目标：在不动内核模块代码的前提下，把完整链路从秒级（旧 v11/B3 约 2.5 s）压到毫秒级，并保证单次成功率与设备收尾干净。

---

## 1. 耗时分解（干净 boot 完整链路，`evidence/ksu_gate_fast769c_full_cleanboot_273ms.log`）

| 阶段 | 结束时刻 (µs) | 说明 |
|---|---|---|
| 启动/预检/keeper/建事件与两个 enable_event 触发器 | 2.0 ms | synth `ev long[] st; char[] s` |
| uhid kmalloc 泄漏（`obj`、`input_buf`） | 2.1 ms | `enable_event:kmem:kmalloc` + raw |
| hist 安装（`size=128` 映射 + 常量表达式变量） | 2.2 ms | 一次安装，全链复用 |
| shrink 1410→7 KB | 2.6 ms | 每 CPU 保留 2 页 |
| 8 线程并行 PTE 喷射（2048 区/CPU） | 6.7 ms | 16384 个 PTE 页 |
| grow 7→11 KB + CPU7 spray_b 64 | 8.4 ms | 新环页 C 与 64 个 PTE 页同批分配 |
| oracle 探测（HIT probe=1，attempt=0） | 8.8 ms | 每次 ~0.2 ms |
| 旋转额外探测 + 写轮（T=4048） | 9.1 ms | 128 B 覆盖邻页 PTE[0..14] |
| 扫描命中区（page0+0x630） | 10.0 ms | 无缺页、无陈旧 TLB（跨 CPU 扫描） |
| 键槽校验 + 提权（capset/setresuid） | 10.0 ms | slide=0x235e400000 |
| 门控：进程内 patch 240 符号 + `init_module` | 207.1 ms | `init_module` 本身 193 ms（模块自身初始化，未修改模块） |
| 恢复 keys + 修复轮 + mprotect 校验 | 207.6 ms | 0.6 ms |
| 清理（hist O_TRUNC + 两个 enable_event 移除 + 缓冲恢复 + reset + error_log） | 270.3 ms | 63 ms；`!ev` 无 dance 回退 |
| enforcing=1 + 收尾 | 273.3 ms | `RESULT fail_count=0` |

UMH 并行门控（live boot 验证，`evidence/ksu_gate_fast769c_umh_live_129ms.log`）：`init_module` 由内核域 UMH helper 执行（真实 init_cred，无需 capable 旁路），父进程在 helper 启动后立即恢复 keys、修复 PTE、清理（71 ms），与模块 init 并行；live boot 下 `init_module` 返回 EEXIST（旧模块已 Live），总 129 ms。

UMH 并行门控（干净 boot + 2.2.3 kg5 模块，`evidence/ksu_gate_fast769c_cleanboot_223_umh.log`）：

| 阶段 | 结束时刻 (µs) | 说明 |
|---|---|---|
| 启动/预检/keeper/泄漏/hist/shrink/并行喷射/grow+spray_b | 11.8 ms | 同前；本次 oracle 第 4 次重试（probe 2）命中 |
| oracle HIT + 旋转 + 写轮 + 扫描 + 键槽校验 + 提权 | 21.0 ms | slide=0x1413e00000；scan HIT map=12 idx=0 |
| UMH 触发 + helper `KSU_HELPER_START` | 35.4 ms | 触发写入后 ~14 ms helper 启动（写 `report_wait.head` 校验通过） |
| 恢复 keys + 修复轮 + mprotect 校验 | 36.5 ms | 1.1 ms，与 helper 并行 |
| 清理（hist O_TRUNC + 两个 enable_event + 缓冲 + reset + error_log） | 117.5 ms | 81 ms，与 helper 并行 |
| helper `KSU_HELPER_DONE rc=0 errno=0 live=1 ok=1` | 456.4 ms | 2.2.3 模块自身 init ~350–420 ms（不修改模块） |
| enforcing=1 + 收尾 | 456.9 ms | `RESULT fail_count=0`；`gate path: umh-parallel` |

## 2. 设计要点

### 2.1 单事件双用途（oracle + 写）

合成事件 `ev long[] st; char[] s`（2 字段，`fields_size = 16 + len_st + len_s`，事件长 28 B）：

- `st`（`long[]`）：hist var 值作为 `long*`，`len = (u32)(*str_val + 1) * 8` 回绕为 0（`*str_val` 低 32 位 = `0xffffffff`），`trace_stack` 扫描首个零 qword 决定拷贝长度；
- `s`（`char[]`）：`print_synth_event` 从 `entry + offset` 以 `%s` 读出（只读邻页）。

### 2.2 常量表达式 hist（一次安装、无需重新武装）

`hist:size=128:keys=common_pid:v0=size*0+0x<CONST>:v1=size*0+0x1000:onmatch(kmem.rss_stat).ev($v0,$v1) if common_pid == <tid> && member == 1`

- `size*0+CONST` 的表达式类型取自操作数 `size`（long, signed, 8 B），值为常量，因此不需要 `size` 精确过滤、不需要 `munmap/fault` 重新武装、不需要每轮改写 hist；每次 `fault_page()` 即触发。
- `size=128`（tracing_map 最小尺寸）把 hist 安装从默认 ~5–7 ms 降到 ~0.2–1 ms。
- 仅当 `tracing_on=1` 时才真正记录（`ts(1); fault_page(); ts(0)` 窗口约 10–30 µs），窗口外的匿名缺页不会产生 OOB。

### 2.3 oracle 几何（T=4044）

- 写 `trace_marker` 一次 `cnt=4018`（大事件长 `ALIGN(cnt+26,4)=4044`），T=4044；
- `st` 指向 `input_buf`（q0=`0xdeadbeef_ffffffff`，q1=0）：`len_st` 预留 0，扫描到 `stack[1]=0` 拷贝 8 B 到 `T+28`；`s` 的 `data_offset = 24 + 8 = 32`，打印地址 `entry+32 = T+36 = ring 4080` = 物理邻页 offset 0；
- 签名 = `PTE_zero` 低 32 位（`0xca142fc3`，字节 `c3 2f 14 ca`，遇 NUL 停止）；统计：pre 1/4044，post 2/4072（+28 B）。
- **旋转规则**（proto2 验证 12/12）：`HIT probe(0)` → 一次额外完成探测（重置+填充+触发+读 `trace_pipe`）→ 环链表 index 1 即验证页；随后 `do_round(1)`（页 0 满 4080 B，页 1 填到 T）写入的正是该页。统计不匹配的探测不读 `trace_pipe`、不旋转。

### 2.4 环页重占（确定性提升）

顺序：shrink 1410→7 → **8 线程并行喷射**（每 CPU 2048 个 2 MiB 区，read-fault 只映射零页，共 16384 个 PTE 页）→ grow 7→11（每 CPU 1 页，8 个新环页按 CPU0..7 顺序从 CPU7 的 PCP 分配）→ CPU7 `spray_b=64`。

- 保留页 P/B 的物理邻居多为原环分配中的相邻页，被 8 CPU 的喷射重占为 PTE 页；grow 后 CPU7 的新环页 C（最后分配）与 `spray_b` 同批分配，邻居为 PTE 页的概率高。
- 未命中整周期（4 页）时重试 shrink 7→grow 11→spray_b 64（最多 6 次）；30 次采样 30/30 命中（22/30 首次，其余 2–6 次内）。
- 8 线程并行把喷射从 ~20–24 ms 降到 ~7–17 ms（受零页带宽限制）。

### 2.5 写轮（T=4048）与信号扫描

- `cnt=4022` → 事件 4048 B；`V[0]=PA_S|flags`、`V[1]=PA_K|flags`、`V[2]=PA_S|flags`、`V[3..5]=PA_uhid+{0,0x1000,0x2000}|flags`、`V[6..14]=PTE_zero`、`V[15]=0`；
- 128 B 拷贝起 ring 4076 = 页尾 4 B + 邻页 0..123 = PTE[0..14] 完整 + PTE[15] 低 32 位（`0x01600000`，非存在）；统计 pre 2/8128，post 3/8156；
- 命中区定位：喷射时每区 page 0 已 read-fault（`PTE_zero`），`V[0]=PA_S` 使 `region+0x630` 读到 `selinux_state` 字 `0x01010101`；扫描所有喷射区（含 spray_b 映射）的 page 0，**不产生缺页**；每张映射从其喷射 CPU 的相邻 CPU 扫描（`(spray_cpu+1)%8`），避免喷射 CPU 上的陈旧 TLB；
- 键槽校验：`region+0x1000`（`PTE[1]=PA_K`，page 1 从未访问）读 7 个 static_call 槽 + active u32 + `enforcing`；slide = c0 − `cap_capable`，校验其余 6 槽、区间 `[0xf8fe00000,0x2eafa00000)` 与 2 MiB 对齐、`s2 != 0`、`ew&0xff==1`。校验失败则修复轮 + 清理退出。

### 2.6 提权（G1）与门控顺序（关键修正）

- 写 `capable_0..2 = bpf_lsm_capable+slide`、`capset_0..2 = bpf_lsm_capset+slide`，`enforcing=0`，`capset(full)` + `setresuid(0)` → uid=0；
- **注意**：`capset` 钩子被替换为 `bpf_lsm_capset`（返回 0 但不写 cred caps），故 `setresuid` 后 `CapEff=0`。静态调用 keys 的 capable 旁路**必须保持到 `init_module` 完成**，否则 `may_init_module()` 的 `capable(CAP_SYS_MODULE)` 返回 EPERM。旧 `ksu_gate_selfmap_run` 亦是门控结束后才恢复 keys。

### 2.7 门控（两条路径）

1. **UMH 并行（首选）**：写载荷额外映射 uhid 对象三页（PTE[3..5]）；按已验证的 `ksu_umh.inc` 布局在 uhid kmalloc-16k slack（`obj+0x2500`）构造 fake `wait_queue_entry(aio_poll_wake)` / `poll_iocb` / `work_struct(call_usermodehelper_exec_work)` / `subprocess_info`（`path=/data/local/tmp/fast769c_helper`，`argv={path,marker}`，`envp={PATH, KSU_SLIDE=0x…}`）；写 `UHID_GET_REPORT_REPLY` 触发，helper 以内核域 root（init_cred）执行：读 `manager_raw.ko` 等价模块、patch 符号 + vermagic、`init_module(allow_shell=1)`、写 `KSU_HELPER_DONE rc=… live=… ok=1`。父进程见 `KSU_HELPER_START` 后立即恢复 keys、修复 PTE、清理（并行），再等 `KSU_HELPER_DONE`。
2. **进程内回退**：UMH 触发失败或 helper 未在 100 ms 内启动时，保持 keys 旁路，父进程直接 patch + `init_module`，随后恢复 keys、修复、清理。

**模块版本（解决管理器“需要更新内核”）**：旧 `manager_raw.ko` 为 KernelSU-Next 33168-6（比管理器 v2.2.3 33475 旧）。新链路使用从 `ksud 2.2.3` 提取的 `android17-6.18-kg5_kernelsu.ko`（版本串 `2.2.3-b044a462@HEAD`，640936 B；`__versions` 段为空，无 CRC 冲突；266 个 `SHN_UNDEF` 符号全部可由构建 kallsyms 解析，见 `tools/ksu_syms_link_kg5_223.inc`；vermagic 由 6.18.32 替换为本机精确值，处理方式与 `ko_patch` 一致）。**不修改模块代码**。

### 2.8 修复与清理

- 修复轮：同一验证页 `do_round(1, V[0..14]=PTE_zero)`（最多 12 次），`mprotect(region,2MB,PROT_NONE→PROT_READ)` 刷 TLB，读 `region+0/0x630/0x1000+0x900/0x2000+0x630` 均为 0；失败则 `pause_retain`（不退出，避免 exit_mmap 踩伪造 PTE）。
- 清理（root）：若 enforce≠0 先写 0（`init_module` 结束时模块会把 SELinux 置回 Enforcing）；**先**移除 hist（`O_TRUNC`，一次 `trigger_data_free`）与两个 `enable_event` 触发器（各一次同步），**再**写目标 enable 文件 "0"（此时 sm_ref=0，无触发器再清除 SOFT_DISABLED，可竞态安全地注销事件）；`!ev` 删除合成事件（失败时 disable_event dance 回退）；恢复 `buffer_size_kb`、reset trace、截断 `error_log`；最后经 sysfs 写 `enforcing=1` 并回读；释放 keeper（socket 'q' + waitpid 回收，避免僵尸）。

## 3. 复核记录

自查 + 独立审查代理（只读审查 `fast769c.c` 与内核源码）发现并修复：

| # | 严重度 | 问题 | 修复 |
|---|---|---|---|
| 1 | **关键** | 在 `init_module` 前恢复 static_call keys：`capset` 旁路导致 `CapEff=0`，`capable(CAP_SYS_MODULE)` 会 EPERM | keys 恢复移到门控之后（UMH 路径在 helper 启动后即可恢复；进程内路径在 `init_module` 后） |
| 2 | 主要 | 槽位校验失败路径忽略修复失败、可能带着内核页映射退出 | 校验修复结果，失败 `pause_retain`；修复后 mprotect 验证 |
| 3 | 主要 | `r==2`（统计不符但可能有事件）时只重试；TIME_EXTEND/插入事件会把事件移到下一个环页（页内拷贝，无跨页写） | 重试幂等（同 payload 重写）；`oob_possible` 区分“无 OOB 安全退出”与“OOB 后扫描失败挂起” |
| 4 | 主要 | 升级失败直接 `pause_retain`（enforcing=0、PTE 未修复） | 恢复 keys + enforcing=1（经映射）+ 修复轮 + 清理后退出 |
| 5 | 主要风险 | oracle 签名 `0xca142fc3` 是通用零页 PTE，可能命中其它进程的 PTE 页 | 与已验证 B3/A1 相同的固有残余风险；命中后键槽校验兜底，扫描失败挂起不退出 |
| 6 | 次要 | 早期失败路径泄漏 keeper/留下 tracefs 状态 | 统一 `abort_cleanup()`（清理 + 释放 keeper） |
| 7 | 次要 | `init_module` 返回 EEXIST（模块已 Live）被当作失败；`/proc/modules` 缓冲 64 KB | 接受 `EEXIST && live`；缓冲 256 KB |
| 8 | 次要 | `pad_big` 忽略写返回值；未检查时间戳模式 | 检查返回值（失败返回 -1）；trace_clock 为 `[local]`（增量时间戳，最大事件 4080 B） |
| 9 | 运行发现 | 清理“先写 enable 0 再移除触发器”：28 ms 窗口内后台 rss_stat 事件会清除 SOFT_DISABLED，导致 `!ev` EBUSY 走 15 ms dance | 改为“先移除触发器（sm_ref→0）再写 enable 0”，竞态消除，清理 63–71 ms |
| 10 | 运行发现 | keeper 退出后被 init 收尸成僵尸（`Untracked process (769c-keeper) state: Z`） | `keeper_release` 发送 'q' 后 `waitpid` 回收 |
| 11 | 运行发现 | 加载模块后内核把 SELinux 置回 Enforcing，清理写入可能被策略拒绝 | 清理开头检测 enforce 并写 0（实测成功，audit 显示 enforcing=0→1） |

独立审查确认无误的要点：marker 长度公式（`cnt=T-26`，4080 标记 `size=4072 ≤ max_data_size`）、事件 28 B 与 `T+28/T+36` 偏移、`pack_ptes` 与 PTE[15]=`0x01600000`（B3 已验证可干净退出）、`trace_trigger_soft_disabled` 与 `sm_ref` 语义、`sel_write_enforce` 在 permissive 下放行、`setresuid` 置 fsuid=0 使 uid0 可写 root 文件、PTE_zero（special+zero_pfn）与 `vm_normal_page` 返回 NULL。

## 4. 实测记录

| 运行 | 证据 | 结果 |
|---|---|---|
| NOLOAD #1–#3 | `evidence/ksu_gate_fast769c_noload_1..3.log` | 干净 boot 验证利用/修复/清理（跳过门控）；#1 清理走 dance（95 ms，修复前版本）；#2/#3 同样 |
| NOLOAD #4（清理顺序修正后） | `evidence/ksu_gate_fast769c_noload_4.log` | `fail_count=0`，无 dance，总 86.7 ms（pre 14.5 + 清理 71） |
| 完整链路（干净 boot，进程内门控） | `evidence/ksu_gate_fast769c_full_cleanboot_273ms.log` | `fail_count=0`；`init_module rc=0`（193 ms）；kernelsu Live；`su -c id` → `uid=0 u:r:ksu:s0`；error_log=0；enforce=1；buffer=1410；trigger/synthetic 干净；dmesg 无 WARN/BUG/oops/bad page |
| UMH 并行门控（live boot） | `evidence/ksu_gate_fast769c_umh_live_129ms.log` | `fail_count=0`；`UMH report_wait.head` 校验通过；helper `KSU_HELPER_START`→`KSU_HELPER_DONE rc=-1 errno=17 live=1 ok=1`（EEXIST，旧模块已 Live）；keys 恢复/修复/清理与 helper 并行；总 129 ms |
| 干净 boot 完整链路（UMH 并行门控，2.2.3 kg5 模块，boot `14760fc2`） | `evidence/ksu_gate_fast769c_cleanboot_223_umh.log` | `fail_count=0`；总 456.9 ms；helper `KSU_HELPER_DONE rc=0 errno=0 live=1 ok=1`；`/proc/modules` kernelsu Live；dmesg `KernelSU version: v2.2.3-b044a462@HEAD`；`ksud debug version` → 33475；`su -c id` → uid 0 `u:r:ksu:s0`；error_log=0；enforce=1；buffer=1410；trigger/synthetic 干净；FinaSU v2.2.3（33475-7）显示「工作中 · 越狱模式」，无「需要更新内核」 |

## 5. 限制与残余风险

- `init_module` 的耗时来自模块自身初始化：旧 33168 模块 193 ms（BTF/符号解析、/data/app 管理器扫描约 92 ms、其他初始化约 90 ms）；2.2.3 kg5 模块约 350–420 ms（dmesg 中 `shell is allowed at init!` → `hook_manager: ksu_hook_manager_init called` → `Searching manager...` → `Search manager finished` → `Permissive SELinux, enforcing`，管理器扫描约 110 ms）。按要求不修改模块，故为固定开销；清理的 ~60–80 ms 主要来自内核 `synchronize_rcu_tasks_trace`（每次 trigger 移除一次），且与 helper 的 `init_module` 并行，不占关键路径。
- 2.2.3 kg5 模块已在干净 boot（`14760fc2`，kernelsu 未加载）下经本链路 UMH 并行门控加载成功（版本 33475 与 FinaSU 管理器匹配，警告消除）。
- 物理邻居为 PTE 页的命中依赖分配器状态；整周期未命中可重试（30/30 采样成功），扫描失败时挂起而不退出。
- oracle 4 字节签名固有可与其他进程 PTE 页碰撞（概率极低），键槽校验与扫描兜底。

## 6. 复现

构建（aarch64-linux-android-clang，PIE）：

```sh
make bin/fast769c bin/fast769c_helper
```

部署：`bin/fast769c`、`bin/fast769c_helper` → `/data/local/tmp/`（chmod 755）；`kg5_kernelsu_223.ko`（从 `ksud debug extract-binary android17-6.18-kg5_kernelsu.ko` 提取）→ `/data/local/tmp/ksu_gate/`。

干净 boot（kernelsu 未加载，buffer_size_kb=1410，Enforcing）下以 Shell（uid 2000）运行：

```sh
cd /data/local/tmp && ./fast769c
```

`NOLOAD=1` 跳过门控（仅验证利用/修复/清理）。
