<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- Copyright (C) 2026 UNNUM-769c88155844 research contributors -->

# UNNUM-769c88155844 — 合成事件 `long[]` 栈字段 32 位长度回绕 → 确定性越界写 → Shell 域 LPE（Android arm64）

[English](README.md) | 简体中文

对 UNNUM-769c88155844（`kernel/trace/trace_events_synth.c`，`769c88155844` 修复）的净室研究，
目标 OnePlus 16（PYB110，Android 17，内核
`6.18.21-android17-5-g5489049a8442-ab16881216-4k`，boot
`b35a0e94-70a5-4cdd-b250-c0ef139483a3` slide `0x24bf000000`，及 boot
`589f8b9b-fc7f-4b58-a4cd-8af4accf13fe` slide `0x1b65200000`）。

当合成事件 `long[]` 栈字段首 qword 的低 32 位满足 `(u32)(v + 1) * 8 ≡ 0 (mod 2^32)`
（如 `0xffffffff`）时，字段预留长度回绕为 0，事件只预留 20 字节；随后 `trace_stack()` 从
`entry + 16` 起拷贝最多 128 字节，**越过事件末尾 128 字节且无竞态**。把事件放在环形偏移
`T = 4056`，拷贝覆盖本页尾 4 字节与物理相邻页的 124 字节；缩容 trace 环并喷射 2 MiB 对齐的
页表页后，该邻页是本进程的 PTE 页，124 字节即成为 15 个精心构造的 PTE。两轮越界写加一轮修复，
即可在 Shell 域（uid 2000，SELinux Enforcing，无开窗）提权到 `uid=0`、`CapEff=0x1ffffffffff`。

## 状态

| 项 | 值 |
|---|---|
| 编号 | UNNUM-769c88155844（修复 `769c88155844`） |
| 类型 | 合成事件 `long[]` 栈字段 32 位长度回绕 → 确定性越界写（单字段 128B，64 字段最高 8192B） |
| 组件 | `kernel/trace/trace_events_synth.c`（`trace_event_raw_event_synth`、`trace_stack`）、`trace_events_hist.c` |
| 目标 | OnePlus PYB110，Android 17，`6.18.21-android17-5-g5489049a8442-ab16881216-4k` |
| 修复 | `769c88155844`；设备未修（`synth_stack_size` 不在 ksyms；旧 `trace_stack` 循环） |
| 起点 | Shell（uid 2000，`u:r:shell:s0`，组 `uhid`/`readtracefs`，CapEff=0），SELinux Enforcing，无开窗 |
| 原语 | 确定性跨页越界写，内容为受控 128B；目标页 = 重占的 PTE 页（缩容后页表喷射） |
| 链 | round1 15 个 PTE → LSM `static_call` keys + `selinux_state.enforcing=0` → `capset` + `setresuid(0)` → uid 0 + permissive → 恢复 keys → 任务链表反查 → 99163 字符串读 cred → pre-round2 TLB flush → round2 映射 cred 页 → 写 gid=0 + caps `0x1ffffffffff` → 修复轮（零页 PTE）→ 回读确认 → 清理；新 boot 2/2（`fail_count=0`） |
| 用途 | U1 KASLR slide + pa_base；U2 跨页越界写进本进程 PTE 页；U3 Shell 域 LPE 链（uid 0 + 全 caps）；见 `docs/DESIGN.zh.md` |
| 限制 | 常量针对 `g5489049a8442`；需 tracefs 0666 文件 + `/dev/uhid`（Shell 域；App Enforcing 不可达）；slide/pa_base 运行时推导；邻页 PTE 页所有权双签名校验；退出前必须修复轮 |

## 根因

`trace_event_raw_event_synth()` 用 32 位 `unsigned int len` 保存预留长度
（`trace_events_synth.c:506`）：

```c
len = *((unsigned long *)str_val) + 1;   // u64 -> unsigned int 截断
len *= sizeof(unsigned long);            // u32 乘法回绕
```

`low32(stack[0]) ∈ {0x1fffffff, 0x3fffffff, …, 0xffffffff}` 时乘积为 0：单个 `long[]` 字段
只预留 8 字节，事件总长 20 字节。`trace_stack()` 随后令 `data_offset = 16` 并 `memcpy`
128 字节（16 个非零 qword），对预留长度无边界检查。hist 触发侧（`hist_field_stack`、
`event_hist_trigger`）缺少同样的 `HIST_STACKTRACE_DEPTH` 边界检查。

## 原语

- 触发：合成事件 `cc769 long[] st`；在 `kmem:rss_stat` 上注册 `enable_event:synthetic:cc769`
  （soft 模式）+ hist
  `hist:keys=common_pid:v=size+0xCONST:onmatch(kmem.rss_stat).cc769($v) if common_pid==PID && member==1 && size==0xS`
  —— signed 的 `size + CONST` 表达式能通过 `check_synth_field`（signed 8 字节 `long[]` 字段），
  `CONST` 使 `v = input_buf`（uhid `input_buf` 地址由 raw `kmem:kmalloc` 事件泄露）。
- 环形落位：复位后用 `trace_marker` 填充 `34×write(94) + 1×write(88)` = `34×116 + 112 = 4056`，
  读 `per_cpu/cpuN/stats` 校验（`35/4056`），再写缺页触发 `rss_stat`（`36/4076`，事件 20B）。
- `T=4056` 的拷贝几何：事件 ring `4056..4075`（物理 `4072..4091`）；128 字节从物理 `4092`
  开始 → 本页尾 `4092..4095` 4 字节（q0 低 32 位 = 回绕值）+ 邻页偏移 `0..123` 124 字节
  （PTE[0..14] + PTE[15] 低 4 字节）。
- 页重占：写 `buffer_size_kb=7`（2 页/CPU，释放约 32,888 个 order-0 UNMOVABLE 页）→ 在同 CPU
  上对 32–48 GB 匿名映射的每个 2 MiB 区间读缺页一次以分配 PTE 页（`GFP_PGTABLE_USER`；读缺页
  映射共享零页、不改变 `rss_stat`）→ 扩到 3 页（`buffer_size_kb=11`）→ 新页 N1 插在 head 与
  tail 之间；其物理邻页经 99163 字符串读校验（`PTE[0]==PTE[1]==PTE_zero`、`PTE[2]==PTE[3]==0`，
  另加 15/64/511 == 0）。
- 载荷打包（`V[k]` = 目标 PTE[k]，`V[15]=0`）：`q0 = 0xffffffff | (V[0]&0xffffffff)<<32`；
  `q_k = (V[k-1]>>32) | (V[k]&0xffffffff)<<32`；`q15 = V[14]>>32`。经 `uhid_char_write`
  写入 `uhid->input_buf`（128 字节；拷贝完成后返回 `-EOPNOTSUPP`）。

## 已验证链路

- **Round 1**：PTE[0] = 零页 special PTE，PTE[1..14] = 从 `PA_K = pa_base + 0x2991000` 起的
  14 个连续内核 `.data` 页（PTE[1] → LSM `static_call` key 页；PTE[10] → `selinux_state` 页）。
  扫描喷射区间中 PTE[1] → `capable_0` 的区域；校验 7 个槽指针属于同一 slide。
- 改写 `capable_0/1/2 → bpf_lsm_capable`、`capset_0/1/2 → bpf_lsm_capset`（同原型 → 过 kCFI；
  有 BTI 着陆垫）、`selinux_state.enforcing=0`。`capset(0x1ffffffffff)` + `setresuid(0,0,0)`
  → `uid=0`（`bpf_lsm_capset` 替换后真实子集检查被绕过，capset 不写 cred；全 caps 在下面直接
  写 cred）。随后立即恢复 5 个 key。
- **Round 2**：从 `init_task` 任务链表反查本进程 `task_struct`，读 `task->cred`，经 99163 校验；
  再对 region 做 `mprotect(PROT_NONE)→mprotect(PROT_READ|WRITE)` 刷掉同一 64 字节 PTE line 的
  stale TLB（pre-round2 TLB flush；mprotect 只改保护位并刷新，不对内核镜像页做 rmap/引用计数）。
  Round 2 把 cred 物理页映射到 PTE[3]；写 `gid=0`、`cap_inheritable/permitted/effective/bset
  = 0x1ffffffffff` → `CapEff=0x1ffffffffff`、`uid=0 gid=0`。
- **修复轮**：同法再做一次越界写，`V[0..14] = PTE_zero`、`V[15]=0`；经 99163 回读邻页
  `PTE[0]==PTE[1]==PTE_zero`；`mprotect(PROT_NONE→PROT_READ)` 后读回 0；恢复 tracefs 状态
  （`synthetic_events`、trigger、`buffer_size_kb`，root 截断 `error_log`，`enforce=1`）。

详见 `docs/DESIGN.zh.md`、`docs/STATIC_CHECK.zh.md`、`docs/VALIDATION.zh.md`、
`docs/INCIDENT.zh.md`。

## 构建与运行

```sh
make                 # 构建全部工具到 bin/
```

真机（Shell 域，Enforcing）：

```sh
./bin/probe769c                                      # Stage 1：页内回绕
./bin/stage4a_769c 0x24bf000000 4080 5               # Stage 4a：安全几何
./bin/lpe769c 0x1b65200000 3968 5 0xc7800000 8       # 全链（v11）
./bin/lpe769c 0x1b65200000 3984 5 0xc7800000 8
```

`lpe769c` 参数：`<slide> <spray_n> <read_cpu> <pa_base> <spray_b>`。
root 仅用于准备/核对 tracefs 状态与截断 `error_log`。

## 验证（2026-12-29）

- `evidence/stage1_769c_final_run1.log`：Stage 1 `fail_count=0`（`18/2000 → 19/2020`，
  `fields[0]={16,128}`，hist var = `input_buf`）。
- `evidence/stage3_769c_a4096_4.log`：root 只读校准；`P→Q(N1)` 顺序与 `N1` 邻页
  `q0=0x1600000ca142fc3`。
- `evidence/stage4a_A4080.log`：安全几何 `fail_count=0`（事件头在 4056、长度 20）。
- `evidence/lpe769c_r4072.log`（v1）与 `evidence/lpe769c3_r3984.log`（v3）：旧 boot
  `b35a0e94`；v3 含 cred 写入的全链，`fail_count=0`。
- `evidence/lpe_v10_r4000.log`：新 boot 的 stale TLB 证据（round2 统计精确 `106/12236`，
  但 cred 读命中 round1 的 PTE[3] 映射 `0xe6cb40e8`）。
- `evidence/lpe_v11b_r3968.log`、`evidence/lpe_v11c_r3984.log`：新 boot `589f8b9b`，v11
  含 pre-round2 TLB flush，target_idx=0 与 2，`fail_count=0`，`CapEff=0x1ffffffffff`、
  `uid=0 gid=0`，修复回读 PASS。
- `evidence/incident_20261229_umount_mnt.log`：旧 boot 期间无关的 `__umount_mnt` panic
  脱敏摘录；见 `docs/INCIDENT.zh.md`。
- 结束后设备状态：`enforce=1`、boot 不变、`tracing_on=0`、`synthetic_events` 仅厂商项、
  trigger 空、`error_log` 0、无 oops。

## 文件

- `tools/lpe769c.c`：全链（Stage 4/5）—— uhid 泄露、页表喷射、round1、key 改写、cred 读/写、
  pre-round2 TLB flush、修复轮、清理。
- `tools/probe769c.c`：Stage 1 页内回绕验证。
- `tools/calib769c2.c`：root 只读环/邻页校准。
- `tools/stage4a_769c.c`：安全几何（填充 + stats，不写越界载荷）。
- `tools/diag_task.c`、`tools/diag_keys.c`、`tools/kpfscan.c`、
  `tools/probe_fault_events.c`、`tools/probe_hist_kfree.c`：诊断工具。
- `docs/STATIC_CHECK.zh.md`：静态核对（源码、算术、设备二进制、可达性）。
- `docs/DESIGN.zh.md`：完整 LPE 设计（几何、载荷、提权、修复、风险、阶段、常量）。
- `docs/VALIDATION.zh.md`：验证记录与文件哈希。
- `docs/INCIDENT.zh.md`：旧 boot panic 诊断与工具加固。
- `evidence/`：真机日志（已脱敏）。
- `device/pyb110-g5489049/`：目标内核 config 与链接时符号表。

## 相关研究

- `AwesomeHyper/CVE-2026-143222`：AF_UNIX GC 重叠 UAF 读 → App 域 KASLR/直映泄露（同设备）。
- `AwesomeHyper/CVE-2026-53362`：IPv6 fraggap 堆越界写 → `sock_rmem_free` 任意 32 位加减
  （同设备）。
- `AwesomeHyper/UNNUM-0211c538cc7b`、`AwesomeHyper/CVE-2026-99163`：同设备 perf 硬件 skid
  与 tracefs 字符串字段读原语。
- `AwesomeHyper/CVE-2026-72402`：BPF verifier map 指针泄露（App+开窗路径）。
