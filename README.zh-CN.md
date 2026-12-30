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

无 99163 的自包含 B3 链（uhid kmalloc 泄漏 + A1 `trace_pipe` 邻页 oracle + 单轮 OOB + ptrace 注入根
victim）亦已真机通过；2026-12-30 补充了原语扩展 P1–P15、LPE 路线 L1–L10 与 KernelSU 加载设计
（`docs/LPE_ROUTES_KERNELSU_AND_PRIMITIVES_20261230.zh-CN.md`），并完成 L1–L4 KernelSU 门控真机验证。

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
| B3 自包含链 | 无 99163：uhid kmalloc 泄漏 → A1 `trace_pipe` 邻页 oracle（轮转感知）→ 单轮 OOB（PTE[1]=uhid 页 2、PTE[2]=keys、PTE[3]=selinux）→ 扫 keys 得 slide → `capset`+`setresuid(0)` → ptrace 注入根 victim（`b3_victim`→`b3_child`）→ 修复轮 + oracle 复核；2026-12-30 2/2（`fail_count=0`） |
| KernelSU 门控 | L1（v11）/L2（A4 自映射）/L3（A5 整页）/L4（B3）全部 PASS：`kptr_restrict` 2→0→kallsyms 复制→恢复 2、`ko_patch`（MISSING=0）、**通道 A：由 ksud（`/data/adb/ksud` 或管理器 `libksud.so`）执行 `late-load --allow-shell --kmi android17-6.18-kg5` 加载 kernelsu（轮询 `/proc/modules`；已 Live 跳过）**、通道 B 兼容核对 `init_module(manager_patched/lko)=EEXIST`、`init_module(t769c)=0`+`delete_module=0`、`/proc/iomem`、pagemap PFN、`bpf(BPF_MAP_CREATE)`；2026-12-30 干净 boot（`a77c1638`，无 root）经 L2 + perf 98937 slide 完成 G1 加载 kernelsu；L4 干净 boot（`1246c0f5`）late-load 后，门控改为通道 A 并在 Live boot 复跑 `fail_count=0`；L3 干净 boot（`dd4f6ae5`，无 root）经通道 A 由 ksud `late-load --allow-shell` 成功加载 kernelsu（Live） |
| 用途 | U1 KASLR slide + pa_base；U2 跨页越界写进本进程 PTE 页；U3 Shell 域 LPE 链（uid 0 + 全 caps）；U4 KernelSU 加载（L1–L10 路线、G1/G2/G3 权限门、ko_patch/init_module/管理器组件 late-load）；见 `docs/DESIGN.zh.md`、`docs/LPE_ROUTES_KERNELSU_AND_PRIMITIVES_20261230.zh-CN.md` |
| 限制 | 常量针对 `g5489049a8442`；需 tracefs 0666 文件 + `/dev/uhid`（Shell 域；App Enforcing 不可达）；slide/pa_base 运行时推导；邻页 PTE 页所有权双签名校验；退出前必须修复轮；B3 依赖 `trace_pipe` 轮转模型（3 ring 页 + 1 reader 页，周期 4），已改为轮转感知门控 |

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

## 扩展原语与 KernelSU 加载（2026-12-30）

- **原语扩展 P1–P15**：单字段 128B wrap OOB（T=4056）；120B 变体（payload 在 `input_buf+0x80`，
  T=4052，邻页 0..119）；多字段 16/29/32 字段放大（周期 256 PTE；A5 32 字段整页 512 PTE 覆盖 +
  自映射修复）；64 字段两页（设计）；字符串 TOCTOU（NUL 终止修正：不能写合法 PTE，仅部分
  PTE[0] 低 5 字节 → 特殊 PTE 映射 PA<1TB）；A1 `trace_pipe` 邻页 oracle；A4 自映射
  （PTE[10]=PA_pte）；B3 直接映射（PTE[1..3]）；B5/B6/B7（PMD/PGD/slab）静态评估与未命中记录。
- **LPE 路线 L1–L10**：L1 v11（99163 全链）；L2 A4 自映射；L3 A5 整页；L4 B3 自包含（无 99163/无
  perf）；L5–L10（ptrace、BPF 读、泄露搭档、64 字段两页、TOCTOU 部分 PTE、B7 物理 R/W）。
  权限门 G1（keys 旁路 + permissive）/G2（cred full caps）/G3（ptrace 根进程子进程全 caps）；
  KernelSU 加载通道 A（管理器用户态组件 late-load）与通道 B（`init_module(patched LKO,
  "allow_shell=1")`：`ko_patch` 将 `SHN_UNDEF` 改为 `SHN_ABS link+slide`、重写 vermagic、保持
  `__versions` 同 KMI），收尾恢复 keys/enforcing、修复 PTE、复原 tracefs。
- **B3 的 A1 oracle 轮转 bug 与修复**：`trace_pipe` 读取触发 `rb_get_reader_page()` 轮转 ring
  （reader 页换入链表、`cpu_buffer->pages` 移到被探测页前一页），`reset_trace()` 后 `do_round()`
  写的是另一页的邻页，oracle 门控错位一页；L4 fixed_4 中 round1 命中 1 GB 块 0x64c0000000 的
  PMD 页（PA 0x81d4a000），`PMD[1]=V[1]` 指向 uhid 对象页 2，EL0 崩溃后 `exit_mmap` 把
  `worker.data`（`WORK_STRUCT_NO_POOL=0x000fffffffe00000`）当 swp type 0/offset 0xfffffffe00，
  `lookup_swap_cgroup_id` 越界 → panic。修复：`oracle_probe()` 仅在实际完成 `trace_pipe` 读取
  （发生轮转）时返回成功；phase 3 固定 target 0 探测（最多 8 次，周期 4），HIT 后再完成一次探测
  轮转，使被验证页位于 reset head 的 ring 链表索引 1；round1/修复轮/region-not-found 修复/
  phase12 复核统一 `target=1`；修复或复核失败则挂起不退出。
- **L2/L3 修复**：`PTE_FLAGS_N` AttrIndx 4（Device-nGnRE）→ 0（MT_NORMAL）；页表写后用
  `dsb ish`；`ksu_gate_selfmap_run` 移除 `mprotect(PROT_NONE→RW)`（arm64 `PAGE_READONLY`
  导致对伪造内核页 PTE 的 COW/bad_page/PTE 页回收链）。
- 详见 `docs/LPE_ROUTES_KERNELSU_AND_PRIMITIVES_20261230.zh-CN.md`、`docs/VALIDATION.zh.md` §6、
  `docs/INCIDENT.zh.md` §7。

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

# B3 自包含链（无 99163）：root victim 由 su 启动并写 /data/local/tmp/b3_victim.pid；
# 运行前将 buffer_size_kb 置 16387，结束后恢复 1410
./bin/b3_769c 0xc7800000 3968 32 <victim_pid> /data/local/tmp/b3_victim /data/local/tmp/b3_child
KSU_GATE=1 ./bin/b3_769c 0xc7800000 3968 32 <victim_pid> /data/local/tmp/b3_victim /data/local/tmp/b3_child
./bin/oracle_rot rot 3968 32                         # 只读 ring 轮转实测（周期 4）
```

`lpe769c` 参数：`<slide> <spray_n> <read_cpu> <pa_base> <spray_b>`；
`b3_769c` 参数：`<pa_base> <spray_n> <spray_b> <victim_pid> <victim_path> <child_path>`
（`KSU_GATE=1` 时附带 KernelSU 门控 L4）。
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

## 验证（2026-12-30）

- `evidence/ksu_gate_L1_fixed_3.log`、`evidence/ksu_gate_L2_fixed_2.log`、
  `evidence/ksu_gate_L3_dsb_1.log`、`evidence/ksu_gate_L4_rotfix_1.log`、
  `evidence/ksu_gate_L4_rotfix_2.log`：L1（v11）/L2（A4 自映射）/L3（A5 整页）/L4（B3）KernelSU
  门控全部 `fail_count=0`（t769c 装载/卸载、kernelsu Live、kallsyms、ko_patch、iomem、pagemap、
  bpf map）；L4 为轮转修复后 2/2。
- `evidence/oracle_rot_run2.log`：只读 ring 轮转实测（probe3/probe7 命中 `c32f14ca`，周期 4）。
- L4 (B3) panic（boot `92b1821a` → `a8844855`）根因与修复见 `docs/INCIDENT.zh.md` §7、
  `docs/VALIDATION.zh.md` §6；结束后设备状态：未重启、`enforce=1`、`tainted=4608` 不变、
  `tracing_on=0`、`buffer_size_kb=1410`、`error_log` 0、dmesg 无 Bad page/oops/panic、无残留进程。
- 干净 boot 全链路 KernelSU 加载（boot `a77c1638`，用户主动重启后 kernelsu 未加载、无 root）：
  Shell 域 perf 98937 探针取 `slide=0x15ac000000`（`evidence/slide_98937_boot_a77c1638_derive.txt`），
  L2（A4 自映射，单轮 OOB，`spray_b=32`）命中 `target_idx=0` → keys/enforcing=0 → uid 0 →
  `ko_patch` → **`init_module(manager_patched.ko, "allow_shell=1")` rc=0 真正加载 kernelsu（Live）** →
  t769c 装载/删除 → iomem/pagemap/bpf map → 自映射修复 + 99163 回读 + mprotect 读 0 →
  `evidence/ksu_gate_L2_cleanboot_load.log`；门控顺序修正（先 manager_patched 再 lko）后复跑
  `fail_count=0`（`evidence/ksu_gate_L2_liveboot_rerun.log`）；设备 `kernelsu Live`、su `u:r:ksu:s0`、
  Enforcing、`tainted=4608`、`buffer_size_kb=1410`、`error_log` 0、无残留进程（`docs/VALIDATION.zh.md` §8）。
- 干净 boot L4（B3 自包含，无 99163/无 perf）late-load 加载 KernelSU（boot `1246c0f5`，无 root）：
  oracle probe 0 HIT `c32f14ca`（轮转感知 `target=1`）→ round1 70/8136→71/8156 → keys PTE[2] 找到
  region `cpu=0 idx=1421 base=0x7879c00000`（`slide=0x2a3da00000`）→ worker.func 交叉校验 → keys 校验 →
  capset+setresuid(0) uid 0 → `ko_patch` → **`init_module(manager_patched.ko, "allow_shell=1")` rc=0
  → kernelsu late-load 加载（Live）** → t769c 装载/删除 → iomem/pagemap/bpf map → keys/enforcing 恢复 →
  修复轮 + mprotect 读 0 + 复核 `c32f14ca` → `fail_count=0`（`evidence/ksu_gate_L4_cleanboot_lateload.log`，
  `docs/VALIDATION.zh.md` §9）；设备 `kernelsu Live`、su `u:r:ksu:s0`、Enforcing、`tainted=4608`、
  `buffer_size_kb=1410`、`error_log` 0。
- 门控通道 A（ksud 负责 late-load）：`tools/ksu_gate.inc` 在 kernelsu 未 Live 时 exec
  `/data/adb/ksud`（或管理器 `libksud.so`）`late-load --allow-shell --kmi android17-6.18-kg5`，
  轮询 `/proc/modules` 确认 Live（已 Live 跳过）；boot `1246c0f5` 上 L4 复跑 `fail_count=0`
  （`evidence/ksu_gate_L4_ksud_liveboot.log`，`docs/VALIDATION.zh.md` §10）。
- 干净 boot L3（A5 整页）经通道 A（ksud）late-load 加载 KernelSU（boot `dd4f6ae5`，无 root）：
  perf 98937 取 `slide=0x1f71000000`（`evidence/slide_98937_boot_dd4f6ae5_derive.txt`）→ Run1 邻页
  未命中安全中止 → Run2 命中 `target_idx=2`，round32 OOB + 整页自映射 + keys/enforcing=0 + uid 0 →
  `kallsyms`/`ko_patch`（PATCHED=240 MISSING=0）→ **通道 A：ksud `late-load --allow-shell` 在
  178.8–179.0 s 加载 kernelsu（Live，311296 B）** → su `u:r:ksu:s0`、`Enforcing`、`tainted=4608`
  （`evidence/ksu_gate_L3_cleanboot_lateload_state.log`，`docs/VALIDATION.zh.md` §11）；同 boot 的
  live-boot 重试命中 OOB 但槽位校验异常（`selfmap_slots_match_expected`，原因待复核），随后修复
  干净退出（`evidence/ksu_gate_L3_liveboot_retry.log`）。

- 通道 A enforcing 重置修复与 A5 陈旧 TLB 槽位修复（boot `c685c386`）：L1 干净 boot 通道 A 补测发现
  ksud late-load 会把 SELinux 恢复 Enforcing（`KernelSU: Permissive SELinux, enforcing`）导致后续
  init_module/iomem/bpf EACCES；`ksu_gate_tests` 增加 enforcing 指针参数，通道 A 后重新置 enforcing=0
  （live boot L1 复跑 `fail_count=0`）。A5 槽位异常根因为载荷 PTE[16]=0xffffffff 有效描述符被
  预取/推测填出陈旧 TLB（→PA 0xfffff000）；门控改用远离已访问页的候选 PTE 对 (100,200) 等并先写 0
  再写值（L3 live-boot 命中 6/6 一次匹配、`fail_count=0`）。计时：spray 80ms、scan 10ms、99163 验证读
  4.6s（瓶颈）、门控 ~1.0s；命中率仍为概率性（PTE 页物理不连续，0/15 相邻；未达确定性 100%），
  全链 100× 受限于 ksud late-load（~1s）与 kallsyms 23MB 读取（`docs/VALIDATION.zh.md` §12）。

- L3 快速链路（boot `c685c386`）：`tools/fullpage769c.c` 集成 `kread_batch.inc`（cc_b 16 字段批量读，
  99163 单槽 30ms→4–12ms）、`ksu_syms_link.inc`（门控快速路径跳过 23MB kallsyms，1.0s→70ms）、
  12 页 ring + spray_b=1024 + 工具内重试（miss 时 grow 回 orig→shrink→8CPU 全量 spray→grow→验证，
  最多 6 次）；attempt0 命中 1.8–2.0s，19/20 单次运行成功（`evidence/ksu_gate_L3_fast5b_1/2/3.log`，
  `docs/VALIDATION.zh.md` §13）。确定性命中受 SHUFFLE_PAGE_ALLOCATOR/RCU_TABLE_FREE 限制未达成 100%
  （PTE 页 0/15 物理相邻）。

- 769c 速度优化（boot `c685c386`）：分块走链提前停止（CH=16，块内签名命中即停，平均只走 ~25 页）、
  签名改 1 槽/页 + 候选确认、ring 增至 256 页（`grow_kb=1020` 默认，MAXP=256）；18/18 attempt0 命中，
  耗时 1.81–8.88 s（中位 ~2.8 s，旧版 127 页 8.4–9.0 s 固定、~90% attempt0）
  （`evidence/ksu_gate_L3_fast_256p_*.log`，`docs/VALIDATION.zh.md` §16）。

- 单次 -1 写开 permissive 窗口（boot `c685c386`）：`SELINUX_DEC_TEST=1` 用 769c 自映射把
  `selinux_state` 页映射后执行一条 32 位 `ldadd -1`（与 143204 `sock_rmem_free` 的 `atomic_sub(1)`
  等价）：`0x01010101`→`0x01010100`（仅 enforcing 1→0），`/sys/fs/selinux/enforce` 立即为 0，写回
  后恢复 1（`evidence/ksu_gate_selinux_single_dec.log`，`docs/VALIDATION.zh.md` §15）。

- 门控补丁 + 内核域 UMH 通道（boot `c685c386`）：门控 KMI 由 osrelease 动态推导（`android17-6.18-kg5`，
  FinaSU kg 5/6 分代）、libksud 加 >1MB 校验、slide 区间/对齐校验；main 早期 fork keeper 经
  SCM_RIGHTS 持有 uhid fd（socket `'q'` 释放，异常死亡时 park 持 fd），`pause_retain` 阻塞信号
  挂起。`tools/ksu_umh.inc` 复用 143204 umh-61821 布局：uhid `report_wait` 等待队列劫持
  （假 wait_queue_entry + `aio_poll_wake` → `schedule_work(call_usermodehelper_exec_work)`，
  假 subprocess_info 在 uhid kmalloc-16k slack）触发内核域 UMH helper；实测 `umh_test_helper`
  以 `uid=0 ctx=u:r:kernel:s0` 运行，`umh_ksu_helper` 经 UMH 找到管理器 libksud 并 `RESULT=KSU_LIVE`
  （`evidence/ksu_gate_umh_trigger_test.log`、`ksu_gate_umh_helper_ksu.log`）；门控 `KSU_GATE_UMH=1`
  在 kernelsu 未 Live 时用该通道加载（`evidence/ksu_gate_L3_umh_channel.log`，`docs/VALIDATION.zh.md` §15）。

- 大批量读修复 + 127 页 ring（boot `c685c386`）：发现 cc_b 批量读在任一地址字符串过长（无 NUL）时
  合成事件超过 ring 页上限（`max_data_size=4088`）被整条丢弃 → 改为空槽填地址 0、解析接受长度 0、
  `kb_read_raw_adapt` 失败二分重试（单槽失败标记 `olen=-1`，零页 PTE 不可能长串）；phase10 越页读
  PTE[511]→PTE[510] 并加重试。`grow_kb=504`（127 页，MAXP=128、32/批 pg 读、2 槽/页签名、重试改为
  shrink→grow→spray_b 不再烧 VA）；`buffer_size_kb<4000 页时自动升到 16387 并在 cleanup 恢复原值`。
  实测 127 页 attempt0 命中 14/16（每页 ~4% 好邻页；12/12 系列 10.5–14.3s，含走链 5.6s + pg 1.3s +
  sig 1.1–2.1s），miss 时 attempt1 命中（19.1s，`evidence/ksu_gate_L3_bigring_1/2/retry.log`，
  `docs/VALIDATION.zh.md` §14）。F/K 相邻对 + RCU 释放的确定性方案未成：`rcu_nocbs=0-7` 使回调由
  非绑定的 `rcuop/N` kthread 在随机 CPU 执行、延迟 1–2s（`membarrier(GLOBAL)` 无效）。

## 文件

- `tools/lpe769c.c`：全链（Stage 4/5）—— uhid 泄露、页表喷射、round1、key 改写、cred 读/写、
  pre-round2 TLB flush、修复轮、清理。
- `tools/b3_769c.c`：B3 自包含链（无 99163；轮转感知 `oracle_probe`、单轮 OOB、ptrace 注入根
  victim、修复轮 + oracle 复核；`KSU_GATE=1` 时运行 KernelSU 门控 L4）。
- `tools/ksu_gate.inc`：KernelSU 门控测试（L1–L4 共用：kallsyms、ko_patch、init_module、
  iomem、pagemap、bpf map；含自映射门控 `ksu_gate_selfmap_run`）。
- `tools/b3_victim.c`、`tools/b3_child.c`：ptrace 注入用 root victim 与目标子进程。
- `tools/oracle_rot.c`：只读 A1 oracle ring 轮转实测（`rot` 模式）。
- `tools/probe769c.c`：Stage 1 页内回绕验证。
- `tools/calib769c2.c`：root 只读环/邻页校准。
- `tools/stage4a_769c.c`：安全几何（填充 + stats，不写越界载荷）。
- `tools/diag_task.c`、`tools/diag_keys.c`、`tools/kpfscan.c`、
  `tools/probe_fault_events.c`、`tools/probe_hist_kfree.c`：诊断工具。
- `tools/fast769c.c` + `tools/fast769c_helper.c`（+ `tools/ksu_syms_link_kg5_223.inc`）：
  最快完整链路（单合成事件 `ev long[] st; char[] s` 兼作 oracle 与写、单条常量表达式 hist、
  8 线程并行 PTE 喷射、page0 信号扫描、UMH 内核域 helper 并行门控与修复/清理、2.2.3 kg5 模块）。
  干净 boot 完整链路 273 ms（利用到 uid 0 为 14.5 ms，模块 init 193 ms，清理 71 ms）；
  UMH 并行门控 live 验证 129 ms；干净 boot UMH + 2.2.3 模块 456.9 ms（helper
  `init_module rc=0 live=1`，模块自身 init ~350–420 ms 为主导；KernelSU 33475 匹配 FinaSU
  v2.2.3，「需要更新内核」警告消除）。详见 `docs/FAST_CHAIN.zh.md`。
- `docs/STATIC_CHECK.zh.md`：静态核对（源码、算术、设备二进制、可达性）。
- `docs/DESIGN.zh.md`：完整 LPE 设计（几何、载荷、提权、修复、风险、阶段、常量）。
- `docs/LPE_ROUTES_KERNELSU_AND_PRIMITIVES_20261230.zh-CN.md`：原语扩展 P1–P15、LPE 路线
  L1–L10、权限门 G1–G3、KernelSU 加载（ko_patch/init_module/管理器组件 late-load）、辅助原语全表。
- `docs/VALIDATION.zh.md`：验证记录（含 L1–L4 KernelSU 门控）与文件哈希。
- `docs/INCIDENT.zh.md`：旧 boot panic 诊断、工具加固，以及 L4 (B3) panic 根因与修复。
- `evidence/`：真机日志（已脱敏）。
- `device/pyb110-g5489049/`：目标内核 config 与链接时符号表。

## 相关研究

- `AwesomeHyper/CVE-2026-143222`：AF_UNIX GC 重叠 UAF 读 → App 域 KASLR/直映泄露（同设备）。
- `AwesomeHyper/CVE-2026-53362`：IPv6 fraggap 堆越界写 → `sock_rmem_free` 任意 32 位加减
  （同设备）。
- `AwesomeHyper/UNNUM-0211c538cc7b`、`AwesomeHyper/CVE-2026-99163`：同设备 perf 硬件 skid
  与 tracefs 字符串字段读原语。
- `AwesomeHyper/CVE-2026-72402`：BPF verifier map 指针泄露（App+开窗路径）。
