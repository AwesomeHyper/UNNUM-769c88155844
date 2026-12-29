<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- Copyright (C) 2026 UNNUM-769c88155844 research contributors -->

# 769c 验证轮设备 panic 诊断与修复报告

- 时间：2026-12-29 19:03:33（本地时间），崩溃内核 uptime 64870.88 s
- 被重启的 boot：`b35a0e94-70a5-4cdd-b250-c0ef139483a3`（KASLR slide `0x24bf000000`）
- 重启后的 boot：`589f8b9b-fc7f-4b58-a4cd-8af4accf13fe`
- 内核：`6.18.21-android17-5-g5489049a8442-ab16881216-4k`
- 证据：设备 last_kmsg / critical log / dropbox；脱敏摘录见
  `evidence/incident_20261229_umount_mnt.log`。

## 1. 结论摘要

1. **直接原因（确定）**：一个应用进程（UID 10127，PID 20347）在收到致命信号后退出，
   `do_exit → exit_task_namespaces → put_mnt_ns → umount_tree → umount_mnt → __umount_mnt`
   拆除其私有 mount namespace 时，对 mount 结构 `0xffffff889188c000` 执行
   `hlist_del_init_rcu(&mnt->mnt_hash)`：`mnt->mnt_hash.next = 0x0000001000000b1b`
   （非法的用户区间地址），在 `__umount_mnt+0x78`（`str x8, [x9, #8]`，x9=0x1000000b1b）
   触发内核页错误（fault addr `0x0000001000000b23`，level 1 translation fault）。
   设备 `panic_on_oops=1`，随即 `Kernel panic - not syncing: Oops: Fatal exception` 并重启。
2. **触发前状态**：崩溃前约 28 s（19:03:05）系统生成了两个 0 字节的
   `SYSTEM_TOMBSTONE_PROTO_WITH_HEADERS`（说明有进程先发生用户态崩溃），随后该应用退出时
   触发上述内核 oops。
3. **与本轮 769c 验证工具的关系**：**未发现工具写入能产生该坏值或触及 mount 结构**。崩溃坏值
   `0x0000001000000b1b` 与工具的全部写入模式（PTE 值 `0x01600000ca142fc3` /
   `0x00e80000ca19xf43`、`0x1ffffffffff`、0）均不匹配；工具写入目标仅为本进程 PTE 页、
   static_call keys 页、`selinux_state.enforcing`、本进程 cred，且每次运行结束都恢复并核对。
4. **但存在无法从现存日志排除的残余风险**：本轮最后一次运行 `lpe769c4_r3976`（19:01:38 起）
   的输出在 panic 中丢失（磁盘文件 1697 字节全为 NUL），无法确认它是否走到 OOB；若其验证出现
   "误认其它进程 PTE 页"的假阳性，则会在 round 1～修复轮之间把内核页映射进该应用的地址空间，
   可能造成该应用崩溃（与 19:03:05 的 tombstone 时间上吻合）。该路径仍不能解释 mount 结构的
   破坏，故 mount 破坏更可能是独立的内核/厂商问题（设备加载了大量厂商 OOT 模块及一个第三方
   模块，且本 boot 之前已有多次研究引起的 list 破坏 panic）。
5. **已做修复**：工具侧 3 项安全加固（见 §4.1）；设备侧核对新 boot 状态健康、无本工具残留
   （见 §4.2）。未再执行任何 769c 触发/利用。

## 2. 崩溃证据

### 2.1 关键日志（脱敏摘录见 `evidence/incident_20261229_umount_mnt.log`）

```
[64870.882512][T20347] Unable to handle kernel paging request at virtual address 0000001000000b23
[64870.882526][T20347]   ESR = 0x0000000096000045  EC = 0x25: DABT (current EL)  FSC = 0x05: level 1 translation fault
[64870.882539][T20347]   CM = 0, WnR = 1, ...
[64870.882542][T20347] user pgtable: 4k pages, 39-bit VAs, pgdp=00000000a8ac5000
[64870.882545][T20347] [0000001000000b23] pgd=0000000000000000, ...
[64870.882550][T20347] Internal error: Oops: 0000000096000045 [#1]  SMP
[64870.882612][T20347] Modules linked in: <redacted>
[64870.883162][T20347] CPU: 5 UID: 10127 PID: 20347 Comm: app-thread Tainted: G W O
[64870.883174][T20347] pc : __umount_mnt+0x78/0x148
[64870.883182][T20347] lr : umount_tree+0x264/0x398
[64870.883189][T20347] x29: ffffffc0e142bb00 ... x9 : 0000001000000b1b  x8 : ffffff8082ea74b8  x0 : ffffff889188c000
[64870.883217][T20347] Call trace:
[64870.883218][T20347]  __umount_mnt+0x78/0x148 (P)
[64870.883222][T20347]  umount_tree+0x264/0x398
[64870.883225][T20347]  put_mnt_ns+0x70/0xd4
[64870.883229][T20347]  free_nsproxy+0x1c/0x20c
[64870.883234][T20347]  exit_task_namespaces+0x64/0x9c
[64870.883238][T20347]  do_exit+0x148/0x2c4
[64870.883242][T20347]  do_group_exit+0x38/0x98
[64870.883245][T20347]  get_signal+0x6dc/0x840
[64870.883249][T20347]  arch_do_signal_or_restart+0xe8c/0x239c
[64870.883251][T20347]  exit_to_user_mode_loop+0xf4/0x164
[64870.883256][T20347]  el0_svc+0x94/0x98
[64870.883268][T20347] Code: b40000c8 f9400009 f9000109 b4000049 (f9000528)
[64870.883272][T20347] Kernel panic - not syncing: Oops: Fatal exception
[64871.156929][T20347] Kernel Offset: 0x24bf000000 from 0xffffffc080000000
```

### 2.2 反汇编定位（link 地址）

`__umount_mnt`（`fs/namespace.c`）：

```c
static void __umount_mnt(struct mount *mnt, struct list_head *shrink_list) {
    struct mount *parent = mnt->mnt_parent;      // ldr x8,[x0,#0x10]
    if (unlikely(parent->overmount == mnt)) ...  // ldr x9,[x8,#0x178]
    ...
    list_del_init(&mnt->mnt_child);
    hlist_del_init_rcu(&mnt->mnt_hash);          // ← 崩溃点
    ...
}
```

`__umount_mnt+0x78` = `0xffffffc0803b81b0`：`str x8, [x9, #8]`，属于 `__hlist_del()` 的
`WRITE_ONCE(next->pprev, pprev)`；此处 `next = mnt->mnt_hash.next = 0x0000001000000b1b`（x9），
`pprev = mnt->mnt_hash.pprev = 0xffffff8082ea74b8`（x8，指向 mount 哈希桶，合法），
`mnt = 0xffffff889188c000`（x0）。即 **该 mount 的哈希链表 next 指针被破坏**
（正常应为 0 或另一个内核指针）。

调用点 `umount_tree+0x264` = `0xffffffc0802cc2d0`（`bl __umount_mnt` 的返回点），位于
`umount_tree()` 的 `while (!list_empty(&tmp_list))` 循环内、`disconnect_mount(p, how)` 为真时
调用 `umount_mnt(p)`。

### 2.3 时间线（本地时间，+0800）

| 时间 | 事件 |
|---|---|
| 18:52:48 | `lpe769c_r4072.log`（v1 全链：round1→keys→setresuid→restore→repair）正常完成 |
| 18:58:36 | `lpe769c2b_r3984.log`（v2：含 stale-TLB 误写 keys 页 syslog_2..4 槽；round2 后 repair 完成）正常退出 |
| 19:00:5x | `diag_keys` 复核 keys 页（syslog 槽仍为坏值）→ 随后 `lpe769c3_r3984.log`（v3：syslog 槽清零 + round2 改用 PTE[2]）**全链成功**（`fail_count=0`，uid=0，CapEff 0xffffffff，修复轮与 mprotect 验证通过） |
| 19:01:00 | `lpe769c3_r3984.log` 完成；随后 `diag_keys` 复核：capset_0/capable_0/syslog_0..4 全部恢复为原值（syslog_2..4 = 0） |
| 19:01:37 | `lpe769c4_r3984.log`：邻页验证失败（target_idx=-1），cleanup 完成，干净退出 |
| 19:01:38～42 | `lpe769c4_r3976.log`：启动并写出前 1697 字节（对应验证阶段附近）；**此后日志在磁盘上全为 NUL（数据未落盘即 panic）** |
| 19:03:05 | dropbox 出现 2 个 0 字节 `SYSTEM_TOMBSTONE_PROTO_WITH_HEADERS`（用户态崩溃） |
| 19:03:33 | 内核 oops（__umount_mnt）→ panic → 重启；`SYSTEM_BOOT@1798542213522` |

## 3. 因果分析

### 3.1 工具写入面核对（全部）

| 写入点 | 目标 | 值 | 恢复 |
|---|---|---|---|
| round1 OOB（128B） | 环页尾 4B + 邻页 0..123B | PTE[0]=PTE_zero，PTE[1..14]=PA_K..PA_K+0xd000 映射 | repair 轮写回 PTE[0..14]=PTE_zero |
| syslog 槽修复 | keys 页 +0xa98..+0xadf | 0 | 一次性（原值即 0） |
| capable/capset 槽 | keys 页 +0x888..+0x948 | bpf_lsm_capable/capset | 立即写回原值并回读 |
| selinux_state.enforcing | +0x630 | 0 → 1 | 写回 1 并回读 |
| round2 OOB | 邻页 PTE[0..14] | PTE[2]=cred 物理页 | repair 轮写回 PTE_zero |
| cred 写入 | 本进程 cred（+12..+80） | gid=0、caps=0x1ffffffffff | 无需（本进程随后退出） |
| repair OOB | 邻页 PTE[0..14] | PTE_zero | 最终态 |

- 邻页在写入前经 99163 读验证：PTE[0]==`0x01600000ca142fc3`、PTE[1..3]/[15]/[64]/[511]==0
  （v4 之前仅校验 PTE[0]，见 §4.1 加固）。
- 崩溃坏值 `0x0000001000000b1b` 与上表任何值不符；mount 结构位于 `mnt_cache` slab，不在映射的
  PA_K..PA_K+0xd000（0x2991000..0x299d000，.bss：static_call keys、selinux_state、tracefs_mount
  等）范围内。
- v2 运行（18:58）曾因 round2 复用已访问过的 PTE[1] 造成 stale TLB，使 cred 写入实际落在 keys 页
  +0xa80..+0xad0（破坏 inactive 的 syslog_2..4 槽：func=0x1ffffffffff、enabled=0xffffffff）。
  该问题在 v3 中修复（round2 改用从未访问的 PTE[2]），并在 19:00 的 `lpe769c3` 中把
  syslog_2..4 清零恢复（`diag_keys` 复核确认）；因 `CONFIG_JUMP_LABEL=y`，inactive 槽的 branch
  已在 boot 时打补丁跳过，enabled 值变化不会使其被调用。

### 3.2 判断

- **直接原因**是 mount namespace 拆除时 `mnt->mnt_hash.next` 已被破坏（`0x0000001000000b1b`，
  落在 39-bit 用户 VA 区间，level 1 translation fault，pgd=0）。
- **无法由 769c 工具的写入产生**：值与目标均不匹配；且崩溃发生在与该工具无关的应用进程的退出
  路径中。
- **可能的来源**：
  1. 独立的内核/厂商 mount 路径问题（设备加载了大量厂商 OOT 模块及第三方模块；本 boot 之前已有
     多次 list 破坏类 panic 与锁死 panic，均来自更早的研究轮）。
  2. 应用自身先崩溃（19:03:05 的空 tombstone），退出拆除 mount namespace 时踩到已损坏的 mount
     哈希项。
  3. 不能完全排除的残余链：若丢失日志的 `lpe769c4_r3976` 发生"目标邻页实为其它进程（如该应用）
     PTE 页"的假阳性，则 round1～repair 期间该应用的 2MB 区域第 1..14 页被映射到内核页
     （PA_K..PA_K+0xd000），可能造成该应用崩溃或改写内核 .bss；但这仍无法解释
     `mnt_hash.next=0x0000001000000b1b`（mount 结构不在该范围），故不作为结论，仅作为需要消除的
     风险。

## 4. 修复

### 4.1 工具加固（`tools/lpe769c.c`）

1. **目标页所有权双签名**：`spray_pte_pages()` 对每个 region 同时读缺页 page 0 与 page 1
   （两次零页映射），OOB 前要求邻页 `PTE[0]==PTE_zero && PTE[1]==PTE_zero && PTE[2]==0 &&
   PTE[3]==0`，另加 `PTE[15]/[64]/[511]==0`，把"误认其它进程 PTE 页（2MB 区域仅第 0 页被读
   缺页）"的概率降到极低；修复轮写回 `PTE_zero` 与喷射初态一致。
2. **自适应 precheck**：不再硬编码 `buffer_size_kb==16387`；按实际值计算原始页数，并要求
   `orig_pages >= spray_n + 64`（防止 ring 太小、按旧参数运行时 grow 页落到非 ring 页）。
3. **修复轮后回读确认**：repair 轮结束后用 99163 读原语回读邻页 `PTE[0]/PTE[1]`，要求恢复为
   `PTE_zero/PTE_zero`（`post_repair_neighbour_zero`），确认修复确实落在目标页后才允许进程退出。
4. 保留原有保护：round1 后若扫描不到本进程 region，立即进入修复轮并中止（不写 keys/enforcing/cred）；
   填充前 stats 双检查；修复失败时挂起不退出（避免带坏 PTE 退出）。

### 4.2 设备状态核对（root）

- 新 boot `589f8b9b-…`：`enforce=1`、`sys.boot_completed=1`、`pm list packages` 611 个、
  系统 `packages.xml` 与 `packages.list` 正常。
- tracefs 为本 boot 默认状态：`buffer_size_kb=1410`、`tracing_on=0`、无本工具残留（崩溃前 tracefs
  状态随重启消失）；本 boot 的 `synthetic_events` 含厂商自建的 `rss_stat_throttled`、
  `suspend_resume_minimal`（非本工具），`set_event` 18 项（15 个厂商事件 + kmem
  kmalloc/kfree/kmem_cache_alloc，filter 均为 none）。
- `tainted=4608`（W+O，与开机厂商/第三方模块状态一致）；`panic_on_oops=1`。

### 4.3 后续建议

1. 重跑 769c 验证前先确认 tracefs 干净（`synthetic_events` 为空或仅厂商项、`buffer_size_kb`
   足够）并确保日志落盘（每次 logmsg 后 fsync，或把日志同时写 trace_marker/内存），以便失败时
   保留现场。
2. 保留加固后的 `lpe769c`（双 PTE 签名 + 修复回读）；运行参数 `spray_n` 需按 `orig_pages` 调整
   （本 boot 1410KB ≈ 353 页，不满足 4080 参数，需先恢复 16MB ring 或重新标定）。
3. mount 路径的稳定性存疑；后续研究轮建议在更干净的 boot 上做，以减少变量。


## 7. L4（B3）panic：2026-12-30（boot `92b1821a…` → `a8844855-27c8-4bff-9629-1d7803e22251`）

- 现象：`tools/b3_769c.c`（B3 自包含链，KSU_GATE=1，run `ksu_gate_L4_fixed_4.log`）在 uptime 1805.73 s 触发
  panic；`Comm: bpfprobe` PID 26227 CPU6；`pc: lookup_swap_cgroup_id+0x3c`，调用链
  `unmap_page_range ← unmap_vmas ← exit_mmap ← do_exit ← get_signal ← el0_da`；fault addr
  `0x000001c0e53ffc00`（level 0 translation fault）；tainted `G W O`（无 Bad page）；崩溃前 3130 条
  `get_swap_device: Bad swap file entry 1801796959493929`。
- 根因（确定）：B3 phase 3 的 A1 oracle 用 `per_cpu/cpuN/trace_pipe` 读邻页，读取触发
  `rb_get_reader_page()` 把 reader 页换入 ring 链表、`cpu_buffer->pages` 移到被探测页的前一页；
  `reset_trace()`（`rb_reset_cpu`）以该页为 head，`do_round()` 的 124 字节 OOB 因此写入另一页的物理邻页，
  与 oracle 验证页错位一页。fixed_4 中 round1 命中本进程 1 GB 块 `0x64c0000000` 的 PMD 页（PA 0x81d4a000）：
  `PMD[0]=PTE_zero`（→PA 0xca142000 empty_zero_page）、`PMD[1]=V[1]=(PA_P+0x2000)|flags`（→uhid 对象页 2，
  PA 0x89305a000）、`PMD[2]=PA_K|flags`、`PMD[3]=PA_S|flags`、`PMD[4..14]=PTE_zero`。phase 6 扫描经
  PMD[2] 读到非法 PTE 触发 EL0 致命信号（修复轮未执行），`exit_mmap` 沿 `PMD[0]` 走 empty_zero_page（安全），
  沿 `PMD[1]` 走 uhid 页 2：PTE[0..1]=0、PTE[2]=PTE_zero（扫描 fault 写入）、PTE[3..125]=0、
  PTE[126]（页内 0x3f0=对象 0x23f0=`work_struct worker.data`）= `WORK_STRUCT_NO_POOL = 0x000fffffffe00000`
  → `pte_to_swp_entry` 得 type 0、offset 0xfffffffe00 → `swap_pte_batch`/`lookup_swap_cgroup_id` 读
  `swap_cgroup_ctrl[0].map + 0x1fffffffc00`（zram swap 活动，map=0xffffffc0e5400000 非 NULL）→ 越界 fault。
- 只读实测（`tools/oracle_rot.c`，10 次连续 target 0 探测）：`evidence/oracle_rot_run2.log` 显示 probe3、probe7
  命中 `c32f14ca`，其余为空/其它数据，周期 4（3 ring 页 + 1 reader 页），证实同 target 连续探测换页。
- 修复（`tools/b3_769c.c`）：新增 `oracle_probe(target,&is_sig)`（仅完成 `trace_pipe` 读取才返回 1=已轮转；
  stats 不匹配返回 0 重试）；phase 3 固定 target 0 最多 8 次探测，HIT 后再完成一次探测轮转，使被验证页位于
  reset head 的 ring 链表索引 1；round1、phase 11 修复轮、region-not-found 修复、phase 12 复核统一 `target=1`；
  region-not-found 修复后用 oracle(target=1) 复核 `c32f14ca`，修复或复核失败则挂起不退出（phase 11 失败挂起保留）。
- 验证：boot `a8844855…` 上 rotfix_1（probe4 HIT）与 rotfix_2（probe1 HIT）两次全链 `fail_count=0`
  （见 `evidence/ksu_gate_L4_rotfix_1.log`、`evidence/ksu_gate_L4_rotfix_2.log`）；设备未重启、Enforcing、
  tainted 4608 不变、buffer 恢复 1410、error_log 0、dmesg 无 Bad page/oops/panic、无残留进程。
- L1–L3 工具不用 trace_pipe oracle（99163 读 ring 页地址且期间不读 CPU6 ring），不受此 bug 影响。
