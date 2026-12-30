<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- Copyright (C) 2026 UNNUM-769c88155844 research contributors -->

# UNNUM-769c88155844 验证记录

## 1. 测试环境

- 设备：OnePlus 16（PYB110），Android 17，arm64，4 KiB 页。
- 内核：`6.18.21-android17-5-g5489049a8442-ab16881216-4k`（config 与链接时符号见
  `device/pyb110-g5489049/`）。
- 两次 boot：`b35a0e94-70a5-4cdd-b250-c0ef139483a3`（slide `0x24bf000000`）与
  `589f8b9b-fc7f-4b58-a4cd-8af4accf13fe`（slide `0x1b65200000`）；`pa_base` 均 `0xc7800000`。
- 攻击域：Shell（uid 2000，groups 含 `uhid`、`readtracefs`，`u:r:shell:s0`），SELinux Enforcing，
  无开窗。
- 设备状态：`panic_on_oops=1`，`panic_on_rcu_stall=1`，`kasan=off`，`INIT_ON_ALLOC=1`，
  THP=`[never]`，`vm.overcommit_memory=1`，`CONFIG_SYNTH_EVENTS=y`、`CONFIG_HIST_TRIGGERS=y`。

## 2. 分阶段结果

| 阶段 | 工具 | 证据 | 结果 |
|---|---|---|---|
| Stage 1（页内回绕，无跨页） | `tools/probe769c.c` | `evidence/stage1_769c_final_run1.log` | `fail_count=0`：`S_m=0xb5000 → S_next=0xb6000`；填充 `18/2000` → 触发 `19/2020`（合成事件恰 20B）→ 再写 marker `20/2136`（+116）；攻击 hist 出现本 PID 条目；hist var = `input_buf`；raw `fields[0]={16,128}` |
| Stage 3（root 只读校准） | `tools/calib769c2.c` | `evidence/stage3_769c_a4096_4.log` | shrink 2 页 → spray A=4096×8 → grow 3 页；`P→Q(N1)` 链确认；`N1` 物理邻居 `q0=0x1600000ca142fc3`（本进程零页 PTE）；`fail_count=2` 为预期中的 P/Q 非命中项 |
| Stage 4a（安全几何） | `tools/stage4a_769c.c` | `evidence/stage4a_A4080.log` | `fail_count=0`：目标页 `P` 邻居 `q0=PTE_zero`；填充 `35/4056` → 触发 `36/4076`；目标页 `+4056` 事件头 `len=20`、entry pid/field 校验通过；不写越界载荷 |
| 全链 v1（旧 boot） | `tools/lpe769c.c` v1 | `evidence/lpe769c_r4072.log` | round1 → region `c=7 idx=291` → keys/enforcing → `capset`+`setresuid(0,0,0)` `uid=0` → 恢复 keys → repair → mprotect 读回 0；`fail_count=1` 仅因 `cap_eff_full`（`cap_capset` 被替换后 capset 不写 cred，属预期） |
| 全链 v3（旧 boot） | `tools/lpe769c.c` v3 | `evidence/lpe769c3_r3984.log` | 加任务链表反查 cred + round2 映射 cred 物理页：`cred before: uid=0 euid=0` → 写后 `CapEff=0xffffffff`、`uid=0 gid=0` → repair → mprotect 读回 0；`fail_count=0` |
| stale TLB 证据（新 boot） | `tools/lpe769c.c` v10 | `evidence/lpe_v10_r4000.log` | round2 统计精确（`106/12236`）但 cred 用户态读 `uid=3872080104`（`0xe6cb40e8` = round1 旧 PTE[3] 映射 PA_K+0x2000 内容低 32 位）→ 判定为同 64B PTE line 的 TLB 预取残留；`fail_count=1` |
| 全链 v11（新 boot，target_idx=0） | `tools/lpe769c.c` v11 | `evidence/lpe_v11b_r3968.log` | `spray=3968, spray_b=8`；`target_idx=0`（P，region `c=6 idx=375`）；round1 重试 1 次后 `36/4076` → region 找到 → slots/keys/uid=0/恢复/enforcing=1 PASS → task pid MATCH → cred 校验正确 → `pre_round2_tlb_flush` PASS → `cred before: uid=0 euid=0` → 写后 `CapEff/CapPrm/CapInh/CapBnd=0x1ffffffffff`、`uid=0 gid=0` → repair 邻页 `PTE_zero×2` → phase9 读回 0 → cleanup；`fail_count=0` |
| 全链 v11（新 boot，target_idx=2） | `tools/lpe769c.c` v11 | `evidence/lpe_v11c_r3984.log` | `spray=3984, spray_b=8`；`target_idx=2`（N1，region `c=4 idx=647`）；round1 重试 1 次后 `106/12236` → 其余全部 PASS，`fail_count=0` |

补充：v11 部署前一次运行使用了旧 v10 二进制（无 pre-round2 flush）也偶然成功一次（stale TLB 取决于 TLB
换出），说明 flush 是把偶发通过变为确定性通过的关键修复。

## 3. 设备收尾状态（v11 两次运行后）

- `boot_id` `589f8b9b…` 不变；`enforce=1`。
- `synthetic_events` 仅厂商 2 项（`rss_stat_throttled`、`suspend_resume_minimal`）；`rss_stat/trigger` 空。
- `tracing_on=0`；`error_log` 0；dmesg 无 Bad page / oops / WARN；`tainted=4608` 不变。
- `buffer_size_kb` 恢复为本 boot 默认 1410（运行前为 16387）。

## 4. 复现命令

构建（aarch64-linux-android-clang，PIE）：

```sh
make                       # 构建 tools/ 下全部工具到 bin/
```

真机（Shell uid 2000；参数：`<slide> <spray_n> <read_cpu> <pa_base> <spray_b>`）：

```sh
# Stage 1：页内回绕（无跨页）
./bin/probe769c
# Stage 4a：安全几何（不触发越界）
./bin/stage4a_769c 0x24bf000000 4080 5
# 全链（v11）：新 boot 两次成功参数
./bin/lpe769c 0x1b65200000 3968 5 0xc7800000 8
./bin/lpe769c 0x1b65200000 3984 5 0xc7800000 8
```

运行前需由 root 准备 tracefs 干净状态（`synthetic_events` 无 `cc769`、`rss_stat/trigger` 空、
`tracing_on=0`、`buffer_size_kb=16387`）；运行后 root 截断 `error_log` 并核对 `enforce=1`、
dmesg 无异常。

## 5. 文件哈希（sha256）

```
dc1dc5fa7fcbb2376e9eadc7c663ecd66ae8e67d6b06003791d3f8ada97ef24d  evidence/stage1_769c_final_run1.log
e7345b866e19927ad6130b0cce34512ba029992f3c6ee0301e844ce7bcb84b8d  evidence/stage3_769c_a4096_4.log
63e3e51193bc6c15b10d51fe31e27ac85fd898731308fa3d753369ea76f0ceb7  evidence/stage4a_A4080.log
5bbee454682b6672796f3f9bcd7c1ead3ebe988fa793b8721ece27cb9d519a0d  evidence/lpe769c_r4072.log
0a00f00f5598242508631089877a31e0a641dfaf68c4eab9ea3a92014f08563f  evidence/lpe769c3_r3984.log
cb912a77014bbcca52f5daee8ef7ce9504d6ee062fb5e143898aac981ed6d9f4  evidence/lpe_v10_r4000.log
cbfa6d76f8dd8b016db2851a1cfdf3d8ca9d621d3e6cf34534e2e360fe138d78  evidence/lpe_v11b_r3968.log
c92d44ae32512ac5cbbe4288303fd99c564a320268310f9cd51f88a2c6071c71  evidence/lpe_v11c_r3984.log
566945f5b2b6e62cd0187b15d86cdadb4681d82673f801e6722d76bbcecc577d  evidence/incident_20261229_umount_mnt.log
dccbe36c1a2162de7e3628b326fd8536f6bb724d62687622d609d70ef307bfa1  tools/lpe769c.c
2820b486c8651c6e0d39e07277c9de87780fe9f5446ee68f9088bc0d80976d15  tools/probe769c.c
2028bb3e73f017f0af882eaa5c143efc8b17a959901e64c8b01400c45e464dc1  tools/calib769c2.c
5bc46828999c26dfcd771bbb5966d03c4764bd1377bf370bc8ea86019d30814f  tools/stage4a_769c.c
25850041db856bd3d23de9febc7e86e8081ac8e353c966fe9410e735096f4e13  device/pyb110-g5489049/config
78771f06d73b3d79f781a219d1e166c23ea7ea75da44e1aa16c211bdaee70ab7  device/pyb110-g5489049/ksyms.txt
```


## 6. KernelSU 门控测试 L1–L4（2026-12-30）

在 uid 0 之后运行门控（`tools/ksu_gate.inc`）：`kptr_restrict` 2→0→复制 `/proc/kallsyms`→恢复 2；
`ko_patch` 修补模块（`SHN_UNDEF→SHN_ABS link+slide`，MISSING=0，vermagic 精确）；`init_module(lko.ko)` 期望
`EEXIST(17)`（模块已 Live 亦证权限门通过）；`init_module(manager_patched.ko)` 期望 `EEXIST`；`init_module(t769c.ko, "")`
期望 0 且 `/proc/modules` 可见、`delete_module` 返回 0；`/proc/iomem` Kernel code、pagemap PFN、
`bpf(BPF_MAP_CREATE ARRAY)` 均通过；最后恢复 static_call keys 与 `enforcing=1`。

| 路线 | 工具 | 证据 | 结果 |
|---|---|---|---|
| L1（v11） | `tools/lpe769c.c` | `evidence/ksu_gate_L1_fixed_3.log` | `fail_count=0`；KSU 门全部 PASS（t769c 装载/卸载、kernelsu Live、kallsyms、ko_patch、iomem、pagemap、bpf map）；设备干净 |
| L2（A4 自映射） | `tools/selfmap769c.c` | `evidence/ksu_gate_L2_fixed_2.log` | `fail_count=0`；同上全部 PASS |
| L3（A5 整页） | `tools/fullpage769c.c` | `evidence/ksu_gate_L3_dsb_1.log` | `fail_count=0`；同上全部 PASS |
| L4（B3 自包含，无 99163） | `tools/b3_769c.c` | `evidence/ksu_gate_L4_rotfix_1.log`、`evidence/ksu_gate_L4_rotfix_2.log` | 轮转修复后 2/2 `fail_count=0`；oracle HIT→round1 target=1→region keys→worker.func 交叉校验→capset+setresuid(0)→KSU 门全部 PASS→ptrace b3_child 全 caps→keys/enforcing 恢复→修复轮→mprotect 读 0→复核 `c32f14ca` |

修复要点（本轮发现并解决）：

- **L3**：`PTE_FLAGS_N` 由 AttrIndx=4（`MT_DEVICE_nGnRE`，缓存不一致）改为 AttrIndx=0（`MT_NORMAL`）；页表写后
  用 `dsb ish`（`__sync_synchronize()` 的 DMB 不足以保证页表遍历可见）；`ksu_gate_selfmap_run` 移除
  `mprotect(PROT_NONE→RW)`（arm64 `protection_map[VM_WRITE|VM_READ]=PAGE_READONLY`，对伪造内核页 PTE 的
  mprotect 只做 pte_modify，首次写触发 COW/`wp_page_copy` → 内核页 put_page 与 anon_vma，fork/exit 时
  bad_page 或 PTE 页被 COW 回收，导致 `queued_spin_lock_slowpath` UBSAN trap panic）。
- **L4（B3）**：A1 `trace_pipe` oracle 读取会触发 `rb_get_reader_page()` 轮转 ring（reader 页换入链表、
  `cpu_buffer->pages` 移到被探测页前一页），reset 后 `do_round()` 写入的是另一页的邻页，oracle 门控错位一页。
  fixed_4 中 round1 命中 1 GB 块 0x64c0000000 的 PMD 页（PA 0x81d4a000），`PMD[0..14]=V[0..14]`
  （`PMD[1]=V[1]`→uhid 对象页 2），EL0 崩溃后 `exit_mmap` 沿伪造 PMD 走 uhid 页 2，PTE[126]=
  `worker.data=WORK_STRUCT_NO_POOL=0x000fffffffe00000` 被当作 swp type 0/offset 0xfffffffe00，
  `lookup_swap_cgroup_id` 越界读 `swap_cgroup_ctrl[0].map[0x7fffffff00]` → level 0 fault → panic。
  修复：`oracle_probe()` 仅在实际完成 `trace_pipe` 读取（发生轮转）时返回成功；phase 3 固定 target 0 探测
  （最多 8 次，周期 4 覆盖 3 ring 页 + 1 reader 页），HIT 后额外完成一次探测轮转，使被验证页位于 reset head
  的 ring 链表索引 1；round1 / 修复轮 / region-not-found 修复 / phase12 复核统一 `target=1`；
  region-not-found 修复后用 oracle(target=1) 复核 `c32f14ca`，修复或复核失败则挂起不退出。只读轮转实测见
  `evidence/oracle_rot_run2.log`（probe3、probe7 命中 `c32f14ca`，周期 4）。
- 设备收尾（boot `a8844855-27c8-4bff-9629-1d7803e22251`）：未重启；`enforce=1`；`tainted=4608` 不变；
  `tracing_on=0`；`buffer_size_kb=1410`；`error_log` 0 字节；dmesg 无 Bad page / oops / panic；无残留进程。

## 7. 新增文件哈希（2026-12-30）

```
138ee3265a06034b049ca878225a2c965c890a213c36b46faf62164c17e2bb2e  evidence/ksu_gate_L1_fixed_3.log
547278b4ef611275440ed77fcd8374bcd8d3769d2a404b3431dc4b567b923812  evidence/ksu_gate_L2_fixed_2.log
fcd5899af7e384b59637e65fa9a44a530e1641815af4907b5475c7c45feb6a98  evidence/ksu_gate_L3_dsb_1.log
84d93f67775879f1bd4d40824136caac119fa6aaa0aaee2cb87f7191419dc8cd  evidence/ksu_gate_L4_rotfix_1.log
660536c9b24d58236580dd11db8adfeec79a6c60b39f0fe0fe4b8115fa11e1c0  evidence/ksu_gate_L4_rotfix_2.log
a585313f24fca4f37235982a93ee194a3a7bea64e47713f178268d11a3125d18  evidence/oracle_rot_run2.log
72a07a0af03ad44b77c58a8ca0a19437862389fb69d87fe48755b6426453d5bc  tools/b3_769c.c
17aa7d1fb58655520a76203093a348d9fe13af3ef9cfaa4b0c061966122088b7  tools/ksu_gate.inc
db52aa3853797df0fbf77979cfca66d2be2502d2a61b3c24180d2833f1909b53  tools/b3_child.c
231b374643e04ef31b30b525076ec42868689b160a0470e3bbfe09bb69ecaa16  tools/b3_victim.c
c16b7e42b3f1eaf122bd029df232c4d409c7a67e5f669d94d85cda6a84ca8e44  tools/oracle_rot.c
ddb543dfadef882c1105809ece3f71925ab6334a1c4a616f0f97102cc74a1dd4  docs/LPE_ROUTES_KERNELSU_AND_PRIMITIVES_20261230.zh-CN.md
```


## 8. 干净 boot 全链路 KernelSU 加载（2026-12-30，boot `a77c1638-392e-4a00-b970-b626a4203fa9`）

设备经用户主动重启（`ro.boot.bootreason=reboot,userrequested`，非 panic）进入干净 boot：kernelsu 未加载、
无 su/root。选用**最快最干净**的 L2（A4 自映射，`tools/selfmap769c.c`）链路完成一次全链路测试：

1. **slide**：Shell 域 perf 98937 探针（`perf_slide_probe_98937`，exclude_kernel=1，2 s 6002 条）+
   `derive_slide.py` 对 `device/pyb110-g5489049/ksyms.txt` 推导：唯一最优 `slide=0x15ac000000`（score=2：
   `el0t_64_sync+0x1c4`→BL `el0t_64_sync_handler`、`el0t_64_sync_handler+0x84`→BL `el0_svc`；
   第 3 个地址 `local_daif_restore+0xc` 为 PMI 落点 `ret`），见 `evidence/slide_98937_boot_a77c1638_derive.txt`。
   `pa_base=0xc7800000`（工具内经 99163 读 `kimage_vaddr/kimage_voffset` 复核 `slide_matches`/`pa_base_matches`）。
2. **准备**：tracefs 文件 0666，Shell 直接写 `buffer_size_kb=16387`（无需 root）。
3. **L2 + KSU_GATE=1**（`selfmap769c_ksu 0x15ac000000 3968 5 0xc7800000 32`）：
   - `spray_b=8` 首轮 3 个 ring 页邻页均未命中 → 安全中止（无 OOB）；`spray_b=32` 命中
     `target_idx=0`（`P=1 Q=0 N1=0`，`bp[0] page pfn=0x81d4a`，邻页 `q0=q1=0x1600000ca142fc3`）。
   - 单轮 OOB 自映射：`PTE[10]=PA_pte|PTE_FLAGS_N`，扫描找到 region `cpu=6 idx=774 base=0x6a2fc00000`；
     自映射校验 PTE[0..15] 通过；任意 PA 映射测试（uhid+0x48、ring 物理 4092）通过。
   - keys 旁路 + `enforcing=0` + `capset` + `setresuid(0)` → uid 0；`kptr_restrict` 2→0→kallsyms 复制
     （240 UND 符号）→恢复 2；`ko_patch` PATCHED=240 MISSING=0；**`init_module(manager_patched.ko,
     "allow_shell=1") rc=0` → kernelsu 真正加载（Live，266240 B）**；`init_module(t769c)` rc=0、
     `delete_module` rc=0；iomem/pagemap/bpf map PASS；keys 恢复、`enforcing=1`；自映射修复写 512 项
     PTE_zero（PTE[10] 最后）、99163 回读全 `PTE_zero`、mprotect 后读 0；`error_log` 截断为 0。
   - 该次（`evidence/ksu_gate_L2_cleanboot_load.log`）门控脚本先测未修补的 `lko.ko`（干净 boot 上
     `ENOEXEC`）导致 `init_lko_gate`/`kernelsu_live` 两项 CHECK FAIL（fail=2）；KernelSU 实际由
     `manager_patched.ko` 加载成功（`kernelsu_live=1`）。
4. **门控顺序修复**：`tools/ksu_gate.inc` 改为先 `init_module(manager_patched.ko)`（干净 boot rc=0 /
   已 Live EEXIST，随后 `kernelsu_live` 必须为 1），再 `init_module(lko.ko)`（预期 EEXIST）；重建
   `selfmap769c_ksu`/`lpe769c_ksu`/`fullpage769c_ksu`/`b3_769c_ksu`。
5. **复跑**（同一 boot，kernelsu 已 Live）：首轮邻页未命中安全中止，第二次 `target_idx=0` 命中；全链路
   `fail_count=0`，门控全部 PASS（manager_patched EEXIST、lko EEXIST、t769c 装载/删除、iomem、pagemap、
   bpf map），见 `evidence/ksu_gate_L2_liveboot_rerun.log`。
6. **设备状态**：`kernelsu Live`（su 可用：`uid=0`，`u:r:ksu:s0`）；`Enforcing`；`tainted=4608` 不变；
   boot_id 不变（无重启）；`tracing_on=0`；`buffer_size_kb` 恢复 1410；`error_log` 0；`synthetic_events`
   仅厂商 2 项；`rss_stat/trigger` 空；无残留进程。

新增证据/工具哈希（2026-12-30 干净 boot 轮）：

```
f97e81359142581f2cb83b0440e8f2ef2d9ef66f1c7dba1c338748a583825ab2  evidence/ksu_gate_L2_cleanboot_load.log
16fd8f13c5c146285f9fceccf53836ea3e9b567fa34559ea5a27a6fd5f975e5b  evidence/ksu_gate_L2_liveboot_rerun.log
9a5e51bd4caf3563e6163792bb9d5bb685962ff6c71cb0eaab54151941c476a9  evidence/slide_98937_boot_a77c1638_derive.txt
c8674b4700b05c810c5afc63f88d673e3dfc654a15f763ee460b6d21d374b746  tools/ksu_gate.inc
```


## 9. 干净 boot L4（B3 自包含）late-load 加载 KernelSU（2026-12-30，boot `1246c0f5-9c49-4497-95f4-1fb053a5a708`）

设备经用户主动重启进入干净 boot（kernelsu 未加载、无 su/root）。选用 **L4（B3 自包含，无 99163/无 perf）**
完成一次全链路 late-load：`selfmap769c` 之外的 `tools/b3_769c.c`（轮转感知 A1 `trace_pipe` oracle +
uhid kmalloc 泄漏 + 单轮 OOB + keys 扫描 + 修复轮 + oracle 复核），`KSU_GATE=1`。

- 准备：tracefs 0666，Shell 直接设 `buffer_size_kb=16387`（无需 root）。
- Run 1（`ksu_gate_L4_cleanboot_1.log`，未入仓）：oracle 8 次探测均未命中（周期 4 覆盖 4 页仍非本进程
  PTE 页）→ 安全中止，无 OOB。
- Run 2（`evidence/ksu_gate_L4_cleanboot_lateload.log`）：
  - oracle probe 0 HIT `c32f14ca`（轮转感知：HIT 后额外轮转一次，`target=1`）；
  - round1 target=1 stats `70/8136 → 71/8156`；扫描经 PTE[2] 找到 region `cpu=0 idx=1421 base=0x7879c00000`，
    `keys.c0=0xffffffeabdc27b6c` → `slide=0x2a3da00000`（无 99163）；`worker.func=0xffffffeabe9811ec`
    交叉校验通过；7 槽 keys + active + `enforcing=1` 校验通过；
  - `capset` rc=0、`setresuid(0,0,0)` rc=0 → uid 0；KSU 门：`kptr_restrict` 2→0→kallsyms 复制（240 符号）
    →恢复 2；`ko_patch` PATCHED=240 MISSING=0；**`init_module(manager_patched.ko, "allow_shell=1")` rc=0
    → kernelsu 真正 late-load 加载（Live，266240 B）**；`init_module(lko.ko)` EEXIST；`init_module(t769c)`
    rc=0 + `delete_module` rc=0；iomem/pagemap/bpf map PASS；`KSUGATE[L4] done fail=0`；
  - keys 恢复、`enforcing=1`；修复轮 `70/8136 → 71/8156`；mprotect 后读回 0；phase12 oracle(target=1) 复核
    `c32f14ca`；cleanup；`RESULT fail_count=0`。（干净 boot 无 su，`victim_pid=0`，跳过 ptrace 注入阶段。）
- 设备终态：`kernelsu Live`（266240，late-load）；su 可用（`uid=0`，`u:r:ksu:s0`）；`Enforcing`；
  `tainted=4608` 不变；boot_id 不变（无重启）；`tracing_on=0`；`buffer_size_kb=1410`；`error_log` 0；
  `synthetic_events` 仅厂商 2 项；`rss_stat/trigger` 空；无残留进程。

新增证据哈希（2026-12-30 干净 boot L4 轮）：

```
93e64d55165467a9e284042005c01ea33d6c2c5bc949aaf88f1076579448e5bb  evidence/ksu_gate_L4_cleanboot_lateload.log
```


## 10. 门控改为通道 A（ksud 负责 late-load）与 L4 复跑（2026-12-30，boot `1246c0f5-9c49-4497-95f4-1fb053a5a708`，kernelsu 已 Live）

- 修改 `tools/ksu_gate.inc`：新增通道 A——当 kernelsu 未 Live 时，由门控 exec
  `/data/adb/ksud`（或管理器 `libksud.so`，从 `/data/app/*/*/lib/arm64{,-v8a}/libksud.so`
  发现并推导包名）执行 `late-load --allow-shell --kmi android17-6.18-kg5 [--package-name <pkg>]`，
  由 ksud 读 kallsyms、重定位并 `init_module(ko,"allow_shell=1")`、安装用户态组件；轮询
  `/proc/modules` 确认 kernelsu Live。已 Live 时跳过 ksud late-load。通道 B 的
  `init_module(manager_patched.ko/lko.ko)` 保留为 Live 后的 EEXIST 兼容核对。
- 复跑（`evidence/ksu_gate_L4_ksud_liveboot.log`，L4 = B3 自包含，无 99163）：
  oracle probe 1 HIT `c32f14ca` → round1 target=1 `70/8136 → 71/8156` → keys PTE[2] 找到 region
  `cpu=6 idx=393 base=0x6709200000`（`slide=0x2a3da00000`）→ worker.func 交叉校验 → keys 校验 →
  capset+setresuid(0) uid 0 → KSU 门：`kernelsu already live ... (skip ksud late-load)`、
  `init_module(manager_patched)` EEXIST、`init_module(lko)` EEXIST、`init_module(t769c)` rc=0 +
  `delete_module` rc=0、iomem/pagemap/bpf map PASS、`KSUGATE[L4] done fail=0` → keys 恢复、
  `enforcing=1` → 修复轮 `70/8136 → 71/8156` → mprotect 读 0 → phase12 复核 `c32f14ca` →
  `RESULT fail_count=0`。
- 说明：此前 ksud unload 尝试导致用户态软重启（boot_id/uptime 连续，kernelsu 模块仍在内核中
  Live），按约束不再尝试 unload；因此本次复跑走「已 Live 跳过 ksud late-load」分支，ksud 实际
  负责加载的分支需在 kernelsu 未加载的干净 boot（完整重启后）触发验证。
- 设备状态：boot `1246c0f5` 未变；`kernelsu Live`；`Enforcing`；`tainted=4608`；
  `tracing_on=0`；`buffer_size_kb=1410`；`error_log` 0；`synthetic_events` 仅厂商 2 项；
  `rss_stat/trigger` 空；无残留进程。

新增证据/工具哈希：

```
3d10f82f5f398eeaaf4bf7cc5cd477e32b0db22fc7fb38da2cd6f27403b080a7  evidence/ksu_gate_L4_ksud_liveboot.log
7db2102547804e8de92b88ef98a5a9985c1fd0b013441c0b954bcc30f0474891  tools/ksu_gate.inc
```


## 11. 干净 boot L3（A5 整页）经通道 A（ksud）late-load 加载 KernelSU（2026-12-30，boot `dd4f6ae5-c8c6-438b-8c8c-32dd459766bc`）

设备经用户主动重启进入干净 boot（kernelsu 未加载、无 su/root）。选用 **L3（A5 整页链，
`tools/fullpage769c.c`，`KSU_GATE=1`）** 完成一次全链路 late-load：

- 准备：Shell 域 perf 98937 探针取 `slide=0x1f71000000`（`evidence/slide_98937_boot_dd4f6ae5_derive.txt`，
  `BEST slide=0x1f71000000 score=2` 唯一；与门控 `kallsyms.txt` 的 `_text=0xffffffdff1000000` 一致）；
  Shell 直接设 `buffer_size_kb=16387`。
- Run 1（`ksu_gate_L3_cleanboot_1.log`，未入仓）：邻页未命中（`VERIFY P=0 Q=0 N1=0 -> target_idx=-1`）
  → 安全中止，无 OOB。
- Run 2（03:58:33–03:58:45，成功；其 stdout 日志随后被同 boot 的 live-boot 重试覆盖，见下）：
  - 命中 `target_idx=2`，round32 OOB stats PASS；扫描找到自映射 region，整页 PTE 载荷校验与
    PTE[300]/[44] 读 uhid+0x48 均 PASS；
  - 门控通过自映射 PTE[16]/PTE[256] 映射 PA_K/PA_S，7 槽 keys + active + `enforcing=1` 校验通过 →
    写 keys（capable→`bpf_lsm_capable`、capset→`bpf_lsm_capset`）+ `enforcing=0` → `capset` +
    `setresuid(0)` uid 0；
  - `kptr_restrict` 2→0→kallsyms 复制（240 符号）→恢复 2；`ko_patch` PATCHED=240 MISSING=0
    （`/data/local/tmp/ksu_gate/ko_patch.log` 时间戳 03:58:41.665）；**通道 A：ksud
    `late-load --allow-shell --kmi android17-6.18-kg5` 在 uptime 178.8–179.0 s 真正加载 kernelsu
    （Live，311296 B）**——加载时 dmesg：`[KERNEL_SECURITY_CHECK]: ko_name is [kernelsu]`、
    `KernelSU: shell is allowed at init!`（`allow_shell=1`）、`KernelSU: late load mode, skipping
    kprobe hooks`、`KernelSU: dispatcher installed at slot 18`、`KernelSU: SELinux permissive or
    disabled, apply rules!`（门控已置 `enforcing=0`），ksud（pid 30080，pgrp 30079）正常退出；
  - 设备 `kernelsu Live`、su `uid=0` `u:r:ksu:s0`。
- 说明（日志覆盖与 live-boot 重试）：03:58:54 在同一 boot（kernelsu 已 Live）上又重试了一次
  （`evidence/ksu_gate_L3_liveboot_retry.log`），命中 `target_idx=2` 并完成 round32 OOB 与整页自映射，
  但门控读 7 槽时得到异常值（`c0=0x0 c1=0x100000c00000 c2=0x10000000000 c3=0x0 s0=0x1 s1=0x0 s2=0x0`，
  `enforcing=1`），`selfmap_slots_match_expected` CHECK FAIL → 跳过提权；随后自映射修复 + 99163
  回读 9 项 + mprotect 读 0 均 PASS，`RESULT fail_count=1`。该重试覆盖了成功 run 的 stdout 日志
  （`ksu_gate_L3_cleanboot_2.log`），故成功 run 的尾部（修复/清理）无原始 stdout；但成功加载由
  以下独立证据确认：门控产物时间戳（`kallsyms.txt` 03:58:40.545、`syms.txt` 03:58:41.649、
  `ko_patch.log`/`manager_patched.ko` 03:58:41.665）、加载时 dmesg（见上）、`kernelsu Live`
  与 su 可用、重试前 `buffer_size_kb` 已恢复 16387（正常清理）。重试槽位异常原因未定：疑似
  A5 载荷下 PTE[16]/PTE[256] 原值 `0x00000000ffffffff` 为“有效”描述符，对应 VA 若存在陈旧
  TLB/预取翻译则会读到错误页（未找到显式访问，待后续复核）；重试后设备已修复且状态干净。
- 设备终态：boot `dd4f6ae5` 未变；`kernelsu Live`（311296）；su 可用（`uid=0`，`u:r:ksu:s0`）；
  `Enforcing`；`tainted=4608`；`kptr_restrict=2`；`tracing_on=0`；`buffer_size_kb=1410`；
  `error_log` 0；`synthetic_events` 仅厂商 2 项；`rss_stat/trigger` 空；无残留进程；t769c 未加载。
  加载后（~04:05）用 99163 读原语核对 7 个 static_call 槽位为原始 `cap_capable`/`cap_capset`/
  `selinux_capable`/`selinux_capset`/`bpf_lsm_capable`/`bpf_lsm_capset` 运行时地址（+8 均为 1），
  `selinux_state+0x630` 低字节 1（见 `evidence/ksu_gate_L3_cleanboot_lateload_state.log`）。

新增证据哈希：

```
7006e013d6718dd3752c491559832d767501137024cc7271f0da9a7ef8773028  evidence/ksu_gate_L3_cleanboot_lateload_state.log
9f22839cf8b27cd1e60f2ede7374d7418bb9de0e49d96fafd82776d67b1d6a51  evidence/ksu_gate_L3_liveboot_retry.log
33f2440e427776a83fcb6fd2fe873ba15f85a6e60b12937df78409edf95341c8  evidence/slide_probe_boot_dd4f.log
9c282f67ad47de2a46790084a708d4ddfe16afe91282649d0acea45fc0175f93  evidence/slide_98937_boot_dd4f6ae5_derive.txt
```


## 12. 通道 A enforcing 重置修复、A5 陈旧 TLB 槽位修复与计时/命中率分析（2026-12-30，boot `c685c386-513b-4d6c-a51d-08607c55b1cb`）

设备经用户完整重启进入干净 boot（kernelsu 未加载、无 su/root）。perf 98937 取
`slide=0x2a15200000`（`evidence/slide_98937_boot_c685c386_derive.txt`）。

### 12.1 L1（v11）干净 boot 通道 A 补测与 enforcing 重置修复

- Run 1（`ksu_gate_L1_cleanboot_c685_1.log`，未入仓）：邻页 miss，安全中止。
- Run 2（`evidence/ksu_gate_L1_cleanboot_c685_2.log`）：命中 `target_idx=0`；round1 OOB、region 扫描、
  7 槽 keys 校验、`capset`+`setresuid(0)` uid 0、`kptr_restrict`→kallsyms（240 符号）→恢复 2、
  `ko_patch` PATCHED=240 MISSING=0 全部 PASS；**通道 A：`ksud late-load --allow-shell` 成功
  （exe=/data/adb/ksud，live_poll=6，waitpid exit=0，kernelsu Live 311296 B）**。
  但随后 `init_module(manager_patched)`/`init_module(lko)`/`init_module(t769c)` 全部 `errno=13
  (EACCES)`、`iomem read rc=-13`、`bpf(BPF_MAP_CREATE)` EACCES、`error_log` EACCES →
  `KSUGATE[L1] done fail=7`、`fail_count=1`（round2 cred 写仍成功 CapEff=0x1ffffffffff，修复/清理 PASS）。
- 根因：dmesg `KernelSU: Permissive SELinux, enforcing`（433.9 s 加载后 ~0.16 s）——ksud/KernelSU
  late-load 会把 `selinux_state.enforcing` 恢复为 1；门控此前只在 ksud 之前置 0，导致后续 shell 域下的
  init_module/iomem/bpf/error_log 被 SELinux 拒绝（EACCES）。
- 修复：`ksu_gate_tests` 增加 `volatile uint8_t *enf` 参数；通道 A 块之后若 `enf` 非空则 `*enf=0`
  + DSB 并读回 `/sys/fs/selinux/enforce`。调用方传入已映射的 enforcing 字节：
  `lpe769c.c`（`region+0xa000+0x630`）、`b3_769c.c`（`region+0x3000+0x630`）、
  `ksu_gate_selfmap_run`（`s+KG_OFF_ENFORCING`）。
- 验证（live boot，kernelsu 已 Live）：L1 复跑（`evidence/ksu_gate_L1_liveboot_c685_2.log`）命中
  `target_idx=2` → gate skip ksud → `re-assert enforcing=0 (readback=0)` → `init_module(manager_patched)`
  EEXIST、`init_module(lko)` EEXIST、`t769c` 装载/删除、iomem/pagemap/bpf 全 PASS、`KSUGATE[L1] done
  fail=0` → round2 cred 写 full caps → 修复 → `RESULT fail_count=0`（7.0 s）。

### 12.2 A5（L3）槽位异常根因与修复

- 复现：live-boot 连续复跑 `fullpage769c_ksu`，命中时约 1/3 出现
  `slots c0=0x0 c1=0x100000c00000 c2=0x10000000000 c3=0x0 s0=0x1 s1=0x0 s2=0x0 enf=1`
  （与 §11 boot `dd4f6ae5` 的重试完全一致）。
- 根因：A5 载荷把整页 512 个 PTE 都写成“有效”描述符（PTE[16i]=0xffffffff → PA 0xfffff000
  AttrIndx=7；其余 PTE_zero → 零页）。门控主索引 PTE[16] 紧邻自映射页 PTE[17]，在写入新 PTE 前被
  CPU 预取/推测 walk 填出陈旧 TLB（→PA 0xfffff000，固定垃圾值）；而远离已访问页（0/1/17/44/300）的
  PTE[256] 一直正常（`enf=1` 正确）。用诊断工具 `ptwalk`（99163 读 + 自页表遍历）确认
  `task->mm@0x698`、`mm->pgd@0x68`、pgd→pmd→pte 遍历正确（PTE[0]=PTE_zero）；备用 PTE[18]/PTE[257]
  读到零页（旧 PTE_zero 翻译）。
- 修复：`ksu_gate_selfmap_run` 改用远离已访问页的候选 PTE 对 `(100,200)`、`(120,220)`、`(140,240)`、
  `(160,230)`、`(180,250)`；每对先写 0 + DSB+ISB（使门控内推测 walk 只看到无效 PTE），logmsg
  （系统调用屏障）后再写 PA_K/PA_S + DSB+ISB，读 7 槽+active+enforcing，匹配即用，否则换下一对。
  `fullpage769c.c`/`selfmap769c.c` 调用改为 `(100,200)`。
- 验证：修复后 L3 live-boot 命中 6/6 全部 `slots[PTE 100/200]` 一次匹配（无回退、无垃圾值）；
  全链 `fail_count=0`（`evidence/ksu_gate_L3_stab3_c685_2.log`、`evidence/ksu_gate_L3_liveboot_c685_2.log`）。

### 12.3 计时与命中率实测

- 计时（`evidence/ksu_gate_L3_timing_c685.log`）：`cc_s_ready 0` → `shrink 13ms` → `sprayA 93ms`
  → `det_pairs 193ms` → `grow 194ms` → `ev32_ready 4773ms` → `round32_done 4907ms`（OOB 轮 134ms）
  → `scan_found 4917ms`（扫描 10ms）→ `gate_done 5950ms`（门控 ~1.0s）→ `repair_readback 6843ms`
  （修复+99163 回读 ~0.9s）→ `RESULT fail_count=0`（约 6.8s）。
  即：**spray 80ms、scan 10ms 已很快；瓶颈是 phase 3 的 99163 验证读（4.6s，约 115 次 synth_read，
  每次 ~40ms；全零/含 NUL 的 8 字节值需 4–8 次 synth_read 逐字节补 0）与门控（~1.0s，含 kallsyms
  23MB 读+写、ko_patch、ksud 或跳过）**。
- 命中率：miss 源于环页物理邻页不是我们的 PTE 页。设备 `CONFIG_SHUFFLE_PAGE_ALLOCATOR=y`、
  `CONFIG_MMU_GATHER_RCU_TABLE_FREE=y`；`ptwalk` 实测连续/批量（16、512 region）分配的 PTE 页
  物理上 0/15 相邻；F/K 相邻 PTE 页对 + munmap + 100ms RCU 等待 + grow 方案命中 3/6（非确定）；
  当前命中仍为概率性（约 50%，随内存状态漂移），**未达到确定性 100%**。
- 速度结论：全链 100×（6.8s→68ms）受限于 ksud late-load（~1s）与 kallsyms 23MB 读取（~0.3–0.5s），
  在当前原语下不可达；可行提速方向为 8 字段 `cc_b` 批量读（预计 99163 部分 5.5s→~0.5s）、
  预计算 240 符号跳过 kallsyms、内建重试循环消除 miss。

新增证据哈希：

```
7dbd522f306b579829a849d577e65c210b554adf5bbcc85d1df5b8faf4987b71  evidence/ksu_gate_L1_cleanboot_c685_2.log
8b38530c8e49a90aeba62fe2a83fbcceeaf0db9c94dc257d3f28b03cb481d578  evidence/ksu_gate_L1_liveboot_c685_2.log
c898f57a3cf8d7f52152e972edc65d4733fffade781568b817a581b1b1e55fe3  evidence/ksu_gate_L3_stab3_c685_2.log
efa0fd75b0956bdee6b02ae26160dec7286203e67d3eb27aa0bab3c173d621c2  evidence/ksu_gate_L3_liveboot_c685_2.log
43bed0c6b0af082e0d3e7b4c9c7fa8aa478f69ace196f38559b7fe164fb625fe  evidence/ksu_gate_L3_timing_c685.log
32048f901a094e12920db8b2b378a976c1c289c9e62bb8bebc6d03cac67d1d96  evidence/slide_98937_boot_c685c386_derive.txt
89a6aee5fb31b23d2e07dde15d79ca26ea30acb80a6347e15bc60f04aab8b249  evidence/slide_probe_boot_c685.log
```

## 13. L3 快速链路：批量读 + 门控快速路径 + 多页 ring + 工具内重试（2026-12-30，boot `c685c386`，kernelsu 已 Live）

- 读成本分解（rtime）：单次 99163 读 ~30ms 几乎全在 `!hist` 删除（25–30ms；hist 添加 1.5ms、reset 0.9ms、
  触发/raw <0.1ms）；多行 `!` 批量删除无效（仍逐 hist ~30ms）。
- 批量读（`tools/kread_batch.inc`）：单个 hist 带 16 个变量 + 合成事件 `cc_b char[] s0..s15`，一次触发读
  16 个地址；raw 布局 `[8B common][16×8B (u32 data_loc, u32 pad)][strings]`，`data_loc=(len<<16)|off`
  （off 相对事件数据起点，len 含 NUL）。16 槽 ~65–200ms（随 RCU 波动），单槽 ~4–12ms（vs 30ms）；
  `kb_read_u64s` 每请求带 addr/addr+1 两槽；PTE 签名用 2 槽/8 字节（4B 前缀 + 顶字节 0x16）。
- 门控快速路径（`tools/ksu_gate.inc` + `tools/ksu_syms_link.inc`）：内嵌 240 个 undef 符号 link 地址表
  （build kallsyms 生成），跳过 `/proc/kallsyms` 23MB 读+写与 478k 行解析（`KSU_GATE_FULL=1` 回退完整
  路径）；门控 ~1000ms → ~70ms，`ko_patch PATCHED=240 MISSING=0` 不变。
- 多页 ring + 工具内重试（`tools/fullpage769c.c`，L3/A5）：grow 到 12 页（`grow_kb=44`，
  `nr_pages=(kb*1024+4079)/4080`）；走 ring 页链（`cpu_buf+0x38` → buffer_page list，`+0x38` 为 data
  page 指针）并逐页检查邻页 pte_zero 签名；`spray_b=1024`。实测 ring 数据页按 buddy 连续段分配
  （如 0xd67af→0xd67ae→0xd67ad 降序），段顶 PFN+1 为候选邻页。
  - attempt0 命中率：12 页 ~65–80%（5/6~5/8；sb=1024 5/6）；N=8 1/6、N=16/20 2/6（12 页最优）。
  - 重试：miss 时 grow 回 orig(16387)→shrink 到 2 页→8 CPU 全量 spray→grow 44→spray_b 1024→重走链
    验证（复刻 attempt0 条件），最多 6 次尝试。fast5 19/20 单次运行成功（12/12 + 7/8；attempt0 7/12
    与 6/8，其余在 1–5 次重试内命中；最坏 6.0s）；attempt0 命中时 1.8–2.0s。
- 计时（`evidence/ksu_gate_L3_fast5b_1.log`，attempt0 命中，end 1633ms）：spray 92ms、kv 批 224ms、
  cpubuf 291ms、bp 链走查 832ms、pg 批 1068ms、sig 1276ms、phase3 1278ms、round32 170ms、scan 22ms、
  gate 74ms、repair 140ms、cleanup 150ms。
- 对比旧链路：命中运行 6.8s → 1.8–2.0s（约 3.5×）；单次成功率 ~50%（且漂移）→ 19/20（6 次重试上限）；
  门控 1.0s → 0.07s；miss 路径 3–4.4s → ~1.2s。
- 确定性命中调查（未达成 100%）：`CONFIG_SHUFFLE_PAGE_ALLOCATOR=y` 使 order-0 空闲列表随机化；
  pcpdrain 实测连续/批量（16、512、6000 region）分配 PTE 页 0/15 物理相邻；
  `CONFIG_MMU_GATHER_RCU_TABLE_FREE=y` 使 munmap 释放 PTE 页 RCU 延迟；F/K 相邻对 + RCU 等待方案
  3/6。结论：无法确定性控制 ring 页邻页；多页 ring + 重试把单次成功率提升到 ~95–100%（概率性而非
  严格确定）。
- 未验证项：干净 boot（kernelsu 未加载）下通道 A ksud late-load 走快速门控需重启后复测（当前 kernelsu
  已 Live）；快速门控跳过 kptr_restrict/kallsyms，ksud 自行读 kallsyms（§11 干净 boot 运行已在
  kptr_restrict=2 下验证 ksud 成功）。

新增证据哈希：

```
2e4bb715600007e08d13dd86a2e47a5d26f1d12dd96e80c58b70535112c2963b  evidence/ksu_gate_L3_fast5b_1.log
628a3df84ed9960be8d549f2687dd020abe4d223b8fd5ed81ec04bf258f11c80  evidence/ksu_gate_L3_fast5b_2.log
8d0405ac2a4caee50f7e608c84bd447cb78ab8327e448281b640adf246ed38b4  evidence/ksu_gate_L3_fast5b_3.log
```

## 14. 大批量读修复、127 页 ring 与确定性 F/K 方案复盘（2026-12-30，boot `c685c386`，kernelsu 已 Live）

- cc_b 批量读失败根因（fast5 的 `kb_batch: fail`）：合成事件探针 `trace_event_raw_event_synth` 计算
  `fields_size = n_u64*8 + Σ fetch_store_strlen(addr_i)`（每串上限 `MAX_STRING_SIZE=PATH_MAX=4096`），
  超过 `max_data_size = rb_subbuf_capacity - 8 = 4088` 时 `trace_event_buffer_reserve` 返回 NULL，整条
  事件被静默丢弃（raw 页只剩 rss_stat 事件）。旧代码槽位用 `addrs[0]` 填充会放大字符串总长。
  修复（`tools/kread_batch.inc`）：空槽填地址 0（`strnlen_user_nofault(0)` 失败→长度 0）；解析接受
  `len==0` 字段；新增 `kb_read_raw_adapt` 失败二分重试，单槽仍失败标记 `olen=-1`（读不到意味着该地址
  起 ≥~3950 字节无 NUL，不可能是零填充 PTE 页）；`KB_PRE_HOOK=ccs_hist_remove()` 清掉残留 cc_s hist；
  kb_init 用 enable_event 软触发并立即 fault_page 预热（post trigger 清 SOFT_DISABLED）。
  phase10 读回 PTE[511]（偏移 4095 跨页读到下一页长串）改为 PTE[510]，并对每批做 3 次 adaptive 重试。
- 127 页 ring（`grow_kb=504`，`nr_pages=(504*1024+4079)/4080=127`；MAXP=128；pg 读按 32 分块；
  签名改 2 槽/页：nb 低 4 字节 == pte_zero 低 4 字节 + nb+7 顶字节 0x01；8 页/批）。命中率随页数：
  12 页 attempt0 ~50–60%，67 页 7/8（6.5–8s），127 页 14/16（12/12 系列 + 后 4 次 2 命中；每页好邻页
  ~4%，实测每轮 4–7 个好页，`1-(1-p)^127≈99.5%` 理论上限，实际 ~90%）。127 页 attempt0 命中耗时
  8.6–14.3s（走链 5.4–7.2s、pg 1.3–7.9s、sig 1.1–2.1s、其余 ~1.5s）；miss 时重试改为
  shrink→grow→spray_b（不重喷 A，PTE 页保持映射，不烧 VA），attempt1 命中 19.1s。
  `spray_n=6000`（96GB VA）好页数 3/1/2，未见提升 → 保持 3968。precheck 在 `buffer_size_kb` 对应
  页数 <4000 时自动升到 16387KB，cleanup 恢复原值（从 1410 基线实测：升 16387 → 全链 fail_count=0 →
  恢复 1410、synthetic_events 空、rss_stat enable=0）。
- 确定性 F/K 方案（`fullpage769c_fast7`，未采用）：分配 2MB 对齐 F/K region 对（各 fault 2 页得 PTE
  页），用 99163 读自身页表（`find_our_task`→`task->mm@0x698`→`mm->pgd@0x68`→PMD 表 PA 掩码
  0x7ffffff000）找出「+0x1000 为另一个仍映射 PTE 页」的可释放页（pre-shrink + 1024 region 排空后
  分配呈降序成对，127/256 可选；不排空时 0/128），munmap 后 RCU 延迟释放，再 grow 让 ring 取这些页。
  实测失败根因：cmdline `rcu_nocbs=0-7` + `CONFIG_RCU_NOCB_CPU=y`，回调由非绑定 `rcuop/N` kthread
  在随机 CPU 执行，释放延迟 1–2s；`membarrier(MEMBARRIER_CMD_GLOBAL)`（synchronize_rcu）无效；按
  CPU 0–7 轮换 grow 仅 1/8 次命中（attempt8 命中，全链 fail_count=0，9.9s）。结论：`SHUFFLE_PAGE_ALLOCATOR`
  + RCU 表释放下无法确定性单次 100%；采用 127 页 ring + 重试，单次 ~90%、两次内 ~100%。
- 小 ring 重试：`grow_kb<128` 时仍走完整重排（shrink→grow→spray_b→8CPU 全量 spray），大 ring 走
  shrink→grow→spray_b；自动升 buffer 的 orig_pages 检查改用工作值（修复 1410 基线被误判
  "ring too small"）。
- 快速门控 vs 完整门控对照（同 boot，1410 基线自动升 16387 并恢复）：两次均 attempt0 命中、
  `fail_count=0`；`syms.txt` 240 行逐字节相同（diff_rc=0）；快速门控 `syms.txt written=240
  badrange=0 (skip kallsyms)`、`ko_patch PATCHED=240 MISSING=0`，8.77s（完整门控 11.9s，kallsyms 读
  多 ~3.1s）。干净 boot（kernelsu 未加载）下的通道 A late-load + 快速门控仍需重启后复测。
- 证据：

```
f66a4a8bb5053fcadbe30dce9c807facf08679764bbb0d3416440216276e3790  evidence/ksu_gate_L3_bigring_1.log
a365b37b8d973e47330e58cff75be5d9d4975d0b408035c2257f0ab1edf09256  evidence/ksu_gate_L3_bigring_2.log
4fde89785bd64b83b2ec9ecb626fcdc0a1dee503e3a3f54bba6bd2ac9b3d6b19  evidence/ksu_gate_L3_bigring_retry.log
d963014c5678be95ac2bf98650d56c1cd657652b8d73ea4671f496b32317c105  evidence/ksu_gate_L3_bigring_fastgate.log
5bd6714c650b4c88e5197f52e464abd2f5cb7a3d4ca62024c58fde02ac906149  evidence/ksu_gate_L3_bigring_fullgate.log
ddd68795153c71cf01614eb7a80261415891b47cd84f63319abcc5ecf3ac0f8f  tools/fullpage769c.c
bd436f5cdd769b4515c22af381075b778e08fb0134568907e467bddf28252fc7  tools/kread_batch.inc
```

## 15. 门控补丁（KMI 推导/size/界校验/pause_retain/keeper）与内核域 UMH 通道（2026-12-30，boot `c685c386`，kernelsu 已 Live）

- 门控补丁（`tools/ksu_gate.inc`，`tools/fullpage769c.c`）：
  - KMI 动态推导：`kg_derive_kmi()` 从 `/proc/sys/kernel/osrelease` 解析
    `6.18.21-android17-5-g…` → `android17-6.18-kg5`（FinaSU kg 5/6 分代，未知取 6），
    失败回退硬编码；`kg_ksud_late_load` 用推导值传 `--kmi`；每次门控日志 `kmi derived=…`。
  - libksud 大小校验：`kg_scan_app_libksud` 只接受 `size > 1MB` 的 `libksud.so`。
  - slide 区间/对齐校验：`[0xf8fe00000, 0x2eafa00000)`、`0x200000` 对齐（来自 6.18.21 profile），
    `slide_bounds_align` PASS。
  - keeper：main 早期（任何页表破坏之前）fork 分离子进程，stdio→/dev/null、阻塞可捕获信号；
    uhid 泄漏后经 `SCM_RIGHTS` 把 `g_uhid_fd` 交给 keeper 持有；cleanup 用 socket 字节 `'q'` 让
    keeper 退出（门控 `setresuid(0)` 后 `kill(SIGKILL)` 会 EPERM）；主进程异常死亡时 keeper
    收到 EOF 后 `pause()` 持续持 fd。`pause_retain()` 阻塞可捕获信号并 `pause()` 挂起，替换
    “邻居损坏无自映射”路径的 `sleep(3600)` 循环。
- 内核域 UMH 通道（`tools/ksu_umh.inc`，复用 CVE-2026-143204 umh-61821 布局）：
  - 在 uhid `kmalloc-16k` 对象 slack（`struct uhid_device` 0x2410，obj 16KiB 对齐）`obj+0x2500`
    构造假 `wait_queue_entry`（func=`aio_poll_wake+slide`）、假 `poll_iocb`（`work_scheduled=0`，
    `work`@+0x40 即 `subprocess_info` 起点：`work.func=call_usermodehelper_exec_work+slide`、
    `complete/path/argv/envp` 指向 slack 内字符串、`wait=0`，completion task_list 自环）。
  - 备用自映射 PTE 槽（候选对 70/80、90/110、130/150、270/290，零优先+DSB/ISB+logmsg 屏障）
    映射 uhid 页 1/2；写 `report_wait.head`→假 entry、`report_running=1/report_id=1/
    report_type=10`、页 0 `running=1`；向 `/dev/uhid` 写 8 字节 `UHID_GET_REPORT_REPLY id=1`
    → `uhid_report_wake_up` → `wake_up_interruptible(&report_wait)` → `aio_poll_wake(mask=0)` →
    `schedule_work(&req->work)` → kworker `call_usermodehelper_exec_work` → `user_mode_thread`
    （init_cred、无 seccomp、`u:r:kernel:s0`）执行 helper；等完成 marker 后恢复 uhid 字段与槽位。
  - 实测（`evidence/ksu_gate_umh_trigger_test.log`）：`umh_test_helper` 由 UMH 启动，
    `UMH_TEST_OK pid=… uid=0 euid=0 ctx=u:r:kernel:s0`，`RESULT fail_count=0`（8.4–9.4s 全程）。
  - 实测（`evidence/ksu_gate_umh_helper_ksu.log`）：`umh_ksu_helper` 经 UMH 完整运行：
    `KSUD_PATH=/data/app/…/me.yuki.fina-…/lib/arm64/libksud.so`、ksud 2.2.3、`KMI=android17-6.18-kg5`、
    `ROOT_KEEPER=held`、`ksud debug mark refresh`/`feature set su_compat 1`/`debug info`、
    `SU_KSUBIN_ID_OUT=uid=0(root) … context=u:r:kernel:s0`、`UNLOAD_GUARD=ok module=oplus_secure_guard_new`、
    `ENFORCE_AFTER=1`、`RESULT=KSU_LIVE`、`KSU_HELPER_DONE`。
  - 门控集成：`KSU_GATE_UMH=1` 且 kernelsu 未 Live 时，先触发 UMH helper（等 `KSU_HELPER_DONE`，
    25s）→ 轮询 `/proc/modules` → 用已映射 selinux_state 重新置 enforcing=0 → 进入
    `ksu_gate_tests`（此时 kernelsu 已 Live，通道 A 跳过）；已 Live 时只记录 skip
    （`evidence/ksu_gate_L3_umh_channel.log`，34 CHECK PASS，`fail_count=0`，8.4s）。
- 单次 -1 写验证（`SELINUX_DEC_TEST=1`，`evidence/ksu_gate_selinux_single_dec.log`）：学习 143204
  `sock_rmem_free` 的 `atomic_sub(skb->truesize=1, &sk->sk_rmem_alloc)` 思路，在 769c 自映射下把
  `selinux_state` 页映射后用一条 32 位 `ldadd -1`（`__atomic_fetch_sub`，与 atomic_sub 等价）作用于
  `enforcing` 所在字：`0x01010101`（enforcing=1, initialized=1, policycap[0..1]=1）→ `0x01010100`
  （仅 byte0 1→0），`/sys/fs/selinux/enforce` 立即读到 0（permissive 窗口）；写回原字后恢复 1；
  `selinux_single_dec_permissive` PASS，`RESULT fail_count=0`（end 1734ms，256 页 ring，target_idx=5）。
  结论：开 permissive 窗口只需对 `selinux_state.enforcing` 字做一次 -1（无需 cred/cap 写），随后由内核域
  UMH helper 完成提权（上条 UMH 通道）。
- 强制通道验证（live boot，`KSU_GATE_UMH=1 KSU_UMH_FORCE=1`，`evidence/ksu_gate_L3_umh_channel_forced.log`）：
  门控内触发 UMH helper（pid uid=0 `u:r:kernel:s0`，helper 见 module 已 Live 跳过 late-load 并写
  `KSU_HELPER_DONE`），`trigger=0 live_poll=0`，随后经已映射 selinux_state 重新置 enforcing=0
  （readback=0），`ksu_gate_tests` 35 项 CHECK PASS，`RESULT fail_count=0`，end 5076ms（256 页 ring，
  target_idx=39）。干净 boot（kernelsu 未加载）下由该通道真正执行 libksud late-load 仍需重启后复测
  （按用户要求未擅自重启；同一 helper 的 libksud late-load 于 2026-12-20 在本机 143204 链已成功加载
  kernelsu）。
- 证据哈希：

```
2aca03c9c7fd4eea7cd39b721873856857eff29c772a69d9456c1756c094271e  evidence/ksu_gate_L3_umh_channel_forced.log
9ccb61801aaf0623a8fc5662ed21ad9a55fd7f7878311567541c884e0aaaecf5  evidence/ksu_gate_selinux_single_dec.log
245b9401eb0ff27c232cd846d2a9bcd602546bc5018880ce9607c17e99c8dd78  tools/ksu_gate.inc
9d7c008f2c906ef33ab1c6253248e43126ff7aa111d9ad946778413d0946a8b3  tools/ksu_umh.inc
6a2295c71c057cfc40cffa755712cbe0e6ec27502a71f4d07dc994e3aff841ce  tools/fullpage769c.c
69a98be283cd9e6323a4f63cd0f9ff098f4fa51e92c57e5cc8fdecefaa0962a8  tools/umh_test_helper.c
ae9a58c54833fe06b8877ba3e909740a1468ea769479a52037100c4e9f4e9244  evidence/ksu_gate_L3_umh_channel.log
979d762d3ae193574b1771d58a42c48b21ba322965912c155b58bc56d1cb92e1  evidence/ksu_gate_umh_trigger_test.log
6ec50304779146911b31d196511c83bded37ba1943baec71c4a3f6dc71ca7a07  evidence/ksu_gate_umh_helper_ksu.log
```

## 16. 769c 速度优化：分块走链提前停止 + 1 槽签名 + 256 页 ring（2026-12-30，boot `c685c386`，kernelsu 已 Live）

- 分块走链提前停止（`tools/fullpage769c.c` phase 3）：bpage 链按 CH=16 页分块，每块走完立即
  pg 批读（`kb_read_u64s` 16 请求）+ 签名；块内出现好页即停止（取块内最高好页下标），不再走完
  整个 ring。好页在 ring 中均匀分布（每页 ~4%），平均只走 ~25 页（2 块）。
- 签名改 1 槽/页（16 页/批）：读 nb=pg+4096 的低 4 字节，要求 `olen==4` 且等于 pte_zero 低 4 字节
  （pte_zero 第 5 字节为 0x00 → 串长 4）；仅对候选再发 1 批读 nb+7 顶字节（==0x01）确认
  （假阳性 ~2^-40）。
- 256 页 ring（`grow_kb=1020`，`nr_pages=(1020*1024+4079)/4080=256`，MAXP=256，默认 grow_kb=1020）：
  单次命中率 18/18 attempt0（16 次显式 `1020` + 2 次默认参数），耗时 1.81–8.88 s（中位 ~2.8 s；
  命中页越靠后越慢，target_idx 126 时 8.88 s）。旧版 127 页 8.4–9.0 s 固定、attempt0 ~90%。
- 计时示例（`evidence/ksu_gate_L3_fast_256p_default_2569ms.log`，target_idx=4，end 2569ms）：
  sprayA 64ms、kv 184ms、cpubuf 252ms、块 0 走链+pg+sig 至 1944ms、round32 272ms、scan 12ms、
  gate 95ms、repair 141ms、cleanup ~100ms。
- 证据哈希：

```
c0cf9014a912ef058c0ab52ba0e8e434c0e42a4edd42e5fd4c57a7381d5a3599  evidence/ksu_gate_L3_fast_256p_1924ms.log
a8d4f23c9fa8886204cadb6215d2276708e9566e2e21eb39568bb260c283eee8  evidence/ksu_gate_L3_fast_256p_8877ms.log
124243d43ef8ed19391708946191e09e58e3317d735a764d03a1a22aa5141dd7  evidence/ksu_gate_L3_fast_256p_default_2569ms.log
6a2295c71c057cfc40cffa755712cbe0e6ec27502a71f4d07dc994e3aff841ce  tools/fullpage769c.c
```

## 17. 最快完整链路 fast769c（2026-12-30，干净 boot `0d250921`）

设计与复核见 `docs/FAST_CHAIN.zh.md`。要点：单合成事件 `ev long[] st; char[] s` 同时作 A1 oracle
（T=4044）与 P1 写（T=4048）；一条常量表达式 hist（`size*0+CONST`，`size=128`）一次安装、由普通
写缺页触发；8 线程并行 PTE 喷射 + grow 后 spray_b 64（30/30 命中）；命中区经 page0+0x630 信号
无缺页扫描（跨 CPU 避陈旧 TLB）；G1 提权后 keys 旁路保持到 `init_module` 完成（`capset` 旁路使
CapEff=0）；门控首选内核域 UMH helper（真实 init_cred，父进程并行恢复 keys/修复/清理），回退进程内
patch+`init_module`；使用从 `ksud 2.2.3` 提取的 `android17-6.18-kg5_kernelsu.ko`（2.2.3-b044a462，
266 符号，不修改模块代码）以匹配 v2.2.3 管理器（解决“需要更新内核”）。

| 运行 | 证据 | 结果 |
|---|---|---|
| NOLOAD 验证（4 次） | `evidence/ksu_gate_fast769c_noload_1..4.log` | 利用→扫描→键槽校验→提权→修复→清理全通；#4 总 86.7 ms（pre 14.5 + 清理 71） |
| 干净 boot 完整链路（进程内门控，旧 33168 模块） | `evidence/ksu_gate_fast769c_full_cleanboot_273ms.log` | `fail_count=0`；pre 14.5 ms；`init_module` 193 ms（模块自身 init）；清理 71 ms；总 273 ms；kernelsu Live、`su -c id` = uid 0 `u:r:ksu:s0`、error_log=0、enforce=1、buffer=1410、dmesg 无异常 |
| UMH 并行门控（live boot，2.2.3 模块 EEXIST） | `evidence/ksu_gate_fast769c_umh_live_129ms.log` | `fail_count=0`；helper `KSU_HELPER_START`→`KSU_HELPER_DONE rc=-1 errno=17 live=1 ok=1`；总 129 ms |
| 干净 boot 完整链路（UMH 并行门控，2.2.3 kg5 模块，boot `14760fc2`） | `evidence/ksu_gate_fast769c_cleanboot_223_umh.log` | `fail_count=0`；总 456.9 ms（利用到 uid 0 21.0 ms；helper 启动 +35.4 ms；keys 恢复/修复 36.5 ms；清理完成 117.5 ms；helper `KSU_HELPER_DONE rc=0 errno=0 live=1 ok=1` 于 456.4 ms，模块自身 init ~350–420 ms）；`/proc/modules` kernelsu Live；dmesg `KernelSU version: v2.2.3-b044a462@HEAD`；`ksud debug version` → Kernel Version 33475；`su -c id` → uid 0 `u:r:ksu:s0`；error_log=0；enforce=1；buffer=1410；trigger/synthetic 干净；FinaSU v2.2.3（33475-7）显示「工作中 · 越狱模式」、内核完整版本 `v2.2.3-b044a462@HEAD`，「需要更新内核」警告已消除 |

哈希：

```
dac04d4012b0ca7ab1fc5e7a6f256aaba5dec2eac5a203c153ce21a72f8c4e53  tools/fast769c.c
8291f2740c8f4048547db6bba88f50b063f7416eab86102740c1cbf6f3ddc86f  tools/fast769c_helper.c
195aba31f0135d38b844b1618222afb3e6c3b43a235009bedce207bb393e368b  tools/ksu_syms_link_kg5_223.inc
8189ee8e1c1b5c0c25242cbf58a43f8d48de980ba1ac4c0e3a39cc95d09f98c7  docs/FAST_CHAIN.zh.md
66b1114ef0364354ed6a3cfa913a7c992eedb42e5fb461d7ceb7ca27dfe060e2  evidence/ksu_gate_fast769c_full_cleanboot_273ms.log
262df4943d0fc5a4b73d680d3c20c1a1a694fd4effd3bbec8d9b5d07bc556fa0  evidence/ksu_gate_fast769c_umh_live_129ms.log
e88826b03eb96eb3d80a4f74a7e4d6bbef6781abd01ba04472022329164536a7  evidence/ksu_gate_fast769c_noload_4.log
97fad4e347c4027dd83d0d139889555bb49d7e77ad9be28904b12b942d9992c3  evidence/ksu_gate_fast769c_cleanboot_223_umh.log
```
