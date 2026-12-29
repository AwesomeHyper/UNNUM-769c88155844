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
