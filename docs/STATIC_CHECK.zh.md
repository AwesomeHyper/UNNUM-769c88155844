<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- Copyright (C) 2026 UNNUM-769c88155844 research contributors -->

# 静态核对：合成事件栈字段 32 位长度回绕确定性越界写（769c 家族）在本设备 6.18.21 的可用性

- 日期：2026-12-29
- 目标：OnePlus PYB110，Android 17，`6.18.21-android17-5-g5489049a8442-ab16881216-4k`
- 依据：Linux 6.18.21 源码、`device/pyb110-g5489049/{config,ksyms.txt}`、设备 BTF、
  上游修复补丁 `769c88155844`（`UNNUM-769c88155844.patch`，未随仓库分发）、离线补丁核对记录。
- 扩展原语（P1–P15）与 KernelSU 加载（ko_patch/init_module/管理器组件 late-load）静态分析见
  `docs/LPE_ROUTES_KERNELSU_AND_PRIMITIVES_20261230.zh-CN.md`；L1–L4 KernelSU 门控真机结果见
  `docs/VALIDATION.zh.md` §6。

## 结论

**本设备 6.18.21 存在同源代码与相同缺陷，769c 修复未回补；"synth long[] 32 位长度回绕
确定性越界写"在本内核静态成立，且 Shell 域（uid 2000，SELinux Enforcing）仅凭 tracefs 0666
文件 + /dev/uhid 即可走通；App Enforcing 不可达，App+窗口需换用非 uhid 的受控缓冲。**

它是 `UNNUM-769c88155844`（原判 B 档，字符串/栈 TOCTOU 竞态）的确定性加强版
（同一未修 bug、同一修复 769c88155844），不是新 CVE。

## 1. 源码核对（6.18.21，修复前）

- `kernel/trace/trace_events_synth.c:506`：`unsigned int i, n_u64, val_idx, len, data_size = 0;`
  —— `len` 为 **32 位**。
- `kernel/trace/trace_events_synth.c:528-531`（`trace_event_raw_event_synth` 预留循环）：
  ```c
  if (event->dynamic_fields[i]->is_stack) {
      /* reserve one extra element for size */
      len = *((unsigned long *)str_val) + 1;
      len *= sizeof(unsigned long);
  }
  ```
  64 位值赋给 32 位 `len` 被截断，再 `×8` 模 2^32 回绕。
- `kernel/trace/trace_events_synth.c:467-500`（`trace_stack`）：
  ```c
  for (len = 0; len < HIST_STACKTRACE_DEPTH; len++) {
      if (!stack[len]) break;
  }
  len *= sizeof(long);
  data_loc = (void *)entry + data_offset;
  memcpy(data_loc, stack, len);
  ```
  无预留边界检查；最多扫描 16 个 qword 拷贝 128B。
- `kernel/trace/trace_events_synth.c:424-465`（`trace_string`）：动态字符串预留用
  `fetch_store_strlen`，拷贝用 `fetch_store_string`，无 maxlen 预算（同补丁覆盖的字符串 TOCTOU 面）。
- hist 侧同样为修复前：
  - `trace_events_hist.c:4331-4340` `hist_field_stack` 无 `str_len` 检查；
  - `trace_events_hist.c:5393-5406` `event_hist_trigger` 中 `n_entries = *stack;
    memcpy(entries, ++stack, n_entries * sizeof(unsigned long));` 无 `min(..., HIST_STACKTRACE_DEPTH)`；
  - `trace_events_hist.c:244-252` `hist_field_dynstring` 无 `str_len` 检查。
- 常量（本内核）：`kernel/trace/trace.h:133` `HIST_STACKTRACE_DEPTH = 16`；
  `kernel/trace/trace_synth.h:8` `SYNTH_FIELDS_MAX = 64`；
  BTF：`sizeof(struct trace_entry) = 8`、`sizeof(long) = 8`、`sizeof(struct synth_trace_event) = 8`
  （trace_entry + 柔性 fields[]）。

## 2. 算术核对

- 设 `str_val` 指向的缓冲首 qword 低 32 位为 `0xffffffff`（或任意使 `(u32)(v+1)` 为
  `0x20000000` 倍数的值：`0x1fffffff`/`0x3fffffff`/…）：`(u32)(v+1) = 0` → 该字段预留 `len = 0`。
- 预留：`fields_size = n_u64*8 + Σlen_dyn`；`trace_event_buffer_reserve(sizeof(*entry) + fields_size)`。
  - 1 个 `long[]` 字段：`n_u64 = 1` → 预留 `8 + 8 = 16B`；`trace_stack` 的
    `data_offset = struct_size(entry, fields, n_u64) + data_size = 8 + 8 + 0 = 16`，
    16 个非零 qword → `len = 128`，`memcpy(entry+16, stack, 128)` → **确定性越界 128B**。
  - 64 个 `long[]` 字段（`SYNTH_FIELDS_MAX = 64`）：预留 `8 + 64*8 = 520B`；
    每字段 `trace_stack` 写 128B、`data_size += 128` → 写区间 `[520, 520 + 8192)` →
    **最高越界 8192B**。
- 内容：`memcpy` 的 128B 来自 `str_val` 指向的缓冲（攻击者可控内核缓冲）。

## 3. 设备二进制 / 配置 / 修复状态

- 配置（`device/pyb110-g5489049/config`）：`CONFIG_SYNTH_EVENTS=y`、`CONFIG_HIST_TRIGGERS=y`、
  `CONFIG_STACKTRACE=y`、`CONFIG_UHID=y`、`CONFIG_HID=y`、`CONFIG_TRACING=y`。
- `device/pyb110-g5489049/ksyms.txt`：
  - 存在：`trace_event_raw_event_synth` `0xffffffc0805eab20`、`trace_string`
    `0xffffffc0805e89ec`、`__create_synth_event` `0xffffffc0805e95e4`、`synth_event_add_field`
    `0xffffffc0805e7ddc`、`print_synth_event` `0xffffffc0805eaf10`、`hist_fn_call`
    `0xffffffc0805f021c`；
  - 修复新增符号 `synth_stack_size` **不存在**（ksyms 中 0 处）。
- 补丁 dry-run（上游补丁 `769c88155844` 对 6.18.21 源码）：
  hist 3 个 hunk 可套；synth 侧 Hunk #7/#8/#9 因本树基线较旧（预留逻辑内联在
  `trace_event_raw_event_synth`，补丁按较新 `get_field_size()` 布局）不匹配，但漏洞代码仍在
  （见 §1）。离线核对记录：`device_unfixed=True`，依据
  "trace_stack 旧循环无 min_t；hist n_entries=*stack；synth_stack_size 不在 ksyms"。
- 结论：**设备未修**。

## 4. 可达性核对

| 域 | 状态 | 依据 |
|---|---|---|
| Shell（uid 2000，Enforcing） | **可达** | 探针：`synthetic_events` O_WRONLY OK、`events/kmem/rss_stat/trigger` O_WRONLY OK、`trace` 可读、`/dev/uhid` fd OK（uhid 组）；同设备相关研究已用 rss_stat trigger 的 `enable_event:kmem:kmem_cache_alloc/mm_page_alloc` 成功（0666 trigger 可启用 kmem 事件） |
| App Enforcing | 不可达 | `synthetic_events`/`rss_stat trigger` EACCES、`/dev/uhid` EACCES |
| App+窗口 | tracefs 侧可达；uhid 载荷源不可达 | 开窗后 trace/synthetic_events/trigger/enable/tracing_on 可读写（0666）；`/dev/uhid` 仍 EACCES（0660 uhid:uhid，App 不在组） |

### Shell 域静态利用设计（仅用 tracefs 0666 + /dev/uhid，无 perf/cred/AVC 节点）

1. 打开 `/dev/uhid`，向内核 `struct uhid_device.input_buf`（`uhid_device` 偏移 +72，BTF；
   `uhid_event` 4380B）写入首 qword 低 32 位 = `0xffffffff`（`type = 0xffffffff`，后续 15 个
   qword 非零，内容可控）。`struct uhid_device` 大小 9232B。
2. 指针来源：经 `events/kmem/rss_stat/trigger` 写 `enable_event:kmem:kmalloc`（0666 trigger
   可启用 kmem 事件），打开 uhid 时 `kmem:kmalloc` 事件给出 `bytes_req=9232` 的分配指针
   （`uhid_char_open`），`input_buf = ptr + 72`；Shell 可读 `trace` 获取（readtracefs 组）。
3. 创建合成事件：`synthetic_events` 追加 `s1 long[] st`（`synth_field_is_stack` 匹配 `long[`；
   已在设备验证 `unsigned long[] st` 可建可删）；64 个字段可放大到 8192B。
4. hist 触发：在 `events/kmem/rss_stat/trigger` 写带 **signed 8 字节** var 表达式的 hist，
   例如 `hist:keys=common_pid:v=size+0x<CONST>:onmatch(kmem.rss_stat).s1($v)`
   （`rss_stat` 的 `long size` 字段，`include/trace/events/kmem.h:439`；表达式类型取
   operand1 的 `long`、`is_signed=1`，`parse_expr` 2624/2842-2844；`check_synth_field`
   `trace_events_hist.c:3919-3923` 要求同 size 8 + 同 signed → 通过；`CONST` 由
   `/proc/self/statm` 的 RSS 计算，使 `size + CONST = input_buf`；可用 hist filter 限定
   本进程/已知 size）。注意：纯 u64 常量（如 99163 的 `ptr=0xADDR`）`is_signed=0`，
   对 stack 字段会被 `check_synth_field` 拒绝，必须用 signed 表达式。
5. 触发：本进程制造一次 `rss_stat` 事件（缺页），`onmatch` 的 synth 动作执行 →
   `trace_event_raw_event_synth` 预留时长度回绕为 0 → `trace_stack` 从 `input_buf` 拷贝
   128B 到预留记录之后（1 字段越界 128B；64 字段 8192B）。

### App+窗口（补充）

tracefs 侧可用；`/dev/uhid` 被 DAC 挡，但可换用 App+窗可达的受控内核缓冲（例如
`bpf(BPF_MAP_CREATE, ARRAY)` value_size=1024 → `bpf_map_area_alloc(1344)`，value 在
array+320，由 `BPF_MAP_UPDATE_ELEM` 填充；地址可由 `kmem:kmalloc` 事件泄露）。
此为静态可行方向，未实测。

## 5. 影响与边界

- 已确认：确定性（无竞态）越界写原语，单字段 128B、最多 64 字段 8192B，写入内容为受控缓冲
  的 128B；落点在 trace 环形缓冲区预留记录之后（相邻事件/元数据/页面）。完整 LPE 设计见
  `docs/DESIGN.zh.md`。
- 与同设备相关研究（143222/53362 链）的关系：该原语为 Shell 域（或 App+窗换缓冲）可达的
  独立 OOB 写面，不依赖 143222；App Enforcing 不可达。
- 设备状态：本节仅只读核对（root 读取 config/ksyms/tracefs 目录），未修改设备。
