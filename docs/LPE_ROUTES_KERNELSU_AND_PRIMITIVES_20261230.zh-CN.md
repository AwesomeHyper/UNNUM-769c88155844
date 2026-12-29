# UNNUM-769c88155844：完整原语扩展 与 全部可行 LPE 路线（加载 KernelSU）设计

- 日期：2026-12-30
- 设备：OnePlus 16（PYB110），Android 17，`6.18.21-android17-5-g5489049a8442-ab16881216-4k`，4 KiB 页，VA_BITS=39（3 级页表 PGD[1GB]→PMD[2MB]→PTE[4KB]），SELinux Enforcing，`panic_on_oops=1`、`panic_on_rcu_stall=1`、`kptr_restrict=2`、`perf_event_paranoid=-1`
- 模块配置：`CONFIG_MODULES=y`、`CONFIG_MODVERSIONS=y`、`# CONFIG_MODULE_FORCE_LOAD`、`CONFIG_MODULE_SIG=y`、`# CONFIG_MODULE_SIG_FORCE`、`CONFIG_MODULE_SIG_PROTECT=y`（名单 `protected_module_names_list`，kernelsu 不在内）、`CONFIG_MODULE_COMPRESS` 未开、arm64 模块 PLT 在 6.18 无条件编译
- 内核 vermagic：`6.18.21-android17-5-g5489049a8442-ab16881216-4k SMP preempt mod_unload modversions aarch64`
- 当前 boot `c629e207-54cf-4d8d-a52e-f40faa2c0617`：kernelsu 模块已 Live（管理器用户态组件已装）。"干净 boot"指 kernelsu 未加载；若已 Live，`init_module` 返回 `EEXIST(17)` 同样证明权限门通过。
- 状态：**✔** 真机已验证；**◐** 关键原语已验证、组合为设计；**○** 仅设计。

---

## 0. 摘要与总表

### 0.1 769c 原语全集（P1–P15）

| # | 原语 | 类别 | 关键参数/产出 | 状态 |
|---|---|---|---|---|
| **P1** | 单字段 `long[]` 回绕 OOB（v11） | 写（确定性） | T=4056，L=20，拷贝 128B 起 ring 4076（4B 页尾+邻页 0..123）→ PTE[0..14] 任意 + PTE[15]=0 | ✔（v11 2/2） |
| **P2** | 单字段 120B 变体（payload 在 input_buf+0x80） | 写（确定性） | q0 low32=0→len0=8，L=28，T=4052，拷贝 ring 4072 → 邻页 0..119=q1..q15（struct file / pipe bufs 等） | ◐（几何验证，B7 未命中） |
| **P3** | 多字段放大（n=16/29/32/64） | 写（确定性） | 16 var 上限、块周期 256 PTE；n=32 整页 4096B（480 控制+32 约束）；n=64 两页 8192B（设计） | ✔（16/29/64 页内；32 整页 A5 ✔；64 两页 ○） |
| **P4** | 64 字段零栈（ev64z） | 解析/预留确认 | stack[0]=0 → 每字段 len0=8、无拷贝；reserve 1032/event 1040、data_loc 0x208 | ✔（A3） |
| **P5** | 字符串 TOCTOU | 写（竞态；已修正） | `strncpy_from_user` 遇 NUL 停 → 只能写 NUL-free 前缀+NUL；不能写合法 PTE；可部分覆 PTE[0] 低 5B（特殊 PTE，映射任意 PA<1TB） | ✔ 页内（A2）；跨页修正 ◐ |
| **P6** | 两字符串字段 8190B | 写（竞态） | NUL-free 限制；需 N+2 | ○ |
| **P7** | B8 组合（64 字段+字符串） | 写 | 跨 N+1/N+2/N+3；无新增能力 | ○ |
| **P8** | `print_synth_event` 空动态串越界读（A1） | 读/oracle | T=4060，`%s` 从邻页 offset 0 读起；必须读 `per_cpu/cpuN/trace_pipe`；签名 `c3 2f 14 ca` | ✔（A1 页内/跨页） |
| **P9** | hist 侧读 | 读 | 需合成事件 trigger（0640）→ Shell 不可达 | 不可达 |
| **P10** | A4 自映射 | 映射/控制 | 单 OOB PTE[10]=PA_pte\|PTE_FLAGS_N → 512 PTE 自由读写（任意 4KB 映射） | ✔（A4 run5） |
| **P11** | A5 整页 | 映射/控制 | 32 字段整页（PTE[17] 自映射）；64 字段两页设计（PTE[17]/[33] 双自映射） | ✔（A5 run1）；64 两页 ○ |
| **P12** | B3 直接映射（无 99163） | 映射/控制 | 单 OOB PTE[1]=uhid 页2、PTE[2]=PA_K、PTE[3]=PA_S；PTE[2] 扫描 keys、worker.func 交叉校验 | ✔（B3 run5） |
| **P13** | B5 PMD block 映射 | 映射（静态） | PMD[0..14]=block `0x00e8000000000f51` → 30MB；free_pmd_range 对 block pr_err+clear | ○（价值低） |
| **P14** | B6 PGD 伪 PMD | 映射（静态） | PGD[0..14]→伪 PMD 页；退出 free_pmd_range→pmd_free_tlb(uhid 页) 风险 | ○（不推荐） |
| **P15** | B7 slab 物理 R/W | 写/读（静态） | filp fake-fops（kCFI 0x8f4096f0 匹配）/ pipe bufs 2 槽 → 任意物理页 R/W | ○（设备未命中） |

### 0.2 769c 全部可行 LPE 路线（加载 KernelSU）

三类权限门：**G1** capable 旁路（static_call keys）+ permissive（enforcing=0）；**G2** full caps cred + permissive；**G3** ptrace 根进程（子进程继承全 caps）+ permissive。

| 路线 | 组合（769c 原语 + 辅助） | 写目标 | 权限门 | 状态 |
|---|---|---|---|---|
| **L1** v11 经典 | P1 + 99163 + uhid leak | PTE[1..14]→PA_K/PA_S；round2→cred | G1+G2 | ✔ LPE 全链；KSU 段 ◐ |
| **L2** A4 自映射 | P10 + 99163 + uhid leak | 自映射 512 PTE → keys/selinux/cred | G1/G2 | ✔（A4 + L2 全链；2026-12-30 干净 boot G1 直接加载 kernelsu） |
| **L3** A5 整页 | P11(32 字段) + 99163 + uhid leak | 整页 512 PTE + 自映射 | G1/G2 | ✔（A5 全链；2026-12-30 干净 boot 经通道 A（ksud）late-load 加载 kernelsu；live-boot 重试槽位异常待复核） |
| **L4** B3 自包含（无 99163/无 perf） | P12 + P8(A1 oracle) + uhid leak | PTE[1..3] 直接映射 | G1 或 G3 | ✔（B3 全链 + ptrace；2026-12-30 干净 boot 完成 L4 自包含 late-load 加载 kernelsu） |
| **L5** 769c + ptrace | P1/P10/P12 + keys/permissive + setresuid(0) | keys/enforcing + ptrace 注入 | G3 | ◐（注入 ✔） |
| **L6** 769c + BPF 读 | keys/permissive 解锁 bpf → kprobe BPF 任意读 | cred 页映射写 | G2 | ○（bpf 解锁 ✔ 80775） |
| **L7** 769c + App 泄露 | 143222/143204/0211 取 slide（+P/cred）替代 99163 | 同 L1/L2 | G1/G2 | ◐（泄露 ✔） |
| **L8** 769c 64 字段两页 | P3(64 两页) + 99163 + uhid leak | 960 PTE（两页）+ 双自映射 | G1/G2 | ○ |
| **L9** 769c TOCTOU 部分 PTE | P5（特殊 PTE[0]）+ OOB 修复轮 | 单页映射 PA_K/PA_S（逐次重赢） | G1 | ○（理论） |
| **L10** 769c B7 物理 R/W | P15 + 99163 | 物理页直写 cred/keys/selinux | G2 | ○（设备未命中） |

**推荐**：最小依赖 → **L4**（G1 直接 `init_module`）；最快 → **L1/L2/L3**；需要 full caps 持久进程 → L1 round2 / L5 / L6；64 字段两页 → L8；App 域 → 143222+53362（外部参考链）。

---

## 1. 公共地址与几何（link 地址；运行时=link+slide；PA=直映 VA−0xffffff8000000000，memstart=0）

| 对象 | 值/偏移 | 说明 |
|---|---|---|
| `kimage_vaddr` / `kimage_voffset` | 0xffffffc081a77000 / +8 | slide=kimage_vaddr−0xffffffc080000000；pa_base=kimage_vaddr−kimage_voffset（设备恒 0xc7800000，自校验） |
| static_call keys 页 PA_K | `pa_base+0x2991000` | capset 0x888/0x8a0/0x8b8；capable 0x900/0x918/0x930/0x948；槽+8 active u32=1 |
| cap_capable / safesetid / selinux / bpf_lsm_capable | 0xffffffc080227b6c / 0xffffffc08024e554 / 0xffffffc0800b4964 / 0xffffffc08024d94c | capable 槽原值 |
| cap_capset / selinux_capset / bpf_lsm_capset | 0xffffffc08031c5e4 / 0xffffffc080934150 / 0xffffffc0806993b0 | capset 槽原值 |
| `selinux_state` PA_S | `pa_base+0x299a000`，enforcing@0x630（1 字节） | 0=permissive |
| `PTE_zero` | `(pa_base+0x2942000)\|0x0160000000000fc3` | 空零页 special PTE |
| `PTE_FLAGS_N` | `0x00e8000000000f53` | 用户 RW、AttrIndx=4（Normal WB，与页表遍历器缓存一致） |
| `init_task` / `init_cred` / `init_user_ns` | 0xffffffc0826ff240 / 0xffffffc082712a50 / 0xffffffc0827110d8 | task_struct: tasks@0x648、pid@0x718、cred@0x908；cred: uid@8 gid@12 euid@24 egid@28 cap_inh@48 perm@56 eff@64 bset@72 amb@80、user_ns@0x90 |
| uhid_device | kmalloc-16k（order-2，obj 页对齐） | input_buf@obj+72；worker.func@obj+9224=0x2408（`uhid_device_add_worker` link 0xffffffc080f811ec） |
| ring | buffer_size_kb=16387（4112 页/CPU）→ 7（2 页）→ 11（3 页） | 页容量 4080（数据区物理偏移 16 起）；CPU6/7 安静 |
| vmemmap | `struct page* = 0xfffffffec0000000 + (PA>>12)*64` | struct page 64B |
| kCFI | `ldur w16,[xN,#-4]` 比对立即数，不符 `brk #0x8228`→die→panic | 同原型真实函数哈希相同（read_iter/write_iter 0x8f4096f0、fops->read 0xf4e9d97c、pipe confirm 0x89200eaf/release 0x0b21cf1d 等） |

---

# Part I：769c 原语全集（完整扩展）

## P1. 单字段 `long[]` 回绕 OOB（v11 基础写原语，✔）

- 机制：`trace_event_raw_event_synth()` 对 `long[]`（stack 动态字段）算 `len=(u32)(*stack[0]+1)*8`；`low32(stack[0])∈{0x1fffffff..0xffffffff}`（步长 0x20000000）时 `len=0` → 事件仅预留 16B（事件长 20B，小事件）；`trace_stack()` 以 `data_offset=struct_size(entry,fields,1)=16` 为起点 `memcpy` 128B 到 `entry+16`（ring T+20）。
- 几何：T=4056（填充 `34×pad(94)+pad(88)=34×116+112`；stats 35/4056→36/4076）。拷贝起点 ring 4076：4B 页尾（`q0` 低 32=0xffffffff）+ 邻页 offset 0..123（`q0` 高 32 + `q1..q15`）。
- 打包（V[k]=目标 PTE[k]）：`q0=0xffffffff|(V[0]低32<<32)`；`q_k=(V[k-1]高32)|(V[k]低32<<32)`（k=1..14）；`q15=V[14]高32`（高 32 位 0）。→ 邻页 PTE[k]=V[k]（k=0..14），PTE[15]=0（高 32 位未覆盖，保持 0）。
- 邻页门控：99163 双签名（PTE[0]==PTE[1]==PTE_zero、PTE[2..3]==0、PTE[15/64/511]==0）。
- 修复：同 T OOB 修复轮 `V[0..14]=PTE_zero`、`V[15]=0` → `mprotect(region,2MB,PROT_NONE→PROT_READ)` 刷 TLB → 读 0。
- 状态：✔ v11 2/2（v11b/v11c，含 cred 全 caps）。

## P2. 单字段 120B 变体（payload 分离到 input_buf+0x80，◐）

- 目的：避开 uhid `type` 字段（input_buf[0..3]）与 payload 重叠。hist var `CONST=(input_buf+0x80)−S_next`。
- 几何：`q0` 在页内（`low32(q0)=0` → `len0=(0+1)*8=8`，且 q0 非零如 `0xdeadbeef00000000`）→ reserve 24 → `L=28` → T=4052（填充 `34×pad(94)+pad(86)=3944+108`）→ 拷贝起点 `entry+16=T+20=4072` → 8B 页内 + 120B 邻页（offset 0..119 = `q1..q15`）；stats 35/4052→36/4080。
- 拷贝长度由 `trace_stack` 扫描 `q0..q15` 首个零 qword 决定：例如 `q4=0` 只写 32B（邻页 0..23）；`q4≠0、q5=0` 写 40B（邻页 0..31）。
- 用途：struct file 字段（f_lock/f_mode/f_op/f_mapping/private_data/f_inode/f_flags/f_cred，f_owner=0 自然截断在 56B）或 pipe bufs[0]（40B）。
- 状态：几何与拷贝长度设计；B7 设备未命中（分配器限制）。

## P3. 多字段放大（n=16/29/32/64；16 var 上限）

- 字段参数 `.evN($v0,...,$v_{n-1})`，`$v_k=size+CONST_k` 指向 `input_buf+128k`（16 个不同 var，`TRACING_MAP_VARS_MAX=16`）；字段 i 用 var `i%16` → 块周期 16 字段 = 256 PTE。
- 每字段 `get_field_size`：`len=(u32)(*stack+1)*8`；q0 低 32 为回绕值（如 0xffffffff）→ len0=0；`fields_size=n×8`；reserve=`8+8n`；`L=8n+16`（n≥14，大事件：`+4` 长度字 `+4` 头，ALIGN 4）。
- 布局：entry=T+8；`data_offset=struct_size(entry,fields,n)=8+8n`；拷贝起点 `S=T+L`；每字段 `memcpy(entry+8+8n+128i, stack_i, 128)`；`trace_stack` 扫描到首个零 qword 停止（长度 8..128）。
- 已知点：
  - n=16：L=144，T=3936（或 T=0 页内）；拷贝 2048B（页内确认 ✔ A3）。
  - n=29：L=248，拷贝 3712B（页内确认 ✔ A3）。
  - **n=32（A5，✔）**：L=272，T=3808（填充 `32×pad(94)+pad(74)=3712+96`），S=4080 → 拷贝 4096B 覆盖邻页整页（PTE[0..511]）：块 i 的 `q0=(H<<32)|wrap` → PTE[16i] 受约束；`q1..q15` 全可控（480 PTE）；`H=0` → PTE[16i] PA=0xfffff000，pfn 0xfffff>highest_memmap_pfn（≈0xbffdc），即使残留仅 `print_bad_page_map`（不 put_page）。stats 33/3808→34/4080（target=0；target>0 加 35/4080 每页）。
  - **n=64（两页，设计）**：L=528，T=3552（填充 `30×pad(94)+pad(50)`），S=4080 → 拷贝 8192B 覆盖 N+1、N+2 两整页（960 PTE）；需两页均本进程 PTE 页（99163 双签名两页）；16 块周期 256 PTE → 两页图案相同；自映射用 block1 `q1`（两页 PTE[17]）=PA_pte1、block2 `q1`（两页 PTE[33]）=PA_pte2 → region1/region2 均可自映射两页；每页 32 受约束 PTE；TIME_EXTEND（+8）或插入事件会使事件移到下一页（move_tail，危险）→ pre-stats 严格校验。
  - **n=64 零栈（P4，✔ A3）**：`stack[0]=0`（input_buf+8 零 qword）→ len0=8/字段、拷贝 0；reserve 1032、L=1040、data_loc 0x208；确认 64 字段/64 参数合法、var 去重。
- 状态：16/29/64 页内 ✔；32 整页 ✔（A5 run1）；64 两页 ○。

## P4. 64 字段零栈（ev64z，✔）

- `uhid write(4)` 写 `{0,1,0,0}` 使 `input_buf+8` 起全零；hist var `z=input_buf+8`；每字段 `len=(0+1)*8=8`，`trace_stack` 立即遇 0 → 拷贝 0。
- 验证：reserve `8+64×8+64×8=1032`，L=1040，stats 1/1040，`fields[i]` data_loc u32=0x208（offset 520，len 0），trace 64×`=STACK:` 0 entries。

## P5. 字符串 TOCTOU（A2 页内 ✔；跨页修正 ◐）

- 机制：`get_field_size` 的 `fetch_store_strlen`（`strnlen_user_nofault(ptr,4096)`）与 `trace_string` 复测之间用户页内容变化；len0<len1 → 按 len1 预留/拷贝。
- 用户指针常量 var `ptr=0xUSER_VA`（char[] 接受 u64）；辅助线程翻转 byte0（0x00↔0x41）；短态 len0=1，长态 len1=N。
- 页内确认（✔ A2）：T=0，len0=1/len1=65 → reserve 17、event 24、拷贝 ring 20..84（61B 页内越界）；attempt 15（s=500ns L=2000ns）命中，stats 1/24，trace_pipe 读回 64B（0x41+63×'B'）；stats24=4、stats88=12。
- **跨页修正（重要）**：`strncpy_from_user` 遇首个 0x00 即停（拷贝含 NUL）→ 写入 = **NUL-free 前缀 + 终 NUL**；len1=4097（前 4096B 无 NUL）时写 4097B（0..4095 非零 + 4096=NUL）。合法 PTE 必含 0x00（byte5=PA[47:40]=0、byte7=0 非 SPECIAL）→ **不能写合法 PTE 页**（原 §2.3「任意 PTE」不成立）。
- 可行子用途：① NUL-free 字节串覆盖（≤4092B）；② 部分覆 PTE[0] 低 5 字节（NUL 落邻页 offset 5，payload[9]=0，len1=10）：PTE[0] 高 3 字节保持 PTE_zero 的 `0x60,0x01`（SPECIAL|PXN|UXN）→ 特殊 PTE 映射任意 PA<1TB（要求 PA[39:16] 三字节全非零；flags payload[4]=0x53、payload[5]=0x0f|PA[15:12]）；`__vm_normal_page` 对 special 非零页 `print_bad_page_map`（pr_alert+dump_stack+taint，不 panic）→ 须用单字段 OOB 修复轮（V[0..14]=PTE_zero）清除。
- 变体 A2（len0=0 未映射→len1=4096，T=4060，拷贝起点 ring 4080）：写 4096B（0..4094 非零+末字节 NUL）→ 同 NUL-free 限制；需 mprotect/munmap 切换与缺页锁竞争。
- 两字符串字段（8190B）：NUL-free 限制；需 N+2。
- 状态：页内 ✔；跨页几何修正（未做真机）；部分 PTE 特殊映射 ○。

## P6/P7. 两字符串字段 / B8 组合（○）

- 两字段：reserve 26、L=32、T=4048；field a 拷贝起 ring 4076（4B 页尾+邻页 0..4092）、field b 起 ring 8173（邻页 4093..4095+N+2 0..4093）→ 8190B；NUL-free 限制；需 N+2。
- B8：64 字段 stack + 1 字符串字段：字符串 `data_offset=8+512+8064=8584` → 拷贝起 `entry+8584`（T=3552 → ring 12144）→ 跨 N+1/N+2/N+3；需 3 页且 NUL-free；无新增能力。

## P8. `print_synth_event` 空动态串越界读（A1，✔）

- 机制：合成 `char[]` 事件 + hist 常量 var `ptr=0x1000`（未映射）→ `strnlen_user_nofault` 返回 0 → len0=0、reserve 16、事件 20B（小事件，entry=T+4）；`trace_string` 复测 0，`data_loc=offset 16,len 0`，`fetch_store_string` maxlen=0 不拷贝。
- 读路径：`print_synth_event` 对 `%s` 从 `entry+16` 读起，遇 NUL 停。
- **纠正**：`trace`/`per_cpu/cpuN/trace` 走 `ring_buffer_iter`（`rb_iter_head_event` 只 memcpy length 字节进 `iter->event` kmalloc-4080 → 读到堆陈旧数据）；**必须读 `per_cpu/cpuN/trace_pipe`**（`tracing_open_pipe`→`ring_buffer_peek` 直接返回环页指针；0440 root:readtracefs，Shell 可读）。
- T=4060（35×pad(94)=4060，stats 35/4060→36/4080）：`entry=T+4=4064`；`entry+16=ring 4080`=邻页 offset 0 → 读邻页 offset 0 起直到 NUL。
- 邻页为本进程 PTE 页时：PTE[0]=PTE_zero=`0x01600000ca142fc3` → 字节 `c3 2f 14 ca 00` → 打印 4 字节 `c3 2f 14 ca` 后停 → 强签名（失败概率 ~2^-40）。否则读到其他字节/空串 → miss。
- 用途：只读邻页归属 oracle（B3 门控）。
- 状态：✔ 页内（T=0 预填 60×'A'）与跨页（target0 HIT `c3 2f 14 ca`；target1/2 miss）。

## P9. hist 侧读（不可达）

- `hist_field_dynstring`/`hist_field_stack`/`event_hist_trigger` 需在带动态字段的合成事件上建 hist；合成事件 trigger 为 0640 root:readtracefs（Shell/App+窗不可写）→ 不可达。

## P10. A4 自映射（✔）

- round1（P1 几何）：`V[0]=PTE_zero`、`V[1..9]=PTE_zero`、`V[10]=PA_pte|PTE_FLAGS_N`、`V[11..14]=PTE_zero`、`V[15]=0`；`PA_pte=(pg[target]+0x1000)−0xffffff8000000000`。
- 扫描：`region+0xa000 == PTE_zero`（未触页 PTE[10] 行，无 stale TLB；非命中区读缺页返回 0）。
- 自映射视图（run5 实测）：PTE[0/1/2/14]=PTE_zero、PTE[10]=PA_pte|PTE_FLAGS_N、PTE[15]=0（拷贝 128B 止于 ring 4203，PTE[15] 高 32 位未被覆盖；低 32 位= V[15]=0）。
- 持久控制：经自映射写 PTE[k]=PA_target|PTE_FLAGS_N（k 未用行）→ `region+k*0x1000` 任意 4KB 映射（实测 PTE[20]→uhid 页、PTE[300]→ring 页读回精确）。
- 修复：自映射把 512 项写 PTE_zero（PTE[10] 最后写）→ 99163 回读 9 项 → `mprotect(PROT_NONE→PROT_READ)` 刷 TLB → 读 0。
- 状态：✔ A4 run5（fail_count=0）。

## P11. A5 整页（✔）+ 64 字段两页（○）

- 32 字段：见 P3；载荷块 16 个 var（`input_buf+128k`，2048B uhid write）；每块 `q0=0x00000000ffffffff`（H=0，wrap）、`q1..q15=PTE_zero`；`PTE[17]=PA_pte|PTE_FLAGS_N`（block1 q1）；`PTE[44]=PTE[300]=PA_uhid|PTE_FLAGS_N`（block2 q12）。
- 扫描：`region+0x11000 == 0xffffffff`（PTE[0]=q0）；自映射校验 PTE[0,1,15,16,17,18,44,256,300,511]；PTE[300]/[44] 读 uhid+0x48。
- 修复：自映射写 PTE[0..511]=PTE_zero（PTE[17] 最后）；99163 回读；mprotect。
- 64 字段两页：见 P3；两页自映射 PTE[17]/[33]；两 region 分别修复。
- 状态：✔ A5 run1；64 两页 ○。

## P12. B3 直接映射（无 99163，✔）

- 流程：uhid leak（PA_P）→ A1 oracle（P8）找 target → round1（P1，payload 在 input_buf）：`V[1]=PA_P+0x2000|PTE_FLAGS_N`、`V[2]=PA_K|flags`、`V[3]=PA_S|flags`、其余 PTE_zero。
- 扫描：`region+0x2000+0x900`（PTE[2]→keys.c0，未触页无 stale TLB）→ `slide=keys.c0−LK_CAP_CAPABLE`；`mprotect(region+0x1000,4096,PROT_READ)` 刷页 1 TLB → `region+0x1000+0x408` == `worker.func`（link 0xffffffc080f811ec+slide）交叉校验；校验 7 槽+active+enforcing=1。
- 提权：patch keys（capable_0..2→bpf_lsm_capable+slide、capset_0..2→bpf_lsm_capset+slide）+ enforcing=0 → `capset`+`setresuid(0)` → uid 0；ptrace 注入根 victim（`b3_victim`→`b3_child`）→ full caps（uid 0、CapEff 0x1ffffffffff、ctx u:r:ksu:s0）。
- 修复：OOB 修复轮（V[0..14]=PTE_zero）+ mprotect 读 0 + A1 oracle 复核 `c3 2f 14 ca`。
- 状态：✔ B3 run5（fail_count=0）。

## P13. B5 PMD block 映射（○）

- PMD 页 = 每 1GB 槽 1 页（单进程 ≤512，需 fork 扩喷）；arm64 block descriptor：`PMD_TYPE_SECT`(bit0) | AttrIndx=4(0x10) | USER(0x40) | SH=3(0x300) | AF(0x400) | NG(0x800) | DBM(bit51) | PXN(53) | UXN(54) | DIRTY(55) → `0x00e8000000000f51`（PA 2MB 对齐）。
- P1 124B 覆盖 PMD[0..14] = 15×2MB = 30MB；64 字段覆盖两 PMD 页（960 项=1.875GB）。
- 清理：`free_pmd_range` 对 block 项 `pmd_bad`→`pmd_clear_bad`（pr_err+clear，不 panic）；须 OOB 修复轮写回原 PMD 内容。
- 价值：30MB 连续窗口；被 A4/A5 任意 4KB 映射覆盖；不推荐投入真机。

## P14. B6 PGD 伪 PMD（○，不推荐）

- PGD 页 1/进程（密度极低）；PGD[0..14]→伪 PMD 页（uhid 缓冲）；退出 `free_pmd_range`→`pmd_free_tlb`(伪 PMD 页=uhid 对象页)→put_page 破坏；须退出前 OOB 修复。

## P15. B7 slab 物理 R/W（○，设备未命中）

- filp fake-fops：`read_iter=anon_pipe_read`、`write_iter=anon_pipe_write`（哈希 0x8f4096f0 与 vfs 调用点一致）+ `private_data`=fake pipe_inode_info（uhid input_buf）→ `read()/write()` 任意物理页（struct page*=0xfffffffec0000000+pfn*64）。障碍：filp cache order-1，shrink 环页在 PCP order-0。
- pipe bufs：4 槽 160B→kmalloc-192（受 pipe-user-pages-soft=16384 页限制 ~4020 个）；超软限后自动 2 槽 80B→kmalloc-96（42/页 order-0），可开 ~260k pipe；OOB 120B 只覆 bufs[0]（q4=0 停 32B；q4=0x10 停 40B）；真实 anon_pipe_read/write 任意页读/写（flags=CAN_MERGE）。障碍：kmalloc-96 bufs 页仅占我们 slab 页 1/3。
- 状态：3+5 轮门控 miss；需分配器 groom。

---

# Part II：769c 全部可行 LPE 路线 → 加载 KernelSU

## 2. KernelSU 加载设计（ko 修补 + 加载 + 用户态 stage）

### 2.1 两条加载通道

**通道 A：管理器用户态组件 late-load（参考 53362/80778 已验证；`tools/ksu_gate.inc` 已实现：kernelsu 未 Live 时 exec `/data/adb/ksud` 或管理器 `libksud.so` 执行 `late-load --allow-shell --kmi android17-6.18-kg5 [--package-name <pkg>]`，轮询 `/proc/modules` 确认 Live；已 Live 跳过）**
1. 权限门已开（G1/G2/G3 之一）+ permissive（enforcing=0）窗口。
2. kallsyms 视图：kptr_restrict 写 0 或 1（文件 0644 root:root + `proc_dointvec_minmax_sysadmin`：G1 下 CAP_DAC_OVERRIDE 与 CAP_SYS_ADMIN 均旁路；G2：uid 0+CAP_SYS_ADMIN；G3：root 子进程）→ 复制 `/proc/kallsyms`（`kptr_restrict=0` 走 `kallsyms_for_perf()`（`perf_event_paranoid=-1` 真）；`=1` 走 CAP_SYSLOG 旁路；`=2` 恒 false）→ 恢复 2；可选 bind 副本+哑文件（`1\n`）到 `/proc/kallsyms`、`/proc/sys/kernel/kptr_restrict`。
3. `execve` 管理器用户态组件 `late-load --allow-shell --kmi android17-6.18-kg5`；其解压内嵌 `android17-6.18-kg5_kernelsu.ko`、按 kallsyms 重定位、`init_module(ko,"allow_shell=1")`；dmesg：`KernelSU: shell is allowed at init!`、`late load mode, skipping kprobe hooks`、`Permissive SELinux, enforcing`；并安装用户态工具。
4. 轮询 `/proc/modules` 匹配 `kernelsu ... Live`（≤60×50ms）。

**通道 B：直接 `init_module(patched LKO, "allow_shell=1")`（ko 允许修补）**
- 输入：KMI `android17-6.18-kg5` 的 `kernelsu.ko`（管理器内嵌或现成 `lko*.ko`）；每 boot `syms.txt`（`name 0x<link_addr>`，来自 vmlinux `kallsyms_6.18.21.txt` 或运行时 kallsyms 真值−slide）；`slide`；`release`。
- 修补器 `ko_patch`（GPL-2.0-only，`cve-99491-upstream/src/ko_patch.c`；`80770-work/ko_patch_new|old`）`<in.ko> <out.ko> <syms.txt> <slide_hex> <release>`：
  1. **符号**：`SHN_UNDEF` 且见于 syms.txt → `SHN_ABS`，`st_value=link+slide`；`MISSING=0` 硬校验；`CALL26` 越界由 6.18 无条件模块 PLT 生成 veneer；ADRP/LDST64_ABS_LO12 用绝对地址。
  2. **vermagic**：`.modinfo` 旧 `vermagic=`→`zermagic=`，追加 `vermagic=<release> SMP preempt mod_unload modversions aarch64`，修正节大小/偏移；`VERMAGIC=` 精确校验。（`same_magic(has_crcs)` 忽略 release 段，但精确重写仍必要。）
  3. **`__versions`/CRC**：同 KMI（android17-6.18-kg5）CRC 匹配→保持；跨 KMI 不匹配时 **不能删整个 `__versions` 段**（`versindex==0`→`check_version`→`try_to_force_load`→`-ENOEXEC`，因 `CONFIG_MODULE_FORCE_LOAD` 未开）；做法：保留段存在，把不匹配条目的 `name` 改坏/删除条目（`check_version` 走 `pr_warn_once("no symbol version")` 放行；`module_layout` 同理），或改 CRC 为设备 `__kcrctab` 值。
  4. **代码/参数修补（允许）**：`allow_shell=1` 由 `init_module` 参数传入；不改 `track_throne`（改 init_cred 会脱离 ksu 域）、不 NOP `setenforce`；`ko_patch` 的 `TRACK_THRONE`/`NOENFORCE` 默认关闭；可按需修补模块版本串/功能开关/检查。
  5. **签名**：`MODULE_SIG_FORCE` 未开 → 修改/无签名 ko 可加载（taint）；`MODULE_SIG_PROTECT` 名单不含 kernelsu；`MODULE_COMPRESS` 未开 → 保持未压缩 ELF。
- 加载：预读 `out.ko` → `syscall(SYS_init_module=105, ko, len, "allow_shell=1")`；`rc=0` LOADED；`errno=17 EEXIST`（已 Live）亦证门通过；`errno=8 ENOEXEC` 权限门已过但镜像问题；`EPERM/EACCES` 门未开。
- 验证：`/proc/modules` `kernelsu ... Live`；root dmesg。干净 boot 上先加载按本 boot kallsyms/slide 修补的 `manager_patched.ko`（rc=0），再测 `lko.ko`（预期 EEXIST；未修补版在干净 boot 上 ENOEXEC，不作加载门）。

### 2.2 门与加载组合

| 门 | 调用者 | kptr_restrict/kallsyms | 说明 |
|---|---|---|---|
| G1 | 原 shell 进程（keys 旁路+enforcing=0 窗口内） | 旁路下写 0→复制→恢复 2 | 不需 uid 0/cred 写；窗口最短 |
| G2 | cred full caps 进程 | uid 0+CAP_SYS_ADMIN | 真实 CAP_SYS_MODULE；enforcing=0 仍需 |
| G3 | ptrace 注入的 root-cred 子进程（全 caps） | root 子进程 | 子进程执行 LKO loader 或管理器组件 |

### 2.3 用户态 stage（`ksu-stage.sh`，KSU Live 后 shell）

`su -c id` → uid 0 `u:r:ksu:s0`；解析管理器用户态组件并安装/设置 feature（su_compat / kernel_umount / selinux_hide）；校验安装路径；dmesg Crowning；不改分区/持久属性。

### 2.4 收尾顺序（强制）

1. KSU Live 验证；2. 恢复 static_call keys（capable 0/1/2、capset 0/1 原值；capable_3 未改）并校验 7 槽；`enforcing=1` 读回；3. PTE 修复（P1 OOB 修复轮 / P10/P11 自映射 PTE_zero）→ mprotect 刷 TLB → 读 0；4. tracefs 复原（`tracing_on=0`；`!hist`、`!enable_event:synthetic:*`、`disable_event` 舞步、`!synth`；`buffer_size_kb` 恢复；root 截断 `error_log`、写回 `set_event`；核对 `rss_stat/enable=0`、无残留 trigger）；5. 进程退出（关 uhid fd、munmap）；6. root 核对 boot_id/enforce/dmesg/error_log/tainted、无遗留进程。

---

## 3. 769c 全部可行 LPE 路线详解

### L1 — v11 经典链（P1 + 99163 + uhid leak；✔ LPE 全链 2/2；KSU 段 ◐）

1. 99163 读 `kimage_vaddr/kimage_voffset` → slide/pa_base（或 perf 0211/98937/146299/99201/143204 取 slide，pa_base=0xc7800000+keys 自校验）。
2. uhid kmalloc leak → obj/input_buf（payload 缓冲）。
3. shrink 7 → 8CPU×3968 PTE 喷射 → grow 11 → spray_b；99163 邻页双签名（PTE[0]==PTE[1]==PTE_zero、PTE[2..3]==0、PTE[15/64/511]==0）选 target。
4. round1（P1）：`V[1..14]=(PA_K+(k−1)*0x1000)|PTE_FLAGS`、`V[0]=PTE_zero`、`V[15]=0` → PTE[1]→PA_K、PTE[10]→PA_S；扫描 `region+0x1000+0x900` 找 region；校验 7 槽+active+enforcing=1。
5. 写 keys（capable_0..2→bpf_lsm_capable+slide；capset_0..2→bpf_lsm_capset+slide）；enforcing=0。
6. `capset(0x1ffffffffff)` + `setresuid(0,0,0)` → uid 0（CapEff 0）。
7. **KSU（门 G1）**：kptr_restrict 0→kallsyms 副本→2；ko_patch；`init_module(out.ko,"allow_shell=1")`；Live。
   （可选 G2：round2 cred 写——99163 走 `init_task.tasks` 反向找 comm=`bpfprobe` 的 task → cred VA → round2 OOB 映射 cred 页（未访问 PTE[2]；pre-round2 mprotect 刷 TLB）→ 写 gid=0、caps=0x1ffffffffff → CapEff 全。）
8. 恢复 keys/enforcing=1；修复轮（P1 V[0..14]=PTE_zero）；mprotect；tracefs 清理；ksu-stage。

### L2 — A4 自映射链（P10 + 99163 + uhid leak；◐）

1. 同 L1 的 1–3。
2. round1（P10）：`V[10]=PA_pte|PTE_FLAGS_N`，其余 V=PTE_zero；扫描 `region+0xa000==PTE_zero`；自映射校验 PTE[10]/[0]/[1]/[2]/[14]/[15]。
3. 自映射写 PTE[k]=PA_target|PTE_FLAGS_N（未用行）→ 映射 PA_K、PA_S（必要时 cred 页）。
4. 写 keys + enforcing=0 → `capset`+`setresuid(0)`（或 cred 写）→ G1/G2 → `init_module`/管理器组件 → Live。
5. 恢复 keys/enforcing=1；自映射写 512 项 PTE_zero（PTE[10] 最后）→ mprotect → 读 0；清理。
- 已验证 A4 run5（自映射/任意 PA 映射/修复/99163 回读/mprotect 全 PASS）。

### L3 — A5 整页链（P11(32 字段) + 99163 + uhid leak；✔ 2026-12-30 干净 boot 经通道 A late-load 加载 kernelsu）

1. 同 L1 的 1–3；建 `ev32`；16 var（input_buf+128k）；round32（T=3808，L=272，S=4080）。
2. 载荷：每块 q0=`0x00000000ffffffff`、q1..q15=PTE_zero；PTE[17]=PA_pte|PTE_FLAGS_N；PTE[44]/[300]=PA_uhid|PTE_FLAGS_N。
3. 扫描 `region+0x11000==0xffffffff`；自映射校验 10 项；PTE[300]/[44] 读 uhid+0x48。
4. 自映射写目标 PTE（PA_K/PA_S/cred）→ keys/enforcing=0 → 提权 → G1/G2 → `init_module` → 恢复。
5. 自映射修复 PTE[0..511]=PTE_zero（PTE[17] 最后）；99163 回读 9 项；mprotect；清理。
- 已验证 A5 run1（fail_count=0）。
- 2026-12-30 干净 boot（`dd4f6ae5`，无 root）：perf 98937 取 `slide=0x1f71000000`；Run1 邻页未命中
  安全中止；Run2 命中 `target_idx=2` → round32 OOB + 整页自映射 + keys/enforcing=0 + uid 0 →
  `kallsyms`/`ko_patch`（PATCHED=240 MISSING=0）→ **通道 A：ksud `late-load --allow-shell` 在
  178.8–179.0 s 加载 kernelsu（Live，311296 B）**；su `u:r:ksu:s0`、`Enforcing`、`tainted=4608`
  （`evidence/ksu_gate_L3_cleanboot_lateload_state.log`，`docs/VALIDATION.zh.md` §11）。同 boot 的
  live-boot 重试（kernelsu 已 Live）命中 OOB 但门控 7 槽读出异常值（`selfmap_slots_match_expected`
  FAIL，原因待复核：疑似 PTE[16]/PTE[256] 原值 `0xffffffff` 为“有效”描述符致陈旧 TLB），跳过提权并
  修复干净退出（`evidence/ksu_gate_L3_liveboot_retry.log`）。

### L4 — B3 自包含链（P12 + P8(A1 oracle) + uhid leak；无 99163/无 perf；◐→✔ 到 ptrace）

1. uhid 泄漏 → obj/input_buf、PA_P=obj−PAGE_OFFSET。
2. 建 `oracle char[] o`；shrink 7 → 喷射 → grow 11 → spray_b；A1 oracle（P8：T=4060，35×pad(94)，读 `per_cpu/cpu6/trace_pipe`）找 `c3 2f 14 ca` → target。
3. round1（P12）：`V[1]=PA_P+0x2000|PTE_FLAGS_N`、`V[2]=PA_K|flags`、`V[3]=PA_S|flags`、其余 PTE_zero；stats 35/4056→36/4076。
4. 扫描 `region+0x2000+0x900`（keys.c0）→ slide；`mprotect(region+0x1000,4096,PROT_READ)` 刷页 1 TLB → `region+0x1000+0x408` == worker.func 交叉校验；校验 7 槽+active+enforcing=1。
5. **门 G1**：写 keys+enforcing=0 → kptr_restrict 0→kallsyms 副本→2 → ko_patch → `init_module(out.ko,"allow_shell=1")` → Live。
   **或门 G3**：`capset`+`setresuid(0)` → ptrace 注入根 victim（L5）→ full caps 子进程 → `init_module`/管理器组件。
6. 恢复 keys/enforcing=1；OOB 修复轮（V[0..14]=PTE_zero）；mprotect 读 0；A1 oracle 复核 `c3 2f 14 ca`；tracefs 清理；ksu-stage。
- 已验证 B3 run5（oracle HIT、slide 0x13a1600000、worker 交叉校验、ptrace 注入 b3_child 全 caps、修复+oracle 复核全 PASS）。

### L5 — 769c + ptrace（P1/P10/P12 + keys/permissive + setresuid(0)；◐）

1. 同 L1/L4 至 keys+enforcing=0+`setresuid(0)`（uid 0，CapEff 0）。
2. `PTRACE_ATTACH` 根进程（非 kthread；uid 匹配 + `ptrace_has_cap(CAP_SYS_PTRACE)` 旁路 + SELinux permissive；Yama 未开）。
3. 注入 `execve`：`/proc/pid/maps` 找 victim 二进制内 `bti c; svc #0` gadget（`b3_victim` file_off 0x958）；`PTRACE_POKEDATA` 栈写 path/argv/envp；`PTRACE_SETREGSET`（x8=221、x0/x1/x2、pc=gadget）；`PTRACE_CONT` → exec（tracee SIGTRAP → exit 0）。
4. 子进程继承 victim creds（全 caps / ksu 域）→ 执行 `init_module(patched LKO)` 或管理器组件 late-load。
5. 收尾同前。
- 已验证 ptrace 注入（b3_victim→b3_child：uid 0、CapEff/CapPrm/CapBnd=0x1ffffffffff、ctx u:r:ksu:s0）。

### L6 — 769c + BPF 读（○）

1. 同 L1/L4 至 keys 旁路+enforcing=0（`bpf()` 解锁：permissive 下 `BPF_MAP_CREATE` 成功，CAP_BPF 旁路）。
2. kprobe/tracing BPF（`bpf_probe_read_kernel`）任意读 task/cred/keys（替代 99163 task walk）。
3. cred 页映射写（L1 round2 / P10 自映射）→ full caps → G2 → `init_module`。

### L7 — 769c + App 域泄露（◐）

1. 143222（App Enforcing 可达，5/5）：slide（user_page_pipe_buf_ops）+ 用户页 P（memfd struct page*）+ fdtable file* + bpfaux；或 143204 Stage A/B（slide+P / cred@0x50）；或 0211（current）。
2. 769c（Shell）用泄露的 slide 替代 perf/99163 slide；pa_base=0xc7800000（或门 G1 后 `/proc/iomem` 校验）。
3. 其余同 L1/L2。

### L8 — 769c 64 字段两页（P3(64)+99163+uhid；○）

- T=3552，L=528，S=4080，拷贝 8192B（N+1、N+2 两整页）；99163 双签名两页（PTE[0]==PTE[1]==PTE_zero、PTE[2..3]==0、PTE[15/64/511]==0）；自映射 block1 q1→PTE[17]=PA_pte1、block2 q1→PTE[33]=PA_pte2；两 region 各自自映射/修复；每页 32 约束 PTE。
- 后续同 L3；价值 960 PTE。

### L9 — 769c TOCTOU 部分 PTE（P5；○，理论）

- 赢一次 P5 竞态（byte0 0x00↔0x41，len0=1→len1=10，payload[9]=0）→ PTE[0] 低 5B 写入 + 高 3B 保持 PTE_zero（SPECIAL|PXN|UXN）→ 特殊 PTE 映射 PA<1TB（PA[39:16] 字节全非零）用户 RW。
- 映射 PA_K → 写 keys；再赢一次（payload 换 PA_S）→ 写 enforcing=0 → 提权 → G1 → `init_module`。
- 每次结束后用单字段 OOB 修复轮（V[0..14]=PTE_zero）清除特殊 PTE（否则 zap `print_bad_page_map` taint）。
- 状态：页内 TOCTOU ✔（A2）；部分 PTE 特殊映射几何设计。

### L10 — 769c B7 slab 物理 R/W（P15+99163；○）

- filp fake-fops / pipe bufs 2 槽 → 物理页 R/W（`struct page*=0xfffffffec0000000+pfn*64`）→ 直写 cred/keys/selinux → G2 → `init_module`。
- 设备 3+5 轮未命中（分配器限制）；备用。

---

# Part III：769c 依赖的辅助原语设计（全部）

## 4.1 读/泄露类

| # | 原语 | 域/前置 | 机制与产出 | 成本 | 限制/清理 | 用于 |
|---|---|---|---|---|---|---|
| A1 | **99163** 任意字符串读 | Shell（tracefs 0666/0440） | `synthetic_events` `char[]` + `rss_stat/hist` `ptr=0xADDR` + 触发 → `per_cpu/cpuN/trace_pipe(_raw)`；`copy_from_kernel_nofault` 读 NUL 结尾串 | ms/次（8 字段 `cc_b` 批量） | 需 slide 选地址；NUL 截断（逐字节补）；DB 本体 `is_stack` 不安全（用字符串路径，修复 54e5f2241ae7/146053）；`!hist`/`!synth`/`tracing_on=0` | L1/L2/L3/L5/L7/L8/L10 |
| A2 | **89746** 任意 8B 读 + 1B 零写 | Shell（`rss_stat/hist` 0440） | 假 tracing_map ELT：`vals=$x`（hist sum 8B）、`vals=$x,$x+0`→`read_var_once` 1B 零写（仅奇数字节 bit0=1） | 334–388ms（v5） | 禁 97934/97936/74391/STACKTRACE；v2/v5 规则（N=1 双 socketpair、`hist_vars` 空检查、失败清理） | 替代 99163 读/零写（selinux、securebits、panic_on_oops） |
| A3 | **perf 0211c538cc7b** | Shell（paranoid=-1，`exclude_kernel=1` 允许） | 硬件事件 period=1000、16 getpid/批、4 页 ring；`PERF_SAMPLE_IP/REGS_INTR` → slide、`current`、`&pt_regs`、内核栈、per-CPU 基址 | 49–74 µs | App EACCES；close perf fd | slide/current（L1/L6/L7） |
| A4 | **perf 98937** | Shell | callchain 采样 → slide（文本 2MiB 对齐） | 33–83 µs | App EACCES | slide 备选 |
| A5 | **perf 146299** | Shell | filter `.function` oracle → slide（6–10ms）、模块/BPF JIT 范围、符号存在 oracle | 6.1–10.3 ms | App EACCES | slide/符号 oracle |
| A6 | **perf 143466** | Shell/开窗 | REGS_INTR → `&pt_regs`+slide | — | 整链 App 不闭合 | slide/pt_regs |
| A7 | **99201** netlink | Shell（USERSOCK bind + `/proc/net/netlink`） | 哈希桶序 → `init_net`/slide | — | 无需 perf | slide 备选 |
| A8 | **143204** Stage A/B | App Enforcing | binder 泄露：slide + 用户页直映 P；Stage B cred@0x50 | — | — | L7 |
| A9 | **143222** | App Enforcing | 重叠 unix_gc + 非 PEEK 冷缺页 + 打包边 + SCHED_IDLE 重占 → slide、用户页 P、fdtable file*、bpfaux | — | M=12000/K=1、延迟轮换 {25,45,70}µs | L7 |
| A10 | **98432** | App Enforcing | 1 字节 oracle | — | 信息量低 | 辅助 |
| A11 | **uhid kmalloc leak** | Shell（`kmem:kmalloc` raw；遗留 filter `comm==bpfprobe`） | `open(/dev/uhid)` → kmalloc(9232)→alloc 16384 事件 → `per_cpu/cpuN/trace_pipe_raw` → obj VA（→PA=VA−PAGE_OFFSET）；input_buf=obj+72；worker.func@obj+0x2408 | 1 次 | raw 读轮换 reader 页（放缩容前）；disable_event 清理 | L1–L4/L8 payload/PA/slide |
| A12 | **kimage_vaddr/voffset** | 经 99163/89746/BPF | link 0xffffffc081a77000/+8 → slide、pa_base | — | 需读原语+slide 寻址（先由 perf/99201/B3 worker.func 取 slide） | slide/pa_base |
| A13 | **/proc/iomem** | 门 G1/G2（`file_ns_capable CAP_SYS_ADMIN`）或 f_cred→init_cred | 真实物理地址（Kernel code 物理基址=pa_base） | — | 需门/f_cred 改 | pa_base 校验 |
| A14 | **pagemap show_pfn** | 门 G1/G2（CAP_SYS_ADMIN） | 用户页 PFN（→struct page*） | — | open 时判断 | L10 目标页 |
| A15 | **kptr_restrict=0→kallsyms** | 门 G1/G2/G3 | 写 0→复制 `/proc/kallsyms`（`perf_event_paranoid=-1`）→恢复 2 | — | 写完恢复；或 bind 副本+哑文件 | ko_patch syms、KSU 加载 |
| A16 | **BPF 读** | 门 G1+G2（permissive 解锁 bpf） | kprobe/tracing BPF + `bpf_probe_read_kernel` → map | — | BTF/kCFI 兼容 | L6 |

## 4.2 写/提权/加载类

| # | 原语 | 机制 | 产出 | 约束/清理 | 用于 |
|---|---|---|---|---|---|
| B1 | **static_call keys** | PA_K：capable_0..2→`bpf_lsm_capable+slide`；capset_0..2→`bpf_lsm_capset+slide` | capable()/ns_capable/file_ns_capable 全 0；capset 空 | 同型过 kCFI；恢复 7 槽 | L1–L9 门 G1 |
| B2 | **selinux_state.enforcing** | PA_S+0x630=0/1 | permissive 窗口 | 收尾恢复 1 读回 | 全部门 |
| B3 | **setresuid(0)** | capable(CAP_SETUID) 旁路 | uid 0（CapEff 0） | — | L1/L4/L5 |
| B4 | **cred 写** | L1 round2（OOB 映射 cred 页写 uid/gid/caps=0x1ffffffffff）/ 53362 4×cap+ambient / 自映射写 cred | full caps（0x1ffffffffff） | 需 cred VA（task walk/0211/BPF） | L1/L2/L3/L6 门 G2 |
| B5 | **ptrace 根进程注入** | keys 旁路+permissive+setresuid(0)；ATTACH→GETREGSET→栈写→SETREGS(x8=221)→CONT→exec | 子进程继承全 caps（ksu 域） | victim 非 kthread、未被其他 tracer 跟踪 | L4/L5 门 G3 |
| B6 | **init_module + ko_patch** | §2 通道 B | KernelSU Live（late-load） | 门 G1/G2/G3+permissive；MISSING=0；不重复 late-load | L1–L8 收尾 |
| B7 | **管理器组件 late-load** | §2 通道 A | KernelSU Live + su | 需 kallsyms 视图+permissive | L1–L8 收尾 |
| B8 | **ksu-stage** | KSU Live 后 shell：su -c id、安装/feature | root shell（u:r:ksu:s0） | 不改分区/持久属性 | 收尾 |

## 4.3 清理/复原类

| # | 原语 | 说明 |
|---|---|---|
| C1 | PTE 修复 | P1：同 T OOB 修复轮（V[0..14]=PTE_zero、V[15]=0）+ `mprotect(region,2MB,PROT_NONE→PROT_READ)` 刷 TLB + 读 0；P10/P11：自映射写 PTE_zero（自映射槽最后）；修复前不 munmap/不退出 |
| C2 | keys/enforcing 恢复 | 7 槽写回原值并校验；enforcing=1 读回 |
| C3 | tracefs 复原 | `tracing_on=0`；`!hist`、`!enable_event:synthetic:*`、`disable_event` 舞步、`!synth`；`buffer_size_kb` 恢复；root 截断 `error_log`、写回 `set_event`；核对 `rss_stat/enable=0`、无残留 trigger |
| C4 | 设备终态核对 | root：boot_id 不变、enforce=1、tracing_on=0、buffer_size_kb 原值、synth 仅厂商、trigger 空、error_log 0、tainted 不增、dmesg 无异常、无遗留进程 |

---

## 5. 依赖矩阵与选型

| 路线 | slide | pa_base | payload | 邻页门控 | 写目标 | cred 写 | ptrace | BPF | 99163 | perf |
|---|---|---|---|---|---|---|---|---|---|---|
| L1 | 99163/perf | 99163 | uhid | 99163 双签名 | PTE[1..14] | 可选 | 否 | 否 | 需 | 可选 |
| L2 | 99163/perf | 99163 | uhid | 99163 双签名 | 自映射 512 PTE | 可选 | 否 | 否 | 需 | 可选 |
| L3 | 99163/perf | 99163 | uhid | 99163 双签名 | 整页 512 PTE | 可选 | 否 | 否 | 需 | 可选 |
| L4 | worker.func | keys 校验 | uhid | A1 oracle | PTE[1..3] | 否/ptrace | 可选 | 否 | **否** | **否** |
| L5 | 同 L1/L4 | 同 | 同 | 同 | 同 | 否 | 是 | 否 | 可选 | 可选 |
| L6 | 99163/perf | 99163 | uhid | 99163 | 自映射/PTE | 是 | 否 | 是 | 可选 | 可选 |
| L7 | 143222/143204/0211 | iomem/常量 | uhid | 99163/双签名 | 同 L1/L2 | 可选 | 否 | 否 | 可选 | 可选 |
| L8 | 99163/perf | 99163 | uhid | 99163 两页双签名 | 两页 960 PTE | 可选 | 否 | 否 | 需 | 可选 |
| L9 | 同 L1 | 同 | uhid | 无（TOCTOU 自身+修复） | 特殊 PTE[0] | 否 | 否 | 否 | 需 | 可选 |
| L10 | 99163 | 99163 | uhid | 99163 | 物理 R/W | 是 | 否 | 否 | 需 | 否 |

**选型**：最小依赖 → **L4（G1；2026-12-30 干净 boot 已实测自包含 late-load 加载 kernelsu）**；最快最干净 → **L2**（单轮 OOB 自映射 + 页内修复；2026-12-30 已在干净 boot 完成 G1 直接 `init_module(manager_patched.ko)` 加载 kernelsu 实测）；**L3** 已在干净 boot 经通道 A（ksud）late-load 实测加载 kernelsu；full caps 持久进程 → L1 round2 / L5 / L6；64 字段两页 → L8；App 域 → 143222+53362 参考链。

**G1 下 kptr_restrict/kallsyms 细则**：`kptr_restrict` 为 0644 root:root + `proc_dointvec_minmax_sysadmin`（capable(CAP_SYS_ADMIN)）；写 0 或 1 在 G1 旁路下均放行（DAC 经 CAP_DAC_OVERRIDE 旁路）；`kallsyms_show_value()`：`kptr_restrict=0` → `kallsyms_for_perf()`（`sysctl_perf_event_paranoid=-1 ≤ 1` 为真）；`=1` → `security_capable(cred,&init_user_ns,CAP_SYSLOG)` 旁路为 0 → 真；`=2` → 恒 false。

---

## 6. 安全红线（不变）

- 不安装/使用 QEMU；不运行会触发 `panic_on_oops=1`/`panic_on_rcu_stall=1` 的路径；不擅自重启设备。
- tracefs：`synthetic_events` 只用 `>>`；禁止 97934/97936（`STACKTRACE`/`.stacktrace`）与 74391（字段名 L≥229）；探针后清 trigger/临时合成事件、`tracing_on=0`、root 截断 `error_log`。
- 89746 仅用 v2/v5 工具与规则（N=1 双 socketpair、`hist_vars` 空检查、失败清理）。
- 769c：OOB 前必须确认邻页为本进程 PTE 页（99163 双签名或 A1 oracle）；post-trigger stats 必须等于预期；修复轮完成并验证后才允许退出；修复前不 munmap/不退出；不 SIGKILL keeper；UAF/ANR 时不点强制停止；`/data/system/packages.xml` unlabeled 状态下不安装/重启。
- 不重占 `ip_options_rcu`、不做 98432 大 optlen、不做 SPE 小 AUX、不做 99236 不完整过滤表达式。
- 设备状态全程核对（boot_id、enforce、dmesg、error_log、tainted、遗留进程）。
