<!-- SPDX-License-Identifier: MPL-2.0 -->
<!-- Copyright (C) 2026 UNNUM-769c88155844 research contributors -->

# UNNUM-769c88155844 — Synthetic-event `long[]` stack field 32-bit length wrap → deterministic OOB write → Shell-domain LPE (Android arm64)

English | [简体中文](README.zh-CN.md)

Clean-room research on UNNUM-769c88155844 (`kernel/trace/trace_events_synth.c`,
fixed in `769c88155844`) on the OnePlus 16 (PYB110, Android 17, kernel
`6.18.21-android17-5-g5489049a8442-ab16881216-4k`, boot
`b35a0e94-70a5-4cdd-b250-c0ef139483a3` slide `0x24bf000000`, and boot
`589f8b9b-fc7f-4b58-a4cd-8af4accf13fe` slide `0x1b65200000`).

When the low 32 bits of the first qword of a synthetic event's `long[]` stack
field satisfy `(u32)(v + 1) * 8 ≡ 0 (mod 2^32)` (e.g. `0xffffffff`), the
reserved field length wraps to 0 and the event reserves only 20 bytes.
`trace_stack()` then copies up to 128 bytes to `entry + 16`, i.e. 128 bytes
past the event end with no race.  Placed at ring offset `T = 4056`, the copy
covers the 4-byte page tail and 124 bytes of the physically adjacent page.
After shrinking the trace ring and spraying 2 MiB-aligned page-table pages,
that neighbour page is one of our PTE pages and the 124 bytes become 15
crafted PTEs.  Two OOB rounds plus a repair round give a full Shell-domain
(uid 2000, SELinux Enforcing, no window) privilege escalation to
`uid=0`, `CapEff=0x1ffffffffff`.

A self-contained B3 chain without 99163 (uhid kmalloc leak + A1 `trace_pipe`
neighbour-page oracle + single OOB round + ptrace injection into a root
victim) has also been verified on device.  On 2026-12-30 we added the
primitive expansion P1–P15, LPE routes L1–L10 and the KernelSU loading design
(`docs/LPE_ROUTES_KERNELSU_AND_PRIMITIVES_20261230.zh-CN.md`), and completed
on-device KernelSU gate validation for L1–L4.

## Status

| Item | Value |
|---|---|
| ID | UNNUM-769c88155844 (fix `769c88155844`) |
| Type | synthetic event `long[]` stack field 32-bit length wrap → deterministic OOB write (128 B per field, up to 8192 B with 64 fields) |
| Component | `kernel/trace/trace_events_synth.c` (`trace_event_raw_event_synth`, `trace_stack`), `trace_events_hist.c` |
| Target | OnePlus PYB110, Android 17, `6.18.21-android17-5-g5489049a8442-ab16881216-4k` |
| Fix | `769c88155844`; device unpatched (`synth_stack_size` absent from ksyms; old `trace_stack` loop) |
| Start | Shell (uid 2000, `u:r:shell:s0`, groups `uhid`/`readtracefs`, CapEff=0), SELinux Enforcing, no window |
| Primitive | deterministic cross-page OOB write with controlled 128 B content; target page = reclaimed PTE page (page-table spray after ring shrink) |
| Chain | round1 15 PTEs → LSM `static_call` keys + `selinux_state.enforcing=0` → `capset` + `setresuid(0)` → uid 0 + permissive → restore keys → task list walk → cred read (99163 string read) → pre-round2 TLB flush → round2 maps cred page → write gid=0 + caps `0x1ffffffffff` → repair round (zero-page PTEs) → readback → cleanup; 2/2 on new boot (`fail_count=0`) |
| B3 self-contained chain | no 99163: uhid kmalloc leak → A1 `trace_pipe` neighbour oracle (rotation-aware) → single OOB round (PTE[1]=uhid page 2, PTE[2]=keys, PTE[3]=selinux) → scan keys for slide → `capset`+`setresuid(0)` → ptrace inject root victim (`b3_victim`→`b3_child`) → repair round + oracle recheck; 2/2 on 2026-12-30 (`fail_count=0`) |
| KernelSU gate | L1 (v11) / L2 (A4 self-map) / L3 (A5 whole page) / L4 (B3) all PASS: `kptr_restrict` 2→0→kallsyms copy→restore 2, `ko_patch` (MISSING=0), **channel A: ksud (`/data/adb/ksud` or manager `libksud.so`) runs `late-load --allow-shell --kmi android17-6.18-kg5` to load kernelsu (poll `/proc/modules`; skipped if already live)**, channel-B compat checks `init_module(manager_patched/lko)=EEXIST`, `init_module(t769c)=0`+`delete_module=0`, `/proc/iomem`, pagemap PFN, `bpf(BPF_MAP_CREATE)`; on 2026-12-30 a clean boot (`a77c1638`, no root) completed G1 kernelsu load via L2 + perf 98937 slide; after the L4 clean-boot (`1246c0f5`) late-load, the gate was switched to channel A and rerun on a live boot with `fail_count=0`; a clean boot (`dd4f6ae5`, no root) completed L3 late-load via channel A (ksud `late-load --allow-shell`), kernelsu Live |
| Uses | U1 KASLR slide + pa_base; U2 cross-page OOB write into our PTE page; U3 Shell-domain LPE chain (uid 0 + full caps); U4 KernelSU loading (routes L1–L10, gates G1/G2/G3, ko_patch/init_module/manager late-load); see `docs/DESIGN.zh.md`, `docs/LPE_ROUTES_KERNELSU_AND_PRIMITIVES_20261230.zh-CN.md` |
| Limits | constants for `g5489049a8442`; needs tracefs 0666 files + `/dev/uhid` (Shell domain; App Enforcing unreachable); slide/pa_base derived at runtime; neighbour PTE page ownership double-signature check; repair round mandatory before exit; B3 relies on the `trace_pipe` rotation model (3 ring pages + 1 reader page, period 4) and now uses rotation-aware gating |

## Root cause

`trace_event_raw_event_synth()` stores the reserved length in a 32-bit
`unsigned int len` (`trace_events_synth.c:506`):

```c
len = *((unsigned long *)str_val) + 1;   // u64 -> unsigned int truncation
len *= sizeof(unsigned long);            // u32 multiply wraps
```

For `low32(stack[0]) ∈ {0x1fffffff, 0x3fffffff, …, 0xffffffff}` the product is
0, so a single `long[]` field reserves 8 bytes and the event length is 20 bytes.
`trace_stack()` then computes `data_offset = 16` and `memcpy`s 128 bytes
(16 non-zero qwords) with no bounds check against the reservation.  The hist
trigger side (`hist_field_stack`, `event_hist_trigger`) lacks the same
`HIST_STACKTRACE_DEPTH` bounds check.

## Primitive

- Trigger: synthetic event `cc769 long[] st`; `enable_event:synthetic:cc769`
  on `kmem:rss_stat` (soft mode) + hist
  `hist:keys=common_pid:v=size+0xCONST:onmatch(kmem.rss_stat).cc769($v) if common_pid==PID && member==1 && size==0xS`
  — a signed `size + CONST` expression passes `check_synth_field` for the
  signed 8-byte `long[]` field; `CONST` makes `v = input_buf` (the uhid
  `input_buf` address leaked via the raw `kmem:kmalloc` event).
- Ring placement: reset, fill with `trace_marker` padding `34×write(94) + 1×write(88)`
  = `34×116 + 112 = 4056`, verify `per_cpu/cpuN/stats` (`35/4056`), then fault
  one anonymous page to emit `rss_stat` (`36/4076`, event = 20 B).
- Copy geometry at `T=4056`: event ring `4056..4075` (phys `4072..4091`);
  128-byte copy from phys `4092` → 4 bytes at page tail `4092..4095` (q0 low
  32 bits = wrap value) + 124 bytes at neighbour page offsets `0..123`
  (PTE[0..14] + 4 bytes of PTE[15]).
- Page reclaim: write `buffer_size_kb=7` (2 pages/CPU, frees ~32,888 order-0
  UNMOVABLE pages) → read-fault one address per 2 MiB region of a 32–48 GB
  anonymous mapping on the same CPU to allocate PTE pages (`GFP_PGTABLE_USER`,
  read faults map the shared zero page and do not touch `rss_stat`) → grow to
  3 pages (`buffer_size_kb=11`) → new page N1 is inserted between head and
  tail; its physical neighbour is verified via the 99163 string read
  (`PTE[0]==PTE[1]==PTE_zero`, `PTE[2]==PTE[3]==0`, plus 15/64/511 == 0).
- Payload packing (`V[k]` = target PTE[k], `V[15]=0`): `q0 = 0xffffffff |
  (V[0]&0xffffffff)<<32`; `q_k = (V[k-1]>>32) | (V[k]&0xffffffff)<<32`;
  `q15 = V[14]>>32`.  Written into `uhid->input_buf` via `uhid_char_write`
  (128 bytes; returns `-EOPNOTSUPP` after the copy).

## Verified chain

- **Round 1**: PTE[0] = zero-page special PTE, PTE[1..14] = 14 consecutive
  kernel `.data` pages from `PA_K = pa_base + 0x2991000` (PTE[1] → LSM
  `static_call` key page; PTE[10] → `selinux_state` page).  Scan the sprayed
  regions for PTE[1] → `capable_0`; verify the 7 slot pointers match one slide.
- Patch `capable_0/1/2 → bpf_lsm_capable`, `capset_0/1/2 → bpf_lsm_capset`
  (same prototype → passes kCFI; BTI landing pad), `selinux_state.enforcing=0`.
  `capset(0x1ffffffffff)` + `setresuid(0,0,0)` → `uid=0` (with
  `bpf_lsm_capset` the real subset check is bypassed, so capset does not
  assign creds; full caps are written directly below).  Restore the 5 keys
  immediately.
- **Round 2**: task-list walk from `init_task` to our `task_struct`, read
  `task->cred`, verify via 99163, then `mprotect(PROT_NONE)→mprotect(PROT_READ|WRITE)`
  on the region to flush stale TLB entries for the same 64-byte PTE line
  (pre-round2 TLB flush; mprotect only modifies protection bits and flushes —
  no rmap/refcount on the kernel image pages).  Round 2 maps the cred
  physical page at PTE[3]; write `gid=0`, `cap_inheritable/permitted/effective/bset
  = 0x1ffffffffff` → `CapEff=0x1ffffffffff`, `uid=0 gid=0`.
- **Repair round**: same OOB with `V[0..14] = PTE_zero`, `V[15]=0`; read back
  neighbour `PTE[0]==PTE[1]==PTE_zero` via 99163; `mprotect(PROT_NONE→PROT_READ)`
  and verify reads return 0; restore tracefs state (`synthetic_events`,
  triggers, `buffer_size_kb`, `error_log` truncate by root, `enforce=1`).

Details: `docs/DESIGN.zh.md`, `docs/STATIC_CHECK.zh.md`, `docs/VALIDATION.zh.md`,
`docs/INCIDENT.zh.md`.

## Extended primitives and KernelSU loading (2026-12-30)

- **Primitive expansion P1–P15**: single-field 128 B wrap OOB (T=4056); 120 B
  variant (payload at `input_buf+0x80`, T=4052, neighbour 0..119); multi-field
  16/29/32-field amplification (period 256 PTEs; A5 32 fields = full 512-PTE page
  + self-map repair); 64-field two-page design; string TOCTOU (NUL-termination
  correction: cannot write a valid PTE, only partial PTE[0] low 5 bytes → special
  PTE mapping PA<1TB); A1 `trace_pipe` neighbour oracle; A4 self-map
  (PTE[10]=PA_pte); B3 direct mapping (PTE[1..3]); B5/B6/B7 (PMD/PGD/slab)
  static assessment and miss records.
- **LPE routes L1–L10**: L1 v11 (99163 full chain); L2 A4 self-map; L3 A5 whole
  page; L4 B3 self-contained (no 99163 / no perf); L5–L10 (ptrace, BPF read, leak
  partners, 64-field two pages, TOCTOU partial PTE, B7 physical R/W).  Permission
  gates G1 (keys bypass + permissive) / G2 (cred full caps) / G3 (ptrace root
  victim child with full caps).  KernelSU loading channel A (manager userland
  component late-load) and channel B (`init_module(patched LKO, "allow_shell=1")`:
  `ko_patch` turns `SHN_UNDEF` into `SHN_ABS link+slide`, rewrites vermagic, keeps
  `__versions` for the same KMI); teardown restores keys/enforcing, repairs PTEs,
  restores tracefs.
- **B3 A1 oracle rotation bug and fix**: the `trace_pipe` read calls
  `rb_get_reader_page()`, which swaps the reader page into the ring list and moves
  `cpu_buffer->pages` to the page before the probed one; after `reset_trace()`
  `do_round()` writes into a different page's neighbour, so the oracle gate was
  off by one page.  In L4 fixed_4 round1 hit the PMD page (PA 0x81d4a000) of the
  1 GB chunk 0x64c0000000, forging `PMD[0..14]`; after the EL0 fatal signal
  `exit_mmap` walked uhid object page 2 via `PMD[1]=V[1]`, treated
  `worker.data` (`WORK_STRUCT_NO_POOL=0x000fffffffe00000`) as a swap PTE (type 0,
  offset 0xfffffffe00), and `lookup_swap_cgroup_id` read out of bounds → panic.
  Fix: `oracle_probe()` returns success only when a `trace_pipe` read actually
  happened (rotation); phase 3 probes target 0 (up to 8 tries, period 4), after a
  HIT performs one more completed probe so the validated page sits at ring-list
  index 1; round1 / repair / region-not-found repair / phase-12 recheck all use
  `target=1`; repair or recheck failure parks instead of exiting.
- **L2/L3 fixes**: `PTE_FLAGS_N` AttrIndx 4 (Device-nGnRE) → 0 (MT_NORMAL);
  `dsb ish` after page-table writes; `ksu_gate_selfmap_run` drops the
  `mprotect(PROT_NONE→RW)` flush (arm64 `PAGE_READONLY` leads to COW on forged
  kernel-page PTEs, bad_page, and PTE-page recycling).
- Details: `docs/LPE_ROUTES_KERNELSU_AND_PRIMITIVES_20261230.zh-CN.md`,
  `docs/VALIDATION.zh.md` §6, `docs/INCIDENT.zh.md` §7.

## Build and run

```sh
make                 # builds all tools into bin/
```

On device (Shell domain, Enforcing):

```sh
./bin/probe769c                                      # Stage 1: in-page wrap
./bin/stage4a_769c 0x24bf000000 4080 5               # Stage 4a: safe geometry
./bin/lpe769c 0x1b65200000 3968 5 0xc7800000 8       # full chain (v11)
./bin/lpe769c 0x1b65200000 3984 5 0xc7800000 8

# B3 self-contained chain (no 99163): root victim started via su writes
# /data/local/tmp/b3_victim.pid; set buffer_size_kb=16387 before the run and
# restore 1410 afterwards
./bin/b3_769c 0xc7800000 3968 32 <victim_pid> /data/local/tmp/b3_victim /data/local/tmp/b3_child
KSU_GATE=1 ./bin/b3_769c 0xc7800000 3968 32 <victim_pid> /data/local/tmp/b3_victim /data/local/tmp/b3_child
./bin/oracle_rot rot 3968 32                         # read-only ring rotation test (period 4)
```

Arguments of `lpe769c`: `<slide> <spray_n> <read_cpu> <pa_base> <spray_b>`;
`b3_769c`: `<pa_base> <spray_n> <spray_b> <victim_pid> <victim_path> <child_path>`
(`KSU_GATE=1` adds the KernelSU gate L4).
Root is used only to prepare/verify tracefs state and truncate `error_log`.

## Validation (2026-12-29)

- `evidence/stage1_769c_final_run1.log`: Stage 1 `fail_count=0` (`18/2000 → 19/2020`,
  `fields[0]={16,128}`, hist var = `input_buf`).
- `evidence/stage3_769c_a4096_4.log`: root-only calibration; `P→Q(N1)` order and
  `N1` neighbour `q0=0x1600000ca142fc3`.
- `evidence/stage4a_A4080.log`: safe geometry `fail_count=0` (event header at 4056,
  length 20).
- `evidence/lpe769c_r4072.log` (v1) and `evidence/lpe769c3_r3984.log` (v3): old boot
  `b35a0e94`; v3 full chain with cred write, `fail_count=0`.
- `evidence/lpe_v10_r4000.log`: stale-TLB evidence on new boot (round2 exact
  `106/12236`, but cred read hit round1 PTE[3] mapping `0xe6cb40e8`).
- `evidence/lpe_v11b_r3968.log`, `evidence/lpe_v11c_r3984.log`: new boot `589f8b9b`,
  v11 with pre-round2 TLB flush, target_idx=0 and 2, `fail_count=0`,
  `CapEff=0x1ffffffffff`, `uid=0 gid=0`, repair readback PASS.
- `evidence/incident_20261229_umount_mnt.log`: sanitized excerpt of the unrelated
  `__umount_mnt` panic during the old boot; see `docs/INCIDENT.zh.md`.
- Device state after runs: `enforce=1`, boot unchanged, `tracing_on=0`,
  `synthetic_events` only vendor items, trigger empty, `error_log` 0, no oops.

## Validation (2026-12-30)

- `evidence/ksu_gate_L1_fixed_3.log`, `evidence/ksu_gate_L2_fixed_2.log`,
  `evidence/ksu_gate_L3_dsb_1.log`, `evidence/ksu_gate_L4_rotfix_1.log`,
  `evidence/ksu_gate_L4_rotfix_2.log`: KernelSU gate PASS for L1 (v11) / L2
  (A4 self-map) / L3 (A5 whole page) / L4 (B3), all `fail_count=0` (t769c
  load/unload, kernelsu Live, kallsyms, ko_patch, iomem, pagemap, bpf map);
  L4 is 2/2 after the rotation fix.
- `evidence/oracle_rot_run2.log`: read-only ring rotation test (probe3/probe7
  hit `c32f14ca`, period 4).
- L4 (B3) panic (boot `92b1821a` → `a8844855`): root cause and fix in
  `docs/INCIDENT.zh.md` §7 and `docs/VALIDATION.zh.md` §6.  Device state after:
  no reboot, `enforce=1`, `tainted=4608` unchanged, `tracing_on=0`,
  `buffer_size_kb=1410`, `error_log` 0, no Bad page/oops/panic in dmesg, no
  leftover processes.
- Clean-boot full-chain KernelSU load (boot `a77c1638`, user-requested reboot,
  kernelsu not loaded, no root): Shell perf 98937 probe gives
  `slide=0x15ac000000` (`evidence/slide_98937_boot_a77c1638_derive.txt`); L2
  (A4 self-map, single OOB round, `spray_b=32`) hits `target_idx=0` →
  keys/enforcing=0 → uid 0 → `ko_patch` → **`init_module(manager_patched.ko,
  "allow_shell=1")` rc=0, kernelsu really loaded (Live)** → t769c load/delete →
  iomem/pagemap/bpf map → self-map repair + 99163 readback + mprotect reads 0
  (`evidence/ksu_gate_L2_cleanboot_load.log`); after fixing the gate order
  (manager_patched first, then lko) the rerun is `fail_count=0`
  (`evidence/ksu_gate_L2_liveboot_rerun.log`); device: `kernelsu Live`, su
  `u:r:ksu:s0`, Enforcing, `tainted=4608`, `buffer_size_kb=1410`, `error_log` 0,
  no leftover processes (`docs/VALIDATION.zh.md` §8).
- Clean-boot L4 (B3 self-contained, no 99163 / no perf) late-load of KernelSU
  (boot `1246c0f5`, no root): oracle probe 0 HIT `c32f14ca` (rotation-aware
  `target=1`) → round1 70/8136→71/8156 → keys PTE[2] finds region `cpu=0 idx=1421
  base=0x7879c00000` (`slide=0x2a3da00000`) → worker.func crosscheck → keys
  verified → capset+setresuid(0) uid 0 → `ko_patch` →
  **`init_module(manager_patched.ko, "allow_shell=1")` rc=0 → kernelsu late-loaded
  (Live)** → t769c load/delete → iomem/pagemap/bpf map → keys/enforcing restored →
  repair round + mprotect reads 0 + recheck `c32f14ca` → `fail_count=0`
  (`evidence/ksu_gate_L4_cleanboot_lateload.log`, `docs/VALIDATION.zh.md` §9);
  device: `kernelsu Live`, su `u:r:ksu:s0`, Enforcing, `tainted=4608`,
  `buffer_size_kb=1410`, `error_log` 0.
- Gate channel A (ksud handles late-load): `tools/ksu_gate.inc` execs `/data/adb/ksud`
  (or the manager `libksud.so`) with `late-load --allow-shell --kmi android17-6.18-kg5`
  when kernelsu is not live, polling `/proc/modules` (skipped when already live);
  L4 rerun on boot `1246c0f5` with `fail_count=0`
  (`evidence/ksu_gate_L4_ksud_liveboot.log`, `docs/VALIDATION.zh.md` §10).
- Clean-boot L3 (A5 whole page) late-load of KernelSU via channel A (ksud)
  (boot `dd4f6ae5`, no root): perf 98937 gives `slide=0x1f71000000`
  (`evidence/slide_98937_boot_dd4f6ae5_derive.txt`) → run 1 neighbour miss,
  safe abort → run 2 hits `target_idx=2`, round32 OOB + whole-page self-map +
  keys/enforcing=0 + uid 0 → `kallsyms`/`ko_patch` (PATCHED=240 MISSING=0) →
  **channel A: ksud `late-load --allow-shell` loads kernelsu at 178.8–179.0 s
  (Live, 311296 B)** → su `u:r:ksu:s0`, `Enforcing`, `tainted=4608`
  (`evidence/ksu_gate_L3_cleanboot_lateload_state.log`, `docs/VALIDATION.zh.md`
  §11); a live-boot retry on the same boot hit the OOB but failed slot
  verification (`selfmap_slots_match_expected`, cause under investigation) and
  repaired cleanly (`evidence/ksu_gate_L3_liveboot_retry.log`).

- Channel-A enforcing reset fix and A5 stale-TLB slot fix (boot `c685c386`): an L1 clean-boot
  channel-A run showed ksud late-load restores SELinux to Enforcing (`KernelSU: Permissive SELinux,
  enforcing`), so later init_module/iomem/bpf calls got EACCES; `ksu_gate_tests` now takes an
  enforcing-byte pointer and re-asserts enforcing=0 after channel A (L1 live-boot rerun
  `fail_count=0`). The A5 slot anomaly root cause: payload PTE[16]=0xffffffff is a valid descriptor
  and prefetch/speculation fills a stale TLB (->PA 0xfffff000); the gate now uses far candidate PTE
  pairs (100,200)... with zero-first writes (L3 live-boot 6/6 hits matched on first pair,
  `fail_count=0`). Timing: spray 80ms, scan 10ms, 99163 verify reads 4.6s (bottleneck), gate ~1.0s;
  hit rate is still probabilistic (PTE pages are physically scattered, 0/15 adjacent; not
  deterministic 100%), and a 100x full-chain speedup is bounded by ksud late-load (~1s) and the
  23MB kallsyms read (`docs/VALIDATION.zh.md` §12).

- Fast L3 chain (boot `c685c386`): `tools/fullpage769c.c` integrates `kread_batch.inc` (cc_b 16-field
  batched read, 30ms/slot -> 4-12ms/slot), `ksu_syms_link.inc` (gate fast path skips the 23MB kallsyms
  read/write, 1.0s -> 70ms), a 12-page ring + spray_b=1024 + in-tool retry (on miss: grow back to orig,
  shrink, 8-CPU respray, grow, verify; up to 6 attempts); attempt0 hits in 1.8-2.0s, 19/20 single-run
  successes (`evidence/ksu_gate_L3_fast5b_1/2/3.log`, `docs/VALIDATION.zh.md` §13). Deterministic 100%
  hit is bounded by SHUFFLE_PAGE_ALLOCATOR / RCU_TABLE_FREE (PTE pages 0/15 physically adjacent).

- 769c speed optimization (boot `c685c386`): chunked bpage walk with early stop (CH=16, sig-check
  each chunk and stop at the first good page; ~25 pages walked on average), 1-slot-per-page
  signature with a candidate confirm batch, and a 256-page ring (`grow_kb=1020` default, MAXP=256);
  18/18 attempt0 hits in 1.81-8.88 s (median ~2.8 s; old 127-page build: 8.4-9.0 s fixed, ~90%
  attempt0) (`evidence/ksu_gate_L3_fast_256p_*.log`, VALIDATION §16).

- Single -1 write opens the permissive window (boot `c685c386`): `SELINUX_DEC_TEST=1` maps the
  `selinux_state` page via the 769c self-map and issues one 32-bit `ldadd -1` (equivalent to the
  143204 `sock_rmem_free` `atomic_sub(1)`): word `0x01010101` -> `0x01010100` (only enforcing 1->0),
  `/sys/fs/selinux/enforce` reads 0 immediately; writing the original word back restores 1
  (`evidence/ksu_gate_selinux_single_dec.log`, VALIDATION §15).

- Gate patches + kernel-domain UMH channel (boot `c685c386`): gate KMI is derived from osrelease
  (`android17-6.18-kg5`, FinaSU kg 5/6 split, hardcoded fallback), libksud scan requires >1MB,
  slide is checked against `[0xf8fe00000, 0x2eafa00000)` / 0x200000 alignment. A keeper child is
  forked early and holds the uhid fd via SCM_RIGHTS (released by socket byte `'q'`; parks holding
  the fd if the parent dies), and `pause_retain` blocks catchable signals and parks instead of
  exiting on uncertain PTE state. `tools/ksu_umh.inc` reuses the 143204 umh-61821 layout to hijack
  uhid `report_wait` (fake wait_queue_entry + `aio_poll_wake` -> `schedule_work(call_usermodehelper_exec_work)`
  with a fake subprocess_info in the uhid kmalloc-16k slack) and launch a kernel-domain UMH helper;
  `umh_test_helper` runs as `uid=0 ctx=u:r:kernel:s0` and `umh_ksu_helper` reaches `RESULT=KSU_LIVE`
  (`evidence/ksu_gate_umh_trigger_test.log`, `ksu_gate_umh_helper_ksu.log`). `KSU_GATE_UMH=1` uses
  this channel when kernelsu is not Live (`evidence/ksu_gate_L3_umh_channel.log`, VALIDATION §15).

- Batch-read fix + 127-page ring (boot `c685c386`): the cc_b synthetic event is dropped whole when
  `128 + sum(strlen(addr_i))` exceeds `max_data_size=4088` (any long NUL-free string). Fixed by
  padding unused slots with address 0, accepting zero-length fields, and splitting failed batches in
  `kb_read_raw_adapt` (a single-slot failure is marked `olen=-1`: a zero-filled PTE page cannot have
  long strings); phase10 readback moved from PTE[511] (offset 4095 crosses into the next page) to
  PTE[510] with adaptive retry. `grow_kb=504` (127 pages, MAXP=128, 32-per-batch pg reads, 2-slot
  per-page signature, retry = shrink+grow+spray_b without burning VA); `buffer_size_kb` is raised to
  16387 KB if below 4000 pages and restored at cleanup. 127-page attempt0 hits 14/16 (p~4% per page;
  10.5-14.3s, walk 5.6s + pg 1.3s + sig 1.1-2.1s), misses hit on attempt 1 (19.1s;
  `evidence/ksu_gate_L3_bigring_1/2/retry.log`, `docs/VALIDATION.zh.md` §14). The deterministic F/K
  pair + RCU-free scheme did not work: `rcu_nocbs=0-7` runs callbacks on unbound `rcuop/N` kthreads on
  random CPUs ~1-2s late (`membarrier(GLOBAL)` does not help).

## Files

- `tools/lpe769c.c`: full chain (Stage 4/5) — uhid leak, page-table spray, round1,
  key patch, cred read/write, pre-round2 TLB flush, repair round, cleanup.
- `tools/b3_769c.c`: B3 self-contained chain (no 99163; rotation-aware
  `oracle_probe`, single OOB round, ptrace injection into root victim, repair
  round + oracle recheck; `KSU_GATE=1` runs the KernelSU gate L4).
- `tools/ksu_gate.inc`: KernelSU gate tests shared by L1–L4 (kallsyms, ko_patch,
  init_module, iomem, pagemap, bpf map; includes `ksu_gate_selfmap_run`).
- `tools/b3_victim.c`, `tools/b3_child.c`: root victim and child used by the
  ptrace injection.
- `tools/oracle_rot.c`: read-only A1 oracle ring rotation test (`rot` mode).
- `tools/probe769c.c`: Stage 1 in-page wrap verification.
- `tools/calib769c2.c`: root-only ring/neighbour calibration.
- `tools/stage4a_769c.c`: safe geometry (padding + stats, no OOB payload).
- `tools/diag_task.c`, `tools/diag_keys.c`, `tools/kpfscan.c`,
  `tools/probe_fault_events.c`, `tools/probe_hist_kfree.c`: diagnostics.
- `tools/fast769c.c` + `tools/fast769c_helper.c` (+ `tools/ksu_syms_link_kg5_223.inc`):
  fastest complete chain (single `ev long[] st; char[] s` synth event for oracle + write,
  one constant-expression hist, 8-thread parallel PTE spray, page-0 signal scan, UMH
  kernel-domain helper gate in parallel with repair/cleanup; 2.2.3 kg5 module). Clean-boot
  full chain 273 ms (exploit to uid 0: 14.5 ms; module init 193 ms; cleanup 71 ms); UMH
  parallel gate live validation 129 ms; clean-boot UMH + 2.2.3 module 456.9 ms (helper
  `init_module rc=0 live=1`, module init ~350–420 ms dominates; KernelSU 33475 matches FinaSU
  v2.2.3, "kernel needs update" warning gone). See `docs/FAST_CHAIN.zh.md`.
- `docs/STATIC_CHECK.zh.md`: static check (source, arithmetic, device binary,
  reachability).
- `docs/DESIGN.zh.md`: full LPE design (geometry, payload, escalation, repair,
  risks, stages, constants).
- `docs/LPE_ROUTES_KERNELSU_AND_PRIMITIVES_20261230.zh-CN.md`: primitive expansion
  P1–P15, LPE routes L1–L10, gates G1–G3, KernelSU loading (ko_patch/init_module/
  manager component late-load), auxiliary primitive tables.
- `docs/VALIDATION.zh.md`: validation records (including L1–L4 KernelSU gate) and
  file hashes.
- `docs/INCIDENT.zh.md`: old-boot panic diagnosis and tool hardening, plus the
  L4 (B3) panic root cause and fix.
- `evidence/`: on-device logs (sanitized).
- `device/pyb110-g5489049/`: target kernel config and link-time symbols.

## Related research

- `AwesomeHyper/CVE-2026-143222`: AF_UNIX GC overlap UAF read → App-domain
  KASLR/direct-map leak (same device).
- `AwesomeHyper/CVE-2026-53362`: IPv6 fraggap heap OOB write → arbitrary 32-bit
  add/sub via `sock_rmem_free` (same device).
- `AwesomeHyper/UNNUM-0211c538cc7b`, `AwesomeHyper/CVE-2026-99163`: perf hardware
  skid and tracefs string-field read primitives (same device).
- `AwesomeHyper/CVE-2026-72402`: BPF verifier map-pointer leak (App+window path).
