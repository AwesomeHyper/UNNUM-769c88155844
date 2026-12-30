/* kread_batch.inc - batched kernel read via one hist trigger + N-field synthetic event cc_b.
 *
 * Requires in the including tool: write_append, write_plain, reset_trace,
 * fault_page, pin_cpu, logmsg, and globals g_pid (gettid) and g_rcpu.
 *
 * One hist with 16 vars + cc_b 16x char[] fields reads 16 addresses per
 * trigger (~4-6ms/slot).  The cc_b event layout in trace_pipe_raw:
 *   [8B common header][N x 8B: u32 data_loc=(len<<16)|off, u32 pad][strings]
 * with offsets relative to the event data start; len includes the NUL.
 *
 * Failure mode found 2026-12-30: the synth event probe computes
 * fields_size = 128 + sum(fetch_store_strlen(addr_i)) and drops the whole
 * event when it exceeds ring_buffer max_data_size (4088), so a batch with
 * one or more long NUL-free strings silently produces no cc_b event.
 * Fix: unused slots are padded with address 0 (zero-length string) and
 * kb_read_raw_adapt splits a failing batch in halves recursively.
 */
#ifndef KREAD_BATCH_INC
#define KREAD_BATCH_INC
#include <time.h>
#include <stdint.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>

#ifndef KB_PRE_HOOK
#define KB_PRE_HOOK() do {} while (0)
#endif
#define KB_N 16
#define KB_ENABLE_PATH TR "/events/synthetic/cc_b/enable"
static int kb_ready = 0;
static int kb_enabled = 0;
static char kb_def[512];

static int kb_init(void) {
    int pos = snprintf(kb_def, sizeof(kb_def), "cc_b char[] s0");
    for (int i = 1; i < KB_N; i++)
        pos += snprintf(kb_def + pos, sizeof(kb_def) - pos, ";char[] s%d", i);
    if (write_append(SYNTH, kb_def) != 0) return -1;
    if (write_append(TRIG, "enable_event:synthetic:cc_b") != 0) return -1;
    kb_enabled = 1;
    /* Warm-up fault: rss_stat fires, its post trigger clears cc_b SOFT_DISABLED
     * (the enable_event trigger is a post trigger and runs after the event). */
    pin_cpu(g_rcpu);
    fault_page();
    kb_ready = 1;
    return 0;
}

static void kb_teardown(void) {
    if (!kb_ready) return;
    if (kb_enabled) {
        write_append(TRIG, "!enable_event:synthetic:cc_b");
        kb_enabled = 0;
        write_append(TRIG, "disable_event:synthetic:cc_b");
        fault_page();
        write_append(TRIG, "!disable_event:synthetic:cc_b");
    }
    write_append(SYNTH, "!cc_b");
    kb_ready = 0;
}

static int kb_parse(const uint8_t *rb, int n, uint8_t out[KB_N][16], int olen[KB_N]) {
    size_t off = 16;
    while (off + 4 <= (size_t)n) {
        uint32_t hdr; memcpy(&hdr, rb + off, 4);
        unsigned tl = hdr & 0x1f, td = hdr >> 5;
        size_t evlen = 0, doff = 0;
        if (tl == 0) {
            if (off + 8 > (size_t)n) break;
            uint32_t dl; memcpy(&dl, rb + off + 4, 4);
            evlen = (size_t)dl + 4; doff = 8;
            if (evlen < 8 || evlen > (size_t)n - off) break;
        } else if (tl <= 28) {
            evlen = (size_t)tl * 4 + 4; doff = 4;
            if (evlen > (size_t)n - off) break;
        } else if (tl == 29) {
            if (td == 0) break;
            if (off + 8 > (size_t)n) break;
            uint32_t dl; memcpy(&dl, rb + off + 4, 4);
            evlen = (size_t)dl + 4; doff = 4;
            if (evlen < 8 || evlen > (size_t)n - off) break;
        } else if (tl == 30) { off += 4; continue; }
        else { off += 8; continue; }
        const uint8_t *q = rb + off + doff;
        size_t plen = evlen - doff;
        if (plen >= 8 + (size_t)KB_N * 8) {
            uint32_t dl0; memcpy(&dl0, q + 8, 4);
            if ((dl0 & 0xffff) == 8 + KB_N * 8) {
                int ok = 1;
                for (int i = 0; i < KB_N; i++) {
                    uint32_t dl; memcpy(&dl, q + 8 + i * 8, 4);
                    unsigned o = dl & 0xffff, l = dl >> 16;
                    if (l == 0) { olen[i] = 0; continue; }
                    if (o + (size_t)l > plen) { ok = 0; break; }
                    int cp = (int)(l - 1);
                    if (cp > 15) cp = 15;
                    memcpy(out[i], q + o, (size_t)cp);
                    olen[i] = cp;
                }
                if (ok) return 0;
            }
        }
        off += evlen;
    }
    return -1;
}

static int kb_batch(const uint64_t addrs[KB_N], uint8_t out[KB_N][16], int olen[KB_N]) {
    if (!kb_ready) return -1;
    char hist[2200];
    int pos = snprintf(hist, sizeof(hist), "hist:keys=common_pid");
    for (int i = 0; i < KB_N; i++)
        pos += snprintf(hist + pos, sizeof(hist) - pos, ":v%d=0x%llx", i, (unsigned long long)addrs[i]);
    pos += snprintf(hist + pos, sizeof(hist) - pos, ":onmatch(kmem.rss_stat).cc_b(");
    for (int i = 0; i < KB_N; i++)
        pos += snprintf(hist + pos, sizeof(hist) - pos, "%s$v%d", i ? "," : "", i);
    pos += snprintf(hist + pos, sizeof(hist) - pos, ") if common_pid == %d && member == 1", g_pid);
    KB_PRE_HOOK();
    int e_add = write_append(TRIG, hist);
    if (e_add != 0) { logmsg("kb_batch: add hist failed e=%d errno=%d", e_add, errno); return -1; }
    pin_cpu(g_rcpu);
    reset_trace();
    write_plain(TR "/events/kmem/rss_stat/enable", "1");
    write_plain(TRACING_ON, "1");
    fault_page();
    write_plain(TRACING_ON, "0");
    write_plain(TR "/events/kmem/rss_stat/enable", "0");
    char rawp[128];
    snprintf(rawp, sizeof(rawp), TR "/per_cpu/cpu%d/trace_pipe_raw", g_rcpu);
    int fd = open(rawp, O_RDONLY | O_NONBLOCK);
    uint8_t rb[8192];
    int n = fd >= 0 ? read(fd, rb, sizeof(rb)) : -1;
    if (fd >= 0) close(fd);
    int pr = n > 0 ? kb_parse(rb, n, out, olen) : -1;
    if (pr != 0) logmsg("kb_batch: fail n=%d", n);
    char rm[2300];
    snprintf(rm, sizeof(rm), "!%s", hist);
    write_append(TRIG, rm);
    return pr;
}

/* Single batch of n<=KB_N addresses (unused slots padded with addr 0). */
static int kb_read_raw(const uint64_t *addrs, int n, uint8_t out[KB_N][16], int olen[KB_N]) {
    if (n <= 0 || n > KB_N) return -1;
    uint64_t q[KB_N];
    for (int i = 0; i < n; i++) q[i] = addrs[i];
    for (int i = n; i < KB_N; i++) q[i] = 0;
    return kb_batch(q, out, olen);
}

/* Same as kb_read_raw but splits the request into halves on failure
 * (event dropped when sum of string lengths exceeds the ring page).
 * A single-address batch that still fails is marked olen = -1 (unreadable:
 * string at that address is >= ~3950 bytes with no NUL, which also means
 * the page cannot be a zero-filled PTE page) and returns 0. */
static int kb_read_raw_adapt(const uint64_t *addrs, int n, uint8_t out[KB_N][16], int olen[KB_N]) {
    if (n <= 0 || n > KB_N) return -1;
    if (kb_read_raw(addrs, n, out, olen) == 0) return 0;
    if (n == 1) { olen[0] = -1; return 0; }
    int h = n / 2;
    uint8_t o1[KB_N][16], o2[KB_N][16]; int l1[KB_N], l2[KB_N];
    if (kb_read_raw_adapt(addrs, h, o1, l1) != 0) return -1;
    if (kb_read_raw_adapt(addrs + h, n - h, o2, l2) != 0) return -1;
    memcpy(out, o1, (size_t)h * 16); memcpy(olen, l1, (size_t)h * sizeof(int));
    memcpy(out + h, o2, (size_t)(n - h) * 16); memcpy(olen + h, l2, (size_t)(n - h) * sizeof(int));
    return 0;
}

/* Batched 8-byte reads with read_u64 semantics (NUL bytes handled by follow-up
 * slots). Each pending request issues two slots (addr+pos, addr+pos+1) in the
 * same batch so pointers whose low byte is 0x00 complete in one batch. */
static int kb_read_u64s(const uint64_t *addrs, uint64_t *vals, int n) {
    if (n <= 0 || n > 64) return -1;
    uint8_t *pos = calloc((size_t)n, 1);
    uint8_t *val = calloc((size_t)n, 8);
    if (!pos || !val) { free(pos); free(val); return -1; }
    int remaining = n;
    int guard = 0;
    int rc = 0;
    while (remaining > 0 && guard++ < 12) {
        int idx[KB_N / 2], cnt = 0;
        for (int i = 0; i < n && cnt < KB_N / 2; i++) {
            if (pos[i] < 8) idx[cnt++] = i;
        }
        if (cnt == 0) break;
        uint64_t q[KB_N];
        for (int k = 0; k < cnt; k++) {
            q[2 * k] = addrs[idx[k]] + pos[idx[k]];
            q[2 * k + 1] = addrs[idx[k]] + pos[idx[k]] + 1;
        }
        for (int k = 2 * cnt; k < KB_N; k++) q[k] = 0;
        uint8_t out[KB_N][16]; int olen[KB_N];
        if (kb_read_raw_adapt(q, 2 * cnt, out, olen) != 0) { rc = -1; break; }
        for (int k = 0; k < cnt; k++) {
            int i = idx[k];
            int l = olen[2 * k];
            if (l < 0) { rc = -1; break; }
            if (l >= 8 - pos[i]) {
                memcpy(val + i * 8 + pos[i], out[2 * k], (size_t)(8 - pos[i]));
                pos[i] = 8;
            } else {
                if (l > 0) { memcpy(val + i * 8 + pos[i], out[2 * k], (size_t)l); pos[i] += l; }
                if (pos[i] < 8) pos[i]++; /* NUL terminator */
                if (l == 0 && pos[i] < 8) {
                    int l2 = olen[2 * k + 1];
                    int take = l2 < (8 - pos[i]) ? l2 : (8 - pos[i]);
                    if (take > 0) { memcpy(val + i * 8 + pos[i], out[2 * k + 1], (size_t)take); pos[i] += take; }
                    if (pos[i] < 8) pos[i]++; /* NUL terminator */
                }
            }
            if (pos[i] >= 8) remaining--;
        }
    }
    if (rc == 0 && remaining > 0) rc = -1;
    if (rc == 0) for (int i = 0; i < n; i++) memcpy(&vals[i], val + i * 8, 8);
    free(pos); free(val);
    return rc;
}
#endif
