/* fast769c_helper.c - kernel-domain UMH helper for the fast 769c chain.
 * Executed by call_usermodehelper (uid 0, init_cred, kernel domain) via the
 * uhid report_wait hijack.  Patches manager_raw.ko in memory (240 SHN_UNDEF
 * symbols -> SHN_ABS link+slide from the embedded link table; vermagic append
 * identical to ko_patch) and calls init_module(allow_shell=1).  Writes a
 * START marker on entry and a DONE marker with the result on exit.
 * argv[1] = marker path; env KSU_SLIDE = slide hex.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#define GATE_DIR "/data/local/tmp/ksu_gate"
#define GATE_MODULE GATE_DIR "/kg5_kernelsu_223.ko"
#define SHN_ABS 0xFFF1
#ifndef __NR_init_module
#define __NR_init_module 105
#endif
#include "ksu_syms_link_kg5_223.inc"

static uint16_t rd16(const uint8_t *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static uint32_t rd32(const uint8_t *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24); }
static uint64_t rd64(const uint8_t *p) { return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32); }
static void wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void wr64(uint8_t *p, uint64_t v) { for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i)); }

static const char *sym_link_lookup(const char *name, uint64_t *link) {
    for (int i = 0; i < KG_SYMS_LINK_N; i++)
        if (strcmp(kg_syms_link[i].name, name) == 0) { *link = kg_syms_link[i].link; return kg_syms_link[i].name; }
    return NULL;
}
static int patch_module_syms(uint8_t *data, size_t len, uint64_t slide, int *patched) {
    *patched = 0;
    if (len < 64 || memcmp(data, "\x7f""ELF", 4) != 0) return -1;
    uint64_t shoff = rd64(data + 0x28);
    uint16_t shentsize = rd16(data + 0x3a), shnum = rd16(data + 0x3c);
    if (shentsize != 64 || shoff + (uint64_t)shnum * 64 > len) return -2;
    int sym_i = -1;
    for (int i = 0; i < shnum; i++) {
        const uint8_t *s = data + shoff + (size_t)i * 64;
        if (rd32(s + 4) == 2) { sym_i = i; break; }
    }
    if (sym_i < 0) return -3;
    const uint8_t *ss = data + shoff + (size_t)sym_i * 64;
    uint64_t sym_off = rd64(ss + 0x18), sym_sz = rd64(ss + 0x20);
    uint32_t link = rd32(ss + 0x28);
    if (link >= shnum || sym_off + sym_sz > len) return -4;
    const uint8_t *ls = data + shoff + (size_t)link * 64;
    uint64_t str_off = rd64(ls + 0x18), str_sz = rd64(ls + 0x20);
    if (str_off + str_sz > len) return -5;
    for (uint64_t o = 0; o + 24 <= sym_sz; o += 24) {
        uint8_t *se = data + sym_off + o;
        uint32_t nameoff = rd32(se);
        uint16_t shndx = rd16(se + 6);
        if (shndx != 0 || nameoff == 0 || nameoff >= str_sz) continue;
        const char *name = (const char *)(data + str_off + nameoff);
        size_t nl = strnlen(name, (size_t)(str_sz - nameoff));
        if (nl == 0 || nl >= str_sz - nameoff) continue;
        uint64_t linkv = 0;
        if (!sym_link_lookup(name, &linkv)) continue;
        wr16(se + 6, SHN_ABS);
        wr64(se + 8, linkv + slide);
        (*patched)++;
    }
    return 0;
}
static int patch_vermagic(uint8_t **pdata, size_t *plen, const char *magic) {
    uint8_t *data = *pdata; size_t len = *plen;
    if (len < 64 || memcmp(data, "\x7f""ELF", 4) != 0) return -1;
    uint64_t shoff = rd64(data + 0x28);
    uint16_t shentsize = rd16(data + 0x3a), shnum = rd16(data + 0x3c), shstrndx = rd16(data + 0x3e);
    if (shentsize != 64 || shoff + (uint64_t)shnum * 64 > len || shstrndx >= shnum) return -2;
    const uint8_t *shs = data + shoff + (size_t)shstrndx * 64;
    uint64_t str_off = rd64(shs + 0x18), str_sz = rd64(shs + 0x20);
    if (str_off + str_sz > len) return -3;
    int idx = -1;
    for (int i = 0; i < shnum; i++) {
        const uint8_t *sh = data + shoff + (size_t)i * 64;
        uint32_t no = rd32(sh);
        if (no >= str_sz) continue;
        const char *nm = (const char *)(data + str_off + no);
        if (strncmp(nm, ".modinfo", 8) == 0 && (nm[8] == 0 || nm[8] == '.')) { idx = i; break; }
    }
    if (idx < 0) return -4;
    uint8_t *mh = data + shoff + (size_t)idx * 64;
    uint64_t old_off = rd64(mh + 0x18), old_sz = rd64(mh + 0x20);
    if (old_off + old_sz > len) return -5;
    size_t magic_len = strlen(magic);
    size_t new_sz = (size_t)old_sz + 10 + magic_len;
    uint8_t *blob = malloc(new_sz);
    if (!blob) return -6;
    memcpy(blob, data + old_off, (size_t)old_sz);
    for (size_t i = 0; i + 9 <= (size_t)old_sz; i++)
        if (memcmp(blob + i, "vermagic=", 9) == 0) memcpy(blob + i, "zermagic=", 9);
    memcpy(blob + old_sz, "vermagic=", 9);
    memcpy(blob + old_sz + 9, magic, magic_len);
    blob[old_sz + 9 + magic_len] = 0;
    uint8_t *grown = realloc(data, len + new_sz);
    if (!grown) { free(blob); return -7; }
    data = grown;
    memcpy(data + len, blob, new_sz);
    free(blob);
    mh = data + shoff + (size_t)idx * 64;
    wr64(mh + 0x18, len);
    wr64(mh + 0x20, new_sz);
    *pdata = data; *plen = len + new_sz;
    return 0;
}
static int module_live(void) {
    int fd = open("/proc/modules", O_RDONLY);
    if (fd < 0) return 0;
    char *b = malloc(1 << 18);
    if (!b) { close(fd); return 0; }
    ssize_t n = read(fd, b, (1 << 18) - 1);
    close(fd);
    if (n <= 0) { free(b); return 0; }
    b[n] = 0;
    int live = 0;
    char *p = b;
    while ((p = strstr(p, "kernelsu ")) != NULL) {
        char *e = strchr(p, '\n');
        if (!e) e = b + n;
        for (char *z = p; z + 5 <= e; z++) if (memcmp(z, " Live", 5) == 0) { live = 1; break; }
        if (live) break;
        p = e;
    }
    free(b);
    return live;
}
static void write_marker(const char *path, const char *s) {
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0666);
    if (fd >= 0) { (void)write(fd, s, strlen(s)); close(fd); }
}
int main(int argc, char **argv) {
    const char *marker = (argc > 1 && argv[1]) ? argv[1] : "/data/local/tmp/fast769c_helper_marker.txt";
    char buf[512];
    write_marker(marker, "KSU_HELPER_START\n");
    const char *sl = getenv("KSU_SLIDE");
    uint64_t slide = sl ? strtoull(sl, NULL, 0) : 0;
    char path[256];
    snprintf(path, sizeof(path), "%s", GATE_MODULE);
    int fd = open(path, O_RDONLY);
    if (fd < 0) { snprintf(buf, sizeof(buf), "KSU_HELPER_DONE rc=open errno=%d\n", errno); write_marker(marker, buf); return 1; }
    struct stat st;
    if (fstat(fd, &st) != 0) { close(fd); return 1; }
    size_t len = (size_t)st.st_size;
    uint8_t *img = malloc(len);
    if (!img) { close(fd); return 1; }
    ssize_t rn = read(fd, img, len);
    close(fd);
    if (rn != (ssize_t)len) { free(img); return 1; }
    int patched = 0;
    int pr = patch_module_syms(img, len, slide, &patched);
    if (pr != 0 || patched != KG_SYMS_LINK_N) {
        snprintf(buf, sizeof(buf), "KSU_HELPER_DONE rc=patch pr=%d patched=%d\n", pr, patched);
        write_marker(marker, buf); free(img); return 2;
    }
    {
        char rel[128] = {0}, rb[256];
        int rfd = open("/proc/sys/kernel/osrelease", O_RDONLY);
        if (rfd >= 0) { ssize_t r = read(rfd, rb, sizeof(rb) - 1); close(rfd); if (r > 0) { rb[r] = 0; size_t l = 0; while (rb[l] && rb[l] != '\n' && l + 1 < sizeof(rel)) { rel[l] = rb[l]; l++; } rel[l] = 0; } }
        char magic[256];
        snprintf(magic, sizeof(magic), "%s SMP preempt mod_unload modversions aarch64", rel);
        int vr = patch_vermagic(&img, &len, magic);
        if (vr != 0) { snprintf(buf, sizeof(buf), "KSU_HELPER_DONE rc=vermagic vr=%d\n", vr); write_marker(marker, buf); free(img); return 3; }
    }
    errno = 0;
    long rc = syscall(__NR_init_module, img, (unsigned long)len, "allow_shell=1");
    int e = errno;
    free(img);
    int live = module_live();
    int ok = (rc == 0 && live) || (rc == -1 && e == EEXIST && live);
    snprintf(buf, sizeof(buf), "KSU_HELPER_DONE rc=%ld errno=%d live=%d ok=%d\n", rc, e, live, ok);
    write_marker(marker, buf);
    return ok ? 0 : 4;
}
