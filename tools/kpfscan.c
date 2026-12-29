// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 UNNUM-769c88155844 research contributors
/* kpfscan.c - root helper: scan /proc/kpageflags, report PGTABLE page PFN stats
 * and flags for given PFNs. */
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int main(int argc, char **argv) {
    int fd = open("/proc/kpageflags", O_RDONLY);
    if (fd < 0) { perror("open"); return 1; }
    uint64_t *want = calloc(argc > 1 ? argc : 1, sizeof(uint64_t));
    int nw = 0;
    for (int i = 1; i < argc; i++) {
        if (strncmp(argv[i], "0x", 2) == 0) want[nw++] = strtoull(argv[i], NULL, 0);
    }
    const size_t CH = 1 << 20; /* 1M entries = 8MB */
    uint64_t *buf = malloc(CH * sizeof(uint64_t));
    uint64_t pfn = 0, pgtable = 0, buddy = 0, slab = 0, zero = 0, total = 0;
    uint64_t adj_pgtable = 0, prev_was_pgt = 0, prev_pfn = 0;
    uint64_t first[64]; int nf = 0;
    uint64_t pgt_near[16]; int nn = 0; /* pgtable PFNs within +-64 of wanted */
    ssize_t n;
    while ((n = read(fd, buf, CH * sizeof(uint64_t))) > 0) {
        size_t cnt = (size_t)n / sizeof(uint64_t);
        for (size_t i = 0; i < cnt; i++, pfn++) {
            uint64_t f = buf[i];
            if (f == 0 && pfn > (1ULL << 40)) continue;
            total++;
            if (f & (1ULL << 26)) {
                pgtable++;
                if (prev_was_pgt && pfn == prev_pfn + 1) adj_pgtable++;
                prev_was_pgt = 1; prev_pfn = pfn;
                if (nf < 64) first[nf++] = pfn;
                for (int w = 0; w < nw; w++) {
                    int64_t d = (int64_t)pfn - (int64_t)want[w];
                    if (d >= -8 && d <= 8 && nn < 16) pgt_near[nn++] = pfn;
                }
            } else {
                prev_was_pgt = 0;
                if (f & (1ULL << 10)) buddy++;
                if (f & (1ULL << 7)) slab++;
                if (f & (1ULL << 24)) zero++;
            }
        }
    }
    printf("total=%llu pgtable=%llu buddy=%llu slab=%llu zero=%llu\n",
           (unsigned long long)total, (unsigned long long)pgtable,
           (unsigned long long)buddy, (unsigned long long)slab, (unsigned long long)zero);
    printf("pgtable_adjacent_pairs=%llu\n", (unsigned long long)adj_pgtable);
    printf("first_pgtable_pfns:");
    for (int i = 0; i < nf && i < 32; i++) printf(" 0x%llx", (unsigned long long)first[i]);
    printf("\n");
    printf("pgtable_near_wanted:");
    for (int i = 0; i < nn; i++) printf(" 0x%llx", (unsigned long long)pgt_near[i]);
    printf("\n");
    close(fd);
    /* per-PFN flags */
    fd = open("/proc/kpageflags", O_RDONLY);
    for (int w = 0; w < nw; w++) {
        uint64_t f = 0;
        if (pread(fd, &f, 8, (off_t)(want[w] * 8)) == 8)
            printf("pfn=0x%llx flags=0x%llx%s%s%s%s\n", (unsigned long long)want[w],
                   (unsigned long long)f,
                   (f & (1ULL<<26)) ? " PGTABLE" : "",
                   (f & (1ULL<<10)) ? " BUDDY" : "",
                   (f & (1ULL<<7)) ? " SLAB" : "",
                   (f & (1ULL<<24)) ? " ZEROPAGE" : "");
    }
    close(fd);
    return 0;
}
