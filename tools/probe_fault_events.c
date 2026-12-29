// SPDX-License-Identifier: MPL-2.0
// Copyright (C) 2026 UNNUM-769c88155844 research contributors
#define _GNU_SOURCE
#include <fcntl.h>
#include <sched.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#define TR "/sys/kernel/tracing"
static int read_file(const char *p, char *b, int n){int fd=open(p,O_RDONLY);if(fd<0)return -1;int r=read(fd,b,n-1);close(fd);if(r<0)return -1;b[r]=0;return r;}
static int wf(const char *p, const char *s){int fd=open(p,O_WRONLY);if(fd<0)return -1;int r=write(fd,s,strlen(s));close(fd);return r;}
int main(int argc, char **argv){
    printf("probe pid=%d\n", (int)getpid());
    int cpu = argc>1?atoi(argv[1]):6;
    cpu_set_t set; CPU_ZERO(&set); CPU_SET(cpu,&set); sched_setaffinity(0,sizeof(set),&set);
    int nfault = argc>2?atoi(argv[2]):1;
    char b[256];
    read_file(TR "/events/kmem/kfree/id", b, sizeof(b)); printf("kfree id=%s", b);
    read_file(TR "/events/kmem/kmem_cache_alloc/id", b, sizeof(b)); printf("kmem_cache_alloc id=%s", b);
    read_file(TR "/events/kmem/kmalloc/id", b, sizeof(b)); printf("kmalloc id=%s", b);
    read_file(TR "/events/kmem/rss_stat/id", b, sizeof(b)); printf("rss_stat id=%s", b);
    read_file(TR "/events/sde/sde_evtlog/id", b, sizeof(b)); printf("sde_evtlog id=%s", b);
    uint8_t *pool = mmap(NULL, 1<<20, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    wf(TR "/trace", ""); /* reset via O_TRUNC? use open O_TRUNC */
    { int fd=open(TR "/trace", O_WRONLY|O_TRUNC); if(fd>=0) close(fd); }
    pool[0] = 0x11; /* pre-fault VMA so anon_vma exists */
    int onfd = open(TR "/tracing_on", O_WRONLY);
    pwrite(onfd, "1", 1, 0);
    for (int i=0;i<nfault;i++) pool[(i+1)*4096] = 0x5a;
    pwrite(onfd, "0", 1, 0);
    char rawp[128]; snprintf(rawp,sizeof(rawp),TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
    int fd=open(rawp,O_RDONLY|O_NONBLOCK); if(fd<0){perror("raw");return 1;}
    uint8_t raw[4096]; ssize_t n=read(fd,raw,sizeof(raw)); close(fd);
    printf("raw n=%zd commit=%llu\n", n, n>=16?(unsigned long long)*(uint64_t*)(raw+8):0);
    size_t off=16; int ev=0;
    while(off+4<=(size_t)n && ev<40){
        uint32_t hdr; memcpy(&hdr,raw+off,4);
        unsigned tl=hdr&0x1f, td=hdr>>5; size_t evlen,doff;
        if(tl==0){ if(off+8>(size_t)n)break; uint32_t dl; memcpy(&dl,raw+off+4,4); evlen=dl+4; doff=8; if(evlen<8||evlen>(size_t)n-off)break; }
        else if(tl<=28){ evlen=tl*4+4; doff=4; if(evlen>(size_t)n-off)break; }
        else if(tl==29){ if(td==0)break; uint32_t dl; memcpy(&dl,raw+off+4,4); evlen=dl+4; if(evlen<8||evlen>(size_t)n-off)break; off+=evlen; continue; }
        else if(tl==30){ off+=4; continue; }
        else if(tl==31){ off+=8; continue; }
        else break;
        uint16_t type=0; uint32_t pid=0;
        if(evlen-doff>=8){ memcpy(&type,raw+off+doff,2); memcpy(&pid,raw+off+doff+4,4); }
        printf("ev%d off=%zu len=%zu type=%u pid=%u\n", ev, off, evlen, type, pid);
        ev++; off+=evlen;
    }
    return 0;
}
