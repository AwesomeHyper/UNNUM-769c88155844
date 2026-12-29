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
static int wf(const char *p, const char *s){int fd=open(p,O_WRONLY);if(fd<0)return -1;int r=write(fd,s,strlen(s));close(fd);return r;}
static int wa(const char *p, const char *s){int fd=open(p,O_WRONLY|O_APPEND);if(fd<0)return -1;int r=write(fd,s,strlen(s));close(fd);return r;}
static void dump(int cpu, const char *tag){
    char rawp[128]; snprintf(rawp,sizeof(rawp),TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
    int fd=open(rawp,O_RDONLY|O_NONBLOCK); if(fd<0){printf("%s raw open fail\n",tag);return;}
    uint8_t raw[4096]; ssize_t n=read(fd,raw,sizeof(raw)); close(fd);
    printf("%s raw n=%zd commit=%llu:", tag, n, n>=16?(unsigned long long)*(uint64_t*)(raw+8):0);
    size_t off=16; int ev=0;
    while(off+4<=(size_t)n && ev<12){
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
        printf(" ev%d(len=%zu,type=%u,pid=%u)", ev, evlen, type, pid);
        ev++; off+=evlen;
    }
    printf("\n");
}
int main(int argc, char **argv){
    int cpu = argc>1?atoi(argv[1]):6;
    cpu_set_t set; CPU_ZERO(&set); CPU_SET(cpu,&set); sched_setaffinity(0,sizeof(set),&set);
    printf("probe pid=%d\n", (int)getpid());
    uint8_t *pool = mmap(NULL, 1<<20, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0);
    pool[0]=0x11; /* pre-fault VMA */
    { int fd=open(TR "/trace", O_WRONLY|O_TRUNC); if(fd>=0) close(fd); }
    wa(TR "/synthetic_events", "ccpk long val");
    wa(TR "/events/kmem/rss_stat/trigger", "enable_event:synthetic:ccpk");
    { int fd=open(TR "/trace", O_WRONLY|O_TRUNC); if(fd>=0) close(fd); }
    /* warm-up clears SOFT_DISABLED (tracing_on=0) */
    pool[4096]=0x22;
    wa(TR "/events/kmem/rss_stat/trigger", "hist:keys=common_pid:v=size+0x0:onmatch(kmem.rss_stat).ccpk($v)");
    int onfd = open(TR "/tracing_on", O_WRONLY);
    /* fault 1 with tracing on */
    pwrite(onfd,"1",1,0); pool[2*4096]=0x33; pwrite(onfd,"0",1,0);
    dump(cpu, "F1");
    { int fd=open(TR "/trace", O_WRONLY|O_TRUNC); if(fd>=0) close(fd); }
    /* fault 2 with tracing on (hist elt already exists) */
    pwrite(onfd,"1",1,0); pool[3*4096]=0x44; pwrite(onfd,"0",1,0);
    dump(cpu, "F2");
    { int fd=open(TR "/trace", O_WRONLY|O_TRUNC); if(fd>=0) close(fd); }
    /* fault 3 */
    pwrite(onfd,"1",1,0); pool[4*4096]=0x55; pwrite(onfd,"0",1,0);
    dump(cpu, "F3");
    wa(TR "/events/kmem/rss_stat/trigger", "!hist:keys=common_pid:v=size+0x0:onmatch(kmem.rss_stat).ccpk($v)");
    wa(TR "/events/kmem/rss_stat/trigger", "!enable_event:synthetic:ccpk");
    wa(TR "/events/kmem/rss_stat/trigger", "disable_event:synthetic:ccpk");
    pool[5*4096]=0x66;
    wa(TR "/events/kmem/rss_stat/trigger", "!disable_event:synthetic:ccpk");
    wa(TR "/synthetic_events", "!ccpk");
    return 0;
}
