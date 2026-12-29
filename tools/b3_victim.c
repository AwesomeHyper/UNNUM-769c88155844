/* b3_victim.c - disposable root process for B3 ptrace hijack verification.
 * Spawned via su; daemonizes, writes its pid to /data/local/tmp/b3_victim.pid,
 * then loops in nanosleep.  Contains a "bti c; svc #0" gadget (victim_gadget)
 * whose file offset is located by the injector via /proc/pid/maps.
 */
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

asm(".text\n.global victim_gadget\n.type victim_gadget,%function\nvictim_gadget:\n bti c\n svc #0\n ret\n");
extern long victim_gadget(void);

int main(void) {
    pid_t p = fork();
    if (p > 0) return 0;   /* parent exits so su -c returns */
    if (p < 0) return 1;
    setsid();
    int fd = open("/dev/null", O_RDWR);
    if (fd >= 0) { dup2(fd, 0); dup2(fd, 1); dup2(fd, 2); if (fd > 2) close(fd); }
    /* keep the gadget referenced */
    long (*volatile g)(void) = victim_gadget;
    if (g == NULL) return 2;
    char path[128];
    snprintf(path, sizeof(path), "/data/local/tmp/b3_victim.pid");
    int pf = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (pf >= 0) {
        char b[32];
        int n = snprintf(b, sizeof(b), "%d\n", (int)getpid());
        if (write(pf, b, (size_t)n) != n) { /* ignore */ }
        close(pf);
    }
    struct timespec ts = { 0, 100000000L };
    for (;;) nanosleep(&ts, NULL);
    return 0;
}
