/* b3_child.c - runs with the hijacked root victim's credentials (after
 * ptrace execve injection) and dumps /proc/self/status to a file. */
#define _GNU_SOURCE
#include <stdio.h>
#include <unistd.h>

int main(void) {
    char buf[4096];
    FILE *f = fopen("/proc/self/status", "r");
    FILE *o = fopen("/data/local/tmp/b3_child.out", "w");
    if (o) {
        fprintf(o, "CHILD pid=%d uid=%d euid=%d\n", (int)getpid(), (int)getuid(), (int)geteuid());
        if (f) {
            while (fgets(buf, sizeof(buf), f)) fputs(buf, o);
            fclose(f);
        }
        FILE *c = fopen("/proc/self/attr/current", "r");
        if (c) {
            if (fgets(buf, sizeof(buf), c)) fprintf(o, "CHILD ctx=%s", buf);
            fclose(c);
        }
        fclose(o);
    }
    return 0;
}
