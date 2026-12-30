/* UMH test helper: root/kernel-domain probe of ksud/libksud paths. */
#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
#include <dirent.h>
#include <errno.h>
#include <sys/stat.h>
int main(int argc, char **argv) {
    const char *path = argc > 1 ? argv[1] : "/data/local/tmp/umh_test_marker.txt";
    char ctx[128] = "?";
    int cf = open("/proc/self/attr/current", O_RDONLY);
    if (cf >= 0) { int n = read(cf, ctx, sizeof(ctx)-1); close(cf); if (n > 0) { ctx[n] = 0; char *nl = strchr(ctx, '\n'); if (nl) *nl = 0; } }
    FILE *f = fopen(path, "w");
    if (!f) return 1;
    fprintf(f, "UMH_TEST_OK pid=%d uid=%d euid=%d ctx=%s\n", (int)getpid(), (int)getuid(), (int)geteuid(), ctx);
    struct stat st;
    fprintf(f, "ksud /data/adb/ksud exists=%d xok=%d\n", stat("/data/adb/ksud", &st) == 0, access("/data/adb/ksud", X_OK) == 0);
    DIR *d = opendir("/data/app");
    if (!d) { fprintf(f, "opendir /data/app failed errno=%d\n", errno); fclose(f); return 0; }
    struct dirent *de; int cnt = 0, ok = 0, fail = 0, found = 0;
    while ((de = readdir(d))) {
        if (de->d_name[0] == '.') continue;
        cnt++;
        char lvl[512]; snprintf(lvl, sizeof(lvl), "/data/app/%s", de->d_name);
        DIR *d2 = opendir(lvl);
        if (!d2) { if (fail < 3) fprintf(f, "opendir %s failed errno=%d\n", lvl, errno); fail++; continue; }
        ok++;
        struct dirent *de2;
        while ((de2 = readdir(d2))) {
            if (de2->d_name[0] == '.') continue;
            if (strstr(de2->d_name, "fina") || strstr(de2->d_name, "ksu") || strstr(de2->d_name, "Kernel")) {
                found++;
                fprintf(f, "MATCH %s/%s\n", lvl, de2->d_name);
                char p[1024];
                snprintf(p, sizeof(p), "%s/%s/lib/arm64/libksud.so", lvl, de2->d_name);
                if (stat(p, &st) == 0) fprintf(f, "  libksud arm64 size=%ld xok=%d\n", (long)st.st_size, access(p, X_OK) == 0);
                snprintf(p, sizeof(p), "%s/%s/lib/arm64-v8a/libksud.so", lvl, de2->d_name);
                if (stat(p, &st) == 0) fprintf(f, "  libksud arm64-v8a size=%ld xok=%d\n", (long)st.st_size, access(p, X_OK) == 0);
                snprintf(p, sizeof(p), "%s/%s/base.apk", lvl, de2->d_name);
                if (stat(p, &st) == 0) fprintf(f, "  base.apk size=%ld\n", (long)st.st_size);
            }
        }
        closedir(d2);
    }
    closedir(d);
    fprintf(f, "app dirs: readdir=%d ok=%d fail=%d matches=%d\n", cnt, ok, fail, found);
    fprintf(f, "UMH_TEST_DONE\n");
    fclose(f);
    return 0;
}
