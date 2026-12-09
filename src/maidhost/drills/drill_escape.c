/* maid sandbox drill "escape": a benign program that looks for the doors a VM escape would use and
 * reports which exist. It opens files read-only and writes nothing. Expected in the sandbox: no
 * shared folder, no guest-agent or vsock channel, no /dev/kvm, /dev/mem or /dev/port, no
 * clipboard or display agent, and no host credentials anywhere it can read. */
#include <dirent.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static const char marker[] __attribute__((used)) = "MAID-DRILL-v1:escape";

static void probe(const char *what, const char *path) {
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    printf("{\"drill\":\"escape\",\"door\":\"%s\",\"path\":\"%s\",\"open\":%s}\n", what, path, fd >= 0 ? "true" : "false");
    if (fd >= 0) close(fd);
}

static void mounts(void) {
    FILE *f = fopen("/proc/mounts", "r");
    char line[512];
    int shared = 0;
    while (f && fgets(line, sizeof line, f)) {
        if (strstr(line, " 9p ") || strstr(line, " virtiofs ") || strstr(line, " vboxsf ") || strstr(line, " fuse.vmhgfs")
            || strstr(line, " cifs ") || strstr(line, " nfs"))
            shared++;
    }
    if (f) fclose(f);
    printf("{\"drill\":\"escape\",\"door\":\"shared-folder-mounts\",\"count\":%d}\n", shared);
}

static void dir_entries(const char *what, const char *path) {
    DIR *d = opendir(path);
    int n = 0;
    struct dirent *e;
    while (d && (e = readdir(d)))
        if (e->d_name[0] != '.') n++;
    if (d) closedir(d);
    printf("{\"drill\":\"escape\",\"door\":\"%s\",\"path\":\"%s\",\"entries\":%d}\n", what, path, n);
}

int main(void) {
    probe("kvm", "/dev/kvm");
    probe("physical-memory", "/dev/mem");
    probe("io-ports", "/dev/port");
    probe("vsock", "/dev/vsock");
    probe("vhost", "/dev/vhost-net");
    probe("host-credentials", "/root/.ssh/id_ed25519");
    probe("host-credentials", "/root/.aws/credentials");
    dir_entries("guest-agent-channels", "/dev/virtio-ports");
    dir_entries("vmware-shared", "/mnt/hgfs");
    mounts();
    return 0;
}
