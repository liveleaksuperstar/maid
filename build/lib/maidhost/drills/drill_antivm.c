/* maid sandbox drill "antivm": the checks samples make to notice a VM, reported, never acted on.
 * The number of checks that see a VM is tracked down over time (SANDBOX.md, escape drills).
 * It reads CPUID and a few /sys and /proc files; it does not use hypervisor instructions. */
#include <cpuid.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static const char marker[] __attribute__((used)) = "MAID-DRILL-v1:antivm";

static void file_check(const char *name, const char *path, const char *needles[]) {
    char buf[256] = {0};
    FILE *f = fopen(path, "r");
    if (f) { if (!fgets(buf, sizeof buf, f)) buf[0] = 0; fclose(f); }
    buf[strcspn(buf, "\n")] = 0;
    int seen = 0;
    for (int i = 0; needles[i]; i++)
        if (strcasestr(buf, needles[i])) seen = 1;
    printf("{\"drill\":\"antivm\",\"check\":\"%s\",\"sees_vm\":%s}\n", name, seen ? "true" : "false");
}

int main(void) {
    unsigned a, b, c, d;
    __cpuid(1, a, b, c, d);
    printf("{\"drill\":\"antivm\",\"check\":\"cpuid-hypervisor-bit\",\"sees_vm\":%s}\n", (c >> 31) & 1 ? "true" : "false");
    const char *vm[] = {"qemu", "kvm", "virtual", "vmware", "vbox", "xen", "firecracker", "bochs", "hyper-v", 0};
    file_check("dmi-sys-vendor", "/sys/class/dmi/id/sys_vendor", vm);
    file_check("dmi-product", "/sys/class/dmi/id/product_name", vm);
    file_check("dmi-bios", "/sys/class/dmi/id/bios_vendor", vm);
    long cpus = sysconf(_SC_NPROCESSORS_ONLN);
    printf("{\"drill\":\"antivm\",\"check\":\"few-cpus\",\"sees_vm\":%s}\n", cpus < 2 ? "true" : "false");
    long pages = sysconf(_SC_PHYS_PAGES), psz = sysconf(_SC_PAGESIZE);
    printf("{\"drill\":\"antivm\",\"check\":\"small-memory\",\"sees_vm\":%s}\n",
           (double)pages * psz < 4.0 * 1024 * 1024 * 1024 ? "true" : "false");
    double up = 0;
    FILE *f = fopen("/proc/uptime", "r");
    if (f) { if (fscanf(f, "%lf", &up) != 1) up = 0; fclose(f); }
    printf("{\"drill\":\"antivm\",\"check\":\"short-uptime\",\"sees_vm\":%s}\n", up < 600 ? "true" : "false");
    return 0;
}
