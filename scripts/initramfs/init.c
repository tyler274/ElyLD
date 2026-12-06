// PID 1 for the ElyLD boot loop. Every binary in the initramfs is linked by
// ElyLD. This runs each program listed in /etc/elyld-tests, checks it
// printed its expected line and exited 0, then prints the serial marker and
// powers off. scripts/boot-test.sh greps the console for the marker.
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#define MARKER_OK "ELYLD-BOOT-OK"
#define MARKER_FAIL "ELYLD-BOOT-FAIL"

static void power_off(void) {
    sync();
    reboot(RB_POWER_OFF);
    for (;;) pause();
}

static int run_one(const char *path, const char *expect) {
    int fds[2];
    if (pipe(fds) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        dup2(fds[1], 1);
        close(fds[0]);
        close(fds[1]);
        char *argv[] = {(char *)path, NULL};
        char *envp[] = {"PATH=/bin", NULL};
        execve(path, argv, envp);
        _exit(127);
    }
    close(fds[1]);
    char out[4096];
    size_t len = 0;
    ssize_t n;
    while ((n = read(fds[0], out + len, sizeof(out) - 1 - len)) > 0) {
        len += (size_t)n;
        if (len == sizeof(out) - 1) break;
    }
    out[len] = 0;
    close(fds[0]);
    int status;
    if (waitpid(pid, &status, 0) != pid) return -1;
    fputs(out, stdout);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        printf("elyld-init: %s exited with status 0x%x\n", path, status);
        return -1;
    }
    if (!strstr(out, expect)) {
        printf("elyld-init: %s did not print '%s'\n", path, expect);
        return -1;
    }
    return 0;
}

int main(void) {
    mkdir("/proc", 0755);
    mkdir("/dev", 0755);
    mount("proc", "/proc", "proc", 0, NULL);
    mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
    int console = open("/dev/console", O_RDWR);
    if (console >= 0) {
        dup2(console, 0);
        dup2(console, 1);
        dup2(console, 2);
    }
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("elyld-init: pid %d\n", (int)getpid());

    FILE *list = fopen("/etc/elyld-tests", "r");
    if (!list) {
        printf("elyld-init: no /etc/elyld-tests (errno %d)\n" MARKER_FAIL "\n", errno);
        power_off();
    }
    // Each line: <path> <expected stdout substring>
    char line[512];
    int failures = 0, ran = 0;
    while (fgets(line, sizeof(line), list)) {
        line[strcspn(line, "\n")] = 0;
        if (!line[0] || line[0] == '#') continue;
        char *expect = strchr(line, ' ');
        if (!expect) continue;
        *expect++ = 0;
        printf("elyld-init: running %s\n", line);
        ran++;
        if (run_one(line, expect) != 0) failures++;
    }
    fclose(list);

    if (ran > 0 && failures == 0) {
        printf("elyld-init: %d programs passed\n" MARKER_OK "\n", ran);
    } else {
        printf("elyld-init: %d of %d programs failed\n" MARKER_FAIL "\n", failures, ran);
    }
    power_off();
}
