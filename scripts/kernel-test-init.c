// PID 1 for the disposable Firecracker microVM. Run each kselftest in a fresh process.
#include <stdio.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv) {
    setbuf(stdout, NULL);
    if (getpid() != 1 || argc < 2)
        return 1;
    if (mount("proc", "/proc", "proc", 0, NULL)) {
        perror("mount proc");
        return 1;
    }
    for (int i = 1; i < argc; ++i) {
        printf("RUN %s\n", argv[i]);
        pid_t pid = fork();
        if (pid == 0) {
            execl(argv[i], argv[i], (char *)NULL);
            perror(argv[i]);
            _exit(127);
        }
        int status;
        if (pid < 0 || waitpid(pid, &status, 0) != pid ||
            !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
            printf("FAIL %s\n", argv[i]);
            return 1;
        }
        printf("PASS %s\n", argv[i]);
    }
    puts("ELYLD KSELFTEST COMPLETE");
    reboot(RB_AUTOBOOT);
    return 1;
}
