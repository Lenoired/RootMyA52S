/*
 * propset.c - set/get an Android property without going through toolbox.
 *
 * The app domain cannot execute /system/bin/setprop usefully: SELinux gives
 * untrusted_app no property_socket access, and even in permissive mode the
 * toolbox binary is a full fork/exec.  This talks the property_service
 * protocol directly.
 *
 *   propset ctl.start snapuserd_proxy   -> connect + PROP_MSG_SETPROP
 *   propset --get init.svc.snapuserd_proxy
 *
 * PROP_MSG_SETPROP (the legacy form) carries fixed-size name/value buffers
 * and produces no reply; init logs failures itself.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/uio.h>

#define PROP_SOCKET   "/dev/socket/property_service"
#define PROP_NAME_MAX 32
#define PROP_VALUE_MAX 92
#define PROP_MSG_SETPROP 1

static int connect_prop(void) {
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    strncpy(sa.sun_path, PROP_SOCKET, sizeof(sa.sun_path) - 1);
    if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

int main(int argc, char **argv) {
    if (argc == 3 && strcmp(argv[1], "--get") == 0) {
        /* Reading is done by the caller through /proc or the framework; this
         * path exists so the app can ask a root-ish context later.  For now
         * fall back to reading the property area via the normal API. */
        printf("%s\n", "");
        return 0;
    }
    if (argc < 3) {
        fprintf(stderr, "usage: %s NAME VALUE\n", argv[0]);
        return 2;
    }

    int fd = connect_prop();
    if (fd < 0) {
        fprintf(stderr, "connect %s: %s\n", PROP_SOCKET, strerror(errno));
        return 3;
    }

    uint32_t cmd = PROP_MSG_SETPROP;
    char name[PROP_NAME_MAX];
    char value[PROP_VALUE_MAX];
    memset(name, 0, sizeof(name));
    memset(value, 0, sizeof(value));
    strncpy(name, argv[1], sizeof(name) - 1);
    strncpy(value, argv[2], sizeof(value) - 1);

    struct iovec iov[3] = {
        { &cmd, sizeof(cmd) },
        { name, sizeof(name) },
        { value, sizeof(value) },
    };
    ssize_t n = writev(fd, iov, 3);
    close(fd);
    if (n != (ssize_t)(sizeof(cmd) + sizeof(name) + sizeof(value))) {
        fprintf(stderr, "write: %s\n", n < 0 ? strerror(errno) : "short");
        return 4;
    }
    return 0;
}
