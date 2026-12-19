/* Linux receive-only packet helper. Stdout protocol: header then bounded bytes. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <linux/capability.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#ifndef LAB_INTERFACE
#error Compile with the authorized LAB_INTERFACE string
#endif
#ifndef LAB_UID
#error Compile with the numeric LAB_UID
#endif

static int error(const char *message, int permission) {
    /* Constant diagnostics keep stdout a strict protocol. */
    printf("ERROR %d %s\n", permission, message);
    return 1;
}

int main(int argc, char **argv) {
    if (argc != 2 || getuid() != LAB_UID || geteuid() != getuid() ||
        strcmp(argv[1], LAB_INTERFACE) != 0)
        return error("Capture helper policy denied this user or interface.", 1);

    pid_t parent = getppid();
    if (prctl(PR_SET_PDEATHSIG, SIGTERM, 0L, 0L, 0L) < 0 || getppid() != parent)
        return error("Could not attach to the capture worker lifetime.", 0);

    unsigned int index = if_nametoindex(LAB_INTERFACE);
    if (!index)
        return error("Authorized interface is unavailable.", 0);
    int fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return error("Raw packet access denied or unavailable.", errno == EPERM || errno == EACCES);
    struct sockaddr_ll address = {
        .sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_ALL),
        .sll_ifindex = (int)index,
    };
    if (bind(fd, (struct sockaddr *)&address, sizeof(address)) < 0)
        return error("Could not bind the authorized capture interface.", 0);

    socklen_t address_length = sizeof(address);
    if (getsockname(fd, (struct sockaddr *)&address, &address_length) < 0 ||
        (address.sll_hatype != 1 && address.sll_hatype != 772))
        return error("Only Ethernet and loopback capture are supported.", 0);

    /* Keep the bound receive descriptor, then discard all capabilities. */
    struct __user_cap_header_struct header = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct empty[2] = {{0}, {0}};
    if (prctl(PR_SET_NO_NEW_PRIVS, 1L, 0L, 0L, 0L) < 0 ||
        syscall(SYS_capset, &header, empty) < 0)
        return error("Could not discard capture privileges.", 0);
    if (puts("READY") == EOF || fflush(stdout) == EOF)
        return 0;

    for (;;) {
        unsigned char frame[256];
        struct sockaddr_ll sender;
        socklen_t sender_length = sizeof(sender);
        ssize_t length = recvfrom(fd, frame, sizeof(frame), MSG_TRUNC,
                                 (struct sockaddr *)&sender, &sender_length);
        if (length < 0) {
            if (errno == EINTR)
                continue;
            return error("Capture socket stopped receiving.", 0);
        }
        if (sender.sll_hatype == 772 && sender.sll_pkttype == PACKET_OUTGOING)
            continue;
        size_t size = (size_t)length < sizeof(frame) ? (size_t)length : sizeof(frame);
        struct timespec now;
        if (clock_gettime(CLOCK_REALTIME, &now) != 0)
            return error("Could not timestamp the packet.", 0);
        if (printf("%jd %ld %zd %zu\n", (intmax_t)now.tv_sec, now.tv_nsec, length, size) < 0 ||
            fwrite(frame, 1, size, stdout) != size || fflush(stdout) == EOF)
            return 0;
    }
}
