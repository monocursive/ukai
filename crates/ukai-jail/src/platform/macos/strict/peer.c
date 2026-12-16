/* Client side of an accepted, live IPv4 loopback connection. This runs on
 * the proxy thread, never the ES handler. No process-wide or port-only
 * search: inspect only the exact pinned agent. Require both endpoints to
 * remain established and bracket the inspection with pidversion checks.
 * This is a descriptor ownership check, not a TCP peer audit token. It
 * relies on the separate fork and replacement exec prohibitions. */
#include <libproc.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/socket.h>

static bool established(int fd) {
    struct tcp_connection_info info = {0};
    socklen_t len = sizeof(info);
    return getsockopt(fd, IPPROTO_TCP, TCP_CONNECTION_INFO, &info, &len) == 0 &&
           len >= sizeof(info.tcpi_state) && info.tcpi_state == TSI_S_ESTABLISHED;
}

bool ukai_agent_owns_loopback(int fd, const uint32_t words[8]) {
    audit_token_t token;
    for (int i = 0; i < 8; ++i) token.val[i] = words[i];
    pid_t pid = (pid_t)token.val[5];
    char path[PROC_PIDPATHINFO_MAXSIZE]; /* Only the token-checked result matters. */
    struct sockaddr_in local, remote;
    socklen_t len = sizeof(local);
    if (pid <= 1 || getsockname(fd, (struct sockaddr *)&local, &len) ||
        len != sizeof(local) || local.sin_family != AF_INET ||
        getpeername(fd, (struct sockaddr *)&remote, &len) ||
        len != sizeof(remote) || remote.sin_family != AF_INET ||
        local.sin_addr.s_addr != htonl(INADDR_LOOPBACK) ||
        remote.sin_addr.s_addr != htonl(INADDR_LOOPBACK) ||
        remote.sin_port == local.sin_port || !established(fd) ||
        proc_pidpath_audittoken(&token, path, sizeof(path)) <= 0) return false;

    struct proc_fdinfo fds[4096];
    int size = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, sizeof(fds));
    if (size <= 0 || size >= (int)sizeof(fds) || size % sizeof(*fds)) return false;
    for (int i = 0; i < size / (int)sizeof(*fds); ++i) {
        struct socket_fdinfo info;
        if (fds[i].proc_fdtype != PROX_FDTYPE_SOCKET ||
            proc_pidfdinfo(pid, fds[i].proc_fd, PROC_PIDFDSOCKETINFO, &info, sizeof(info))
                != sizeof(info)) continue;
        const struct socket_info *s = &info.psi;
        if (s->soi_kind != SOCKINFO_TCP || s->soi_protocol != IPPROTO_TCP ||
            s->soi_type != SOCK_STREAM || !(s->soi_state & SOI_S_ISCONNECTED) ||
            s->soi_proto.pri_tcp.tcpsi_state != TSI_S_ESTABLISHED) continue;
        const struct in_sockinfo *ip = &s->soi_proto.pri_tcp.tcpsi_ini;
        if (ip->insi_vflag == INI_IPV4 &&
            ip->insi_laddr.ina_46.i46a_addr4.s_addr == remote.sin_addr.s_addr &&
            ip->insi_faddr.ina_46.i46a_addr4.s_addr == local.sin_addr.s_addr &&
            ip->insi_lport == remote.sin_port && ip->insi_fport == local.sin_port)
            return proc_pidpath_audittoken(&token, path, sizeof(path)) > 0 && established(fd);
    }
    return false;
}
