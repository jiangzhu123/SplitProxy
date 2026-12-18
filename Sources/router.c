#define _DARWIN_C_SOURCE 1

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <libproc.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/proc_info.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define MAX_PATH_PREFIXES 512
#define MAX_PROC_NAMES 256
#define MAX_HOT_PIDS 32
#define MAX_ACTIVE_CONNS 4096
#define SPLICE_BUF_SIZE 32768
#define UPSTREAM_CONNECT_TIMEOUT_MS 3000

typedef enum {
    MODE_WHITELIST = 0,
    MODE_SMART = 1,
    MODE_GLOBAL = 2,
    MODE_DIRECT = 3
} routing_mode_t;

typedef struct {
    char prefix[PATH_MAX];
    size_t len;
    char app_name[256];
} path_rule_t;

typedef struct {
    uint16_t listen_port;
    bool allow_lan;
    uint16_t proxy_port;
    uint16_t default_port;
    routing_mode_t mode;
    path_rule_t path_prefixes[MAX_PATH_PREFIXES];
    size_t path_prefix_count;
    char proc_names[MAX_PROC_NAMES][256];
    size_t proc_name_count;
} router_config_t;

typedef struct {
    bool active;
    uint16_t upstream_port;
    char process[256];
    char process_path[PROC_PIDPATHINFO_MAXSIZE];
    char app[256];
    bool matched;
} active_conn_t;

typedef struct {
    int client_fd;
    struct sockaddr_storage client_addr;
    uint16_t server_port;
    bool is_v6;
} conn_job_t;

static volatile sig_atomic_t g_stop = 0;
static volatile sig_atomic_t g_reload = 0;

static char g_config_path[PATH_MAX];
static char g_sock_path[PATH_MAX];

static pthread_rwlock_t g_cfg_lock = PTHREAD_RWLOCK_INITIALIZER;
static router_config_t g_cfg;
static struct timespec g_cfg_mtime = {0, 0};
static ino_t g_cfg_ino = 0;

static pthread_mutex_t g_hot_lock = PTHREAD_MUTEX_INITIALIZER;
static pid_t g_hot_pids[MAX_HOT_PIDS];
static size_t g_hot_count = 0;

static pthread_mutex_t g_conn_lock = PTHREAD_MUTEX_INITIALIZER;
static active_conn_t g_conns[MAX_ACTIVE_CONNS];
static int16_t g_port_to_slot[65536];

static int g_v4_listen_fd = -1;
static int g_v6_listen_fd = -1;
static int g_sock_fd = -1;
static uint16_t g_bound_port = 0;
static bool g_bound_allow_lan = false;

static void handle_stop_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static void handle_hup_signal(int sig) {
    (void)sig;
    g_reload = 1;
}

static void raise_nofile_if_low(void) {
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) != 0) {
        return;
    }
    if (rl.rlim_cur < 10240) {
        rlim_t target = 10240;
        if (rl.rlim_max != RLIM_INFINITY && target > rl.rlim_max) {
            target = rl.rlim_max;
        }
        if (target > rl.rlim_cur) {
            rl.rlim_cur = target;
            (void)setrlimit(RLIMIT_NOFILE, &rl);
        }
    }
}

static const char *base_name_of(const char *path) {
    if (!path || !*path) {
        return "";
    }
    const char *slash = strrchr(path, '/');
    return (slash && slash[1] != '\0') ? (slash + 1) : path;
}

static void extract_app_name(const char *prefix, char *out, size_t out_sz) {
    out[0] = '\0';
    if (!prefix || !*prefix || out_sz == 0) {
        return;
    }
    const char *dot_app = strstr(prefix, ".app");
    if (dot_app && dot_app > prefix) {
        const char *p = dot_app;
        while (p > prefix && *(p - 1) != '/') {
            p--;
        }
        size_t len = (size_t)(dot_app - p);
        if (len > 0) {
            if (len >= out_sz) {
                len = out_sz - 1;
            }
            memcpy(out, p, len);
            out[len] = '\0';
            return;
        }
    }
    size_t plen = strlen(prefix);
    while (plen > 0 && prefix[plen - 1] == '/') {
        plen--;
    }
    if (plen == 0) {
        return;
    }
    size_t start = plen;
    while (start > 0 && prefix[start - 1] != '/') {
        start--;
    }
    size_t len = plen - start;
    if (len >= out_sz) {
        len = out_sz - 1;
    }
    memcpy(out, prefix + start, len);
    out[len] = '\0';
}

static void trim_line(char *s) {
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r' || s[len - 1] == ' ' || s[len - 1] == '\t')) {
        s[--len] = '\0';
    }
    char *start = s;
    while (*start == ' ' || *start == '\t') {
        start++;
    }
    if (start != s) {
        memmove(s, start, strlen(start) + 1);
    }
}

static void init_default_config(router_config_t *cfg) {
    memset(cfg, 0, sizeof(*cfg));
    cfg->listen_port = 7897;
    cfg->allow_lan = false;
    cfg->proxy_port = 17897;
    cfg->default_port = 17898;
    cfg->mode = MODE_WHITELIST;
}

static int parse_config_file(const char *path, router_config_t *cfg, struct stat *st_out) {
    struct stat st;
    if (stat(path, &st) != 0) {
        return -1;
    }
    FILE *fp = fopen(path, "r");
    if (!fp) {
        return -1;
    }

    init_default_config(cfg);
    char line[PATH_MAX + 256];
    while (fgets(line, sizeof(line), fp) != NULL) {
        trim_line(line);
        if (line[0] == '\0' || line[0] == '#') {
            continue;
        }
        char *eq = strchr(line, '=');
        if (!eq) {
            continue;
        }
        *eq = '\0';
        char *key = line;
        char *val = eq + 1;
        trim_line(key);
        trim_line(val);

        if (strcmp(key, "listen_port") == 0) {
            long p = strtol(val, NULL, 10);
            if (p >= 1 && p <= 65535) {
                cfg->listen_port = (uint16_t)p;
            }
        } else if (strcmp(key, "allow_lan") == 0) {
            cfg->allow_lan = (strcmp(val, "1") == 0 || strcasecmp(val, "true") == 0);
        } else if (strcmp(key, "proxy_port") == 0) {
            long p = strtol(val, NULL, 10);
            if (p >= 1 && p <= 65535) {
                cfg->proxy_port = (uint16_t)p;
            }
        } else if (strcmp(key, "default_port") == 0) {
            long p = strtol(val, NULL, 10);
            if (p >= 1 && p <= 65535) {
                cfg->default_port = (uint16_t)p;
            }
        } else if (strcmp(key, "mode") == 0) {
            if (strcmp(val, "whitelist") == 0) {
                cfg->mode = MODE_WHITELIST;
            } else if (strcmp(val, "smart") == 0) {
                cfg->mode = MODE_SMART;
            } else if (strcmp(val, "global") == 0) {
                cfg->mode = MODE_GLOBAL;
            } else if (strcmp(val, "direct") == 0) {
                cfg->mode = MODE_DIRECT;
            }
        } else if (strcmp(key, "path_prefix") == 0) {
            if (val[0] != '\0' && cfg->path_prefix_count < MAX_PATH_PREFIXES) {
                path_rule_t *rule = &cfg->path_prefixes[cfg->path_prefix_count];
                snprintf(rule->prefix, sizeof(rule->prefix), "%s", val);
                rule->len = strlen(rule->prefix);
                extract_app_name(rule->prefix, rule->app_name, sizeof(rule->app_name));
                cfg->path_prefix_count++;
            }
        } else if (strcmp(key, "proc_name") == 0) {
            if (val[0] != '\0' && cfg->proc_name_count < MAX_PROC_NAMES) {
                snprintf(cfg->proc_names[cfg->proc_name_count], sizeof(cfg->proc_names[0]), "%s", val);
                cfg->proc_name_count++;
            }
        }
    }
    fclose(fp);
    if (st_out) {
        *st_out = st;
    }
    return 0;
}

static int set_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static int bind_tcp_v4(uint16_t port, bool allow_lan) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    set_nonblock(fd);

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_len = sizeof(addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(allow_lan ? INADDR_ANY : INADDR_LOOPBACK);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    if (listen(fd, 256) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int bind_tcp_v6(uint16_t port, bool allow_lan) {
    int fd = socket(AF_INET6, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &yes, sizeof(yes));
    set_nonblock(fd);

    struct sockaddr_in6 addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin6_len = sizeof(addr);
    addr.sin6_family = AF_INET6;
    addr.sin6_port = htons(port);
    addr.sin6_addr = allow_lan ? in6addr_any : in6addr_loopback;

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    if (listen(fd, 256) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static int bind_unix_sock(const char *path) {
    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof(addr.sun_path)) {
        close(fd);
        errno = ENAMETOOLONG;
        return -1;
    }
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", path);
    unlink(path);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    chmod(path, 0600);
    set_nonblock(fd);
    if (listen(fd, 32) != 0) {
        close(fd);
        unlink(path);
        return -1;
    }
    return fd;
}

static bool rebind_listeners_if_needed(uint16_t port, bool allow_lan) {
    if (g_v4_listen_fd >= 0 && g_bound_port == port && g_bound_allow_lan == allow_lan) {
        return true;
    }

    int old_v4 = g_v4_listen_fd;
    int old_v6 = g_v6_listen_fd;
    uint16_t old_port = g_bound_port;
    bool old_lan = g_bound_allow_lan;

    if (old_v4 >= 0) {
        close(old_v4);
        g_v4_listen_fd = -1;
    }
    if (old_v6 >= 0) {
        close(old_v6);
        g_v6_listen_fd = -1;
    }

    int new_v4 = bind_tcp_v4(port, allow_lan);
    if (new_v4 < 0) {
        fprintf(stderr, "splitproxy-router: failed to bind %s:%u: %s\n",
                allow_lan ? "0.0.0.0" : "127.0.0.1", port, strerror(errno));
        if (old_port > 0) {
            g_v4_listen_fd = bind_tcp_v4(old_port, old_lan);
            g_v6_listen_fd = bind_tcp_v6(old_port, old_lan);
        }
        return false;
    }

    int new_v6 = bind_tcp_v6(port, allow_lan);
    if (new_v6 < 0) {
        fprintf(stderr, "splitproxy-router: warning: failed to bind IPv6 port %u (%s), continuing IPv4 only\n",
                port, strerror(errno));
    }

    g_v4_listen_fd = new_v4;
    g_v6_listen_fd = new_v6;
    g_bound_port = port;
    g_bound_allow_lan = allow_lan;
    return true;
}

static bool reload_config(void) {
    router_config_t *new_cfg = (router_config_t *)malloc(sizeof(router_config_t));
    if (!new_cfg) {
        return false;
    }
    struct stat st;
    if (parse_config_file(g_config_path, new_cfg, &st) != 0) {
        free(new_cfg);
        return false;
    }

    pthread_rwlock_wrlock(&g_cfg_lock);
    memcpy(&g_cfg, new_cfg, sizeof(router_config_t));
    g_cfg_mtime = st.st_mtimespec;
    g_cfg_ino = st.st_ino;
    uint16_t port = g_cfg.listen_port;
    bool allow_lan = g_cfg.allow_lan;
    pthread_rwlock_unlock(&g_cfg_lock);

    free(new_cfg);

    if (!rebind_listeners_if_needed(port, allow_lan)) {
        return false;
    }
    return true;
}

static void check_config_mtime_and_reload(void) {
    struct stat st;
    if (stat(g_config_path, &st) != 0) {
        return;
    }
    if (st.st_ino != g_cfg_ino ||
        st.st_mtimespec.tv_sec != g_cfg_mtime.tv_sec ||
        st.st_mtimespec.tv_nsec != g_cfg_mtime.tv_nsec) {
        (void)reload_config();
    }
}

static void promote_hot_pid(pid_t pid) {
    if (pid <= 0) {
        return;
    }
    pthread_mutex_lock(&g_hot_lock);
    size_t pos = g_hot_count;
    for (size_t i = 0; i < g_hot_count; i++) {
        if (g_hot_pids[i] == pid) {
            pos = i;
            break;
        }
    }
    if (pos == 0 && g_hot_count > 0) {
        pthread_mutex_unlock(&g_hot_lock);
        return;
    }
    if (pos < g_hot_count) {
        memmove(&g_hot_pids[1], &g_hot_pids[0], pos * sizeof(pid_t));
        g_hot_pids[0] = pid;
    } else {
        size_t move_n = (g_hot_count < MAX_HOT_PIDS) ? g_hot_count : (MAX_HOT_PIDS - 1);
        if (move_n > 0) {
            memmove(&g_hot_pids[1], &g_hot_pids[0], move_n * sizeof(pid_t));
        }
        g_hot_pids[0] = pid;
        if (g_hot_count < MAX_HOT_PIDS) {
            g_hot_count++;
        }
    }
    pthread_mutex_unlock(&g_hot_lock);
}

static bool pid_owns_client_socket(
    pid_t pid,
    uint16_t client_port,
    uint16_t server_port,
    bool is_v6,
    const struct in_addr *caddr4,
    const struct in6_addr *caddr6,
    struct proc_fdinfo **fds_buf,
    size_t *fds_cap
) {
    int sz = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
    if (sz <= 0) {
        return false;
    }
    size_t needed = (size_t)sz / sizeof(struct proc_fdinfo) + 16;
    if (needed > *fds_cap) {
        size_t new_cap = needed + 64;
        struct proc_fdinfo *nbuf = (struct proc_fdinfo *)realloc(*fds_buf, new_cap * sizeof(struct proc_fdinfo));
        if (!nbuf) {
            return false;
        }
        *fds_buf = nbuf;
        *fds_cap = new_cap;
    }

    sz = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, *fds_buf, (int)(*fds_cap * sizeof(struct proc_fdinfo)));
    if (sz <= 0) {
        return false;
    }
    size_t n = (size_t)sz / sizeof(struct proc_fdinfo);
    struct proc_fdinfo *fds = *fds_buf;

    for (size_t j = 0; j < n; j++) {
        if (fds[j].proc_fdtype != PROX_FDTYPE_SOCKET) {
            continue;
        }
        struct socket_fdinfo si;
        int r = proc_pidfdinfo(pid, fds[j].proc_fd, PROC_PIDFDSOCKETINFO, &si, sizeof(si));
        if (r != (int)sizeof(si)) {
            continue;
        }
        if (si.psi.soi_kind != SOCKINFO_TCP) {
            continue;
        }
        struct in_sockinfo *ini = &si.psi.soi_proto.pri_tcp.tcpsi_ini;
        uint16_t lport = ntohs((uint16_t)ini->insi_lport);
        uint16_t fport = ntohs((uint16_t)ini->insi_fport);
        if (lport != client_port || fport != server_port) {
            continue;
        }
        if (is_v6) {
            if ((ini->insi_vflag & INI_IPV6) != 0 &&
                memcmp(&ini->insi_laddr.ina_6, caddr6, sizeof(*caddr6)) == 0) {
                return true;
            }
        } else {
            if ((ini->insi_vflag & INI_IPV4) != 0 &&
                ini->insi_laddr.ina_46.i46a_addr4.s_addr == caddr4->s_addr) {
                return true;
            }
        }
    }
    return false;
}

static bool resolve_client_process(
    const struct sockaddr_storage *client_addr,
    uint16_t server_port,
    bool is_v6,
    char *proc_name_out,
    size_t proc_name_sz,
    char *proc_path_out,
    size_t proc_path_sz,
    char *comm_out,
    size_t comm_sz
) {
    proc_name_out[0] = '\0';
    proc_path_out[0] = '\0';
    comm_out[0] = '\0';

    uint16_t client_port = 0;
    struct in_addr caddr4;
    struct in6_addr caddr6;
    memset(&caddr4, 0, sizeof(caddr4));
    memset(&caddr6, 0, sizeof(caddr6));

    if (is_v6) {
        const struct sockaddr_in6 *sa6 = (const struct sockaddr_in6 *)client_addr;
        client_port = ntohs(sa6->sin6_port);
        caddr6 = sa6->sin6_addr;
    } else {
        const struct sockaddr_in *sa4 = (const struct sockaddr_in *)client_addr;
        client_port = ntohs(sa4->sin_port);
        caddr4 = sa4->sin_addr;
    }

    pid_t self_pid = getpid();
    pid_t hot_snap[MAX_HOT_PIDS];
    size_t hot_n = 0;
    pthread_mutex_lock(&g_hot_lock);
    hot_n = g_hot_count;
    if (hot_n > 0) {
        memcpy(hot_snap, g_hot_pids, hot_n * sizeof(pid_t));
    }
    pthread_mutex_unlock(&g_hot_lock);

    size_t fds_cap = 256;
    struct proc_fdinfo *fds_buf = (struct proc_fdinfo *)malloc(fds_cap * sizeof(struct proc_fdinfo));
    if (!fds_buf) {
        return false;
    }

    pid_t found_pid = -1;
    for (size_t i = 0; i < hot_n; i++) {
        pid_t pid = hot_snap[i];
        if (pid <= 0 || pid == self_pid) {
            continue;
        }
        if (pid_owns_client_socket(pid, client_port, server_port, is_v6, &caddr4, &caddr6, &fds_buf, &fds_cap)) {
            found_pid = pid;
            break;
        }
    }

    if (found_pid <= 0) {
        int est = proc_listallpids(NULL, 0);
        if (est > 0) {
            int cap = est * 2 + 256;
            pid_t *pids = (pid_t *)malloc((size_t)cap * sizeof(pid_t));
            if (pids) {
                int count = proc_listallpids(pids, cap * (int)sizeof(pid_t));
                if (count > cap) {
                    count = cap;
                }
                for (int i = 0; i < count; i++) {
                    pid_t pid = pids[i];
                    if (pid <= 0 || pid == self_pid) {
                        continue;
                    }
                    bool already_checked = false;
                    for (size_t k = 0; k < hot_n; k++) {
                        if (hot_snap[k] == pid) {
                            already_checked = true;
                            break;
                        }
                    }
                    if (already_checked) {
                        continue;
                    }
                    if (pid_owns_client_socket(pid, client_port, server_port, is_v6, &caddr4, &caddr6, &fds_buf, &fds_cap)) {
                        found_pid = pid;
                        break;
                    }
                }
                free(pids);
            }
        }
    }

    free(fds_buf);

    if (found_pid <= 0) {
        return false;
    }

    promote_hot_pid(found_pid);

    int path_len = proc_pidpath(found_pid, proc_path_out, (uint32_t)proc_path_sz);
    if (path_len <= 0) {
        proc_path_out[0] = '\0';
    }

    struct proc_bsdinfo bi;
    if (proc_pidinfo(found_pid, PROC_PIDTBSDINFO, 0, &bi, sizeof(bi)) == (int)sizeof(bi)) {
        if (bi.pbi_name[0] != '\0') {
            snprintf(proc_name_out, proc_name_sz, "%s", bi.pbi_name);
        }
        if (bi.pbi_comm[0] != '\0') {
            snprintf(comm_out, comm_sz, "%s", bi.pbi_comm);
        }
    }
    if (proc_name_out[0] == '\0') {
        const char *bn = base_name_of(proc_path_out);
        if (*bn) {
            snprintf(proc_name_out, proc_name_sz, "%s", bn);
        } else if (comm_out[0] != '\0') {
            snprintf(proc_name_out, proc_name_sz, "%s", comm_out);
        }
    }
    return true;
}

static uint16_t decide_target_port(
    const char *proc_name,
    const char *proc_path,
    const char *comm_name,
    char *app_out,
    size_t app_sz,
    bool *matched_out
) {
    app_out[0] = '\0';
    *matched_out = false;
    const char *bn = base_name_of(proc_path);

    pthread_rwlock_rdlock(&g_cfg_lock);
    uint16_t proxy_port = g_cfg.proxy_port;
    uint16_t default_port = g_cfg.default_port;
    routing_mode_t mode = g_cfg.mode;

    bool matched = false;
    if (mode == MODE_WHITELIST || mode == MODE_SMART) {
        if (proc_path[0] != '\0') {
            for (size_t i = 0; i < g_cfg.path_prefix_count; i++) {
                const path_rule_t *rule = &g_cfg.path_prefixes[i];
                if (rule->len > 0 && strncmp(proc_path, rule->prefix, rule->len) == 0) {
                    matched = true;
                    snprintf(app_out, app_sz, "%s", rule->app_name);
                    break;
                }
            }
        }
        if (!matched) {
            for (size_t i = 0; i < g_cfg.proc_name_count; i++) {
                const char *target = g_cfg.proc_names[i];
                if ((proc_name[0] != '\0' && strcmp(proc_name, target) == 0) ||
                    (*bn != '\0' && strcmp(bn, target) == 0) ||
                    (comm_name[0] != '\0' && strcmp(comm_name, target) == 0)) {
                    matched = true;
                    extract_app_name(proc_path, app_out, app_sz);
                    if (app_out[0] == '\0') {
                        snprintf(app_out, app_sz, "%s", target);
                    }
                    break;
                }
            }
        }
    }
    pthread_rwlock_unlock(&g_cfg_lock);

    *matched_out = matched;
    return matched ? proxy_port : default_port;
}

static bool is_loopback_client(const struct sockaddr_storage *addr, bool is_v6) {
    if (is_v6) {
        const struct sockaddr_in6 *sa6 = (const struct sockaddr_in6 *)addr;
        return IN6_IS_ADDR_LOOPBACK(&sa6->sin6_addr) != 0;
    }
    const struct sockaddr_in *sa4 = (const struct sockaddr_in *)addr;
    return (ntohl(sa4->sin_addr.s_addr) >> 24) == 127;
}

static int connect_upstream_loopback(uint16_t port, uint16_t *local_port_out) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    int yes = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &yes, sizeof(yes));
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &yes, sizeof(yes));
    set_nonblock(fd);

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_len = sizeof(dst);
    dst.sin_family = AF_INET;
    dst.sin_port = htons(port);
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    int rc = connect(fd, (struct sockaddr *)&dst, sizeof(dst));
    if (rc != 0) {
        if (errno != EINPROGRESS) {
            close(fd);
            return -1;
        }
        struct pollfd pfd = {fd, POLLOUT, 0};
        int prc = poll(&pfd, 1, UPSTREAM_CONNECT_TIMEOUT_MS);
        if (prc <= 0) {
            close(fd);
            return -1;
        }
        int err = 0;
        socklen_t elen = sizeof(err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) != 0 || err != 0) {
            close(fd);
            return -1;
        }
    }

    struct sockaddr_in laddr;
    socklen_t llen = sizeof(laddr);
    if (getsockname(fd, (struct sockaddr *)&laddr, &llen) == 0) {
        *local_port_out = ntohs(laddr.sin_port);
    } else {
        *local_port_out = 0;
    }
    return fd;
}

static void register_active_conn(
    uint16_t upstream_port,
    const char *proc_name,
    const char *proc_path,
    const char *app_name,
    bool matched
) {
    if (upstream_port == 0) {
        return;
    }
    pthread_mutex_lock(&g_conn_lock);
    for (int i = 0; i < MAX_ACTIVE_CONNS; i++) {
        if (!g_conns[i].active) {
            g_conns[i].active = true;
            g_conns[i].upstream_port = upstream_port;
            snprintf(g_conns[i].process, sizeof(g_conns[i].process), "%s", proc_name);
            snprintf(g_conns[i].process_path, sizeof(g_conns[i].process_path), "%s", proc_path);
            snprintf(g_conns[i].app, sizeof(g_conns[i].app), "%s", app_name);
            g_conns[i].matched = matched;
            g_port_to_slot[upstream_port] = (int16_t)i;
            break;
        }
    }
    pthread_mutex_unlock(&g_conn_lock);
}

static void unregister_active_conn(uint16_t upstream_port) {
    if (upstream_port == 0) {
        return;
    }
    pthread_mutex_lock(&g_conn_lock);
    int16_t slot = g_port_to_slot[upstream_port];
    if (slot >= 0 && slot < MAX_ACTIVE_CONNS &&
        g_conns[slot].active && g_conns[slot].upstream_port == upstream_port) {
        g_conns[slot].active = false;
        g_port_to_slot[upstream_port] = -1;
    }
    pthread_mutex_unlock(&g_conn_lock);
}

typedef struct {
    int fd;
    uint8_t buf[SPLICE_BUF_SIZE];
    size_t len;
    size_t off;
    bool eof_read;
    bool shutdown_peer_sent;
} pipe_side_t;

static void splice_bidirectional(int client_fd, int upstream_fd) {
    pipe_side_t a;
    pipe_side_t b;
    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));
    a.fd = client_fd;
    b.fd = upstream_fd;

    while (!g_stop) {
        if (a.eof_read && a.len == 0 && !b.shutdown_peer_sent) {
            shutdown(b.fd, SHUT_WR);
            b.shutdown_peer_sent = true;
        }
        if (b.eof_read && b.len == 0 && !a.shutdown_peer_sent) {
            shutdown(a.fd, SHUT_WR);
            a.shutdown_peer_sent = true;
        }
        if (a.eof_read && b.eof_read && a.len == 0 && b.len == 0) {
            break;
        }

        struct pollfd pfds[2];
        pfds[0].fd = a.fd;
        pfds[0].events = 0;
        pfds[0].revents = 0;
        if (!a.eof_read && a.len == 0) {
            pfds[0].events |= POLLIN;
        }
        if (b.len > 0) {
            pfds[0].events |= POLLOUT;
        }

        pfds[1].fd = b.fd;
        pfds[1].events = 0;
        pfds[1].revents = 0;
        if (!b.eof_read && b.len == 0) {
            pfds[1].events |= POLLIN;
        }
        if (a.len > 0) {
            pfds[1].events |= POLLOUT;
        }

        if (pfds[0].events == 0 && pfds[1].events == 0) {
            break;
        }

        int prc = poll(pfds, 2, 1000);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (prc == 0) {
            continue;
        }

        if ((pfds[0].revents & (POLLERR | POLLNVAL)) || (pfds[1].revents & (POLLERR | POLLNVAL))) {
            break;
        }

        /* Flush pending b -> a before reading more */
        if (b.len > 0 && (pfds[0].revents & (POLLOUT | POLLHUP))) {
            while (b.off < b.len) {
                ssize_t w = write(a.fd, b.buf + b.off, b.len - b.off);
                if (w > 0) {
                    b.off += (size_t)w;
                } else if (w < 0 && errno == EINTR) {
                    continue;
                } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    break;
                } else {
                    a.eof_read = true;
                    b.eof_read = true;
                    a.len = a.off = 0;
                    b.len = b.off = 0;
                    break;
                }
            }
            if (b.off == b.len) {
                b.len = 0;
                b.off = 0;
            }
        }

        /* Flush pending a -> b */
        if (a.len > 0 && (pfds[1].revents & (POLLOUT | POLLHUP))) {
            while (a.off < a.len) {
                ssize_t w = write(b.fd, a.buf + a.off, a.len - a.off);
                if (w > 0) {
                    a.off += (size_t)w;
                } else if (w < 0 && errno == EINTR) {
                    continue;
                } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                    break;
                } else {
                    a.eof_read = true;
                    b.eof_read = true;
                    a.len = a.off = 0;
                    b.len = b.off = 0;
                    break;
                }
            }
            if (a.off == a.len) {
                a.len = 0;
                a.off = 0;
            }
        }

        if (!a.eof_read && a.len == 0 && (pfds[0].revents & (POLLIN | POLLHUP))) {
            ssize_t r = read(a.fd, a.buf, sizeof(a.buf));
            if (r > 0) {
                a.len = (size_t)r;
                a.off = 0;
                /* Eager non-blocking write attempt to minimize latency */
                while (a.off < a.len) {
                    ssize_t w = write(b.fd, a.buf + a.off, a.len - a.off);
                    if (w > 0) {
                        a.off += (size_t)w;
                    } else if (w < 0 && errno == EINTR) {
                        continue;
                    } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                        break;
                    } else {
                        a.eof_read = true;
                        b.eof_read = true;
                        a.len = a.off = 0;
                        break;
                    }
                }
                if (a.off == a.len) {
                    a.len = 0;
                    a.off = 0;
                }
            } else if (r == 0) {
                a.eof_read = true;
            } else if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
                a.eof_read = true;
            }
        }

        if (!b.eof_read && b.len == 0 && (pfds[1].revents & (POLLIN | POLLHUP))) {
            ssize_t r = read(b.fd, b.buf, sizeof(b.buf));
            if (r > 0) {
                b.len = (size_t)r;
                b.off = 0;
                while (b.off < b.len) {
                    ssize_t w = write(a.fd, b.buf + b.off, b.len - b.off);
                    if (w > 0) {
                        b.off += (size_t)w;
                    } else if (w < 0 && errno == EINTR) {
                        continue;
                    } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                        break;
                    } else {
                        a.eof_read = true;
                        b.eof_read = true;
                        b.len = b.off = 0;
                        break;
                    }
                }
                if (b.off == b.len) {
                    b.len = 0;
                    b.off = 0;
                }
            } else if (r == 0) {
                b.eof_read = true;
            } else if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) {
                b.eof_read = true;
            }
        }
    }
}

static void *conn_worker(void *arg) {
    conn_job_t job = *(conn_job_t *)arg;
    free(arg);

    int yes = 1;
    setsockopt(job.client_fd, IPPROTO_TCP, TCP_NODELAY, &yes, sizeof(yes));
    setsockopt(job.client_fd, SOL_SOCKET, SO_KEEPALIVE, &yes, sizeof(yes));
    set_nonblock(job.client_fd);

    char proc_name[256] = {0};
    char proc_path[PROC_PIDPATHINFO_MAXSIZE] = {0};
    char comm_name[256] = {0};
    char app_name[256] = {0};
    bool matched = false;
    uint16_t target_port = 0;

    if (is_loopback_client(&job.client_addr, job.is_v6)) {
        (void)resolve_client_process(
            &job.client_addr,
            job.server_port,
            job.is_v6,
            proc_name,
            sizeof(proc_name),
            proc_path,
            sizeof(proc_path),
            comm_name,
            sizeof(comm_name)
        );
        target_port = decide_target_port(
            proc_name, proc_path, comm_name, app_name, sizeof(app_name), &matched
        );
    } else {
        pthread_rwlock_rdlock(&g_cfg_lock);
        target_port = g_cfg.default_port;
        pthread_rwlock_unlock(&g_cfg_lock);
        snprintf(proc_name, sizeof(proc_name), "LAN");
    }

    uint16_t upstream_local_port = 0;
    int upstream_fd = connect_upstream_loopback(target_port, &upstream_local_port);
    if (upstream_fd < 0) {
        close(job.client_fd);
        return NULL;
    }

    if (proc_name[0] != '\0' || proc_path[0] != '\0') {
        register_active_conn(upstream_local_port, proc_name, proc_path, app_name, matched);
    }

    splice_bidirectional(job.client_fd, upstream_fd);

    unregister_active_conn(upstream_local_port);
    close(upstream_fd);
    close(job.client_fd);
    return NULL;
}

static void spawn_conn_thread(int client_fd, const struct sockaddr_storage *addr, uint16_t server_port, bool is_v6) {
    conn_job_t *job = (conn_job_t *)malloc(sizeof(conn_job_t));
    if (!job) {
        close(client_fd);
        return;
    }
    job->client_fd = client_fd;
    job->client_addr = *addr;
    job->server_port = server_port;
    job->is_v6 = is_v6;

    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&attr, 256 * 1024);

    pthread_t tid;
    if (pthread_create(&tid, &attr, conn_worker, job) != 0) {
        pthread_attr_destroy(&attr);
        free(job);
        close(client_fd);
        return;
    }
    pthread_attr_destroy(&attr);
}

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} strbuf_t;

static bool sb_append(strbuf_t *sb, const char *s, size_t n) {
    if (sb->len + n + 1 > sb->cap) {
        size_t new_cap = sb->cap == 0 ? 4096 : sb->cap * 2;
        while (new_cap < sb->len + n + 1) {
            new_cap *= 2;
        }
        char *nd = (char *)realloc(sb->data, new_cap);
        if (!nd) {
            return false;
        }
        sb->data = nd;
        sb->cap = new_cap;
    }
    memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
    return true;
}

static bool sb_append_cstr(strbuf_t *sb, const char *s) {
    return sb_append(sb, s, strlen(s));
}

static bool sb_append_json_str(strbuf_t *sb, const char *s) {
    if (!sb_append(sb, "\"", 1)) {
        return false;
    }
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        unsigned char ch = *p;
        if (ch == '"' || ch == '\\') {
            char esc[2] = {'\\', (char)ch};
            if (!sb_append(sb, esc, 2)) {
                return false;
            }
        } else if (ch == '\n') {
            if (!sb_append(sb, "\\n", 2)) {
                return false;
            }
        } else if (ch == '\r') {
            if (!sb_append(sb, "\\r", 2)) {
                return false;
            }
        } else if (ch == '\t') {
            if (!sb_append(sb, "\\t", 2)) {
                return false;
            }
        } else if (ch < 0x20) {
            char esc[7];
            snprintf(esc, sizeof(esc), "\\u%04x", (unsigned int)ch);
            if (!sb_append(sb, esc, 6)) {
                return false;
            }
        } else {
            if (!sb_append(sb, (const char *)&ch, 1)) {
                return false;
            }
        }
    }
    return sb_append(sb, "\"", 1);
}

static bool write_all(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w > 0) {
            off += (size_t)w;
        } else if (w < 0 && errno == EINTR) {
            continue;
        } else if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            struct pollfd pfd = {fd, POLLOUT, 0};
            if (poll(&pfd, 1, 500) <= 0) {
                return false;
            }
        } else {
            return false;
        }
    }
    return true;
}

static void handle_control_client(int cfd) {
    int flags = fcntl(cfd, F_GETFL, 0);
    if (flags >= 0) {
        fcntl(cfd, F_SETFL, flags & ~O_NONBLOCK);
    }
    struct timeval tv = {0, 500000};
    setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    char req[128];
    ssize_t n = read(cfd, req, sizeof(req) - 1);
    if (n <= 0) {
        close(cfd);
        return;
    }
    req[n] = '\0';
    trim_line(req);

    if (strcmp(req, "PING") == 0) {
        (void)write_all(cfd, "PONG\n", 5);
    } else if (strcmp(req, "RELOAD") == 0) {
        if (reload_config()) {
            (void)write_all(cfd, "OK\n", 3);
        } else {
            (void)write_all(cfd, "ERR\n", 4);
        }
    } else if (strcmp(req, "CONNS") == 0) {
        strbuf_t sb = {NULL, 0, 0};
        sb_append_cstr(&sb, "{");
        bool first = true;

        pthread_mutex_lock(&g_conn_lock);
        for (int i = 0; i < MAX_ACTIVE_CONNS; i++) {
            if (!g_conns[i].active) {
                continue;
            }
            if (!first) {
                sb_append_cstr(&sb, ",");
            }
            first = false;
            char key[16];
            snprintf(key, sizeof(key), "\"%u\":{", (unsigned int)g_conns[i].upstream_port);
            sb_append_cstr(&sb, key);
            sb_append_cstr(&sb, "\"process\":");
            sb_append_json_str(&sb, g_conns[i].process);
            sb_append_cstr(&sb, ",\"processPath\":");
            sb_append_json_str(&sb, g_conns[i].process_path);
            sb_append_cstr(&sb, ",\"app\":");
            sb_append_json_str(&sb, g_conns[i].app);
            sb_append_cstr(&sb, ",\"matched\":");
            sb_append_cstr(&sb, g_conns[i].matched ? "true}" : "false}");
        }
        pthread_mutex_unlock(&g_conn_lock);

        sb_append_cstr(&sb, "}\n");
        if (sb.data) {
            (void)write_all(cfd, sb.data, sb.len);
            free(sb.data);
        }
    } else {
        (void)write_all(cfd, "ERR unknown command\n", 20);
    }
    close(cfd);
}

static void accept_all_tcp(int listen_fd, uint16_t server_port, bool is_v6) {
    for (;;) {
        struct sockaddr_storage addr;
        socklen_t alen = sizeof(addr);
        int cfd = accept(listen_fd, (struct sockaddr *)&addr, &alen);
        if (cfd < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        spawn_conn_thread(cfd, &addr, server_port, is_v6);
    }
}

int main(int argc, char **argv) {
    g_config_path[0] = '\0';
    g_sock_path[0] = '\0';

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) {
            snprintf(g_config_path, sizeof(g_config_path), "%s", argv[++i]);
        } else if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) {
            snprintf(g_sock_path, sizeof(g_sock_path), "%s", argv[++i]);
        }
    }

    if (g_config_path[0] == '\0' || g_sock_path[0] == '\0') {
        fprintf(stderr, "Usage: %s --config <router.conf> --sock <router.sock>\n", argv[0]);
        return 2;
    }

    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa_stop;
    memset(&sa_stop, 0, sizeof(sa_stop));
    sa_stop.sa_handler = handle_stop_signal;
    sigaction(SIGINT, &sa_stop, NULL);
    sigaction(SIGTERM, &sa_stop, NULL);

    struct sigaction sa_hup;
    memset(&sa_hup, 0, sizeof(sa_hup));
    sa_hup.sa_handler = handle_hup_signal;
    sigaction(SIGHUP, &sa_hup, NULL);

    raise_nofile_if_low();
    for (int i = 0; i < 65536; i++) {
        g_port_to_slot[i] = -1;
    }
    init_default_config(&g_cfg);

    if (!reload_config()) {
        fprintf(stderr, "splitproxy-router: failed initial config/bind using %s\n", g_config_path);
        return 1;
    }

    g_sock_fd = bind_unix_sock(g_sock_path);
    if (g_sock_fd < 0) {
        fprintf(stderr, "splitproxy-router: failed to bind unix socket %s: %s\n",
                g_sock_path, strerror(errno));
        if (g_v4_listen_fd >= 0) close(g_v4_listen_fd);
        if (g_v6_listen_fd >= 0) close(g_v6_listen_fd);
        return 1;
    }

    fprintf(stdout, "splitproxy-router listening on %s:%u\n",
            g_bound_allow_lan ? "0.0.0.0" : "127.0.0.1", (unsigned int)g_bound_port);
    fflush(stdout);

    while (!g_stop) {
        if (g_reload) {
            g_reload = 0;
            (void)reload_config();
        } else {
            check_config_mtime_and_reload();
        }

        struct pollfd pfds[3];
        nfds_t nfds = 0;
        int idx_v4 = -1, idx_v6 = -1, idx_sock = -1;

        if (g_v4_listen_fd >= 0) {
            idx_v4 = (int)nfds;
            pfds[nfds].fd = g_v4_listen_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        if (g_v6_listen_fd >= 0) {
            idx_v6 = (int)nfds;
            pfds[nfds].fd = g_v6_listen_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }
        if (g_sock_fd >= 0) {
            idx_sock = (int)nfds;
            pfds[nfds].fd = g_sock_fd;
            pfds[nfds].events = POLLIN;
            pfds[nfds].revents = 0;
            nfds++;
        }

        int prc = poll(pfds, nfds, 250);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        if (prc == 0) {
            continue;
        }

        if (idx_v4 >= 0 && (pfds[idx_v4].revents & POLLIN)) {
            accept_all_tcp(g_v4_listen_fd, g_bound_port, false);
        }
        if (idx_v6 >= 0 && (pfds[idx_v6].revents & POLLIN)) {
            accept_all_tcp(g_v6_listen_fd, g_bound_port, true);
        }
        if (idx_sock >= 0 && (pfds[idx_sock].revents & POLLIN)) {
            for (;;) {
                int cfd = accept(g_sock_fd, NULL, NULL);
                if (cfd < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    break;
                }
                handle_control_client(cfd);
            }
        }
    }

    if (g_v4_listen_fd >= 0) close(g_v4_listen_fd);
    if (g_v6_listen_fd >= 0) close(g_v6_listen_fd);
    if (g_sock_fd >= 0) close(g_sock_fd);
    unlink(g_sock_path);
    return 0;
}
