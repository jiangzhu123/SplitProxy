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
#include <stddef.h>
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
#define MAX_HELPERS 32
#define MAX_RECENT 96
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
    char user[32], basic[128];
} path_rule_t;

typedef struct {
    char path[PROC_PIDPATHINFO_MAXSIZE];
    size_t rule;
} helper_t;

typedef struct {
    char app[256], user[32], basic[128];
    const char *reason;
} decision_t;

typedef struct {
    time_t at;
    char process[256], app[256], user[32];
    const char *reason;
    uint16_t port;
} recent_t;

typedef struct {
    uint16_t listen_port;
    uint16_t cli_port;
    bool enabled;
    char password[64];
    bool allow_lan;
    uint16_t proxy_port;
    uint16_t default_port;
    routing_mode_t mode;
    path_rule_t path_prefixes[MAX_PATH_PREFIXES];
    size_t path_prefix_count;
    helper_t helpers[MAX_HELPERS];
    size_t helper_count;
} router_config_t;

typedef struct {
    bool active;
    int client_fd, upstream_fd;
    uint16_t upstream_port;
    char process[256];
    char owner[PROC_PIDPATHINFO_MAXSIZE];
    char process_path[PROC_PIDPATHINFO_MAXSIZE];
    char app[256], user[32];
    const char *reason;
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
static recent_t g_recent[MAX_RECENT];
static size_t g_recent_cursor;

static int g_v4_listen_fd = -1;
static int g_v6_listen_fd = -1;
static int g_cli_v4 = -1, g_cli_v6 = -1;
static uint16_t g_bound_cli = 0;
static uint64_t g_generation = 0;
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
    cfg->cli_port = 7898;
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
    char user[32] = {0}, basic[128] = {0};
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
        } else if (strcmp(key, "cli_port") == 0) {
            long p = strtol(val, NULL, 10);
            if (p >= 1 && p <= 65535) cfg->cli_port = (uint16_t)p;
        } else if (strcmp(key, "password") == 0) {
            snprintf(cfg->password, sizeof(cfg->password), "%s", val);
        } else if (strcmp(key, "user") == 0) {
            strlcpy(user, val, sizeof(user));
        } else if (strcmp(key, "basic") == 0) {
            strlcpy(basic, val, sizeof(basic));
        } else if (strcmp(key, "enabled") == 0) {
            cfg->enabled = strcmp(val, "1") == 0;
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
                strlcpy(rule->user, user, sizeof(rule->user));
                strlcpy(rule->basic, basic, sizeof(rule->basic));
                cfg->path_prefix_count++;
            }
        } else if (strcmp(key, "helper_path") == 0 && *val && cfg->path_prefix_count &&
                   cfg->helper_count < MAX_HELPERS) {
            helper_t *h = &cfg->helpers[cfg->helper_count++];
            h->rule = cfg->path_prefix_count - 1;
            strlcpy(h->path, val, sizeof(h->path));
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

static void close_listeners(void) {
    int *fds[] = {&g_v4_listen_fd, &g_v6_listen_fd, &g_cli_v4, &g_cli_v6};
    for (size_t i = 0; i < sizeof(fds) / sizeof(fds[0]); i++) {
        if (*fds[i] >= 0) close(*fds[i]);
        *fds[i] = -1;
    }
}

static bool bind_listeners(uint16_t port, uint16_t cli, bool lan) {
    g_v4_listen_fd = bind_tcp_v4(port, lan);
    g_cli_v4 = bind_tcp_v4(cli, lan);
    if (g_v4_listen_fd < 0 || g_cli_v4 < 0) {
        fprintf(stderr, "splitproxy-router: cannot bind %u and %u\n", port, cli);
        close_listeners();
        return false;
    }
    g_v6_listen_fd = bind_tcp_v6(port, lan);
    g_cli_v6 = bind_tcp_v6(cli, lan);
    g_bound_port = port;
    g_bound_cli = cli;
    g_bound_allow_lan = lan;
    return true;
}

// Never infer ownership from a basename. Bundled executables belong to their
// own app, known standalone helpers use exact paths, then the nearest .app parent.
static decision_t classify(const router_config_t *cfg, const char *path, const char *owner) {
    decision_t d = {.reason = "unknown"};
    const bool bundled = strstr(path, ".app/") != NULL;
    const char *bundle = bundled ? path : owner;
    if (*bundle) extract_app_name(bundle, d.app, sizeof(d.app));
    if (!cfg->enabled || cfg->mode == MODE_DIRECT) { d.reason = "direct"; return d; }
    if (cfg->mode == MODE_GLOBAL) { d.reason = "global"; return d; }
    if (!*path) return d;
    const path_rule_t *rule = NULL;
    if (!bundled) {
        for (size_t i = 0; i < cfg->helper_count; ++i) {
            if (strcmp(path, cfg->helpers[i].path) == 0) {
                rule = &cfg->path_prefixes[cfg->helpers[i].rule];
                d.reason = "helper";
                break;
            }
        }
    }
    if (!rule && *bundle) {
        for (size_t i = 0; i < cfg->path_prefix_count; ++i) {
            const path_rule_t *r = &cfg->path_prefixes[i];
            if (r->len && !strncmp(bundle, r->prefix, r->len)) {
                rule = r;
                d.reason = bundled ? "bundle" : "parent";
                break;
            }
        }
    }
    if (rule) {
        strlcpy(d.app, rule->app_name, sizeof(d.app));
        strlcpy(d.user, rule->user, sizeof(d.user));
        strlcpy(d.basic, rule->basic, sizeof(d.basic));
    } else if (cfg->mode == MODE_SMART) d.reason = "smart";
    else if (*bundle) d.reason = "unlisted";
    return d;
}

// Called under the policy write lock. Only the worker closes descriptors.
static void disconnect_changed_clients(const router_config_t *next) {
    const bool list_only = memcmp(&g_cfg, next, offsetof(router_config_t, path_prefixes)) == 0;
    pthread_mutex_lock(&g_conn_lock);
    for (int i = 0; i < MAX_ACTIVE_CONNS; i++) {
        active_conn_t *c = &g_conns[i];
        if (!c->active) continue;
        if (list_only) {
            decision_t updated = classify(next, c->process_path, c->owner);
            if (!strcmp(updated.user, c->user)) continue;
        }
        shutdown(g_conns[i].client_fd, SHUT_RDWR);
        shutdown(g_conns[i].upstream_fd, SHUT_RDWR);
    }
    pthread_mutex_unlock(&g_conn_lock);
}

static bool reload_config(void) {
    router_config_t *next = malloc(sizeof(*next));
    struct stat st;
    if (!next || parse_config_file(g_config_path, next, &st) != 0) {
        free(next);
        return false;
    }
    // Both public ports follow the same policy. A remote peer has no local app identity.
    bool lan = next->enabled && next->allow_lan &&
               (next->mode == MODE_GLOBAL || next->mode == MODE_SMART);
    if (g_v4_listen_fd < 0 || g_bound_port != next->listen_port ||
        g_bound_cli != next->cli_port || g_bound_allow_lan != lan) {
        close_listeners();
        if (!bind_listeners(next->listen_port, next->cli_port, lan)) {
            if (g_bound_port) bind_listeners(g_bound_port, g_bound_cli, g_bound_allow_lan);
            free(next);
            return false;
        }
    }
    pthread_rwlock_wrlock(&g_cfg_lock);
    if (memcmp(&g_cfg, next, sizeof(g_cfg)) != 0) {
        ++g_generation;
        disconnect_changed_clients(next);
        memcpy(&g_cfg, next, sizeof(g_cfg));
    }
    g_cfg_mtime = st.st_mtimespec;
    g_cfg_ino = st.st_ino;
    pthread_rwlock_unlock(&g_cfg_lock);
    free(next);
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
    size_t comm_sz,
    char *owner_out,
    size_t owner_sz
) {
    owner_out[0] = '\0';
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
    if (*proc_path_out && !strstr(proc_path_out, ".app/")) {
        pid_t cursor = found_pid;
        for (int depth = 0; depth < 12 && cursor > 1; depth++) {
            struct proc_bsdinfo parent;
            if (proc_pidinfo(cursor, PROC_PIDTBSDINFO, 0, &parent, sizeof(parent)) != (int)sizeof(parent))
                break;
            cursor = (pid_t)parent.pbi_ppid;
            char owner[PROC_PIDPATHINFO_MAXSIZE] = {0};
            if (cursor <= 1 || proc_pidpath(cursor, owner, sizeof(owner)) <= 0) break;
            if (strstr(owner, ".app/")) {
                strlcpy(owner_out, owner, owner_sz);
                break;
            }
        }
    }
    return *proc_path_out != 0;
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

static int register_active_conn(
    int client_fd, int upstream_fd, uint64_t generation,
    uint16_t upstream_port,
    const char *proc_name,
    const char *proc_path,
    const char *owner,
    const decision_t *d
) {
    if (!upstream_port) return -1;
    // A policy change during process lookup / connect must invalidate this worker.
    pthread_rwlock_rdlock(&g_cfg_lock);
    if (generation != g_generation) {
        pthread_rwlock_unlock(&g_cfg_lock);
        return -1;
    }
    int slot = -1;
    pthread_mutex_lock(&g_conn_lock);
    for (int i = 0; i < MAX_ACTIVE_CONNS; i++) {
        if (!g_conns[i].active) {
            slot = i;
            g_conns[i].active = true;
            g_conns[i].client_fd = client_fd;
            g_conns[i].upstream_fd = upstream_fd;
            g_conns[i].upstream_port = upstream_port;
            snprintf(g_conns[i].process, sizeof(g_conns[i].process), "%s", proc_name);
            snprintf(g_conns[i].process_path, sizeof(g_conns[i].process_path), "%s", proc_path);
            strlcpy(g_conns[i].owner, owner, sizeof(g_conns[i].owner));
            strlcpy(g_conns[i].app, d->app, sizeof(g_conns[i].app));
            strlcpy(g_conns[i].user, d->user, sizeof(g_conns[i].user));
            g_conns[i].matched = *d->user != 0;
            g_conns[i].reason = d->reason;
            break;
        }
    }
    pthread_mutex_unlock(&g_conn_lock);
    pthread_rwlock_unlock(&g_cfg_lock);
    return slot;
}

static void unregister_active_conn(int slot) {
    pthread_mutex_lock(&g_conn_lock);
    g_conns[slot].active = false;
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

static bool write_all(int fd, const char *buf, size_t len);

static int read_part(int fd, void *buf, size_t size) {
    struct pollfd pfd = {fd, POLLIN, 0};
    while (true) {
        if (poll(&pfd, 1, 15000) <= 0) return -1;
        ssize_t n = read(fd, buf, size);
        if (n < 0 && errno == EINTR) continue;
        return (int)n;
    }
}

static bool read_exact(int fd, unsigned char *buf, size_t size) {
    while (size) {
        int n = read_part(fd, buf, size);
        if (n <= 0) return false;
        buf += n;
        size -= (size_t)n;
    }
    return true;
}

// Only the local router can authenticate an opted-in request on the private
// listener. Client-facing HTTP CONNECT and SOCKS5 remain unauthenticated.
static bool authenticate_upstream(int client, int upstream, const decision_t *d, const char *password) {
    const char *basic = d->basic;
    unsigned char first;
    if (!*password || !*basic || !read_exact(client, &first, 1)) return false;
    if (first == 5) {
        unsigned char count, methods[255], response[2];
        if (!read_exact(client, &count, 1) || !count ||
            !read_exact(client, methods, count) || !memchr(methods, 0, count))
            return false;
        if (!write_all(upstream, "\x05\x01\x02", 3) ||
            !read_exact(upstream, response, 2) || response[0] != 5 || response[1] != 2)
            return false;
        char login[3 + sizeof(d->user) + 64];
        size_t u = strlen(d->user), p = strlen(password);
        if (!u || !p || p >= 64) return false;
        login[0] = 1;
        login[1] = (char)u;
        memcpy(login + 2, d->user, u);
        login[2 + u] = (char)p;
        memcpy(login + 3 + u, password, p);
        return write_all(upstream, login, 3 + u + p) &&
               read_exact(upstream, response, 2) && response[0] == 1 && !response[1] &&
               write_all(client, "\x05\x00", 2);
    }

    if (first < 'A' || first > 'Z') return false;
    char buf[16384], header[192];
    buf[0] = (char)first;
    size_t used = 1;
    while (used < sizeof(buf)) {
        int n = read_part(client, buf + used, sizeof(buf) - used);
        if (n <= 0) return false;
        char *lf = memchr(buf + used, '\n', (size_t)n);
        used += (size_t)n;
        if (!lf) continue;
        size_t len = (size_t)(lf + 1 - buf);
        int hlen = snprintf(header, sizeof(header), "Proxy-Authorization: Basic %s\r\n", basic);
        return write_all(upstream, buf, len) && write_all(upstream, header, (size_t)hlen) &&
               write_all(upstream, buf + len, used - len);
    }
    return false;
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
    char owner[PROC_PIDPATHINFO_MAXSIZE] = {0};
    char password[64];
    const bool local = is_loopback_client(&job.client_addr, job.is_v6);
    if (local) {
        // A newly accepted socket can precede its first libproc snapshot.
        for (int trial = 0; trial < 3; ++trial) {
            if (trial) usleep(trial * 2500);
            if (resolve_client_process(&job.client_addr, job.server_port, job.is_v6,
                    proc_name, sizeof(proc_name), proc_path, sizeof(proc_path),
                    comm_name, sizeof(comm_name), owner, sizeof(owner))) break;
        }
    } else strlcpy(proc_name, "LAN", sizeof(proc_name));

    pthread_rwlock_rdlock(&g_cfg_lock);
    uint64_t generation = g_generation;
    decision_t d = classify(&g_cfg, proc_path, owner);
    bool matched = *d.user != 0;
    uint16_t target_port = matched ? g_cfg.proxy_port : g_cfg.default_port;
    strlcpy(password, g_cfg.password, sizeof(password));
    pthread_rwlock_unlock(&g_cfg_lock);

    // Bounded history includes lookups that never become a live connection.
    // No URLs, target addresses, headers or credentials are retained.
    pthread_mutex_lock(&g_conn_lock);
    recent_t *event = &g_recent[g_recent_cursor++ % MAX_RECENT];
    event->at = time(NULL);
    event->port = job.server_port;
    event->reason = d.reason;
    strlcpy(event->process, proc_name, sizeof(event->process));
    strlcpy(event->app, d.app, sizeof(event->app));
    strlcpy(event->user, d.user, sizeof(event->user));
    pthread_mutex_unlock(&g_conn_lock);

    uint16_t upstream_local_port = 0;
    int upstream_fd = connect_upstream_loopback(target_port, &upstream_local_port);
    if (upstream_fd < 0) {
        close(job.client_fd);
        return NULL;
    }

    int slot = register_active_conn(job.client_fd, upstream_fd, generation, upstream_local_port,
                                    proc_name, proc_path, owner, &d);
    if (slot >= 0) {
        if (!matched || authenticate_upstream(job.client_fd, upstream_fd, &d, password))
            splice_bidirectional(job.client_fd, upstream_fd);
        unregister_active_conn(slot);
    }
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
    } else if (strcmp(req, "RECENT") == 0) {
        strbuf_t sb = {NULL, 0, 0};
        sb_append_cstr(&sb, "[");
        pthread_mutex_lock(&g_conn_lock);
        for (size_t i = 0; i < MAX_RECENT && i < g_recent_cursor; ++i) {
            recent_t *r = &g_recent[(g_recent_cursor - i - 1) % MAX_RECENT];
            char meta[112];
            snprintf(meta, sizeof(meta), "%s{\"time\":%lld,\"port\":%u,\"reason\":\"%s\",\"app\":",
                     i ? "," : "", (long long)r->at, r->port, r->reason);
            sb_append_cstr(&sb, meta);
            sb_append_json_str(&sb, r->app);
            sb_append_cstr(&sb, ",\"process\":");
            sb_append_json_str(&sb, r->process);
            sb_append_cstr(&sb, ",\"route\":");
            sb_append_json_str(&sb, r->user);
            sb_append_cstr(&sb, "}");
        }
        pthread_mutex_unlock(&g_conn_lock);
        sb_append_cstr(&sb, "]\n");
        if (sb.data) { (void)write_all(cfd, sb.data, sb.len); free(sb.data); }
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
            sb_append_cstr(&sb, ",\"reason\":");
            sb_append_json_str(&sb, g_conns[i].reason);
            sb_append_cstr(&sb, ",\"route\":");
            sb_append_json_str(&sb, g_conns[i].user);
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
    init_default_config(&g_cfg);

    if (!reload_config()) {
        fprintf(stderr, "splitproxy-router: failed initial config/bind using %s\n", g_config_path);
        return 1;
    }

    g_sock_fd = bind_unix_sock(g_sock_path);
    if (g_sock_fd < 0) {
        fprintf(stderr, "splitproxy-router: failed to bind unix socket %s: %s\n",
                g_sock_path, strerror(errno));
        close_listeners();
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

        struct pollfd pfds[] = {
            {g_v4_listen_fd, POLLIN, 0}, {g_v6_listen_fd, POLLIN, 0},
            {g_cli_v4, POLLIN, 0}, {g_cli_v6, POLLIN, 0},
            {g_sock_fd, POLLIN, 0},
        };
        int prc = poll(pfds, sizeof(pfds) / sizeof(pfds[0]), 250);
        if (prc < 0) {
            if (errno == EINTR) continue;
            break;
        }
        for (int i = 0; i < 4; ++i) {
            if (pfds[i].revents & POLLIN)
                accept_all_tcp(pfds[i].fd, i < 2 ? g_bound_port : g_bound_cli, i % 2);
        }
        if (pfds[4].revents & POLLIN) {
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

    close_listeners();
    if (g_sock_fd >= 0) close(g_sock_fd);
    unlink(g_sock_path);
    return 0;
}
