#include "dns.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <curl/curl.h>

#include "conev.h"
#include "error.h"
#include "extend.h"
#include "proxy.h"

#ifdef _WIN32
    #include <winsock2.h>
    #include <ws2tcpip.h>
    #define close(fd) closesocket(fd)
#else
    #include <arpa/inet.h>
    #include <fcntl.h>
    #include <netdb.h>
    #include <netinet/in.h>
    #include <sys/socket.h>
    #include <unistd.h>
    #ifdef __linux__
        #include <sys/uio.h>
    #endif
#endif

#define DNS_PLAIN_PORT 53
#define DNS_ENCRYPTED_PORT 443
#define DNS_TIMEOUT_MS 5000
#define DNS_CONNECT_TIMEOUT_MS 4000
#define DNS_DOT_RETRY_MS 500
#define DNS_MAX_MESSAGE 65535
#define DNS_MAX_FIELD 256

enum dns_upstream_type {
    DNS_UP_PLAIN,
    DNS_UP_DOH,
    DNS_UP_DOT,
};

enum dns_ingress_type {
    DNS_INGRESS_SOCKS,
    DNS_INGRESS_TRANSPARENT,
};

struct dns_endpoint {
    enum dns_upstream_type type;
    char host[DNS_MAX_FIELD];
    uint16_t port;
    bool fronted;
    char front[DNS_MAX_FIELD];
    bool pinned;
    union sockaddr_u pin;
    union sockaddr_u target;
    struct addr_list cands;
    bool insecure;
    char url[800];
    char host_header[320];
};

struct dns_resolve;

struct dns_query {
    struct dns_query *next;
    uint16_t upstream_id;
    uint16_t client_id;
    enum dns_upstream_type transport;
    enum dns_ingress_type ingress;
    union sockaddr_u client;
    union sockaddr_u dst;
    int ifindex;
    struct eval *client_ev;
    struct dns_resolve *res;
    unsigned char *msg;
    size_t msg_len;
    size_t sent;
    uint64_t deadline;
    CURL *easy;
    unsigned char *resp;
    size_t resp_len;
    size_t resp_cap;
};

struct dns_curl_sock {
    curl_socket_t fd;
    CURL *easy;
    struct eval *ev;
    bool raw;
    struct dns_curl_sock *next;
};

struct dns_dot_conn {
    CURL *easy;
    curl_socket_t fd;
    bool connecting;
    bool connected;
    bool wanted;
    uint64_t retry_at;
    unsigned char in[65536 * 2];
    size_t in_len;
};

static struct dns_endpoint endpoint;
static bool configured;
static bool bypass = true;

static struct poolhd *dns_pool;
static struct eval *timer_ev;
static struct eval *socks_listener;
static CURLM *multi;
static struct curl_slist *doh_headers;
static char socks_url[64];
static uint16_t socks_port;
static uint16_t id_seq;

static struct dns_query *queries;
static struct dns_curl_sock *socks;

static void resolve_query_done(struct dns_query *q,
        const unsigned char *data, size_t n);

static int plain_fd = -1;
static struct eval *plain_ev;

static int transparent_fd = -1;
static struct eval *transparent_ev;

static struct dns_dot_conn dot;
static bool curl_ready;
static bool shutting_down;

static uint16_t read_be16(const unsigned char *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static void write_be16(unsigned char *p, uint16_t v)
{
    p[0] = (unsigned char)(v >> 8);
    p[1] = (unsigned char)(v & 0xff);
}

static uint64_t dns_time_ms(void)
{
#ifdef _WIN32
    FILETIME t;
    GetSystemTimeAsFileTime(&t);
    return ((((uint64_t)t.dwHighDateTime) << 32) | t.dwLowDateTime) / 10000;
#else
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)(t.tv_nsec / 1000000);
#endif
}

static int dns_nb_socket(int domain, int type)
{
#ifdef __linux__
    int fd = socket(domain, type | SOCK_NONBLOCK, 0);
#else
    int fd = socket(domain, type, 0);
#endif
    if (fd < 0) {
        uniperror("socket");
        return -1;
    }
#ifdef _WIN32
    unsigned long mode = 1;
    if (ioctlsocket(fd, FIONBIO, &mode) < 0) {
        uniperror("ioctlsocket");
        close(fd);
        return -1;
    }
#elif !defined(__linux__)
    if (fcntl(fd, F_SETFL, O_NONBLOCK) < 0) {
        uniperror("fcntl");
        close(fd);
        return -1;
    }
#endif
    return fd;
}

static bool is_ip_literal(const char *s, size_t n, union sockaddr_u *out)
{
    char tmp[128];
    union sockaddr_u addr;

    if (n == 0 || n >= sizeof(tmp)) {
        return false;
    }
    memcpy(tmp, s, n);
    tmp[n] = 0;

    memset(&addr, 0, sizeof(addr));
    if (inet_pton(AF_INET, tmp, &addr.in.sin_addr) == 1) {
        addr.in.sin_family = AF_INET;
        if (out) *out = addr;
        return true;
    }
    if (inet_pton(AF_INET6, tmp, &addr.in6.sin6_addr) == 1) {
        addr.in6.sin6_family = AF_INET6;
        if (out) *out = addr;
        return true;
    }
    return false;
}

static bool valid_domain(const char *s, size_t n)
{
    size_t label = 0;

    if (n == 0 || n > 253) {
        return false;
    }
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (c == '.') {
            if (label == 0) return false;
            label = 0;
            continue;
        }
        if (!(isalnum((unsigned char)c) || c == '-' || c == '_')) {
            return false;
        }
        if (++label > 63) {
            return false;
        }
    }
    return label > 0;
}

static bool parse_port(const char *s, size_t n, uint16_t *port)
{
    char tmp[16];
    char *end = 0;
    long val;

    if (n == 0 || n >= sizeof(tmp)) {
        return false;
    }
    memcpy(tmp, s, n);
    tmp[n] = 0;
    if (!isdigit((unsigned char)tmp[0])) {
        return false;
    }
    val = strtol(tmp, &end, 10);
    if (!end || *end || val <= 0 || val > 65535) {
        return false;
    }
    *port = (uint16_t)val;
    return true;
}

struct field {
    char *p;
    size_t n;
    bool bracketed;
};

static int split_fields(char *s, struct field *f, int max)
{
    int cnt = 0;
    bool bracket = false;
    char *start = s;

    if (max < 1) {
        return -1;
    }
    f[0].p = s;
    f[0].n = 0;
    f[0].bracketed = false;

    for (char *c = s; ; c++) {
        if (*c == '[') {
            if (bracket) return -1;
            bracket = true;
        }
        else if (*c == ']') {
            if (!bracket) return -1;
            bracket = false;
        }
        else if ((*c == ':' && !bracket) || *c == 0) {
            bool last = *c == 0;
            size_t n = (size_t)(c - start);

            if (n >= 2 && start[0] == '[' && start[n - 1] == ']') {
                start++;
                n -= 2;
                f[cnt].bracketed = true;
            }
            f[cnt].p = start;
            f[cnt].n = n;
            cnt++;
            if (last) {
                break;
            }
            if (cnt >= max) {
                return -1;
            }
            start = c + 1;
        }
    }
    if (bracket) {
        return -1;
    }
    return cnt;
}

static void copy_field(char *dst, size_t size, const struct field *f)
{
    size_t n = f->n < size - 1 ? f->n : size - 1;
    memcpy(dst, f->p, n);
    dst[n] = 0;
}

static int parse_plain_endpoint(const char *str, const char **err)
{
    const char *host = str;
    const char *port = 0;
    char host_buf[128];
    size_t host_len;
    union sockaddr_u addr;

    if (strstr(str, "://")) {
        *err = "unknown scheme (expected IP[:port], https:// or tls://)";
        return -1;
    }
    if (!*str) {
        *err = "missing upstream address";
        return -1;
    }

    if (*str == '[') {
        const char *end = strchr(str + 1, ']');
        if (!end) {
            *err = "missing closing ']'";
            return -1;
        }
        host = str + 1;
        host_len = (size_t)(end - host);
        if (end[1] == ':') {
            port = end + 2;
        }
        else if (end[1]) {
            *err = "unexpected characters after ']'";
            return -1;
        }
    }
    else if (is_ip_literal(str, strlen(str), &addr)) {
        host_len = strlen(str);
    }
    else {
        const char *colon = strrchr(str, ':');
        if (!colon) {
            *err = "missing port separator";
            return -1;
        }
        host = str;
        host_len = (size_t)(colon - str);
        port = colon + 1;
    }

    if (host_len == 0 || host_len >= sizeof(host_buf)) {
        *err = "invalid host";
        return -1;
    }
    memcpy(host_buf, host, host_len);
    host_buf[host_len] = 0;

    if (!is_ip_literal(host_buf, host_len, &addr)) {
        *err = "plain DNS upstream must be an IP address (use https:// or tls:// for host names)";
        return -1;
    }

    endpoint.type = DNS_UP_PLAIN;
    endpoint.port = DNS_PLAIN_PORT;
    if (port && !parse_port(port, strlen(port), &endpoint.port)) {
        *err = "invalid port";
        return -1;
    }
    copy_field(endpoint.host, sizeof(endpoint.host),
        &(struct field){ .p = host_buf, .n = host_len });
    return 0;
}

static int parse_encrypted_endpoint(const char *str, bool dot, const char **err)
{
    char buffer[DNS_MAX_FIELD * 4 + 8];
    struct field fields[5];
    union sockaddr_u addr;
    int nf;

    if (*str == 0) {
        *err = "missing host";
        return -1;
    }
    if (strlen(str) >= sizeof(buffer)) {
        *err = "endpoint is too long";
        return -1;
    }
    strcpy(buffer, str);

    nf = split_fields(buffer, fields, 4);
    if (nf < 0) {
        *err = "too many fields, unmatched brackets or invalid separator";
        return -1;
    }
    if (nf < 1 || fields[0].n == 0) {
        *err = "missing host";
        return -1;
    }
    if (is_ip_literal(fields[0].p, fields[0].n, &addr)) {
        /* Numeric host, keep the literal for SNI/Host. */
    }
    else if (!valid_domain(fields[0].p, fields[0].n)) {
        *err = "invalid host name";
        return -1;
    }

    endpoint.type = dot ? DNS_UP_DOT : DNS_UP_DOH;
    endpoint.port = DNS_ENCRYPTED_PORT;
    endpoint.fronted = false;
    endpoint.pinned = false;
    copy_field(endpoint.host, sizeof(endpoint.host), &fields[0]);

    if (nf >= 2 && fields[1].n) {
        if (!parse_port(fields[1].p, fields[1].n, &endpoint.port)) {
            *err = "invalid port";
            return -1;
        }
    }
    if (nf >= 3 && fields[2].n) {
        if (!valid_domain(fields[2].p, fields[2].n)) {
            *err = "invalid front domain";
            return -1;
        }
        endpoint.fronted = true;
        copy_field(endpoint.front, sizeof(endpoint.front), &fields[2]);
    }
    else if (nf == 3) {
        *err = "empty front domain field";
        return -1;
    }
    if (nf >= 4) {
        if (fields[3].n == 0) {
            *err = "empty pinned address field";
            return -1;
        }
        if (!is_ip_literal(fields[3].p, fields[3].n, &endpoint.pin)) {
            *err = "pinned address must be an IPv4 or IPv6 literal";
            return -1;
        }
        endpoint.pinned = true;
    }
    return 0;
}

int dns_config_parse(const char *arg, const char **err)
{
    static const char *bad = "invalid DNS endpoint";
    struct dns_endpoint tmp;

    if (!arg || !*arg) {
        *err = "missing upstream address";
        return -1;
    }
    if (configured) {
        *err = "only one --dns endpoint may be specified";
        return -1;
    }

    memset(&tmp, 0, sizeof(tmp));
    struct dns_endpoint saved = endpoint;
    endpoint = tmp;
    *err = bad;

    if (!strncmp(arg, "https://", 8)) {
        if (parse_encrypted_endpoint(arg + 8, false, err)) {
            endpoint = saved;
            return -1;
        }
    }
    else if (!strncmp(arg, "tls://", 6)) {
        if (parse_encrypted_endpoint(arg + 6, true, err)) {
            endpoint = saved;
            return -1;
        }
    }
    else if (parse_plain_endpoint(arg, err)) {
        endpoint = saved;
        return -1;
    }

    configured = true;
    return 0;
}

bool dns_configured(void)
{
    return configured;
}

void dns_set_bypass(bool enabled)
{
    bypass = enabled;
}

bool dns_bypass_enabled(void)
{
    return bypass;
}

static bool is_dns_query(const unsigned char *b, size_t n)
{
    if (n < 12 || n > DNS_MAX_MESSAGE) {
        return false;
    }
    if (b[2] & 0x80) {
        return false;
    }
    if ((b[2] & 0x78) != 0) {
        return false;
    }
    return read_be16(b + 4) != 0;
}

static bool is_dns_response(const unsigned char *b, size_t n)
{
    if (n < 12) {
        return false;
    }
    return (b[2] & 0x80) != 0;
}

static int resolve_target(void)
{
    struct addr_list *list = &endpoint.cands;

    list->count = 0;
    list->idx = 0;

    if (endpoint.pinned) {
        list->addrs[0] = endpoint.pin;
        list->count = 1;
    }
    else if (!is_ip_literal(endpoint.host, strlen(endpoint.host),
                &list->addrs[0])) {
        struct addrinfo hints = { 0 }, *res = 0;
        char port[8];
        int rc;

        snprintf(port, sizeof(port), "%u", endpoint.port);
        hints.ai_family = params.ipv6 ? AF_UNSPEC : AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_flags = AI_ADDRCONFIG;

        rc = getaddrinfo(endpoint.host, port, &hints, &res);
        if (rc || !res) {
            LOG(LOG_E, "dns: cannot resolve %s: %s\n",
                endpoint.host, gai_strerror(rc));
            return -1;
        }
        for (struct addrinfo *a = res;
                a && list->count < ADDR_LIST_MAX; a = a->ai_next) {
            if (SA_SIZE(a->ai_addr) > sizeof(union sockaddr_u)) {
                continue;
            }
            memset(&list->addrs[list->count], 0, sizeof(union sockaddr_u));
            memcpy(&list->addrs[list->count], a->ai_addr,
                SA_SIZE(a->ai_addr));
            list->count++;
        }
        freeaddrinfo(res);
        if (!list->count) {
            LOG(LOG_E, "dns: no usable addresses for %s\n",
                endpoint.host);
            return -1;
        }
    }
    else {
        list->count = 1;
    }

    for (int i = 0; i < list->count; i++) {
        if (list->addrs[i].sa.sa_family == AF_INET) {
            list->addrs[i].in.sin_port = htons(endpoint.port);
        }
        else if (list->addrs[i].sa.sa_family == AF_INET6) {
            list->addrs[i].in6.sin6_port = htons(endpoint.port);
        }
        else {
            LOG(LOG_E, "dns: no usable address for upstream\n");
            return -1;
        }
    }
    endpoint.target = list->addrs[0];
    return 0;
}

static bool field_eq_ci(const char *host, size_t len, const char *name)
{
    if (strlen(name) != len) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        if (tolower((unsigned char)host[i]) != tolower((unsigned char)name[i])) {
            return false;
        }
    }
    return true;
}

bool dns_internal_host(const char *host, size_t len, struct addr_list *out)
{
    if (!configured || endpoint.type == DNS_UP_PLAIN || !out) {
        return false;
    }
    if (len != strlen(endpoint.host)
            && (!endpoint.fronted || len != strlen(endpoint.front))) {
        return false;
    }
    if (!field_eq_ci(host, len, endpoint.host)
            && !(endpoint.fronted && field_eq_ci(host, len, endpoint.front))) {
        return false;
    }
    *out = endpoint.cands;
    out->idx = 0;
    return true;
}


static bool addr_eq(const union sockaddr_u *a, const union sockaddr_u *b)
{
    if (a->sa.sa_family != b->sa.sa_family) {
        return false;
    }
    if (a->sa.sa_family == AF_INET) {
        return a->in.sin_addr.s_addr == b->in.sin_addr.s_addr;
    }
    return memcmp(&a->in6.sin6_addr, &b->in6.sin6_addr,
            sizeof(a->in6.sin6_addr)) == 0;
}


/* The internal SOCKS5 listener exists only for the DNS upstream, so a
 * successful connect there means this endpoint address works. Match it
 * by address (list copies held by in-flight connections may be stale)
 * and move it to the front so that later connects try it first. */
void dns_target_ok(const union sockaddr_u *addr)
{
    for (int i = 1; i < endpoint.cands.count; i++) {
        if (addr_eq(&endpoint.cands.addrs[i], addr)) {
            union sockaddr_u tmp = endpoint.cands.addrs[0];
            endpoint.cands.addrs[0] = endpoint.cands.addrs[i];
            endpoint.cands.addrs[i] = tmp;
            endpoint.target = endpoint.cands.addrs[0];
            return;
        }
    }
}

static void free_query(struct dns_query *q)
{
    struct dns_query **link = &queries;
    while (*link && *link != q) {
        link = &(*link)->next;
    }
    if (*link == q) {
        *link = q->next;
    }
    if (q->easy && multi) {
        curl_multi_remove_handle(multi, q->easy);
        curl_easy_cleanup(q->easy);
    }
    free(q->msg);
    free(q->resp);
    free(q);
}

static void query_remove_easy(struct dns_query *q)
{
    if (q->easy && multi) {
        curl_multi_remove_handle(multi, q->easy);
        curl_easy_cleanup(q->easy);
        q->easy = 0;
    }
}

static struct dns_query *find_query(uint16_t id)
{
    for (struct dns_query *q = queries; q; q = q->next) {
        if (q->upstream_id == id) {
            return q;
        }
    }
    return 0;
}

static uint16_t alloc_id(void)
{
    for (;;) {
        id_seq++;
        if (!find_query(id_seq)) {
            return id_seq;
        }
    }
}

static void send_socks_reply(struct dns_query *q,
        const unsigned char *data, size_t n)
{
    struct eval *ev = q->client_ev;
    unsigned char *buff;
    size_t need = S_SIZE_I6 + n;
    int offs;

    if (!ev || ev->fd < 0) {
        return;
    }
    buff = malloc(need);
    if (!buff) {
        return;
    }
    memset(buff, 0, S_SIZE_I6);
    memcpy(buff + S_SIZE_I6, data, n);
    offs = s5_set_addr((char *)buff + S_SIZE_I6, S_SIZE_I6, &q->dst, 1);
    if (offs < 0 || offs > S_SIZE_I6) {
        free(buff);
        return;
    }
    if (sendto(ev->fd, buff + S_SIZE_I6 - offs, offs + n, 0,
            &q->client.sa, SA_SIZE(&q->client)) < 0) {
        LOG(LOG_E, "dns: socks udp reply: %s\n", strerr(get_e()).s);
    }
    free(buff);
}

#ifdef __linux__
#ifndef IP_TRANSPARENT
#define IP_TRANSPARENT 19
#endif
#ifndef IP_RECVORIGDSTADDR
#define IP_RECVORIGDSTADDR 20
#endif
#ifndef IP_ORIGDSTADDR
#define IP_ORIGDSTADDR 20
#endif

static void send_transparent_reply(struct dns_query *q,
        const unsigned char *data, size_t n)
{
    struct msghdr msg;
    struct iovec iov;
    struct sockaddr_in dst;
    char cbuf[CMSG_SPACE(sizeof(struct in_pktinfo))];
    bool has_src = q->dst.sa.sa_family == AF_INET;

    if (transparent_fd < 0 || q->client.sa.sa_family != AF_INET) {
        return;
    }
    memset(&dst, 0, sizeof(dst));
    dst = q->client.in;
    memset(&msg, 0, sizeof(msg));
    memset(cbuf, 0, sizeof(cbuf));

    iov.iov_base = (void *)data;
    iov.iov_len = n;
    msg.msg_name = &dst;
    msg.msg_namelen = sizeof(dst);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;

    if (has_src) {
        struct cmsghdr *cmsg;
        struct in_pktinfo pi;

        memset(&pi, 0, sizeof(pi));
        pi.ipi_spec_dst = q->dst.in.sin_addr;
        pi.ipi_ifindex = q->ifindex;

        msg.msg_control = cbuf;
        msg.msg_controllen = CMSG_SPACE(sizeof(pi));
        cmsg = CMSG_FIRSTHDR(&msg);
        cmsg->cmsg_level = IPPROTO_IP;
        cmsg->cmsg_type = IP_PKTINFO;
        cmsg->cmsg_len = CMSG_LEN(sizeof(pi));
        memcpy(CMSG_DATA(cmsg), &pi, sizeof(pi));
    }

    if (sendmsg(transparent_fd, &msg, 0) < 0) {
        if (sendto(transparent_fd, data, n, 0,
                (struct sockaddr *)&dst, sizeof(dst)) < 0) {
            LOG(LOG_E, "dns: transparent udp reply: %s\n", strerr(get_e()).s);
        }
    }
}
#endif

static void deliver_response(struct dns_query *q,
        unsigned char *data, size_t n)
{
    if (!is_dns_response(data, n)) {
        LOG(LOG_S, "dns: dropping non-response\n");
        return;
    }
    if (read_be16(data) != q->upstream_id) {
        LOG(LOG_S, "dns: response id mismatch\n");
        return;
    }
    write_be16(data, q->client_id);

    if (q->ingress == DNS_INGRESS_SOCKS) {
        send_socks_reply(q, data, n);
    }
    else {
#ifdef __linux__
        send_transparent_reply(q, data, n);
#endif
    }
}

static int plain_socket(const union sockaddr_u *dst)
{
    union sockaddr_u addr = *dst;
    union sockaddr_u bind_addr;
    int fd;

    if (params.baddr.sa.sa_family == AF_INET6) {
        map_fix(&addr, 6);
    }
    else {
        map_fix(&addr, 0);
    }
    if (addr.sa.sa_family != params.baddr.sa.sa_family) {
        LOG(LOG_E, "dns: address family mismatch\n");
        return -1;
    }
    fd = dns_nb_socket(addr.sa.sa_family, SOCK_DGRAM);
    if (fd < 0) {
        return -1;
    }
    if (socket_mod(fd) < 0) {
        close(fd);
        return -1;
    }
    bind_addr = params.baddr;
    if (bind_addr.sa.sa_family == AF_INET) {
        bind_addr.in.sin_port = 0;
    }
    else {
        bind_addr.in6.sin6_port = 0;
    }
    if (bind(fd, &bind_addr.sa, SA_SIZE(&bind_addr)) < 0) {
        uniperror("dns: bind");
        close(fd);
        return -1;
    }
    if (connect(fd, &addr.sa, SA_SIZE(&addr)) < 0) {
        uniperror("dns: connect");
        close(fd);
        return -1;
    }
    return fd;
}

static int on_plain_udp(struct poolhd *pool, struct eval *ev, int et)
{
    unsigned char buf[DNS_MAX_MESSAGE];

    for (;;) {
        ssize_t n = recv(plain_fd, buf, sizeof(buf), 0);
        if (n < 0) {
            int e = get_e();
            if (e == EAGAIN || e == EWOULDBLOCK) {
                break;
            }
            if (e == ECONNREFUSED || e == EMSGSIZE) {
                continue;
            }
            LOG(LOG_E, "dns: udp recv: %s\n", strerr(e).s);
            break;
        }
        if (n < 12) {
            continue;
        }
        struct dns_query *q = find_query(read_be16(buf));
        if (!q || q->transport != DNS_UP_PLAIN) {
            continue;
        }
        deliver_response(q, buf, (size_t)n);
        free_query(q);
    }
    (void)pool;
    (void)ev;
    (void)et;
    return 0;
}

static size_t doh_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata)
{
    struct dns_query *q = userdata;
    size_t n = size * nmemb;
    size_t need = q->resp_len + n;

    if (need > DNS_MAX_MESSAGE) {
        return 0;
    }
    if (need > q->resp_cap) {
        size_t cap = q->resp_cap ? q->resp_cap : 4096;
        while (cap < need) {
            cap *= 2;
        }
        if (cap > DNS_MAX_MESSAGE) {
            cap = DNS_MAX_MESSAGE;
        }
        unsigned char *p = realloc(q->resp, cap);
        if (!p) {
            return 0;
        }
        q->resp = p;
        q->resp_cap = cap;
    }
    memcpy(q->resp + q->resp_len, ptr, n);
    q->resp_len += n;
    return n;
}

static void dns_reschedule(struct poolhd *pool);

static void curl_set_proxy(CURL *easy)
{
    curl_easy_setopt(easy, CURLOPT_PROXY, socks_url);
    curl_easy_setopt(easy, CURLOPT_PROXYTYPE, CURLPROXY_SOCKS5_HOSTNAME);
    curl_easy_setopt(easy, CURLOPT_NOPROXY, "");
}

static int doh_start(struct poolhd *pool, struct dns_query *q)
{
    CURL *easy = curl_easy_init();
    CURLMcode mc;

    if (!easy) {
        return -1;
    }
    curl_easy_setopt(easy, CURLOPT_URL, endpoint.url);
    curl_easy_setopt(easy, CURLOPT_POST, 1L);
    curl_easy_setopt(easy, CURLOPT_POSTFIELDS, q->msg);
    curl_easy_setopt(easy, CURLOPT_POSTFIELDSIZE, (long)q->msg_len);
    curl_easy_setopt(easy, CURLOPT_HTTPHEADER, doh_headers);
    curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, doh_write_cb);
    curl_easy_setopt(easy, CURLOPT_WRITEDATA, q);
    curl_easy_setopt(easy, CURLOPT_PRIVATE, q);
    curl_easy_setopt(easy, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(easy, CURLOPT_TIMEOUT_MS, (long)DNS_TIMEOUT_MS);
    curl_easy_setopt(easy, CURLOPT_CONNECTTIMEOUT_MS,
        (long)DNS_CONNECT_TIMEOUT_MS);
    curl_easy_setopt(easy, CURLOPT_HTTP_VERSION, CURL_HTTP_VERSION_2TLS);
    curl_easy_setopt(easy, CURLOPT_FOLLOWLOCATION, 0L);
    curl_set_proxy(easy);

    if (endpoint.insecure) {
        curl_easy_setopt(easy, CURLOPT_SSL_VERIFYPEER, 0L);
        curl_easy_setopt(easy, CURLOPT_SSL_VERIFYHOST, 0L);
    }

    q->easy = easy;
    mc = curl_multi_add_handle(multi, easy);
    if (mc != CURLM_OK) {
        LOG(LOG_E, "dns: curl add failed: %s\n", curl_multi_strerror(mc));
        curl_easy_cleanup(easy);
        q->easy = 0;
        return -1;
    }
    dns_reschedule(pool);
    return 0;
}

static struct dns_curl_sock *sock_find(curl_socket_t fd)
{
    for (struct dns_curl_sock *s = socks; s; s = s->next) {
        if (s->fd == fd) {
            return s;
        }
    }
    return 0;
}

static void sock_unlink(struct dns_curl_sock *ds)
{
    struct dns_curl_sock **link = &socks;
    while (*link && *link != ds) {
        link = &(*link)->next;
    }
    if (*link == ds) {
        *link = ds->next;
    }
    free(ds);
}

static void dot_fail(struct poolhd *pool);
static void dot_update_events(struct poolhd *pool);

static int dot_io(struct poolhd *pool);

static int on_dot_sock(struct poolhd *pool, struct eval *ev, int et)
{
    (void)et;
    if (!dot.connected) {
        return 0;
    }
    if (dot_io(pool) < 0) {
        dot_fail(pool);
        return -1;
    }
    dot_update_events(pool);
    dns_reschedule(pool);
    return 0;
}

static void dot_update_events(struct poolhd *pool)
{
    struct dns_curl_sock *ds = sock_find(dot.fd);
    bool unsent = false;

    for (struct dns_query *q = queries; q; q = q->next) {
        if (q->sent < q->msg_len + 2) {
            unsent = true;
            break;
        }
    }
    if (ds && ds->ev) {
        int ev = POLLIN | (unsent ? POLLOUT : 0);
        mod_etype(pool, ds->ev, ev);
        ds->ev->cb = &on_dot_sock;
    }
    (void)pool;
}

static int dot_attach(struct poolhd *pool)
{
    struct dns_curl_sock *ds = sock_find(dot.fd);

    if (!ds) {
        ds = calloc(1, sizeof(*ds));
        if (!ds) {
            return -1;
        }
        ds->fd = dot.fd;
        ds->next = socks;
        socks = ds;
    }
    if (!ds->ev) {
        struct eval *ev = add_event(pool, &on_dot_sock, (int)dot.fd, POLLIN);
        if (!ev) {
            return -1;
        }
        ev->ext_owned = true;
        ev->data = ds;
        ds->ev = ev;
    }
    ds->raw = true;
    ds->easy = dot.easy;
    ds->ev->cb = &on_dot_sock;
    mod_etype(pool, ds->ev, POLLIN);
    return 0;
}

static void dot_unwatch(struct poolhd *pool)
{
    struct dns_curl_sock *ds = sock_find(dot.fd);

    if (ds) {
        if (ds->ev) {
            ds->ev->data = 0;
            del_event(pool, ds->ev);
            ds->ev = 0;
        }
        sock_unlink(ds);
    }
}

static void dot_close(struct poolhd *pool)
{
    if (dot.fd != CURL_SOCKET_BAD) {
        dot_unwatch(pool);
    }
    if (dot.easy) {
        curl_multi_remove_handle(multi, dot.easy);
        curl_easy_cleanup(dot.easy);
        dot.easy = 0;
    }
    dot.fd = CURL_SOCKET_BAD;
    dot.connecting = false;
    dot.connected = false;
    dot.in_len = 0;
}

static void dot_fail(struct poolhd *pool)
{
    dot_close(pool);
    for (struct dns_query *q = queries; q; q = q->next) {
        if (q->transport == DNS_UP_DOT) {
            q->sent = 0;
        }
    }
    dot.wanted = queries != 0;
    dot.retry_at = dns_time_ms() + DNS_DOT_RETRY_MS;
    dns_reschedule(pool);
}

static void dot_connect(struct poolhd *pool)
{
    CURL *easy;
    CURLMcode mc;
    char url[600];
    const char *host;
    const char *fmt;

    if (!multi || !curl_ready || shutting_down
            || dot.easy || dot.connecting || dot.connected) {
        return;
    }
    easy = curl_easy_init();
    if (!easy) {
        return;
    }

    host = endpoint.fronted ? endpoint.front : endpoint.host;
    fmt = strchr(host, ':')
        ? "https://[%s]:%u/"
        : "https://%s:%u/";
    snprintf(url, sizeof(url), fmt, host, endpoint.port);

    curl_easy_setopt(easy, CURLOPT_URL, url);
    curl_easy_setopt(easy, CURLOPT_CONNECT_ONLY, 1L);
    curl_easy_setopt(easy, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(easy, CURLOPT_SSL_ENABLE_ALPN, 0L);
    curl_easy_setopt(easy, CURLOPT_TIMEOUT_MS, (long)DNS_TIMEOUT_MS);
    curl_easy_setopt(easy, CURLOPT_CONNECTTIMEOUT_MS,
        (long)DNS_CONNECT_TIMEOUT_MS);
    curl_set_proxy(easy);

    if (endpoint.insecure) {
        curl_easy_setopt(easy, CURLOPT_SSL_VERIFYPEER, 0L);
        curl_easy_setopt(easy, CURLOPT_SSL_VERIFYHOST, 0L);
    }

    dot.easy = easy;
    dot.connecting = true;
    dot.retry_at = 0;
    mc = curl_multi_add_handle(multi, easy);
    if (mc != CURLM_OK) {
        LOG(LOG_E, "dns: dot curl add failed: %s\n",
            curl_multi_strerror(mc));
        curl_easy_cleanup(easy);
        dot.easy = 0;
        dot.connecting = false;
        dot.wanted = queries != 0;
        dot.retry_at = dns_time_ms() + DNS_DOT_RETRY_MS;
    }
    dns_reschedule(pool);
}

static int dot_send_pending(void)
{
    if (!dot.connected || !dot.easy) {
        return 0;
    }
    for (struct dns_query *q = queries; q; q = q->next) {
        if (q->transport != DNS_UP_DOT || q->msg == 0) {
            continue;
        }
        while (q->sent < q->msg_len + 2) {
            unsigned char hdr[2];
            const void *buf;
            size_t len, sent = 0;
            CURLcode rc;

            if (q->sent < 2) {
                hdr[0] = (unsigned char)(q->msg_len >> 8);
                hdr[1] = (unsigned char)(q->msg_len & 0xff);
                buf = hdr + q->sent;
                len = 2 - q->sent;
            }
            else {
                buf = q->msg + (q->sent - 2);
                len = q->msg_len - (q->sent - 2);
            }
            rc = curl_easy_send(dot.easy, buf, len, &sent);
            if (rc == CURLE_AGAIN) {
                return 0;
            }
            if (rc != CURLE_OK) {
                LOG(LOG_S, "dns: dot send: %s\n", curl_easy_strerror(rc));
                return -1;
            }
            q->sent += sent;
            if (sent == 0) {
                return 0;
            }
        }
    }
    return 0;
}

static int dot_parse_input(void)
{
    while (dot.in_len >= 2) {
        size_t len = read_be16(dot.in);
        struct dns_query *q;
        unsigned char *msg;

        if (len < 12 || len > DNS_MAX_MESSAGE) {
            LOG(LOG_E, "dns: invalid dot frame length: %zu\n", len);
            return -1;
        }
        if (dot.in_len < len + 2) {
            return 0;
        }
        msg = dot.in + 2;
        q = find_query(read_be16(msg));
        if (q && q->transport == DNS_UP_DOT) {
            if (q->res) {
                resolve_query_done(q, msg, len);
            }
            else {
                deliver_response(q, msg, len);
                free_query(q);
            }
        }
        memmove(dot.in, dot.in + 2 + len, dot.in_len - 2 - len);
        dot.in_len -= 2 + len;
    }
    return 0;
}

static int dot_io(struct poolhd *pool)
{
    unsigned char buf[16384];

    if (dot_send_pending() < 0) {
        return -1;
    }
    for (;;) {
        size_t n = 0;
        CURLcode rc = curl_easy_recv(dot.easy, buf, sizeof(buf), &n);
        if (rc == CURLE_AGAIN) {
            break;
        }
        if (rc != CURLE_OK) {
            LOG(LOG_S, "dns: dot recv: %s\n", curl_easy_strerror(rc));
            return -1;
        }
        if (n == 0) {
            LOG(LOG_S, "dns: dot connection closed\n");
            return -1;
        }
        if (dot.in_len + n > sizeof(dot.in)) {
            LOG(LOG_E, "dns: dot receive buffer overflow\n");
            return -1;
        }
        memcpy(dot.in + dot.in_len, buf, n);
        dot.in_len += n;
        if (dot_parse_input() < 0) {
            return -1;
        }
    }
    return 0;
}

/* Resolution of proxy destination host names via the configured
 * DoH/DoT upstream: A and AAAA queries are submitted, the collected
 * answers are stamped with the destination port and fed into the
 * connect machinery of the waiting eval once every query has
 * completed. */

struct dns_resolve {
    struct dns_resolve *next;
    struct eval *ev;
    char host[DNS_MAX_FIELD];
    uint16_t port;
    struct addr_list addrs;
    int pending;
};

static struct dns_resolve *resolves;


static void resolve_cancel(struct dns_resolve *r)
{
    struct dns_resolve **link = &resolves;

    while (*link && *link != r) {
        link = &(*link)->next;
    }
    if (*link == r) {
        *link = r->next;
    }
    for (struct dns_query *q = queries; q; ) {
        struct dns_query *next = q->next;
        if (q->res == r) {
            free_query(q);
        }
        q = next;
    }
    free(r);
}


static void resolve_feed(struct dns_resolve *r,
        const unsigned char *data, size_t n)
{
    uint16_t ancount, i;
    size_t pos = 12;
    bool bad = false;
    bool comp = false;

    if (n < 12) {
        return;
    }
    ancount = read_be16(data + 6);
    while (pos < n && data[pos]) {          /* skip the question name */
        if (data[pos] & 0xC0) {
            pos += 2;
            comp = true;
            break;
        }
        if (pos + 1 + data[pos] > n) {
            bad = true;
            break;
        }
        pos += 1 + data[pos];
    }
    if (bad) {
        return;
    }
    if (!comp && pos < n && !data[pos]) {
        pos++;
    }
    pos += 4;                               /* qtype + qclass */
    if (pos > n) {
        return;
    }
    for (i = 0; i < ancount; i++) {
        uint16_t type, cls, rdlen;
        union sockaddr_u *a;

        if (pos >= n) {
            break;
        }
        if (data[pos] & 0xC0) {             /* compression pointer */
            pos += 2;
        }
        else {
            while (pos < n && data[pos]) {
                if (data[pos] & 0xC0) {
                    pos += 2;
                    break;
                }
                if (pos + 1 + data[pos] > n) {
                    bad = true;
                    break;
                }
                pos += 1 + data[pos];
            }
            if (bad || pos >= n) {
                break;
            }
            if (!data[pos]) {
                pos++;
            }
        }
        if (pos + 10 > n) {
            break;
        }
        type = read_be16(data + pos);
        cls = read_be16(data + pos + 2);
        rdlen = read_be16(data + pos + 8);
        pos += 10;
        if (pos + rdlen > n) {
            break;
        }
        if (cls == 1 && r->addrs.count < ADDR_LIST_MAX) {
            if (type == 1 && rdlen == 4) {
                a = &r->addrs.addrs[r->addrs.count];
                memset(a, 0, sizeof(*a));
                a->in.sin_family = AF_INET;
                memcpy(&a->in.sin_addr, data + pos, 4);
                a->in.sin_port = htons(r->port);
                r->addrs.count++;
            }
            else if (type == 28 && rdlen == 16) {
                a = &r->addrs.addrs[r->addrs.count];
                memset(a, 0, sizeof(*a));
                a->in6.sin6_family = AF_INET6;
                memcpy(&a->in6.sin6_addr, data + pos, 16);
                a->in6.sin6_port = htons(r->port);
                r->addrs.count++;
            }
        }
        pos += rdlen;
    }
}


static void resolve_finish(struct dns_resolve *r)
{
    struct dns_resolve **link = &resolves;
    struct eval *ev = r->ev;
    bool ok = false;

    while (*link && *link != r) {
        link = &(*link)->next;
    }
    if (*link == r) {
        *link = r->next;
    }
    if (r->addrs.count) {
        LOG(LOG_S, "dns: resolve: %s -> %d address(es)\n",
            r->host, r->addrs.count);
        ok = ev && ev->fd >= 0 && connect_hook_addrs(dns_pool, ev,
                r->addrs.addrs, r->addrs.count, &on_connect) == 0;
    }
    else {
        LOG(LOG_E, "dns: resolve: no addresses for %s\n", r->host);
    }

    /* Stragglers of the other address family may still complete; mark
     * them so their results are dropped instead of fed into the freed
     * session. */
    for (struct dns_query *q = queries; q; q = q->next) {
        if (q->res == r) {
            q->res = 0;
        }
    }
    if (!ok && ev && ev->fd >= 0) {
        resp_error(ev->fd, EHOSTUNREACH, ev->flag);
        del_event(dns_pool, ev);
    }
    free(r);
}


static void resolve_query_done(struct dns_query *q,
        const unsigned char *data, size_t n)
{
    struct dns_resolve *r = q->res;

    if (r) {
        if (data && n >= 12) {
            resolve_feed(r, data, n);
        }
        if (--r->pending <= 0) {
            resolve_finish(r);
        }
    }
    free_query(q);
}


static int resolve_submit(struct poolhd *pool, struct dns_resolve *r,
        uint16_t qtype)
{
    unsigned char msg[12 + 2 * DNS_MAX_FIELD];
    const char *h = r->host;
    size_t p = 12;
    struct dns_query *q;

    memset(msg, 0, 12);
    write_be16(msg + 2, 0x0100);            /* standard query, recursion */
    write_be16(msg + 4, 1);                 /* qdcount */
    while (*h) {
        const char *dot = strchr(h, '.');
        size_t ll = dot ? (size_t )(dot - h) : strlen(h);

        if (ll == 0 || ll > 63 || p + 1 + ll > sizeof(msg)) {
            return -1;
        }
        msg[p++] = (unsigned char )ll;
        memcpy(msg + p, h, ll);
        p += ll;
        h = dot ? dot + 1 : h + ll;
    }
    if (p + 5 > sizeof(msg)) {
        return -1;
    }
    msg[p++] = 0;
    write_be16(msg + p, qtype);
    write_be16(msg + p + 2, 1);             /* qclass: IN */
    p += 4;

    q = calloc(1, sizeof(*q));
    if (!q) {
        return -1;
    }
    q->msg = malloc(p);
    if (!q->msg) {
        free(q);
        return -1;
    }
    memcpy(q->msg, msg, p);
    q->msg_len = p;
    q->upstream_id = alloc_id();
    write_be16(q->msg, q->upstream_id);
    q->transport = endpoint.type;
    q->res = r;
    q->deadline = dns_time_ms() + DNS_TIMEOUT_MS;
    q->next = queries;
    queries = q;

    switch (endpoint.type) {
    case DNS_UP_DOH:
        if (doh_start(pool, q) < 0) {
            free_query(q);
            return -1;
        }
        break;
    case DNS_UP_DOT:
        dot.wanted = true;
        if (dot.connected) {
            if (dot_send_pending() < 0) {
                dot_fail(pool);
            }
            dot_update_events(pool);
        }
        else if (!dot.connecting) {
            dot_connect(pool);
        }
        break;
    default:
        free_query(q);
        return -1;
    }
    dns_reschedule(pool);
    return 0;
}


bool dns_resolve_async(struct poolhd *pool, struct eval *ev,
        const char *host, size_t len, uint16_t port)
{
    struct dns_resolve *r;

    if (!configured || !pool || endpoint.type == DNS_UP_PLAIN || !ev
            || ev->fd < 0 || len == 0 || len >= DNS_MAX_FIELD
            || !valid_domain(host, len)
            || is_ip_literal(host, len, NULL)) {
        return false;
    }
    r = calloc(1, sizeof(*r));
    if (!r) {
        return false;
    }
    r->ev = ev;
    r->port = port;
    r->pending = params.ipv6 ? 2 : 1;
    memcpy(r->host, host, len);
    r->host[len] = 0;
    r->next = resolves;
    resolves = r;

    LOG(LOG_S, "dns: resolve: %s\n", r->host);
    if (resolve_submit(pool, r, 1) < 0
            || (params.ipv6 && resolve_submit(pool, r, 28) < 0)) {
        resolve_cancel(r);
        return false;
    }
    ev->cb = &on_ignore;
    if (mod_etype(pool, ev, POLLRDHUP) < 0) {
        uniperror("mod_etype");
        resolve_cancel(r);
        return false;
    }
    return true;
}


static void dns_process_messages(struct poolhd *pool)
{
    CURLMsg *msg;
    int left;

    while ((msg = curl_multi_info_read(multi, &left))) {
        CURL *easy = msg->easy_handle;
        CURLcode rc = msg->data.result;

        if (msg->msg != CURLMSG_DONE) {
            continue;
        }
        if (easy == dot.easy) {
            dot.connecting = false;
            dot.easy = 0;
            if (rc == CURLE_OK) {
                curl_socket_t fd = CURL_SOCKET_BAD;
                if (curl_easy_getinfo(easy,
                        CURLINFO_ACTIVESOCKET, &fd) != CURLE_OK
                        || fd == CURL_SOCKET_BAD) {
                    curl_multi_remove_handle(multi, easy);
                    curl_easy_cleanup(easy);
                    dot.retry_at = dns_time_ms() + DNS_DOT_RETRY_MS;
                    dns_reschedule(pool);
                    continue;
                }
                dot.easy = easy;
                dot.fd = fd;
                dot.connected = true;
                if (dot_attach(pool) < 0) {
                    dot_fail(pool);
                    continue;
                }
                if (dot_send_pending() < 0) {
                    dot_fail(pool);
                    continue;
                }
                dot_update_events(pool);
            }
            else {
                LOG(LOG_S, "dns: dot connect: %s\n", curl_easy_strerror(rc));
                curl_multi_remove_handle(multi, easy);
                curl_easy_cleanup(easy);
                dot.retry_at = dns_time_ms() + DNS_DOT_RETRY_MS;
                dot.wanted = queries != 0;
            }
            continue;
        }

        void *priv = 0;
        struct dns_query *q;
        curl_easy_getinfo(easy, CURLINFO_PRIVATE, &priv);
        q = priv;
        curl_multi_remove_handle(multi, easy);
        curl_easy_cleanup(easy);
        if (q) {
            q->easy = 0;
            if (q->res) {
                resolve_query_done(q, rc == CURLE_OK ? q->resp : 0,
                    rc == CURLE_OK ? q->resp_len : 0);
            }
            else {
                if (rc == CURLE_OK) {
                    deliver_response(q, q->resp, q->resp_len);
                }
                else {
                    LOG(LOG_S, "dns: doh transfer: %s\n",
                        curl_easy_strerror(rc));
                }
                free_query(q);
            }
        }
    }
}

static void dns_expire(struct poolhd *pool)
{
    uint64_t now = dns_time_ms();
    struct dns_query *q = queries;

    while (q) {
        struct dns_query *next = q->next;
        if (q->deadline <= now) {
            LOG(LOG_S, "dns: query timeout\n");
            if (q->res) {
                resolve_query_done(q, 0, 0);
            }
            else {
                free_query(q);
            }
        }
        q = next;
    }
    (void)pool;
}

static void dns_reschedule(struct poolhd *pool)
{
    long timeout = -1;
    uint64_t now = dns_time_ms();
    bool have = false;

    if (!timer_ev || shutting_down) {
        return;
    }
    if (multi) {
        long t = -1;
        if (curl_multi_timeout(multi, &t) == CURLM_OK && t >= 0) {
            timeout = t;
            have = true;
        }
    }
    for (struct dns_query *q = queries; q; q = q->next) {
        long d = q->deadline > now ? (long)(q->deadline - now) : 0;
        if (!have || d < timeout) {
            timeout = d;
            have = true;
        }
    }
    if (endpoint.type == DNS_UP_DOT && dot.wanted
            && !dot.connected && !dot.connecting) {
        long d = dot.retry_at > now ? (long)(dot.retry_at - now) : 0;
        if (!have || d < timeout) {
            timeout = d;
            have = true;
        }
    }
    remove_timer(pool, timer_ev);
    if (have) {
        set_timer(pool, timer_ev, timeout, TV_TIMEOUT);
    }
}

static int on_dns_timer(struct poolhd *pool, struct eval *ev, int et)
{
    (void)ev;
    if (et & POLLIN) {
        char buf[64];
        while (recv(timer_ev->fd, buf, sizeof(buf), 0) > 0) {
        }
    }
    if (multi) {
        int running = 0;
        curl_multi_socket_action(multi, CURL_SOCKET_TIMEOUT, 0, &running);
        dns_process_messages(pool);
    }
    dns_expire(pool);
    if (endpoint.type == DNS_UP_DOT && dot.wanted
            && !dot.connected && !dot.connecting
            && dns_time_ms() >= dot.retry_at) {
        dot_connect(pool);
    }
    dns_reschedule(pool);
    return 0;
}

static void dns_after_curl(struct poolhd *pool)
{
    dns_process_messages(pool);
    dns_expire(pool);
    dns_reschedule(pool);
}

static int on_curl_sock(struct poolhd *pool, struct eval *ev, int et)
{
    struct dns_curl_sock *ds = ev->data;
    int mask = 0, running = 0;

    if (!ds || ds->raw || !multi) {
        return 0;
    }
    if (et & POLLIN) mask |= CURL_CSELECT_IN;
    if (et & POLLOUT) mask |= CURL_CSELECT_OUT;
    if (et & (POLLERR | POLLHUP | POLLRDHUP)) mask |= CURL_CSELECT_ERR;

    curl_multi_socket_action(multi, ds->fd, mask, &running);
    dns_after_curl(pool);
    return 0;
}

static int curl_socket_cb(CURL *easy, curl_socket_t s, int what,
        void *userp, void *socketp)
{
    struct poolhd *pool = userp;
    struct dns_curl_sock *ds = sock_find(s);
    int ev = 0;

    (void)socketp;

    if (what == CURL_POLL_REMOVE) {
        if (ds && !ds->raw) {
            if (ds->ev) {
                ds->ev->data = 0;
                del_event(pool, ds->ev);
                ds->ev = 0;
            }
            sock_unlink(ds);
        }
        return 0;
    }

    if (!ds) {
        ds = calloc(1, sizeof(*ds));
        if (!ds) {
            return 0;
        }
        ds->fd = s;
        ds->next = socks;
        socks = ds;
    }
    ds->easy = easy;
    if (what == CURL_POLL_IN) {
        ev = POLLIN;
    }
    else if (what == CURL_POLL_OUT) {
        ev = POLLOUT;
    }
    else if (what == CURL_POLL_INOUT) {
        ev = POLLIN | POLLOUT;
    }
    else {
        ev = POLLIN;
    }

    if (!ds->ev) {
        ds->ev = add_event(pool, &on_curl_sock, (int)s, ev);
        if (!ds->ev) {
            return 0;
        }
        ds->ev->ext_owned = true;
        ds->ev->data = ds;
    }
    else if (mod_etype(pool, ds->ev, ev) < 0) {
        uniperror("dns: mod_etype");
    }
    ds->ev->cb = &on_curl_sock;
    return 0;
}

static int curl_timer_cb(CURLM *m, long timeout_ms, void *userp)
{
    (void)m;
    (void)userp;
    /* dns_reschedule() asks curl_multi_timeout() after every action, so
     * only remember the value here. */
    (void)timeout_ms;
    return 0;
}

static int dns_submit(struct poolhd *pool, enum dns_ingress_type ingress,
        const union sockaddr_u *client, const union sockaddr_u *dst,
        int ifindex, struct eval *client_ev,
        const unsigned char *data, size_t n)
{
    struct dns_query *q;

    if (n < 12 || n > DNS_MAX_MESSAGE) {
        return -1;
    }
    q = calloc(1, sizeof(*q));
    if (!q) {
        return -1;
    }
    q->msg = malloc(n);
    if (!q->msg) {
        free(q);
        return -1;
    }
    memcpy(q->msg, data, n);

    q->client_id = read_be16(q->msg);
    q->upstream_id = alloc_id();
    write_be16(q->msg, q->upstream_id);
    q->transport = endpoint.type;
    q->ingress = ingress;
    q->client = *client;
    q->dst = *dst;
    q->ifindex = ifindex;
    q->client_ev = client_ev;
    q->msg_len = n;
    q->deadline = dns_time_ms() + DNS_TIMEOUT_MS;

    q->next = queries;
    queries = q;

    switch (endpoint.type) {
    case DNS_UP_PLAIN:
        if (send(plain_fd, q->msg, q->msg_len, 0) < 0) {
            LOG(LOG_E, "dns: udp send: %s\n", strerr(get_e()).s);
            free_query(q);
            return -1;
        }
        break;

    case DNS_UP_DOH:
        if (doh_start(pool, q) < 0) {
            free_query(q);
            return -1;
        }
        break;

    case DNS_UP_DOT:
        dot.wanted = true;
        if (dot.connected) {
            if (dot_send_pending() < 0) {
                dot_fail(pool);
            }
            dot_update_events(pool);
        }
        else if (!dot.connecting) {
            dot_connect(pool);
        }
        break;
    }
    dns_reschedule(pool);
    return 0;
}

bool dns_handle_socks_query(struct poolhd *pool, struct eval *client_ev,
        const union sockaddr_u *client_addr, const union sockaddr_u *dst,
        const char *data, size_t n)
{
    if (!configured || !pool || !is_dns_query((const unsigned char *)data, n)
            || ntohs(dst->in.sin_port) != DNS_PLAIN_PORT) {
        return false;
    }
    if (dns_submit(pool, DNS_INGRESS_SOCKS, client_addr, dst, 0,
            client_ev, (const unsigned char *)data, n) < 0) {
        LOG(LOG_E, "dns: failed to queue socks query\n");
    }
    return true;
}

void dns_on_event_deleted(struct eval *val)
{
    for (struct dns_query *q = queries; q; q = q->next) {
        if (q->client_ev == val) {
            q->client_ev = 0;
        }
    }
    for (struct dns_resolve **link = &resolves; *link; ) {
        struct dns_resolve *r = *link;

        if (r->ev != val) {
            link = &r->next;
            continue;
        }
        *link = r->next;
        for (struct dns_query *q = queries; q; ) {
            struct dns_query *next = q->next;
            if (q->res == r) {
                free_query(q);
            }
            q = next;
        }
        free(r);
    }
}

#ifdef __linux__
static int on_transparent_udp(struct poolhd *pool, struct eval *ev, int et)
{
    unsigned char buf[DNS_MAX_MESSAGE];
    char cbuf[256];

    for (;;) {
        struct sockaddr_in src;
        struct iovec iov;
        struct msghdr msg;
        struct sockaddr_in orig;
        bool have_orig = false;
        int ifindex = 0;
        ssize_t n;

        memset(&src, 0, sizeof(src));
        memset(&orig, 0, sizeof(orig));
        memset(&msg, 0, sizeof(msg));
        iov.iov_base = buf;
        iov.iov_len = sizeof(buf);
        msg.msg_name = &src;
        msg.msg_namelen = sizeof(src);
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cbuf;
        msg.msg_controllen = sizeof(cbuf);

        n = recvmsg(transparent_fd, &msg, 0);
        if (n < 0) {
            int e = get_e();
            if (e == EAGAIN || e == EWOULDBLOCK) {
                break;
            }
            LOG(LOG_E, "dns: transparent recv: %s\n", strerr(e).s);
            break;
        }
        for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
                c; c = CMSG_NXTHDR(&msg, c)) {
            if (c->cmsg_level == IPPROTO_IP
                    && c->cmsg_type == IP_ORIGDSTADDR) {
                memcpy(&orig, CMSG_DATA(c), sizeof(orig));
                have_orig = true;
            }
            else if (c->cmsg_level == IPPROTO_IP
                    && c->cmsg_type == IP_PKTINFO) {
                struct in_pktinfo pi;
                memcpy(&pi, CMSG_DATA(c), sizeof(pi));
                ifindex = pi.ipi_ifindex;
            }
        }
        if (!have_orig || ntohs(orig.sin_port) != DNS_PLAIN_PORT) {
            continue;
        }
        if (!is_dns_query(buf, (size_t)n)) {
            continue;
        }
        union sockaddr_u client, dst;
        memset(&client, 0, sizeof(client));
        memset(&dst, 0, sizeof(dst));
        client.in = src;
        dst.in = orig;
        if (dns_submit(pool, DNS_INGRESS_TRANSPARENT,
                &client, &dst, ifindex, 0, buf, (size_t)n) < 0) {
            LOG(LOG_E, "dns: failed to queue transparent query\n");
        }
    }
    (void)ev;
    (void)et;
    return 0;
}

static int transparent_start(struct poolhd *pool)
{
    union sockaddr_u addr = params.laddr;
    int one = 1;

    if (addr.sa.sa_family != AF_INET) {
        LOG(LOG_E, "dns: transparent UDP DNS requires an IPv4 listen address\n");
        return 0;
    }
    transparent_fd = dns_nb_socket(AF_INET, SOCK_DGRAM);
    if (transparent_fd < 0) {
        return -1;
    }
    if (setsockopt(transparent_fd, SOL_SOCKET,
            SO_REUSEADDR, (char *)&one, sizeof(one)) < 0) {
        uniperror("dns: SO_REUSEADDR");
    }
    if (setsockopt(transparent_fd, IPPROTO_IP,
            IP_TRANSPARENT, (char *)&one, sizeof(one)) < 0) {
        LOG(LOG_E, "dns: IP_TRANSPARENT unavailable; "
            "transparent replies may use the wrong source address\n");
    }
    if (setsockopt(transparent_fd, IPPROTO_IP,
            IP_RECVORIGDSTADDR, (char *)&one, sizeof(one)) < 0) {
        uniperror("dns: IP_RECVORIGDSTADDR");
        close(transparent_fd);
        transparent_fd = -1;
        return -1;
    }
    if (setsockopt(transparent_fd, IPPROTO_IP,
            IP_PKTINFO, (char *)&one, sizeof(one)) < 0) {
        uniperror("dns: IP_PKTINFO");
    }
    if (bind(transparent_fd, &addr.sa, SA_SIZE(&addr)) < 0) {
        uniperror("dns: transparent bind");
        close(transparent_fd);
        transparent_fd = -1;
        return -1;
    }
    transparent_ev = add_event(pool, &on_transparent_udp,
        transparent_fd, POLLIN);
    if (!transparent_ev) {
        close(transparent_fd);
        transparent_fd = -1;
        return -1;
    }
    LOG(LOG_S, "dns: transparent UDP DNS listener on %s:%u\n",
        straddr(addr).s, ntohs(addr.in.sin_port));
    return 0;
}
#endif

static int build_names(void)
{
    const char *host = endpoint.fronted ? endpoint.front : endpoint.host;
    const char *fmt;
    char host_port[DNS_MAX_FIELD + 8];
    int used;

    fmt = strchr(host, ':') ? "https://[%s]:%u/dns-query"
                            : "https://%s:%u/dns-query";
    snprintf(endpoint.url, sizeof(endpoint.url), fmt, host, endpoint.port);

    if (strchr(endpoint.host, ':')) {
        used = snprintf(host_port, sizeof(host_port), "[%s]", endpoint.host);
    }
    else {
        used = snprintf(host_port, sizeof(host_port), "%s", endpoint.host);
    }
    if (endpoint.port != DNS_ENCRYPTED_PORT && used > 0
            && (size_t)used < sizeof(host_port)) {
        snprintf(host_port + used, sizeof(host_port) - (size_t)used,
            ":%u", endpoint.port);
    }
    snprintf(endpoint.host_header, sizeof(endpoint.host_header), "%s",
        host_port);

    snprintf(socks_url, sizeof(socks_url), "socks5h://127.0.0.1:%u",
        socks_port);
    return 0;
}

static int timer_start(struct poolhd *pool)
{
    union sockaddr_u addr;
    int fd = dns_nb_socket(AF_INET, SOCK_DGRAM);

    if (fd < 0) {
        return -1;
    }
    memset(&addr, 0, sizeof(addr));
    addr.in.sin_family = AF_INET;
    addr.in.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.in.sin_port = 0;
    if (bind(fd, &addr.sa, sizeof(addr.in)) < 0) {
        uniperror("dns: timer bind");
        close(fd);
        return -1;
    }
    timer_ev = add_event(pool, &on_dns_timer, fd, POLLIN);
    if (!timer_ev) {
        close(fd);
        return -1;
    }
    return 0;
}

int dns_init(struct poolhd *pool)
{
    if (!configured) {
        return 0;
    }
    dns_pool = pool;
    id_seq = (uint16_t)(dns_time_ms() ^ (uintptr_t)pool);
    shutting_down = false;
    dot.fd = CURL_SOCKET_BAD;

    if (resolve_target() < 0) {
        return -1;
    }
    if (endpoint.fronted) {
        fprintf(stderr, "dns: warning: fronting %s through %s disables "
            "TLS certificate verification\n",
            endpoint.host, endpoint.front);
    }

    if (timer_start(pool) < 0) {
        dns_cleanup(pool);
        return -1;
    }

    if (endpoint.type == DNS_UP_PLAIN) {
        plain_fd = plain_socket(&endpoint.target);
        if (plain_fd < 0) {
            dns_cleanup(pool);
            return -1;
        }
        plain_ev = add_event(pool, &on_plain_udp, plain_fd, POLLIN);
        if (!plain_ev) {
            dns_cleanup(pool);
            return -1;
        }
    }
    else {
        socks_listener = create_internal_socks(pool, &socks_port);
        if (!socks_listener) {
            dns_cleanup(pool);
            return -1;
        }
        if (build_names() < 0) {
            dns_cleanup(pool);
            return -1;
        }
        if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
            LOG(LOG_E, "dns: curl_global_init failed\n");
            dns_cleanup(pool);
            return -1;
        }
        curl_ready = true;
        multi = curl_multi_init();
        if (!multi) {
            dns_cleanup(pool);
            return -1;
        }
        curl_multi_setopt(multi, CURLMOPT_SOCKETFUNCTION, curl_socket_cb);
        curl_multi_setopt(multi, CURLMOPT_SOCKETDATA, pool);
        curl_multi_setopt(multi, CURLMOPT_TIMERFUNCTION, curl_timer_cb);
        curl_multi_setopt(multi, CURLMOPT_TIMERDATA, pool);
        curl_multi_setopt(multi, CURLMOPT_MAX_TOTAL_CONNECTIONS, 16L);
        curl_multi_setopt(multi, CURLMOPT_MAX_HOST_CONNECTIONS, 8L);

        doh_headers = curl_slist_append(doh_headers,
            "Content-Type: application/dns-message");
        doh_headers = curl_slist_append(doh_headers,
            "Accept: application/dns-message");
        if (endpoint.fronted) {
            char header[400];
            snprintf(header, sizeof(header), "Host: %s",
                endpoint.host_header);
            doh_headers = curl_slist_append(doh_headers, header);
        }
        endpoint.insecure = endpoint.fronted;

        if (endpoint.type == DNS_UP_DOT) {
            dot.wanted = true;
            dot_connect(pool);
        }
    }

#ifdef __linux__
    if ((params.mode & MODE_TRANSPARENT) && params.udp) {
        if (transparent_start(pool) < 0) {
            dns_cleanup(pool);
            return -1;
        }
    }
#endif

    LOG(LOG_S, "dns: upstream %s type %s\n",
        endpoint.host,
        endpoint.type == DNS_UP_PLAIN ? "plain" :
        endpoint.type == DNS_UP_DOH ? "doh" : "dot");
    return 0;
}

void dns_cleanup(struct poolhd *pool)
{
    struct dns_query *q;
    struct dns_resolve *r;

    if (!dns_pool) {
        return;
    }
    shutting_down = true;

    while ((r = resolves)) {
        resolves = r->next;
        free(r);
    }
    while ((q = queries)) {
        free_query(q);
    }
    if (multi) {
        dot_close(pool);
        while (socks) {
            struct dns_curl_sock *ds = socks;
            socks = ds->next;
            if (ds->ev) {
                ds->ev->data = 0;
                del_event(pool, ds->ev);
            }
            free(ds);
        }
        curl_multi_cleanup(multi);
        multi = 0;
    }
    if (plain_ev) {
        del_event(pool, plain_ev);
        plain_ev = 0;
    }
    plain_fd = -1;
    if (socks_listener) {
        del_event(pool, socks_listener);
        socks_listener = 0;
    }
    if (transparent_ev) {
        del_event(pool, transparent_ev);
        transparent_ev = 0;
    }
    transparent_fd = -1;
    if (timer_ev) {
        del_event(pool, timer_ev);
        timer_ev = 0;
    }
    if (doh_headers) {
        curl_slist_free_all(doh_headers);
        doh_headers = 0;
    }
    if (curl_ready) {
        curl_global_cleanup();
        curl_ready = false;
    }
    dns_pool = 0;
    memset(&dot, 0, sizeof(dot));
    dot.fd = CURL_SOCKET_BAD;
}
