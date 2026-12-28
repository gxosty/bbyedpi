#ifndef DNS_H
#define DNS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "params.h"

struct poolhd;
struct eval;

/* Parse and remember a --dns endpoint. On failure err is set to a
 * static description of the problem. */
int dns_config_parse(const char *arg, const char **err);

bool dns_configured(void);

void dns_set_bypass(bool enabled);
bool dns_bypass_enabled(void);

/* Set up upstream sockets, the loopback SOCKS5 path and, when running
 * in transparent mode, the Linux UDP listener. */
int dns_init(struct poolhd *pool);

void dns_cleanup(struct poolhd *pool);

/* Called from the SOCKS UDP association handler before ordinary
 * forwarding. Returns true when the datagram was handled as DNS. */
bool dns_handle_socks_query(struct poolhd *pool, struct eval *client_ev,
        const union sockaddr_u *client_addr, const union sockaddr_u *dst,
        const char *data, size_t n);

/* Drop pending queries that refer to an eval which is being deleted. */
void dns_on_event_deleted(struct eval *val);

/* Resolve endpoint host names for the internal SOCKS5 listener without
 * blocking on DNS. Fills out with every resolved address; the caller
 * tries them one by one until one connects. */
bool dns_internal_host(const char *host, size_t len, struct addr_list *out);

/* Remember that connecting to this endpoint address succeeded, so it
 * is preferred on the next connect. */
void dns_target_ok(const union sockaddr_u *addr);

/* Resolve a proxy destination host name via the configured DoH/DoT
 * upstream: A and AAAA queries are submitted, and once they complete
 * the collected addresses (stamped with port) are fed into the connect
 * machinery of ev, which is left waiting in on_ignore state. Returns
 * true when the resolution was submitted; false when the built-in
 * resolver does not apply (unconfigured, plain upstream, invalid or
 * literal name, submit failure), in which case the caller should fall
 * back to getaddrinfo. */
bool dns_resolve_async(struct poolhd *pool, struct eval *ev,
        const char *host, size_t len, uint16_t port);

#endif
