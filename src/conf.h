/* multiplexd (c) 2022-2026 He Xian <hexian000@outlook.com>
 * This code is licensed under MIT license (see LICENSE for details) */

/**
 * @file conf.h
 * @brief Configuration model and parsing helpers.
 */

#ifndef CONF_H
#define CONF_H

#include "mux/mux.h"

#include <stdbool.h>
#include <stddef.h>

/* Maximum configuration size in bytes; enforced on both a loaded file and a
 * conf_parse() buffer (e.g. a PUT /config body). */
#define CONF_MAXSIZE 65535

struct conf_socket_opts {
	bool tcp_keepalive : 1;
	bool tcp_nodelay : 1;
	bool tcp_reuseport : 1;
	int tcp_sndbuf;
	int tcp_rcvbuf;
#if WITH_TCP_NOTSENT_LOWAT
	int tcp_notsent_lowat;
#endif
	int backlog;
};

/* One tls.psk entry: a peer identity and the key shared with it.  Kept
 * hex-encoded so conf_erase_credentials()'s strlen-based erase stays valid
 * -- a decoded key can contain NULs and would be under-erased. */
struct psk_entry {
	char *id;
	size_t id_len;
	/* Hex in either case, or "@path" until conf_inline_pem() resolves it.
	 * conf_parse() validates an inline key and conf_inline_pem() a loaded
	 * one, each trimmed of surrounding whitespace first. */
	char *hex;
};

/* Per-peer listen entry inside the identity block. */
struct identity_peer {
	/* Peer-side identity used as routing key. */
	char *id;
	/* strlen(id), cached so the dedup scan need not recompute it. */
	size_t id_len;
	/* Local TCP address to accept application traffic on, or NULL. */
	char *listen;
};

/* Mirrors the JSON "identity" object. */
struct conf_identity {
	char *claim;
	char **mux_connect;
	size_t mux_connect_count;
	/* identity.listen entries, keyed by peer id. */
	struct identity_peer *peers;
	size_t peers_count;
	/* Allocated capacity of peers[] (>= peers_count); grown geometrically. */
	size_t peers_cap;
	/* Require a peer's claimed identity to be named by the certificate it
	 * presented.  Deliberately not inside #if WITH_TLS: the generated schema
	 * always carries the key, and conf_check reports it as a hard error in a
	 * build or configuration without TLS rather than silently ignoring it. */
	bool verify;
};

struct config {
	char *type;

	char *api_listen;
	char *mux_listen;
	char *mux_connect;
	char *listen;
	char *connect;

#if WITH_TLS
	char *tls_cert;
	char *tls_key;
	char *tls_ciphersuites;
	/* NULL or empty string omits the SNI extension. */
	char *tls_sni;
	/* Comma-separated list; NULL or empty string omits the ALPN extension. */
	char *tls_alpn;
	/* Owned trust anchors in configuration order, resolved in place. */
	char **tls_authcerts;
	size_t tls_authcerts_count;
	/* Opt in to the system PEM trust bundle, in addition to authcerts. */
	bool tls_system_trust;
	/* OpenSSL only: request kernel TLS (KTLS) offload so the kernel frames
	 * and encrypts records and can coalesce them into full segments. */
	bool tls_kernel_offload;
	/* Let the TLS library own the socket fd and drive record I/O directly.
	 * When false, the mux layer owns socket I/O and shuttles ciphertext through
	 * the TLS library over in-memory buffers (memory transport). */
	bool tls_socket_offload;
	/* tls.psk entries in document order; the first is the one a dialing
	 * node offers, since both TLS backends accept only one client PSK. */
	struct psk_entry *tls_psk;
	size_t tls_psk_count;
	size_t tls_psk_cap;
#endif /* WITH_TLS */

	/* Mux session parameters; window fields use fixed MUX_WINDOW_UNIT
	 * (16384-byte) credit units. */
	struct mux_session_config mux;
	/* TCP socket options for the mux transport socket. */
	struct conf_socket_opts mux_tcp;
	/* TCP socket options for the local application socket. */
	struct conf_socket_opts tcp;

	struct conf_identity identity;

	char *log;
	int loglevel;
	int max_sessions;
	/* Parsed from the "max_startups" string field ("start:rate:full"). */
	int startup_limit_start;
	int startup_limit_rate;
	int startup_limit_full;
};

/* New configuration with defaults; NULL on allocation failure. */
struct config *conf_new_default(void);

/* Parse, validate, and normalize config from a JSON buffer (modified in place;
 * need not be NUL-terminated). NULL on failure. */
struct config *conf_parse(char *json, size_t len);

/* Parse, validate, and normalize a JSON config file; NULL on failure. */
struct config *conf_parsefile(const char *path);

/* Serialize config into caller storage. Return the required byte count,
 * excluding NUL, or -1 on failure or output exceeding CONF_MAXSIZE. A NULL
 * out queries length. bufsz includes space for NUL; output is complete only
 * when the returned count is less than bufsz. Failed or incomplete output
 * is cleared (securely when TLS is enabled), up to CONF_MAXSIZE + 1 bytes.
 * indent is the per-level indent string, or NULL for compact output. */
int conf_dump_into(
	const struct config *restrict conf, char *restrict out, size_t bufsz,
	const char *restrict indent);

/* Serialize config to a heap JSON string (caller frees); @p lenp optionally
 * receives the length excluding NUL. @p indent is the per-level indent string
 * for pretty output, or NULL for compact. NULL on failure. */
char *conf_dump(
	const struct config *restrict conf, size_t *restrict lenp,
	const char *restrict indent);

#if WITH_TLS
/* Resolve credential references in place. Relative paths use base, or the
 * current working directory when base is NULL. An empty base rejects relative
 * references when the launch directory could not be saved. Trim and validate
 * file-backed PSKs here since conf_parse() saw only the reference. Return false
 * on error. */
bool conf_inline_pem(struct config *conf, const char *base);

/* Zero the certificate, private key, trust anchors and PSK keys in place,
 * leaving empty strings. conf_free() calls it, so a config is never
 * released with its keys intact; call it directly to erase the credentials of
 * a config that stays alive once the TLS contexts hold their own copies. */
void conf_erase_credentials(const struct config *conf);
#endif /* WITH_TLS */

/* Free a configuration, erasing its TLS credentials first; NULL is allowed. */
void conf_free(struct config *restrict conf);

/* Build a struct mux_session_config from the config: copies conf->mux, sets
 * reject_inbound from conf->connect, and (with TLS) carries in
 * tls_socket_offload, which lives at the top level of struct config rather
 * than inside conf->mux. */
struct mux_session_config conf_get_mux(const struct config *conf);

#endif /* CONF_H */
