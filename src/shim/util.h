/* multiplexd (c) 2022-2026 He Xian <hexian000@outlook.com>
 * This code is licensed under MIT license (see LICENSE for details) */

/**
 * @file util.h
 * @brief Project-wide helpers shared across the multiplexd modules.
 *
 * Event and thread assertion macros (CHECK_REVENTS, THRD_ASSERT), best-effort
 * socket option logging (LOG_SOCKOPT), CSPRNG bytes, exclusive file creation
 * and discard, address resolution and its length limits, socket backpressure
 * classification (sock_would_block), MIME media-type validation, and identity
 * escaping for text output; with TLS, also ALPN list tokenizing and matching a
 * claimed identity against the peer certificate's IDENTITY_URI_SCHEME name.
 */

#ifndef SHIM_UTIL_H
#define SHIM_UTIL_H

#include "os/socket.h"
#include "utils/debug.h"
#include "utils/slog.h"

#include <ev.h>

#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>

#if WITH_THREADS
#include <threads.h>

/* The local is status_, not status: the macro's own declaration comes into
 * scope before its initializer, so a plainer name would make THRD_ASSERT(f(x))
 * read the macro's indeterminate local at any call site whose argument is
 * spelled the same. A trailing underscore is unreserved in every scope, unlike
 * a thrd_ prefix, which C11 7.31.15 keeps for <threads.h> itself. */
#define THRD_ASSERT(expr)                                                      \
	do {                                                                   \
		const int status_ = (expr);                                    \
		(void)status_;                                                 \
		assert(status_ == thrd_success);                               \
	} while (0)
#else /* WITH_THREADS */
/* Still evaluate expr: the WITH_THREADS form above performs the call even under
 * NDEBUG, so discarding it here would silently drop a lock or thread operation
 * from a no-threads build. */
#define THRD_ASSERT(expr) ((void)(expr))
#endif /* WITH_THREADS */

#define CHECK_REVENTS(revents, accept)                                         \
	do {                                                                   \
		if (((revents) & EV_ERROR) != 0) {                             \
			const int err = errno;                                 \
			LOGE_F("io error: (%d) %s", err, strerror(err));       \
		}                                                              \
		ASSERT(((revents) & ((accept) | EV_ERROR)) == (revents));      \
		if (((revents) & (accept)) == 0) {                             \
			return;                                                \
		}                                                              \
	} while (0)

/* Report a best-effort socket option failure at the call site. The csnippets
 * option setters now return 0 or an errno and no longer log themselves (see
 * contrib/csnippets os/socket), so a caller that discards the result must log
 * it here. Stay quiet when the option is simply unsupported on this platform
 * (ENOPROTOOPT), which is expected rather than an error. */
#define LOG_SOCKOPT(what, expr)                                                \
	do {                                                                   \
		const int sockopt_err_ = (expr);                               \
		if (sockopt_err_ != 0 && sockopt_err_ != ENOPROTOOPT) {        \
			LOGW_F("%s: (%d) %s", (what), sockopt_err_,            \
			       strerror(sockopt_err_));                        \
		}                                                              \
	} while (0)

/**
 * @brief Fill buf with len cryptographically secure random bytes, read from
 * the OS entropy source (/dev/urandom). Unlike math/rand.h's rand64(), this
 * is safe for security-sensitive uses such as session IDs.
 * @return false if the entropy source could not be opened or read.
 */
bool csprng_bytes(unsigned char *buf, size_t len);

/**
 * @brief Remove a file, logging the removal, and warning rather than failing
 * when it cannot be. Used to discard partially written output and to take
 * back files a failed call already announced as written.
 */
void discard_file(const char *path);

/**
 * @brief Create @p path exclusively and wrap it in a write stream.
 * @param mode Permission bits, masked by umask (an upper bound, not a
 * guarantee).
 * @return The stream, or NULL on failure (logged).  O_EXCL means an existing
 * file is never overwritten, which is what makes it safe for key material.
 */
FILE *create_exclusive(const char *path, mode_t mode);

/* RFC 1035 Section 2.3.4: a fully-qualified domain name is at most 255 octets. */
#define FQDN_MAX_LENGTH ((size_t)255)

/* Longest accepted "host:port" address string, in octets excluding the NUL: a
 * 255-octet FQDN plus ":65535". This is the single source of truth for the
 * address-length limit -- conf.c's identity.listen check and every address
 * "maxLength" in conf_schema.json must match it. */
#define ADDR_MAX_STRLEN (FQDN_MAX_LENGTH + sizeof(":65535") - 1)

bool resolve_addr(
	union sockaddr_max *restrict addr, const char *restrict addrstr,
	enum sa_resolve_type type);

bool resolve_bindaddr(
	union sockaddr_max *restrict addr, const char *restrict addrstr,
	enum sa_resolve_type type);

/* True if a socket send/recv errno is transient backpressure to retry
 * (EAGAIN/EWOULDBLOCK, or a full kernel buffer: ENOBUFS/ENOMEM) rather than a
 * permanent failure. */
bool sock_would_block(int err);

/* Result of mime_check_media(). */
enum mime_check_result {
	MIME_CHECK_OK,
	MIME_CHECK_BAD_TYPE, /* media type is not application/<subtype> */
	MIME_CHECK_MALFORMED, /* malformed parameter tail */
};

/**
 * @brief Validate an "application/<subtype>" MIME media type (RFC 2045),
 * tokenizing buf in place, and report its "version" parameter.
 * @param[inout] buf Media-type string; tokenized in place. Caller owns it and
 * keeps the original intact elsewhere for logging.
 * @param subtype Required subtype after "application/" (lowercase).
 * @param[out] version_out Set, only on MIME_CHECK_OK, to the "version"
 * parameter value (NULL if the parameter is absent).
 * @return MIME_CHECK_OK on a match, else the failing stage. Version
 * interpretation and all logging are left to the caller.
 */
enum mime_check_result
mime_check_media(char *buf, const char *subtype, const char **version_out);

/* An identity is only NUL-excluded per doc/spec.md 5.2.3.2, so a peer may claim
 * one holding quotes, backslashes, newlines or other control characters -- C0
 * bytes, DEL, and C1 controls (U+0080..U+009F, UTF-8 C2 80..C2 9F), which a
 * UTF-8 terminal acts on (U+009B is CSI). Escape it before interpolating into
 * text output, or a crafted identity forges log records, corrupts the /metrics
 * exposition, or drives a reader's terminal.
 *
 * Worst case per octet is a plaintext control at 4 bytes (\xNN per byte; a
 * two-byte C1 control takes 8); the metric context never exceeds 2x. */
enum { IDENTITY_ESCAPED_MAX = 4 * 255 + 1 };

/* Stands in for a control character the metric grammar cannot escape, one
 * placeholder per character (a two-byte C1 control included). Printable, so it
 * survives interpolation inertly. Lossy by design: identities differing only in
 * which control character they carry collapse onto one label value. */
#define IDENTITY_METRIC_PLACEHOLDER '?'

/* escape_identity() target grammar. The Prometheus 0.0.4 text format accepts
 * only \\, \" and \n as backslash escapes inside a label value; any other
 * escape (e.g. \t or \r) is an "invalid escape sequence" that makes the whole
 * scrape unparseable. A control character with no valid escape -- TAB and CR
 * as much as ESC, DEL or a C1 control -- is therefore substituted with
 * IDENTITY_METRIC_PLACEHOLDER rather than escaped or passed through. Plaintext
 * -- a log record or a status line -- has no such grammar, so it escapes every
 * control character: TAB and CR as \t and \r, and any other (e.g. ESC, DEL,
 * or U+009B CSI) as an inert \xNN per byte. */
enum escape_ctx { ESCAPE_METRIC, ESCAPE_PLAIN };

/**
 * @brief Escape an identity for interpolation into text output.
 * @param[out] out Escaped result; always NUL-terminated, truncated to fit.
 * @param outsize Size of out, including the terminator; must be at least 1.
 * IDENTITY_ESCAPED_MAX never truncates.
 * @param[in] in Identity to escape, NUL-terminated.
 * @param ctx Grammar the escaping must satisfy.
 */
void escape_identity(
	char *restrict out, size_t outsize, const char *restrict in,
	enum escape_ctx ctx);

#if WITH_TLS
/* Write two lowercase hex digits per byte, without a terminator. */
void encode_hex_lower(
	char *restrict out, const unsigned char *restrict bytes, size_t len);

/* System PEM CA bundle: SSL_CERT_FILE if set, else the first installed
 * standard Unix bundle. Borrowed path; NULL on failure (logged). */
const char *tls_system_ca_file(void);

/**
 * @brief Callback for alpn_tokenize(): invoked once per non-empty ALPN
 * protocol name (NUL-terminated, len == strlen(name)).
 * @return false to abort tokenizing (the callback logs its own reason).
 */
typedef bool (*alpn_field_fn)(void *ctx, const char *name, size_t len);

/**
 * @brief Tokenize a comma-separated ALPN list (RFC 4180 CSV; a quoted name may
 * contain a comma), invoking fn for each non-empty validated name.
 * @param[inout] work Mutable copy of the list; unescaped in place. The
 * callback may pack output over fields already scanned, including its current
 * name, but must preserve unread input at and beyond the next field.
 * @param list Original list string, used only for log messages.
 * @param fn Per-name callback; a false return aborts and propagates.
 * @param ctx Opaque context passed through to fn.
 * @return false on a malformed list (logged here) or when fn returns false;
 * true otherwise, including an empty or all-empty list.
 */
bool alpn_tokenize(
	char *work, const char *restrict list, alpn_field_fn fn, void *ctx);

struct tls_connection;

/* URI subjectAltName scheme carrying a peer's mux identity: the opaque
 * (path-rootless) form "multiplexd:<identity>", with the identity
 * percent-encoded.  The authority form "multiplexd://<identity>" is
 * deliberately not used -- RFC 5280 Section 4.2.1.6 then requires the host to
 * be a fully qualified domain name or IP address, and an identity is neither.
 * Matched exactly: RFC 3986 schemes are case-insensitive with lowercase
 * canonical, and accepting only the canonical spelling keeps the comparison a
 * plain prefix match. */
#define IDENTITY_URI_SCHEME "multiplexd:"

/* Longest percent-encoded identity worth examining: the spec's 255-octet wire
 * limit on a received identity (mux/handshake.h proto_hello.identity) with
 * every octet escaped.  A longer name cannot decode to an identity any peer
 * could have claimed, so it is rejected without decoding.
 *
 * Deliberately the received limit, not MUX_MAX_CLAIM_LEN: that bounds what
 * *this* implementation claims, while what is checked here is what a peer
 * claimed, which is accepted up to the full 255. */
#define IDENTITY_ENCODED_MAX ((size_t)255 * 3)

/**
 * @brief True when the peer's certificate names @p identity in a URI
 * subjectAltName, i.e. carries IDENTITY_URI_SCHEME followed by the
 * percent-encoded identity (spec Section 10.1, identity-specific certificate
 * pinning).
 * @param conn Connection whose handshake has completed.
 * @param[in] identity Identity claimed by the peer, NUL-terminated.
 * @return true only on a match; false when the peer presented no certificate,
 * carries no such name, or the name is malformed.
 */
bool identity_matches_cert(struct tls_connection *conn, const char *identity);
#endif /* WITH_TLS */

#endif /* SHIM_UTIL_H */
