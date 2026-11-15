/* multiplexd (c) 2022-2026 He Xian <hexian000@outlook.com>
 * This code is licensed under MIT license (see LICENSE for details) */

/**
 * @file wire.c
 * @brief Internal mux transport I/O implementation.
 */

#include "wire.h"

#include "frame.h"
#include "mux.h"
#include "session.h"
#if WITH_TLS
#include "shim/tls.h"
#endif
#include "shim/util.h"

#include "io/io.h"
#include "os/socket.h"
#include "utils/debug.h"
#include "utils/slog.h"

#include <ev.h>

#include <stdbool.h>
#include <stddef.h>
#include <string.h>

#if WITH_TLS
/* Drain buffered TLS ciphertext to the socket, retaining what cannot be
 * accepted yet; returns 0 when done, EAGAIN when the socket is full,
 * or another errno on a fatal error. */
static int wire_cipher_push(struct mux_session *restrict ss)
{
	for (;;) {
		/* Drain whatever ciphertext the library has staged into the rawbuf
		 * ring; tls_output returns 0 once the library buffer is empty (the
		 * on_send notifier reports when more becomes available). */
		for (;;) {
			if (ss->wire.rawbuf == NULL) {
				ss->wire.rawbuf = bytebuf_new(IO_BUFSIZE);
				if (ss->wire.rawbuf == NULL) {
					LOGOOM();
					return ENOMEM;
				}
			}
			if (bytebuf_write_space(ss->wire.rawbuf) == 0 &&
			    !mux_bytebuf_reserve(
				    &ss->wire.rawbuf, IO_BUFSIZE, true)) {
				LOGOOM();
				return ENOMEM;
			}
			struct bytebuf *const rb = ss->wire.rawbuf;
			const size_t n = tls_output(
				ss->wire.tlsconn, bytebuf_write_ptr(rb),
				bytebuf_write_space(rb));
			if (n == 0) {
				break;
			}
			bytebuf_produce(rb, n);
		}
		struct bytebuf *const rb = ss->wire.rawbuf;
		const size_t avail = bytebuf_readable(rb);
		if (avail == 0) {
			return 0; /* fully drained */
		}
		size_t nbytes = avail;
		const int err = socket_send(
			ss->w_socket.fd, bytebuf_read_ptr(rb), &nbytes);
		if (err != 0) {
			if (sock_would_block(err)) {
				return EAGAIN; /* socket full; residue retained */
			}
			LOGE_F("send [fd:%d]: (%d) %s", ss->w_socket.fd, err,
			       strerror(err));
			return err;
		}
		bytebuf_consume(rb, nbytes);
		if (nbytes < avail) {
			return EAGAIN; /* partial write; socket full */
		}
	}
}

/* Encrypt plaintext in buf and push ciphertext to the socket; *len is the
 * plaintext bytes accepted (0 while stalled); returns false on an
 * unrecoverable error. */
static bool wire_send_buffered(
	struct mux_session *restrict ss, const unsigned char *restrict buf,
	size_t *restrict len)
{
	ss->wire.tls_want = 0;
	/* Drain any retained ciphertext before encrypting more, so records reach
	 * the peer in order; if the socket is still full, take no new plaintext. */
	const int ferr = wire_cipher_push(ss);
	if (ferr == EAGAIN) {
		*len = 0;
		return true;
	}
	if (ferr != 0) {
		*len = 0;
		return false;
	}
	size_t n = *len;
	const enum tls_error err = tls_send(ss->wire.tlsconn, buf, &n);
	LOGV_F("[fd:%d] tls_send(buffered): %zu bytes, err=%d", ss->w_socket.fd,
	       n, err);
	switch (err) {
	case TLS_ERROR_NONE:
	case TLS_ERROR_WANT_WRITE:
		break;
	case TLS_ERROR_WANT_READ:
		ss->wire.tls_want = EV_READ; /* cross-direction (handshake) */
		break;
	default:
		*len = 0;
		return false;
	}
	*len = n;
	const int perr = wire_cipher_push(ss);
	return perr == 0 || perr == EAGAIN;
}

/* The peer's close_notify arrived: a clean, terminal close.  Flushes any final
 * ciphertext (e.g. our own close_notify); a fatal push error still fails the
 * connection like every other wire_cipher_push call site. */
static bool
wire_recv_close_notify(struct mux_session *restrict ss, size_t *restrict len)
{
	LOGV_F("[fd:%d] TLS connection closed by peer", ss->w_socket.fd);
	ss->wire.rx_open = false;
	ss->wire.tx_pending = true;
	ss->wire.rx_eof = true;
	*len = 0;
	const int perr = wire_cipher_push(ss);
	return perr == 0 || perr == EAGAIN;
}

/* A read may have produced outbound records. Keep EV_WRITE armed if the
 * socket cannot take them yet. */
static bool
wire_recv_flush(struct mux_session *restrict ss, size_t *restrict len)
{
	const int perr = wire_cipher_push(ss);
	if (perr == EAGAIN) {
		ss->wire.tx_pending = true;
	} else if (perr != 0) {
		ss->wire.rx_open = false;
		*len = 0;
		return false;
	}
	return true;
}

/* Buffered transport receive: read ciphertext from the socket into @p buf, feed
 * it to the TLS library, and decrypt in place back into @p buf.  Also pushes any
 * ciphertext the library produced (e.g. handshake records). */
static bool wire_recv_buffered(
	struct mux_session *ss, unsigned char *restrict buf,
	size_t *restrict len)
{
	ss->wire.tls_want = 0;
	if (ss->wire.tls_readable) {
		ss->wire.tls_readable = false;
		size_t n = *len;
		const enum tls_error err = tls_recv(ss->wire.tlsconn, buf, &n);
		switch (err) {
		case TLS_ERROR_NONE:
			if (n > 0) {
				*len = n;
				LOGV_F("[fd:%d] tls_recv(drained): %zu bytes",
				       ss->w_socket.fd, n);
				return wire_recv_flush(ss, len);
			}
			break;
		case TLS_ERROR_WANT_READ:
		case TLS_ERROR_WANT_WRITE:
			break;
		case TLS_ERROR_ZERO_RETURN:
			return wire_recv_close_notify(ss, len);
		default:
			ss->wire.rx_open = false;
			*len = 0;
			return false;
		}
	}
	size_t clen = *len;
	bool fin = false;
	const int serr = socket_recv(ss->w_socket.fd, buf, &clen);
	if (serr != 0) {
		if (!sock_would_block(serr)) {
			LOGE_F("recv [fd:%d]: (%d) %s", ss->w_socket.fd, serr,
			       strerror(serr));
			ss->wire.rx_open = false;
			*len = 0;
			return false;
		}
		clen = 0; /* no new ciphertext; still drain decrypted data below */
	} else if (clen == 0) {
		/* TCP FIN: still decrypt what the library holds, since only a
		 * close_notify ahead of the FIN makes this a clean close. */
		fin = true;
	}
	if (clen > 0 && !tls_input(ss->wire.tlsconn, buf, clen)) {
		LOGOOM();
		ss->wire.rx_open = false;
		*len = 0;
		return false;
	}
	size_t n = *len;
	const enum tls_error err = tls_recv(ss->wire.tlsconn, buf, &n);
	LOGV_F("[fd:%d] tls_recv(buffered): %zu bytes, err=%d", ss->w_socket.fd,
	       n, err);
	switch (err) {
	case TLS_ERROR_NONE:
	case TLS_ERROR_WANT_READ:
		break;
	case TLS_ERROR_WANT_WRITE:
		ss->wire.tls_want = EV_WRITE; /* cross-direction (handshake) */
		break;
	case TLS_ERROR_ZERO_RETURN:
		return wire_recv_close_notify(ss, len);
	default:
		ss->wire.rx_open = false;
		*len = 0;
		return false;
	}
	if (fin && n == 0) {
		/* A truncated TLS stream: a transport loss, not a clean close,
		 * exactly as the fd-backed library reports an unexpected EOF. */
		LOGD_F("[fd:%d] connection closed without TLS close_notify",
		       ss->w_socket.fd);
		ss->wire.rx_open = false;
		*len = 0;
		return false;
	}
	*len = n;
	return wire_recv_flush(ss, len);
}
#endif /* WITH_TLS */

bool mux_wire_send(
	struct mux_session *restrict ss, const unsigned char *restrict buf,
	size_t *restrict len)
{
#if WITH_TLS
	if (ss->wire.tlsconn != NULL) {
		if (!ss->wire.tls_offload) {
			return wire_send_buffered(ss, buf, len);
		}
		ss->wire.tls_want = 0;
		const enum tls_error err = tls_send(ss->wire.tlsconn, buf, len);
		LOGV_F("[fd:%d] tls_send: %zu bytes, err=%d", ss->w_socket.fd,
		       *len, err);
		switch (err) {
		case TLS_ERROR_NONE:
		case TLS_ERROR_WANT_WRITE:
			/* Same-direction: state machine handles via tx_pending. */
			break;
		case TLS_ERROR_WANT_READ:
			/* Cross-direction: override watcher events. */
			ss->wire.tls_want = EV_READ;
			break;
		default:
			return false;
		}
		return true;
	}
#endif /* WITH_TLS */

	{
		const size_t total = *len;
		size_t nbsent = 0;
		for (;;) {
			size_t nbytes = total - nbsent;
			const int err = socket_send(
				ss->w_socket.fd, buf + nbsent, &nbytes);
			if (err != 0) {
				if (sock_would_block(err)) {
					break; /* wait for EV_WRITE */
				}
				LOGE_F("send [fd:%d]: (%d) %s", ss->w_socket.fd,
				       err, strerror(err));
				*len = nbsent;
				return false;
			}
			if (nbytes == 0) {
				break;
			}
			nbsent += nbytes;
			if (nbsent >= total) {
				break;
			}
		}
		*len = nbsent;
	}
	if (*len > 0) {
		LOGV_F("[fd:%d] socket_send: %zu bytes", ss->w_socket.fd, *len);
	}
	return true;
}

bool mux_wire_recv(
	struct mux_session *ss, unsigned char *restrict buf,
	size_t *restrict len)
{
#if WITH_TLS
	if (ss->wire.tlsconn != NULL) {
		if (!ss->wire.tls_offload) {
			return wire_recv_buffered(ss, buf, len);
		}
		ss->wire.tls_want = 0;
		ss->wire.tls_readable = false;
		const enum tls_error err = tls_recv(ss->wire.tlsconn, buf, len);
		LOGV_F("[fd:%d] tls_recv: %zu bytes, err=%d", ss->w_socket.fd,
		       *len, err);
		switch (err) {
		case TLS_ERROR_NONE:
		case TLS_ERROR_WANT_READ:
			/* Same-direction: state machine handles via rx_open. */
			break;
		case TLS_ERROR_WANT_WRITE:
			/* Cross-direction: override watcher events. */
			ss->wire.tls_want = EV_WRITE;
			break;
		case TLS_ERROR_ZERO_RETURN:
			LOGV_F("[fd:%d] TLS connection closed by peer",
			       ss->w_socket.fd);
			ss->wire.rx_open = false;
			ss->wire.tx_pending = true;
			ss->wire.rx_eof = true;
			return true;
		default:
			ss->wire.rx_open = false;
			return false;
		}
		return true;
	}
#endif /* WITH_TLS */

	{
		const int err = socket_recv(ss->w_socket.fd, buf, len);
		if (err != 0) {
			if (sock_would_block(err)) {
				*len = 0;
				return true; /* wait for EV_READ */
			}
			LOGE_F("recv [fd:%d]: (%d) %s", ss->w_socket.fd, err,
			       strerror(err));
			ss->wire.rx_open = false;
			return false;
		}
		if (*len == 0) {
			/* TCP FIN: graceful close like close_notify.  tx_pending
			 * makes mux_session_on_send see !rx_open and enter SESSION_CLOSING. */
			LOGV_F("[fd:%d] connection closed by peer",
			       ss->w_socket.fd);
			ss->wire.rx_open = false;
			ss->wire.tx_pending = true;
			ss->wire.rx_eof = true;
			return true;
		}
	}
	LOGV_F("[fd:%d] socket_recv: %zu bytes", ss->w_socket.fd, *len);
	return true;
}

bool mux_wire_has_pending(const struct mux_session *restrict ss)
{
#if WITH_TLS
	/* TLS progress may leave input buffered without further socket I/O. */
	return ss->wire.tls_readable;
#else
	(void)ss;
	return false;
#endif
}

void mux_wire_discard_buffers(struct mux_session *restrict ss)
{
	mux_frame_list_clear(&ss->wire.sendbuf, &ss->pool);
	mux_frame_list_clear(&ss->wire.oobbuf, &ss->pool);
	mux_frame_list_clear(&ss->wire.dgrambuf, &ss->pool);
	ss->wire.sendbuf_staging = false;
	bytebuf_reset(ss->wire.recvbuf);
#if WITH_TLS
	/* Drop any outbound ciphertext staged for the (now torn-down) connection. */
	if (ss->wire.rawbuf != NULL) {
		bytebuf_reset(ss->wire.rawbuf);
	}
#endif
}

unsigned char *
mux_wire_sendbuf_extend(struct mux_session *restrict ss, const size_t len)
{
	if (len > MUX_MAX_RECORD || !ss->wire.sendbuf_staging) {
		return NULL;
	}
	struct mux_frame *const tail = ss->wire.sendbuf.tail;
	ASSERT(tail->pos == 0);
	size_t record_cap = MUX_FRAME_HEADER_SIZE + tail->cap;
	if (record_cap > MUX_MAX_RECORD) {
		record_cap = MUX_MAX_RECORD;
	}
	if (tail->len > record_cap || len > record_cap - tail->len) {
		return NULL;
	}
	unsigned char *const span = tail->data + tail->len;
	tail->len += len;
	return span;
}

void mux_wire_sendbuf_push(
	struct mux_session *restrict ss, struct mux_frame *restrict frame)
{
	ASSERT(frame->len > 0);
	unsigned char *const span = mux_wire_sendbuf_extend(ss, frame->len);
	if (span != NULL) {
		memcpy(span, frame->data, frame->len);
		mux_frame_put(&ss->pool, frame);
		return;
	}

	/* Otherwise append by reference (zero-copy) as the new open tail. */
	frame->pos = 0;
	mux_frame_list_push(&ss->wire.sendbuf, frame);
	ss->wire.sendbuf_staging = true;
}

enum wire_flush_result mux_wire_flush(struct mux_session *restrict ss)
{
#if WITH_TLS
	if (ss->wire.tlsconn != NULL && !ss->wire.tls_offload) {
		switch (wire_cipher_push(ss)) {
		case 0:
			return WIRE_FLUSH_DONE;
		case EAGAIN:
			return WIRE_FLUSH_BLOCKED;
		default:
			return WIRE_FLUSH_ERROR;
		}
	}
#else /* WITH_TLS */
	(void)ss;
#endif /* WITH_TLS */
	return WIRE_FLUSH_DONE;
}

#if WITH_TLS
void mux_wire_set_tlsctx(
	struct mux_session *restrict ss, struct tls_context *restrict tlsctx)
{
	ss->wire.tlsctx = tlsctx;
}

/* on_send notifier: the library staged outbound ciphertext.  Mark the
 * transport write side pending so the session schedules a flush; the
 * cleared-each-pass tx_pending makes an over-eager set self-correcting.
 *
 * This one runs inside tls_handshake/tls_send/tls_recv/tls_shutdown, and
 * on_recv inside tls_handshake/tls_send/tls_recv; both write ss->wire's
 * flag bits through the ctx pointer registered with the connection, not
 * through the caller's. A function that holds ss across such a call and
 * touches those bits must not declare ss restrict, or the compiler may keep
 * the flag byte in a register across the call and write the stale copy back. */
static void wire_on_tls_send(void *ctx)
{
	struct mux_session *const restrict ss = ctx;
	ss->wire.tx_pending = true;
}

/* on_recv notifier: the library may hold buffered plaintext readable without
 * further I/O; a spurious hint costs one tls_recv answered by WANT_READ. */
static void wire_on_tls_recv(void *ctx)
{
	struct mux_session *const restrict ss = ctx;
	ss->wire.tls_readable = true;
}

bool mux_wire_tls_start(struct mux_session *restrict ss)
{
	if (ss->wire.tlsctx == NULL && ss->wire.tlsconn == NULL) {
		return true;
	}
	const struct tls_callback cb = {
		.ctx = ss,
		.on_send = wire_on_tls_send,
		.on_recv = wire_on_tls_recv,
	};
	if (ss->wire.tlsconn == NULL) {
		/* Outbound: create the client connection now, then bind the notifier.
		 * With socket offload the library drives the socket directly; without
		 * it the connection is memory-transport, so pass fd=-1.  Each dial
		 * takes the mode from the current config and latches it. */
		const bool offload = ss->conf.tls_socket_offload;
		ss->wire.tlsconn = tls_client(
			ss->wire.tlsctx, offload ? ss->w_socket.fd : -1);
		if (ss->wire.tlsconn == NULL) {
			return false;
		}
		ss->wire.tls_offload = offload;
	}
	/* Inbound: the accepted connection was created before this session
	 * existed (the notifier ctx).  Either way, bind the notifier now. */
	tls_set_callback(ss->wire.tlsconn, &cb);
	/* The TLS handshake is driven implicitly by the first mux_wire_send/mux_wire_recv
	 * of the mux hello exchange, reporting cross-direction stalls via tls_want;
	 * update_watcher already arms the right events in SESSION_HANDSHAKE. */
	return true;
}

#ifndef NDEBUG
void mux_wire_tls_log_status(struct mux_session *restrict ss)
{
	if (ss->wire.tlsconn == NULL) {
		return;
	}
	/* The handshake already completed during the hello exchange, so this is
	 * an idempotent no-op; it exists only to trigger the backend's KTLS-status
	 * log and must return TLS_ERROR_NONE.  Debug builds only. */
	const enum tls_error err = tls_handshake(ss->wire.tlsconn);
	ASSERT(err == TLS_ERROR_NONE);
	(void)err;
}
#endif /* NDEBUG */

void mux_wire_adopt_tlsconn(
	struct mux_session *restrict ss, struct tls_connection *restrict conn,
	const bool offload)
{
	if (ss->wire.tlsconn != NULL) {
		tls_conn_free(ss->wire.tlsconn);
	}
	ss->wire.tlsconn = conn;
	ss->wire.tls_offload = offload;
	if (conn != NULL) {
		/* The connection was created for the transient session that carried
		 * the resume hello; rebind the I/O notifier to ss so it never fires
		 * on the old session (mirrors the inbound bind in mux_wire_tls_start). */
		const struct tls_callback cb = {
			.ctx = ss,
			.on_send = wire_on_tls_send,
			.on_recv = wire_on_tls_recv,
		};
		tls_set_callback(conn, &cb);
	}
}

/* Free a detached TLS connection not owned by any session (e.g. a resume
 * transport handoff that could not be installed).  Keeps session.c off a
 * direct shim/tls.h dependency; tls_conn_free is NULL-safe. */
void mux_wire_tlsconn_free(struct tls_connection *restrict conn)
{
	tls_conn_free(conn);
}
#endif /* WITH_TLS */

void mux_wire_conn_free(struct mux_session *restrict ss)
{
#if WITH_TLS
	if (ss->wire.tlsconn != NULL) {
		tls_conn_free(ss->wire.tlsconn);
		ss->wire.tlsconn = NULL;
	}
#else
	(void)ss;
#endif
}

enum wire_shutdown_state mux_wire_shutdown(struct mux_session *restrict ss)
{
#if WITH_TLS
	if (ss->wire.tlsconn != NULL) {
		ss->wire.tls_want = 0;
		const enum tls_error err = tls_shutdown(ss->wire.tlsconn);
		switch (err) {
		case TLS_ERROR_NONE:
			/* Our close_notify is flushed (one-way); fall through to TCP
			 * half-close; peer's close_notify is read later via
			 * mux_wire_wait_eof; memory-transport: push alert first.  A
			 * retry after a blocked push lands here again, since a
			 * repeat tls_shutdown only reports the alert already sent. */
			if (!ss->wire.tls_offload) {
				switch (mux_wire_flush(ss)) {
				case WIRE_FLUSH_DONE:
					break;
				case WIRE_FLUSH_BLOCKED:
					ss->wire.tls_want = EV_WRITE;
					return WIRE_SHUTDOWN_PENDING;
				case WIRE_FLUSH_ERROR:
					return WIRE_SHUTDOWN_ERROR;
				}
			}
			break;
		case TLS_ERROR_WANT_READ:
		case TLS_ERROR_WANT_WRITE:
			ss->wire.tls_want = (err == TLS_ERROR_WANT_READ) ?
						    EV_READ :
						    EV_WRITE;
			LOGV_F("[fd:%d] tls_shutdown: pending (want %s)",
			       ss->w_socket.fd,
			       err == TLS_ERROR_WANT_READ ? "read" : "write");
			return WIRE_SHUTDOWN_PENDING;
		default:
			return WIRE_SHUTDOWN_ERROR;
		}
	}
#endif /* WITH_TLS */
	LOGV_F("[fd:%d] shutdown: tcp", ss->w_socket.fd);
	LOG_SOCKOPT(
		"socket_shutdown", socket_shutdown(ss->w_socket.fd, SHUT_WR));
	return WIRE_SHUTDOWN_DONE;
}

#if WITH_TLS
/* Map a post-shutdown tls_recv() result to a wire_eof outcome. Shared by
 * mux_wire_wait_eof's memory-transport and fd-backed branches so the four-way
 * mapping cannot drift between them. */
static enum wire_eof_result eof_from_tls_recv(
	const struct mux_session *restrict ss, const enum tls_error err,
	const size_t nread)
{
	switch (err) {
	case TLS_ERROR_ZERO_RETURN:
		return WIRE_EOF_CONFIRMED; /* peer's close_notify */
	case TLS_ERROR_WANT_READ:
	case TLS_ERROR_WANT_WRITE:
		/* tls_shutdown is one-way: close_notify has not arrived yet. */
		return WIRE_EOF_PENDING;
	case TLS_ERROR_NONE:
		if (nread == 0) {
			/* close_notify not yet arrived, no stray data. */
			return WIRE_EOF_PENDING;
		}
		/* nread > 0: unexpected application data after shutdown. */
		LOGD_F("[fd:%d] unexpected data after shutdown",
		       ss->w_socket.fd);
		return WIRE_EOF_ERROR;
	default:
		LOGD_F("[fd:%d] TLS error after shutdown", ss->w_socket.fd);
		return WIRE_EOF_ERROR;
	}
}
#endif /* WITH_TLS */

enum wire_eof_result mux_wire_wait_eof(struct mux_session *restrict ss)
{
	unsigned char buf[256];
#if WITH_TLS
	if (ss->wire.tlsconn != NULL && !ss->wire.tls_offload) {
		/* Memory transport: drain the socket ourselves and feed the library
		 * before checking for the peer's close_notify or stray data. */
		size_t clen = sizeof(buf);
		const int serr = socket_recv(ss->w_socket.fd, buf, &clen);
		if (serr != 0) {
			if (sock_would_block(serr)) {
				return WIRE_EOF_PENDING;
			}
			return WIRE_EOF_ERROR;
		}
		if (clen == 0) {
			/* TCP FIN: a confirmed close only behind the peer's
			 * close_notify, which the library may still hold. */
			size_t nread = sizeof(buf);
			if (tls_recv(ss->wire.tlsconn, buf, &nread) ==
			    TLS_ERROR_ZERO_RETURN) {
				return WIRE_EOF_CONFIRMED;
			}
			LOGD_F("[fd:%d] connection closed without TLS close_notify",
			       ss->w_socket.fd);
			return WIRE_EOF_ERROR;
		}
		if (!tls_input(ss->wire.tlsconn, buf, clen)) {
			LOGOOM();
			return WIRE_EOF_ERROR;
		}
		size_t nread = sizeof(buf);
		const enum tls_error err =
			tls_recv(ss->wire.tlsconn, buf, &nread);
		return eof_from_tls_recv(ss, err, nread);
	}
	if (ss->wire.tlsconn != NULL) {
		size_t nread = sizeof(buf);
		const enum tls_error err =
			tls_recv(ss->wire.tlsconn, buf, &nread);
		return eof_from_tls_recv(ss, err, nread);
	}
#endif /* WITH_TLS */
	size_t len = sizeof(buf);
	bool eagain = false;
	{
		const int err = socket_recv(ss->w_socket.fd, buf, &len);
		if (err != 0) {
			if (sock_would_block(err)) {
				eagain = true;
				len = 0; /* no unexpected data yet */
			} else {
				return WIRE_EOF_ERROR;
			}
		}
		/* err == 0: len holds bytes received; 0 means EOF */
	}
	if (len > 0) {
		LOGD_F("[fd:%d] unexpected data after shutdown",
		       ss->w_socket.fd);
		return WIRE_EOF_ERROR;
	}
	return eagain ? WIRE_EOF_PENDING : WIRE_EOF_CONFIRMED;
}
