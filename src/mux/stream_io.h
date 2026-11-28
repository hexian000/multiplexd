/* multiplexd (c) 2022-2026 He Xian <hexian000@outlook.com>
 * This code is licensed under MIT license (see LICENSE for details) */

/**
 * @file stream_io.h
 * @brief Direct-mode stream I/O: the opt-in alternative to attaching a socket.
 *
 * A mux stream is driven in one of two mutually exclusive modes.  In socket
 * mode the application hands the stream a local fd (mux_stream_attach_fd(),
 * declared in mux.h) and the library pumps it.  In direct mode, declared here,
 * the application arms a ::mux_stream_io watcher for readiness and moves bytes
 * itself with mux_stream_send() / mux_stream_recv().  A stream never uses both.
 */

#ifndef MUX_STREAM_IO_H
#define MUX_STREAM_IO_H

#include "mux.h"

#include <ev.h>

#include <stdbool.h>
#include <stddef.h>

/**
 * @addtogroup mux
 * @{
 */

/* --- Stream I/O watcher --- */

/**
 * @brief Per-stream I/O event watcher for direct (non-attach-fd) mode.
 * @note EV_READ fires on buffered data, peer FIN, peer RST, or local abort.
 * See mux_stream_recv() for data, EOF, and error results. EV_WRITE fires when the
 * send window opens, and never after mux_stream_shutdown(). A session that
 * tears its streams down while the stream is still open -- mux_shutdown(), the
 * end of a mux_drain(), a reset, or a resume the peer rejects -- ends it as a
 * local abort.
 */
typedef struct mux_stream_io mux_stream_io;
struct mux_stream_io {
	EV_WATCHER(mux_stream_io)
	/* private */
	struct ev_loop *loop;
	struct mux_stream *stream;
	/* EV_READ | EV_WRITE */
	int events;
};

#define mux_stream_io_init(w, cb_, s_, events_)                                \
	do {                                                                   \
		ev_init((w), (cb_));                                           \
		mux_stream_io_set((w), (s_), (events_));                       \
	} while (0)

#define mux_stream_io_set(w, s_, events_)                                      \
	do {                                                                   \
		(w)->stream = (s_);                                            \
		(w)->events = (events_);                                       \
	} while (0)

/**
 * @brief Activate the watcher, entering direct I/O mode.
 * @param loop Event loop.
 * @param[in] w Stream I/O watcher.
 * @note For passive-open streams this sends SYN|ACK and transitions to
 * ESTABLISHED. A stream from mux_stream_open() may be started at any time until
 * it closes, before or after the peer's SYN|ACK.
 * @return true if the watcher is now bound and will deliver events; false if the
 * stream had already closed (a peer-triggerable race, e.g. a peer RST): the
 * binding is severed (w->stream cleared) and no event will fire for that case.
 * A passive opener can also fail to send SYN|ACK: start then invokes an EV_READ
 * callback synchronously to report the local abort, detaches the watcher, and
 * returns false. Initialize all callback state before starting the watcher.
 * After a false return the caller must not keep waiting on @p w.
 */
bool mux_stream_io_start(struct ev_loop *loop, mux_stream_io *restrict w);

/**
 * @brief Change the events a stream I/O watcher reports.
 * @note Before start, this sets the initial event mask. An active watcher
 * reports newly enabled events that are already ready. An empty mask pauses
 * ordinary readiness only: peer RST and local abort still invoke EV_READ, and
 * session teardown can queue EV_READ regardless of the mask. Keep callback
 * state valid while paused.
 * @param loop Event loop.
 * @param[in] w Stream I/O watcher.
 * @param events New event mask (EV_READ | EV_WRITE).
 */
void mux_stream_io_modify(
	struct ev_loop *loop, mux_stream_io *restrict w, int events);

/**
 * @brief Permanently detach a stream I/O watcher from its stream.
 * @note This is terminal, not a reversible pause: it severs the watcher from
 * the stream (and the stream from the watcher), so the watcher cannot be
 * re-armed with mux_stream_io_start afterwards. The application still owns the
 * stream and must still mux_stream_close() it. To merely pause/resume delivery,
 * use mux_stream_io_modify(loop, w, 0) instead; terminal notifications bypass
 * that event mask.
 * @param loop Event loop.
 * @param[in] w Stream I/O watcher.
 */
void mux_stream_io_stop(struct ev_loop *loop, mux_stream_io *restrict w);

/* --- Direct-mode stream data transfer --- */

/**
 * @brief Queue up to *len bytes for sending.
 * @param s Target stream.
 * @param[in] buf Source bytes.
 * @param[inout] len In: bytes to queue. Out: bytes queued (may be less when the
 * window is partially full, or zero when exhausted — retry after EV_WRITE).
 * @return 0 on success; -1/EINVAL when not writable (after
 * mux_stream_shutdown(), or in a state that cannot send), -1/EAGAIN when the
 * frame pool is exhausted before any data is queued.
 */
int mux_stream_send(
	struct mux_stream *restrict s, const void *restrict buf,
	size_t *restrict len);

/**
 * @brief Copy up to *len bytes from the receive buffer.
 * @param s Target stream.
 * @param[out] buf Destination.
 * @param[inout] len In: buffer capacity. Out on success: bytes copied. With
 * positive capacity, success with zero bytes indicates EOF. With zero capacity,
 * a read can also succeed with zero bytes while data remains buffered.
 * @return 0 on success; -1/ECONNRESET on a peer RST or local abort (e.g. a
 * local I/O failure, or its session tearing its streams down), -1/EAGAIN when
 * no data is available.
 * @note After ECONNRESET the stream is closed but @p s stays valid until the
 * caller gives it up with mux_stream_close(), which it must still call.
 * @note A peer FIN ends only the receive direction. After the buffered bytes
 * have been read, subsequent reads return EOF, including after the local FIN.
 * The caller can send until it shuts down the write side. It retains @p s
 * across EOF, write shutdown, and watcher detachment, and must call
 * mux_stream_close() exactly once when finished.
 */
int mux_stream_recv(
	struct mux_stream *s, void *restrict buf, size_t *restrict len);

/**
 * @brief Half-close the write side (shutdown(fd, SHUT_WR)).
 * @param s Target stream.
 * @note Data already queued by mux_stream_send() is still delivered, then the
 * FIN follows it. From this call on mux_stream_send() fails with EINVAL and
 * EV_WRITE is no longer reported, whether or not the FIN has left yet.
 */
void mux_stream_shutdown(struct mux_stream *s);

/**
 * @brief Close with close(fd) semantics.
 * @param s Target stream.
 * @note Sends RST (abortive close) if the receive buffer has unread data;
 * otherwise initiates a graceful FIN, as mux_stream_shutdown() does. Data the
 * peer sends after the close is unread data too: the stream is then reset
 * (RST) rather than left waiting for a peer FIN. No RST is sent for a stream
 * that already received one -- spec §4.3.4 requires the receiver answer an RST
 * with no frame at all -- so closing from an ECONNRESET notification is silent
 * even with data still buffered.
 * @note The caller relinquishes @p s: it must not be used again, and in direct
 * mode mux_stream_recv() will not be called for it, so the library stops
 * deferring the stream's final transition to that call. A direct stream the
 * library closed (orderly EOF or ECONNRESET), or an opened stream it closed
 * before the application attached it, stays allocated until this call or
 * mux_close() frees its session, whichever comes first.
 * @note Also gives up a stream from mux_stream_open() that was never given a
 * mode (neither mux_stream_attach_fd() nor mux_stream_io_start()): it closes as
 * above.
 */
void mux_stream_close(struct mux_stream *s);

/** @} */

#endif /* MUX_STREAM_IO_H */
