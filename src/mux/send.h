/* multiplexd (c) 2022-2026 He Xian <hexian000@outlook.com>
 * This code is licensed under MIT license (see LICENSE for details) */

/**
 * @file send.h
 * @brief Internal mux send pipeline: the transport write pump, the frame
 *        producers (PUSH/control/OOB), the session-ACK emitter, and the flush
 *        entry points.
 */

#ifndef MUX_SEND_H
#define MUX_SEND_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

struct mux_session;
struct mux_stream;
struct mux_frame;

/* send is the outbound half of the session: it drains the scheduler and the
 * OOB/retransmit queues into the wire sendbuf and pumps the transport. */

/* Drain the send pipeline once: retransmit replay, OOB controls, then scheduled
 * data, flushing to the transport.  Entry point from session.c:socket_cb. */
void mux_session_on_send(struct mux_session *ss);

/* Refresh the established-session send watchdog after mux ACK progress,
 * window growth, or a config reload, including userspace deadlines for stalls
 * TCP_USER_TIMEOUT cannot cover. */
void mux_session_refresh_send_timeout(struct mux_session *restrict ss);

/* Wake the write path (arm EV_WRITE) when there is egress to flush; no-op
 * unless SESSION_ESTABLISHED. */
void mux_notify_write(struct mux_session *restrict ss);

/* Enqueue a PUSH data frame for stream s into the send buffer; takes ownership
 * of frame, which must not be touched afterwards. Cannot fail. ss is not
 * restrict: s->session aliases it; nor is s, which a piggybacked FIN can tear
 * down (see the definition). */
void mux_session_send_push(
	struct mux_session *ss, struct mux_stream *s,
	struct mux_frame *restrict frame);

/* Enqueue a packed control frame for stream_id with the given flags and extra. */
bool mux_session_send_ctrl(
	struct mux_session *restrict ss, uint_fast16_t stream_id,
	uint_fast8_t flags, uint_fast32_t extra);

/* Enqueue one out-of-band stream-0 frame (PROBE/PING/PONG).  payload_len is the
 * exact payload size to encode; pass NULL to zero-fill.  Returns false on OOM. */
bool mux_session_send_oob(
	struct mux_session *restrict ss, uint_fast8_t extra,
	const unsigned char *restrict payload, size_t payload_len);

/* Queue one lossymux stream-0 frame (spec §5.2.3.3): a DATAGRAM (flags PUSH)
 * or a FLOW-CLOSE (flags FIN, payload_len 0) for flow.  Best effort: returns
 * false, counting a DATAGRAM as dropped, when the extension is not negotiated,
 * the session is not established, payload_len exceeds max_payload, dgrambuf is
 * full, or allocation fails. */
bool mux_session_send_dgram(
	struct mux_session *restrict ss, uint_fast8_t flags, uint_fast16_t flow,
	const void *restrict payload, size_t payload_len);

/* Free every queued lossymux frame, counting each DATAGRAM as dropped; for a
 * transport that is going away, since datagrams never replay. */
void mux_session_drop_dgrams(struct mux_session *restrict ss);

/* Emit a session-level ACK for up to UINT16_MAX unreported non-stream-0
 * frames. Any remainder stays unreported for a later call; allocation failure
 * leaves the count unchanged. Caller must ensure unreported != 0. */
void mux_session_emit_ack(struct mux_session *restrict ss);

/* Remove eligible unsent non-RST sub-frames for stream_id from both the send
 * and OOB queues. Preserve partially written entries, TLS writes in progress,
 * and the in-flight replay copy intact. Call before enqueuing a new RST; these
 * preserved entries may still carry stream data ahead of it. */
void mux_session_discard_stream_frames(
	struct mux_session *restrict ss, uint_fast16_t stream_id);

/* Flush the send buffer once; call after enqueuing control frames outside the
 * I/O callback. */
void mux_session_flush(struct mux_session *ss);

/* Wake the write path so a queued OOB control frame (PING/PONG/PROBE) drains on
 * the next EV_WRITE (coalesced with any pending data). Arms the watcher
 * unconditionally -- no state gate -- and does not itself flush. */
void mux_session_flush_oob(struct mux_session *restrict ss);

/* Immediate response to a receive batch: drain ready egress without waiting a
 * libev iteration.  Inline only when the transport pipe is clear, else leave it
 * for the armed EV_WRITE drain. */
void mux_session_flush_resp(struct mux_session *ss);

/* Wake the scheduler for stream s and arm the write path (EV_WRITE) so the
 * produced frames drain on the next iteration -- despite the name it arms rather
 * than flushing inline.  Must only be called from the receive path. */
void mux_session_eager_flush(
	struct mux_session *restrict ss, struct mux_stream *restrict s);

#endif /* MUX_SEND_H */
