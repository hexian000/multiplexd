/* multiplexd (c) 2022-2026 He Xian <hexian000@outlook.com>
 * This code is licensed under MIT license (see LICENSE for details) */

/* session_test.c - white-box tests for session.c (lifecycle: handshake-done
 * re-arming, graceful/forced shutdown, drain, socket-option helper);
 * session.c #included; all sibling-module collaborators mocked below. */

#include "session.h"

#include "estimator.h"
#include "frame.h"
#include "handshake.h"
#include "mux.h"
#include "recv.h"
#include "sched.h"
#include "send.h"
#include "session.c"
#include "stream.h"
#include "unacked.h"
#include "wire.h"

#include "algo/hashtable.h"
#include "meta/arraysize.h"
#include "os/socket.h"
#include "utils/slog.h"
#include "utils/testing.h"

#include <ev.h>

#include <errno.h>
#include <math.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static size_t fail_ring_alloc_size;
#if defined(MUX_TEST_WRAP_MALLOC)
static unsigned int failed_ring_allocs;

void *test_real_malloc(size_t size) __asm__("__real_malloc");
void *test_wrap_malloc(size_t size) __asm__("__wrap_malloc");
void *test_wrap_malloc(size_t size)
{
	if (fail_ring_alloc_size != 0 && size == fail_ring_alloc_size) {
		failed_ring_allocs++;
		return NULL;
	}
	return test_real_malloc(size);
}

#endif /* MUX_TEST_WRAP_MALLOC */

static void clear_ring_alloc_failure(void *data)
{
	(void)data;
	fail_ring_alloc_size = 0;
}

#define mux_unacked_track_sent real_mux_unacked_track_sent
#define mux_unacked_track_partial real_mux_unacked_track_partial
#define mux_unacked_ack_trim real_mux_unacked_ack_trim
#define mux_unacked_ack_recv real_mux_unacked_ack_recv
#define mux_unacked_resume_ack_recv real_mux_unacked_resume_ack_recv
#define mux_unacked_ack_emitted real_mux_unacked_ack_emitted
#define mux_unacked_free_all real_mux_unacked_free_all
#include "unacked.c"
#undef mux_unacked_track_sent
#undef mux_unacked_track_partial
#undef mux_unacked_ack_trim
#undef mux_unacked_ack_recv
#undef mux_unacked_resume_ack_recv
#undef mux_unacked_ack_emitted
#undef mux_unacked_free_all

static bool use_real_unacked;

/* libev rounds when converting between relative timeouts and deadlines. */
static const double timer_tolerance = 1e-6;

/* Configurable mock results: each test sets these before driving the code under
 * test, then restores the inert default.  Declared here so the mock bodies
 * below can read them. */
static int g_drop_dgrams_calls;
static bool g_session_send_oob_result = true;
static int g_session_send_oob_calls;
static uint_fast8_t g_last_send_oob_extra;
static size_t g_last_send_oob_len;
static enum wire_shutdown_state g_wire_shutdown_result = WIRE_SHUTDOWN_DONE;
static enum wire_eof_result g_wire_wait_eof_result = WIRE_EOF_CONFIRMED;
static bool g_wire_tls_start_result = true;
static bool g_fail_server_hello;
static int g_adopt_tlsconn_calls;
static bool g_last_adopt_offload;
static size_t g_tlsconn_free_calls;
static struct tls_connection *g_last_freed_tlsconn;
static uint_least16_t g_alloc_stream_id_result = STREAMID_CTRL;
static struct mux_stream *g_stream_new_result = NULL;
static bool g_sched_add_stream_result = true;

/* mock - collaborator stubs for session.c's sibling-module calls; most are
 * inert, a few reproduce minimal behavior for lifecycle decisions under test
 * (e.g. mux_sched_coalesce_arm actually arms the timer). */

static void st_coalesce_cb(struct ev_loop *loop, ev_timer *w, int revents)
{
	(void)loop;
	(void)w;
	(void)revents;
}

void mux_sched_init(struct mux_session *restrict ss)
{
	ev_timer_init(&ss->sched.w_coalesce, st_coalesce_cb, 0.0, 1.0);
	ss->sched.w_coalesce.data = ss;
}

void mux_sched_coalesce_arm(struct mux_session *restrict ss)
{
	if (!ev_is_active(&ss->sched.w_coalesce)) {
		ev_timer_start(ss->loop, &ss->sched.w_coalesce);
	}
}

void mux_sched_schedule(struct mux_session *restrict ss)
{
	(void)ss;
}

void mux_sched_wake(
	struct mux_session *restrict ss, struct mux_stream *restrict s)
{
	(void)ss;
	(void)s;
}

bool mux_sched_add_stream(
	struct mux_session *restrict ss, struct mux_stream *restrict s)
{
	(void)ss;
	(void)s;
	return g_sched_add_stream_result;
}

uint_least16_t mux_sched_alloc_stream_id(struct mux_session *restrict ss)
{
	(void)ss;
	return g_alloc_stream_id_result;
}

void mux_sched_free_streams(struct mux_session *restrict ss)
{
	ss->sched.sched_head = NULL;
	ss->sched.sched_tail = NULL;
	ss->sched.drr_active = NULL;
	ss->sched.lp_head = NULL;
	ss->sched.lp_tail = NULL;
	ss->sched.delay_head = NULL;
	ss->sched.num_tombstones = 0;
	ss->sched.num_closed = 0;
	ss->sched.next_stream_id = 0;
	if (ss->sched.streams != NULL) {
		table_free(ss->sched.streams);
		ss->sched.streams = NULL;
	}
}

void mux_sched_free_orphans(struct mux_session *restrict ss)
{
	(void)ss;
}

/* Mirror the real sched.c helper (mux_session_initiate_shutdown is the linked
 * session.c one) so the handshake_done drain/idle-arm cases keep observing its
 * effect without pulling in the rest of sched.c. */
void mux_sched_check_no_active_streams(struct mux_session *ss)
{
	if (table_size(ss->sched.streams) != ss->sched.num_closed) {
		return;
	}
	if (ss->state != SESSION_ESTABLISHED) {
		return;
	}
	if (ss->draining) {
		mux_session_initiate_shutdown(ss);
		return;
	}
	if (!ss->accepted && ss->conf.idle_timeout > 0) {
		ev_timer_again(ss->loop, &ss->w_idle_timeout);
	}
}

void mux_wire_discard_buffers(struct mux_session *restrict ss)
{
	mux_frame_list_clear(&ss->wire.sendbuf, &ss->pool);
	mux_frame_list_clear(&ss->wire.oobbuf, &ss->pool);
	ss->wire.sendbuf_staging = false;
	if (ss->wire.recvbuf != NULL) {
		bytebuf_reset(ss->wire.recvbuf);
	}
}

void mux_unacked_free_all(struct mux_session *restrict ss)
{
	real_mux_unacked_free_all(ss);
}

void mux_wire_conn_free(struct mux_session *restrict ss)
{
	(void)ss;
}

/* Inert sibling entry points: not exercised by the lifecycle cases below. */

void mux_estimator_init(struct mux_session *restrict ss, size_t bdp)
{
	(void)ss;
	(void)bdp;
}

static int g_estimator_suspend_calls = 0;

void mux_estimator_suspend(struct mux_session *restrict ss)
{
	(void)ss;
	g_estimator_suspend_calls++;
}

size_t mux_estimator_rx_window_size(const struct estimator_ctx *restrict est)
{
	(void)est;
	return 0;
}

bool mux_handshake_enqueue_hello(
	struct mux_session *ss, int msgid, bool include_resume_seq)
{
	(void)include_resume_seq;
	if (g_fail_server_hello && msgid == PROTO_MSG_SERVER_HELLO) {
		mux_session_reset(ss);
		return false;
	}
	return true;
}

void mux_session_flush_oob(struct mux_session *restrict ss)
{
	(void)ss;
}

void mux_session_on_recv(struct mux_session *ss)
{
	(void)ss;
}

void mux_session_on_send(struct mux_session *ss)
{
	(void)ss;
}

void mux_notify_write(struct mux_session *restrict ss)
{
	if (ss->state == SESSION_ESTABLISHED) {
		mux_session_notify(ss);
	}
}

void mux_session_refresh_send_timeout(struct mux_session *restrict ss)
{
	(void)ss;
}

bool mux_session_send_oob(
	struct mux_session *restrict ss, uint_fast8_t extra,
	const unsigned char *restrict payload, size_t payload_len)
{
	(void)ss;
	(void)payload;
	g_session_send_oob_calls++;
	g_last_send_oob_extra = extra;
	g_last_send_oob_len = payload_len;
	return g_session_send_oob_result;
}

/* Mirrors send.c: frees every queued datagram frame. */
void mux_session_drop_dgrams(struct mux_session *restrict ss)
{
	g_drop_dgrams_calls++;
	mux_frame_list_clear(&ss->wire.dgrambuf, &ss->pool);
}

struct mux_stream *mux_stream_new(
	struct mux_session *restrict ss, uint_fast16_t id, bool active_open)
{
	(void)ss;
	(void)id;
	(void)active_open;
	return g_stream_new_result;
}

void mux_stream_free(struct mux_stream *s)
{
	(void)s;
}

bool mux_unacked_resume_ack_recv(
	struct mux_session *restrict ss, uint_least32_t peer_ack)
{
	return !use_real_unacked ||
	       real_mux_unacked_resume_ack_recv(ss, peer_ack);
}

static int g_unacked_track_sent_calls = 0;
static const struct mux_frame *g_last_track_sent_frame;

void mux_unacked_track_sent(
	struct mux_session *ss, struct mux_frame *restrict frame)
{
	/* Real mux_unacked_track_sent takes ownership; reclaim here to avoid leaks
	 * when a test routes a captured sendbuf frame through this path. Record
	 * the frame: the count alone cannot tell which one was tracked. */
	g_unacked_track_sent_calls++;
	g_last_track_sent_frame = frame;
	if (use_real_unacked) {
		real_mux_unacked_track_sent(ss, frame);
	} else {
		mux_frame_put(&ss->pool, frame);
	}
}

void mux_wire_adopt_tlsconn(
	struct mux_session *restrict ss, struct tls_connection *restrict conn,
	const bool offload)
{
	(void)ss;
	(void)conn;
	g_adopt_tlsconn_calls++;
	g_last_adopt_offload = offload;
}

void mux_wire_tlsconn_free(struct tls_connection *restrict conn)
{
	if (conn != NULL) {
		g_tlsconn_free_calls++;
		g_last_freed_tlsconn = conn;
	}
}

enum wire_shutdown_state mux_wire_shutdown(struct mux_session *restrict ss)
{
	(void)ss;
	return g_wire_shutdown_result;
}

void mux_wire_tls_log_status(struct mux_session *restrict ss)
{
	(void)ss;
}

bool mux_wire_tls_start(struct mux_session *restrict ss)
{
	(void)ss;
	return g_wire_tls_start_result;
}

enum wire_eof_result mux_wire_wait_eof(struct mux_session *restrict ss)
{
	(void)ss;
	return g_wire_wait_eof_result;
}

struct frame_pool_ctx {
	int alloc_calls;
	int free_calls;
};

struct session_fixture {
	struct ev_loop *loop;
	struct mux_session ss;
	struct frame_pool_ctx pool_ctx;
	int fds[2];
};

static struct mux_frame *session_test_alloc(void *data, const size_t size)
{
	struct frame_pool_ctx *const ctx = data;
	struct mux_frame *const frame = malloc(size);
	if (frame != NULL) {
		ctx->alloc_calls++;
	}
	return frame;
}

static void session_test_free(void *data, struct mux_frame *frame)
{
	struct frame_pool_ctx *const ctx = data;
	ctx->free_calls++;
	free(frame);
}

static struct mux_frame_allocator make_pool(struct frame_pool_ctx *ctx)
{
	return (struct mux_frame_allocator){
		.alloc = session_test_alloc,
		.free = session_test_free,
		.data = ctx,
	};
}

static void
session_test_timer_cb(struct ev_loop *loop, ev_timer *w, const int revents)
{
	(void)loop;
	(void)w;
	(void)revents;
}

static void
session_test_io_cb(struct ev_loop *loop, ev_io *w, const int revents)
{
	(void)loop;
	(void)w;
	(void)revents;
}

static int g_closed_event_count = 0;
static bool g_last_closed_clean;
static int g_last_closed_err;

static void session_test_on_event(
	void *data, struct mux_session *ss, const enum mux_event event,
	const union mux_event_data edata)
{
	(void)data;
	(void)ss;
	if (event == MUX_EVENT_CLOSED) {
		g_closed_event_count++;
		g_last_closed_clean = edata.closed.clean;
		g_last_closed_err = edata.closed.err;
	}
}

/* fd used by session_test_on_event_reentrant_reconnect's nested
 * mux_session_attach_fd() call, and counters for the events it observes. */
static int g_reentrant_attach_fd = -1;
static int g_suspended_event_count = 0;
static int g_connect_event_count = 0;
static int g_connect_failed_event_count = 0;

static int g_reentrant_lost_event_count = 0;
static enum session_state g_reentrant_lost_observed_state;
static int g_reentrant_connect_failed_event_count = 0;
static enum session_state g_reentrant_connect_failed_observed_state;

/* A lifecycle callback may synchronously tear down the session.  The state
 * transition must be visible before the callback so this reset is a no-op and
 * does not re-emit MUX_EVENT_LOST. */
static void session_test_on_event_reentrant_reset(
	void *data, struct mux_session *ss, const enum mux_event event,
	const union mux_event_data edata)
{
	(void)data;
	(void)edata;
	if (event == MUX_EVENT_CONNECT_FAILED) {
		g_reentrant_connect_failed_event_count++;
		g_reentrant_connect_failed_observed_state = ss->state;
		if (g_reentrant_connect_failed_event_count == 1) {
			mux_session_reset(ss);
		}
		return;
	}
	if (event != MUX_EVENT_LOST) {
		return;
	}
	g_reentrant_lost_event_count++;
	g_reentrant_lost_observed_state = ss->state;
	if (g_reentrant_lost_event_count == 1) {
		mux_session_reset(ss);
	}
}

/* Mimics tunnel_on_event reconnecting synchronously on MUX_EVENT_SUSPENDED
 * (handle_transport_lost -> tunnel_do_connect), or an owner that redials as
 * soon as a resume attempt reports MUX_EVENT_CONNECT_FAILED: reenters
 * mux_session_attach_fd from inside mux_session_suspend's own emit; only on the
 * first such event. */
static void session_test_on_event_reentrant_reconnect(
	void *data, struct mux_session *ss, const enum mux_event event,
	const union mux_event_data edata)
{
	(void)data;
	(void)edata;
	switch (event) {
	case MUX_EVENT_SUSPENDED:
	case MUX_EVENT_CONNECT_FAILED:
		if (event == MUX_EVENT_SUSPENDED) {
			g_suspended_event_count++;
		} else {
			g_connect_failed_event_count++;
		}
		if (g_suspended_event_count + g_connect_failed_event_count ==
		    1) {
			mux_session_attach_fd(ss, g_reentrant_attach_fd);
		}
		break;
	case MUX_EVENT_CONNECT:
		g_connect_event_count++;
		break;
	case MUX_EVENT_CLOSED:
		g_closed_event_count++;
		break;
	default:
		break;
	}
}

static int setup_fixture(struct session_fixture *restrict fx)
{
	*fx = (struct session_fixture){
		.fds = { -1, -1 },
	};
	fx->loop = ev_loop_new(EVFLAG_AUTO);
	if (fx->loop == NULL) {
		return -1;
	}
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fx->fds) != 0) {
		ev_loop_destroy(fx->loop);
		fx->loop = NULL;
		return -1;
	}
	fx->ss = (struct mux_session){
		.loop = fx->loop,
		.state = SESSION_ESTABLISHED,
		.pool = make_pool(&fx->pool_ctx),
		.max_payload = (uint_least32_t)mux_session_config_default.max_frame_payload,
		.session_window = 8,
		.unacked.memory_limit = mux_session_config_default.unacked_memory_limit,
		.stream_window = 4,
		.wire = {
			.rx_open = true,
		},
	};
	fx->ss.sched.streams = table_new(&mux_stream_table_opts);
	if (fx->ss.sched.streams == NULL) {
		(void)close(fx->fds[0]);
		(void)close(fx->fds[1]);
		ev_loop_destroy(fx->loop);
		fx->loop = NULL;
		return -1;
	}
	ev_io_init(&fx->ss.w_socket, session_test_io_cb, fx->fds[0], EV_READ);
	fx->ss.w_socket.data = &fx->ss;
	ev_timer_init(&fx->ss.w_idle_timeout, session_test_timer_cb, 1.0, 0.0);
	fx->ss.w_idle_timeout.data = &fx->ss;
	mux_sched_init(&fx->ss);
	fx->ss.wire.recvbuf = bytebuf_new(4u * (size_t)MUX_MAX_FRAME_SIZE);
	if (fx->ss.wire.recvbuf == NULL) {
		table_free(fx->ss.sched.streams);
		(void)close(fx->fds[0]);
		(void)close(fx->fds[1]);
		ev_loop_destroy(fx->loop);
		fx->loop = NULL;
		return -1;
	}
	fx->ss.unacked.ring = mux_frame_ring_new(MUX_FRAME_RING_MIN);
	if (fx->ss.unacked.ring == NULL) {
		bytebuf_free(fx->ss.wire.recvbuf);
		fx->ss.wire.recvbuf = NULL;
		table_free(fx->ss.sched.streams);
		(void)close(fx->fds[0]);
		(void)close(fx->fds[1]);
		ev_loop_destroy(fx->loop);
		fx->loop = NULL;
		return -1;
	}
	fx->ss.unacked.memory_bytes =
		sizeof(struct mux_frame_ring) +
		MUX_FRAME_RING_MIN * sizeof(struct mux_frame *);
	return 0;
}

static int setup_handshake_fixture(struct session_fixture *restrict fx)
{
	if (setup_fixture(fx) != 0) {
		return -1;
	}
	fx->ss.state = SESSION_HANDSHAKE;
	/* mux_session_handshake_done calls ev_timer_stop(&w_connect_timeout) and
	 * ev_timer_again on w_keepalive; the repeat interval must
	 * be > 0 for ev_timer_again to actually start the watcher. */
	ev_timer_init(
		&fx->ss.w_connect_timeout, session_test_timer_cb, 0.0, 0.0);
	fx->ss.w_connect_timeout.data = &fx->ss;
	ev_timer_init(&fx->ss.w_timeout, session_test_timer_cb, 0.0, 5.0);
	fx->ss.w_timeout.data = &fx->ss;
	ev_timer_init(&fx->ss.w_keepalive, session_test_timer_cb, 0.0, 5.0);
	fx->ss.w_keepalive.data = &fx->ss;
	ev_timer_init(&fx->ss.w_send_timeout, session_test_timer_cb, 0.0, 5.0);
	fx->ss.w_send_timeout.data = &fx->ss;
	return 0;
}

static void teardown_fixture(struct session_fixture *restrict fx)
{
	if (fx->loop == NULL) {
		return;
	}
	if (fx->ss.sched.streams != NULL) {
		mux_sched_free_streams(&fx->ss);
	}
	if (fx->ss.wire.oobbuf.head != NULL ||
	    bytebuf_readable(fx->ss.wire.recvbuf) > 0 ||
	    fx->ss.wire.sendbuf.head != NULL) {
		mux_wire_discard_buffers(&fx->ss);
	}
	bytebuf_free(fx->ss.wire.recvbuf);
	fx->ss.wire.recvbuf = NULL;
	mux_frame_ring_free(&fx->ss.unacked.ring, &fx->ss.pool);
	fx->ss.unacked.frames = 0;
	fx->ss.unacked.retransmit_off = SIZE_MAX;
	if (fx->ss.w_socket.fd == -1) {
		fx->fds[0] = -1;
	}
	if (fx->fds[0] >= 0) {
		(void)close(fx->fds[0]);
		fx->fds[0] = -1;
	}
	if (fx->fds[1] >= 0) {
		(void)close(fx->fds[1]);
		fx->fds[1] = -1;
	}
	if (fx->loop != NULL) {
		ev_loop_destroy(fx->loop);
		fx->loop = NULL;
	}
}

static void cleanup_fixture(void *data)
{
	teardown_fixture(data);
	clear_ring_alloc_failure(NULL);
	use_real_unacked = false;
	g_session_send_oob_result = true;
	g_wire_shutdown_result = WIRE_SHUTDOWN_DONE;
	g_wire_wait_eof_result = WIRE_EOF_CONFIRMED;
	g_wire_tls_start_result = true;
	g_fail_server_hello = false;
	g_alloc_stream_id_result = STREAMID_CTRL;
	g_stream_new_result = NULL;
	g_sched_add_stream_result = true;
	g_reentrant_attach_fd = -1;
}

/* regression - targeted cases for one session-lifecycle decision each */

T_DECLARE_CASE(test_session_handshake_done_rearms_coalesce_for_delay_list)
{
	static struct session_fixture fx;
	if (setup_handshake_fixture(&fx) != 0) {
		T_FATAL("setup_handshake_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);

	struct mux_stream s = {
		.id = 1,
		.delay_pending = true,
		.delay_ticks = 2,
	};
	fx.ss.sched.delay_head = &s;
	T_EXPECT(!ev_is_active(&fx.ss.sched.w_coalesce));

	mux_session_handshake_done(&fx.ss);

	T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_ESTABLISHED);
	T_EXPECT(ev_is_active(&fx.ss.sched.w_coalesce));

	/* Remove the on-stack stream from the delay list before teardown. */
	fx.ss.sched.delay_head = NULL;
	teardown_fixture(&fx);
}

/* Regression: after mux_session_handshake_done, w_coalesce must be re-armed when
 * unreported > 0 (session-level ACK backlog preserved across the transport
 * break), even when the delay list is empty. */
T_DECLARE_CASE(test_session_handshake_done_rearms_coalesce_for_ack_backlog)
{
	static struct session_fixture fx;
	if (setup_handshake_fixture(&fx) != 0) {
		T_FATAL("setup_handshake_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);

	fx.ss.unacked.unreported = 2;
	T_EXPECT(!ev_is_active(&fx.ss.sched.w_coalesce));

	mux_session_handshake_done(&fx.ss);

	T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_ESTABLISHED);
	T_EXPECT(ev_is_active(&fx.ss.sched.w_coalesce));

	teardown_fixture(&fx);
}

/* Regression: after mux_session_handshake_done on a fresh establish (no backlog),
 * w_coalesce must NOT be started. */
T_DECLARE_CASE(test_session_handshake_done_no_coalesce_without_backlog)
{
	static struct session_fixture fx;
	if (setup_handshake_fixture(&fx) != 0) {
		T_FATAL("setup_handshake_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);

	/* No delay_head and unreported == 0: no backlog. */
	T_EXPECT(!ev_is_active(&fx.ss.sched.w_coalesce));

	mux_session_handshake_done(&fx.ss);

	T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_ESTABLISHED);
	T_EXPECT(!ev_is_active(&fx.ss.sched.w_coalesce));

	teardown_fixture(&fx);
}

T_DECLARE_CASE(test_session_initiate_shutdown_transitions_to_closed)
{
	static struct session_fixture fx;
	if (setup_fixture(&fx) != 0) {
		T_FATAL("setup_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);

	/* SESSION_INIT takes the force-close path: no timer init required;
	 * session_cleanup closes w_socket.fd (== fds[0]), so clear it in
	 * the fixture to prevent double-close in teardown_fixture. */
	fx.ss.state = SESSION_INIT;
	mux_session_initiate_shutdown(&fx.ss);
	T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_CLOSED);

	fx.fds[0] = -1;
	teardown_fixture(&fx);
}

/* The force-close path must apply the same peer_addr/num_halfopen reset as
 * mux_session_reset() for an outbound session, not just transition the state. */
T_DECLARE_CASE(test_session_initiate_shutdown_force_close_resets_outbound_state)
{
	static struct session_fixture fx;
	if (setup_fixture(&fx) != 0) {
		T_FATAL("setup_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);

	fx.ss.state = SESSION_INIT;
	fx.ss.accepted = false;
	fx.ss.peer_addr.sa.sa_family = AF_INET;
	fx.ss.num_halfopen = 3;

	mux_session_initiate_shutdown(&fx.ss);

	T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_CLOSED);
	T_EXPECT_EQ(fx.ss.peer_addr.sa.sa_family, (sa_family_t)AF_UNSPEC);
	T_EXPECT_EQ(fx.ss.num_halfopen, (size_t)0);

	fx.fds[0] = -1;
	teardown_fixture(&fx);
}

/* The force-close branch must not re-emit MUX_EVENT_CLOSED for a session that is
 * already CLOSED (reachable when the async shutdown task runs after the session
 * independently closed); mux_session_notify_closed's was_closed guard suppresses it. */
T_DECLARE_CASE(test_session_initiate_shutdown_no_reemit_when_closed)
{
	static struct session_fixture fx;
	if (setup_fixture(&fx) != 0) {
		T_FATAL("setup_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);

	/* Drive to CLOSED first (session_cleanup closes w_socket.fd). */
	fx.ss.state = SESSION_INIT;
	mux_session_reset(&fx.ss);
	T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_CLOSED);
	fx.ss.callbacks.on_event = session_test_on_event;
	g_closed_event_count = 0;

	mux_session_initiate_shutdown(&fx.ss);

	T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_CLOSED);
	T_EXPECT_EQ(g_closed_event_count, 0);

	fx.ss.callbacks.on_event = NULL;
	fx.fds[0] = -1;
	teardown_fixture(&fx);
}

/* A config reload while SUSPENDED must not disturb w_connect_timeout, which is
 * repurposed as the one-shot resume deadline (repeat 0.0, armed by
 * mux_session_suspend). The unguarded old code reset repeat to connect_timeout and
 * would restart or (with connect_timeout == 0) cancel the resume deadline. */
T_DECLARE_CASE(test_session_set_config_preserves_suspended_resume_deadline)
{
	static struct session_fixture fx;
	if (setup_fixture(&fx) != 0) {
		T_FATAL("setup_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	fx.ss.state = SESSION_SUSPENDED;
	/* Arm w_connect_timeout as mux_session_suspend does: one-shot at the resume
	 * deadline (repeat 0.0). */
	ev_timer_init(
		&fx.ss.w_connect_timeout, session_test_timer_cb, 0.0, 0.0);
	fx.ss.w_connect_timeout.data = &fx.ss;
	ev_timer_set(&fx.ss.w_connect_timeout, 7.25, 0.0);
	ev_timer_start(fx.ss.loop, &fx.ss.w_connect_timeout);

	const double before =
		ev_timer_remaining(fx.ss.loop, &fx.ss.w_connect_timeout);
	const struct mux_session_config conf = {
		.timeout = 30,
		.keepalive = 15,
		.send_timeout = 10,
		.connect_timeout = 10, /* differs from the resume deadline */
		.resume_timeout = 30,
	};
	for (size_t i = 0; i < 3; i++) {
		mux_session_set_config(&fx.ss, &conf);
		const double remaining = ev_timer_remaining(
			fx.ss.loop, &fx.ss.w_connect_timeout);
		T_EXPECT(fabs(remaining - before) < timer_tolerance);
	}

	/* Untouched: still a one-shot (repeat 0.0) and still active. */
	T_EXPECT_EQ(fx.ss.w_connect_timeout.repeat, 0.0);
	T_EXPECT(ev_is_active(&fx.ss.w_connect_timeout));

	ev_timer_stop(fx.ss.loop, &fx.ss.w_connect_timeout);
	teardown_fixture(&fx);
}

/* A config reload during a graceful close (CLOSING or CLOSE_WAIT) must not
 * disturb w_connect_timeout, repurposed as the one-shot close deadline (repeat
 * 0.0, armed by mux_session_initiate_shutdown and left running across the
 * CLOSING->CLOSE_WAIT transition). The old guard skipped only SUSPENDED, so a
 * reload here ran ev_timer_again with repeat = connect_timeout: a schema-legal
 * connect_timeout of 0 stops the timer, canceling the close watchdog so a peer
 * that never finishes the close handshake wedges the session in CLOSING/
 * CLOSE_WAIT forever (never freed); a nonzero value turns the one-shot into a
 * periodic timer and resets the elapsed deadline. Covers both states and both
 * reload values. */
T_DECLARE_CASE(test_session_set_config_preserves_graceful_close_deadline)
{
	static struct session_fixture fx;
	if (setup_fixture(&fx) != 0) {
		T_FATAL("setup_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	const enum session_state states[2] = { SESSION_CLOSING,
					       SESSION_CLOSE_WAIT };
	/* 0 = disabled (old code stopped the timer); 5 = enabled (old code
	 * turned the one-shot periodic and reset the deadline). */
	const int timeouts[2] = { 0, 5 };
	enum { NCASES = 4 };
	bool active[NCASES];
	double repeat[NCASES];
	double remaining[NCASES];
	size_t k = 0;
	for (size_t i = 0; i < 2; i++) {
		for (size_t j = 0; j < 2; j++) {
			fx.ss.state = states[i];
			/* Arm as mux_session_initiate_shutdown does: a one-shot at
			 * the close deadline (repeat 0.0). */
			ev_timer_init(
				&fx.ss.w_connect_timeout, session_test_timer_cb,
				0.0, 0.0);
			fx.ss.w_connect_timeout.data = &fx.ss;
			ev_timer_set(&fx.ss.w_connect_timeout, 7.25, 0.0);
			ev_timer_start(fx.ss.loop, &fx.ss.w_connect_timeout);

			const struct mux_session_config conf = {
				.timeout = 30,
				.keepalive = 15,
				.send_timeout = 10,
				.connect_timeout = timeouts[j],
				.resume_timeout = 30,
			};
			const double before = ev_timer_remaining(
				fx.ss.loop, &fx.ss.w_connect_timeout);
			for (size_t reload = 0; reload < 3; reload++) {
				mux_session_set_config(&fx.ss, &conf);
			}
			remaining[k] =
				ev_timer_remaining(
					fx.ss.loop, &fx.ss.w_connect_timeout) -
				before;

			active[k] = ev_is_active(&fx.ss.w_connect_timeout);
			repeat[k] = fx.ss.w_connect_timeout.repeat;
			k++;
			ev_timer_stop(fx.ss.loop, &fx.ss.w_connect_timeout);
		}
	}
	teardown_fixture(&fx);

	/* In every case the close deadline is untouched: still armed (not
	 * canceled) and still a one-shot (repeat 0.0, not turned periodic). */
	for (size_t i = 0; i < NCASES; i++) {
		T_EXPECT(active[i]);
		T_EXPECT_EQ(repeat[i], 0.0);
		T_EXPECT(fabs(remaining[i]) < timer_tolerance);
	}
}

/* connect_timeout == 0 means disabled. The graceful-shutdown path's
 * close-deadline arm is ev_timer_set+ev_timer_start with an explicit at-delay,
 * not ev_timer_again -- an unconditional arm with at=0 would fire immediately
 * (the opposite of "never") instead of not arming at all. */
T_DECLARE_CASE(test_session_initiate_shutdown_skips_close_deadline_when_disabled)
{
	static struct session_fixture fx;
	if (setup_handshake_fixture(&fx) != 0) {
		T_FATAL("setup_handshake_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	fx.ss.state = SESSION_ESTABLISHED;
	fx.ss.conf.connect_timeout = 0;

	mux_session_initiate_shutdown(&fx.ss);

	T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_CLOSING);
	T_EXPECT(!ev_is_active(&fx.ss.w_connect_timeout));

	teardown_fixture(&fx);
}

struct peer_close_probe {
	struct ev_loop *loop;
	struct mux_session *live;
	struct frame_pool_ctx pool;
	size_t closed;
};

static void cleanup_peer_close(void *data)
{
	struct peer_close_probe *const probe = data;
	if (probe->live != NULL) {
		mux_session_close(probe->live);
		probe->live = NULL;
	}
	if (probe->loop != NULL) {
		ev_loop_destroy(probe->loop);
		probe->loop = NULL;
	}
	g_wire_shutdown_result = WIRE_SHUTDOWN_DONE;
}

static void release_on_peer_close_timeout(
	void *data, struct mux_session *ss, const enum mux_event event,
	const union mux_event_data edata)
{
	(void)edata;
	struct peer_close_probe *const probe = data;
	if (event == MUX_EVENT_CLOSED) {
		probe->closed++;
		probe->live = NULL;
		mux_session_close(ss);
	}
}

/* A terminal peer close enters CLOSING without initiate_shutdown. A pending
 * reciprocal shutdown must retain a one-shot deadline, unless disabled. */
T_DECLARE_CASE(test_peer_close_pending_shutdown_deadline)
{
	for (int timeout = 0; timeout <= 3; timeout += 3) {
		static struct peer_close_probe probe;
		probe = (struct peer_close_probe){ 0 };
		T_CLEANUP(cleanup_peer_close, &probe);
		probe.loop = ev_loop_new(EVFLAG_AUTO);
		T_CHECK(probe.loop != NULL);
		struct mux_session_config conf = mux_session_config_default;
		conf.connect_timeout = timeout;
		const struct mux_callbacks callbacks = {
			.on_event = release_on_peer_close_timeout,
		};
		probe.live = mux_session_new(
			probe.loop,
			&(struct mux_session_opts){
				.fd = -1,
				.id =
					(const unsigned char[MUX_SESSION_ID_LEN]){
						0 },
				.conf = &conf,
				.pool = make_pool(&probe.pool),
				.callbacks = &callbacks,
				.userdata = &probe,
			});
		T_CHECK(probe.live != NULL);
		probe.live->state = SESSION_ESTABLISHED;
		mux_session_set_state(probe.live, SESSION_CLOSING);
		g_wire_shutdown_result = WIRE_SHUTDOWN_PENDING;
		closing_cb(probe.live);
		T_EXPECT_EQ(
			probe.live->state, (enum session_state)SESSION_CLOSING);
		const bool armed = ev_is_active(&probe.live->w_connect_timeout);
		T_EXPECT(armed == (timeout > 0));
		if (armed) {
			T_EXPECT_EQ(probe.live->w_connect_timeout.repeat, 0.0);
			T_EXPECT(
				fabs(ev_timer_remaining(
					     probe.loop,
					     &probe.live->w_connect_timeout) -
				     (double)timeout) < timer_tolerance);
			/* Deliver expiry explicitly: no wall-clock wait is needed. */
			ev_invoke(
				probe.loop, &probe.live->w_connect_timeout,
				EV_TIMER);
			T_EXPECT(probe.live == NULL);
			T_EXPECT_EQ(probe.closed, (size_t)1);
		}
		cleanup_peer_close(&probe);
	}
}

T_DECLARE_CASE(test_session_drain_sets_draining_flag)
{
	static struct session_fixture fx;
	if (setup_fixture(&fx) != 0) {
		T_FATAL("setup_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);

	/* Use SESSION_INIT so that mux_session_drain does not trigger an
	 * immediate mux_session_initiate_shutdown (which would require timer
	 * initialization and leave the session CLOSED). */
	fx.ss.state = SESSION_INIT;
	mux_session_drain(&fx.ss);
	T_EXPECT(fx.ss.draining);
	T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_INIT);

	teardown_fixture(&fx);
}

static void cleanup_socket(void *data)
{
	(void)close((int)(intptr_t)data);
}

T_DECLARE_CASE(test_socket_user_timeout_sets_option)
{
	const int fd = socket(AF_INET, SOCK_STREAM, 0);
	T_CHECK(fd >= 0);
	T_CLEANUP(cleanup_socket, (void *)(intptr_t)fd);
#if WITH_TCP_USER_TIMEOUT
	T_EXPECT_EQ(socket_user_timeout(fd, 5000), 0);
	int val = 0;
	socklen_t len = sizeof(val);
	T_CHECK(getsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &val, &len) == 0);
	T_EXPECT_EQ(val, 5000);
#else /* WITH_TCP_USER_TIMEOUT */
	/* Platform lacks TCP_USER_TIMEOUT; function must return -1. */
	T_EXPECT_EQ(socket_user_timeout(fd, 5000), -1);
#endif /* WITH_TCP_USER_TIMEOUT */
}

/* format_frame_flags: the "|" join in names[] order, the UNKNOWN(...) suffix for
 * bits outside MUX_FLAG_MASK, NONE for no flags, and NUL-terminated truncation
 * that never writes past buflen; then the VERYVERBOSE log wrapper around it. */
T_DECLARE_SUBCASE(
	expect_frame_flags, const size_t buflen, const uint_fast8_t flags,
	const char *expect)
{
	char buf[64];
	T_CHECK(buflen < sizeof(buf));
	(void)memset(buf, 'x', sizeof(buf));
	format_frame_flags(buf, buflen, flags);
	/* Bytes at and past buflen stay untouched. */
	for (size_t i = buflen; i < sizeof(buf); i++) {
		T_EXPECT_EQ(buf[i], 'x');
	}
	if (buflen == 0) {
		return;
	}
	/* NUL-terminated within buflen, even when truncated. */
	T_EXPECT(memchr(buf, '\0', buflen) != NULL);
	T_EXPECT_STREQ(buf, expect);
}

T_DECLARE_CASE(test_session_log_frame_header_formats_flags)
{
	const uint_fast8_t all = MUX_FLAG_SYN | MUX_FLAG_ACK | MUX_FLAG_FIN |
				 MUX_FLAG_RST | MUX_FLAG_PUSH;
	const uint_fast8_t unknown = (uint_least8_t)(~MUX_FLAG_MASK);

	T_CALL_SUBCASE(expect_frame_flags, 63, all, "SYN|ACK|FIN|RST|PUSH");
	T_CALL_SUBCASE(expect_frame_flags, 63, MUX_FLAG_FIN, "FIN");
	T_CALL_SUBCASE(
		expect_frame_flags, 63, MUX_FLAG_ACK | MUX_FLAG_PUSH,
		"ACK|PUSH");
	T_CALL_SUBCASE(
		expect_frame_flags, 63, MUX_FLAG_SYN | unknown,
		"SYN|UNKNOWN(0xe0)");
	T_CALL_SUBCASE(expect_frame_flags, 63, 0x40, "UNKNOWN(0x40)");
	T_CALL_SUBCASE(expect_frame_flags, 63, 0, "NONE");

	/* Truncation: the separator and names stop one byte short of buflen. */
	T_CALL_SUBCASE(expect_frame_flags, 0, all, "");
	T_CALL_SUBCASE(expect_frame_flags, 1, all, "");
	T_CALL_SUBCASE(expect_frame_flags, 4, all, "SYN");
	T_CALL_SUBCASE(expect_frame_flags, 5, all, "SYN|");
	T_CALL_SUBCASE(expect_frame_flags, 6, all, "SYN|A");
	T_CALL_SUBCASE(
		expect_frame_flags, 8, MUX_FLAG_SYN | unknown, "SYN|UNK");
	T_CALL_SUBCASE(expect_frame_flags, 3, 0, "NO");

	static struct session_fixture fx;
	if (setup_fixture(&fx) != 0) {
		T_FATAL("setup_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	unsigned char raw[MUX_FRAME_HEADER_SIZE] = { 0 };
	struct mux_header hdr = { .flags = (uint_least8_t)all };
	mux_session_log_frame_header(&fx.ss, "all-flags", raw, &hdr);
	teardown_fixture(&fx);
}

/* closing_cb dispatch on the transport-shutdown state machine: PENDING returns
 * without a state change; ERROR resets the session. */
T_DECLARE_CASE(test_closing_cb_pending_then_error)
{
	static struct session_fixture fx;
	if (setup_fixture(&fx) != 0) {
		T_FATAL("setup_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	fx.ss.state = SESSION_CLOSING;

	g_wire_shutdown_result = WIRE_SHUTDOWN_PENDING;
	closing_cb(&fx.ss);
	T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_CLOSING);

	g_wire_shutdown_result = WIRE_SHUTDOWN_ERROR;
	closing_cb(&fx.ss);
	T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_CLOSED);
	g_wire_shutdown_result = WIRE_SHUTDOWN_DONE;

	fx.fds[0] = -1; /* session_cleanup closed it */
	teardown_fixture(&fx);
}

/* close_wait_cb logs and resets when mux_wire_wait_eof reports unexpected state. */
T_DECLARE_CASE(test_close_wait_cb_unexpected)
{
	static struct session_fixture fx;
	if (setup_fixture(&fx) != 0) {
		T_FATAL("setup_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	fx.ss.state = SESSION_CLOSE_WAIT;

	g_wire_wait_eof_result = WIRE_EOF_ERROR;
	close_wait_cb(&fx.ss);
	g_wire_wait_eof_result = WIRE_EOF_CONFIRMED;
	T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_CLOSED);

	fx.fds[0] = -1;
	teardown_fixture(&fx);
}

/* MUX_EVENT_CLOSED's `clean` flag means "peer FIN or TLS close_notify". On a
 * locally-initiated graceful close, close_wait_cb's WIRE_EOF_CONFIRMED arm is
 * the only place that observation is made, so a completed close handshake must
 * report clean -- it reported false for every such close before. */
T_DECLARE_CASE(test_close_wait_cb_confirmed_reports_clean)
{
	static struct session_fixture fx;
	if (setup_fixture(&fx) != 0) {
		T_FATAL("setup_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	fx.ss.state = SESSION_CLOSE_WAIT;
	fx.ss.wire.rx_eof =
		false; /* locally-initiated close: no inbound EOF yet */
	fx.ss.callbacks.on_event = session_test_on_event;
	g_closed_event_count = 0;
	g_last_closed_clean = false;

	g_wire_wait_eof_result = WIRE_EOF_CONFIRMED;
	/* Drive the ev_io callback, not close_wait_cb directly: socket_cb is
	 * where the CLOSED event is emitted from wire.rx_eof. */
	fx.ss.w_socket.data = &fx.ss;
	socket_cb(fx.ss.loop, &fx.ss.w_socket, EV_READ);

	const int closed_events = g_closed_event_count;
	const bool clean = g_last_closed_clean;
	fx.ss.callbacks.on_event = NULL;

	fx.fds[0] = -1;
	teardown_fixture(&fx);

	T_EXPECT_EQ(closed_events, 1);
	T_EXPECT(clean);
}

/* WIRE_EOF_PENDING (a spurious wakeup with nothing confirmed yet, e.g. EAGAIN)
 * is a distinct outcome from WIRE_EOF_CONFIRMED and WIRE_EOF_ERROR, newly
 * reachable now that mux_wire_wait_eof no longer conflates it into a single
 * boolean. Teardown still runs unconditionally either way -- CLOSE_WAIT's own
 * close-timeout watchdog is what actually backstops a peer that never confirms
 * -- so this only exercises that the new state is reachable and handled, not a
 * change in when mux_session_reset runs. */
T_DECLARE_CASE(test_close_wait_cb_pending)
{
	static struct session_fixture fx;
	if (setup_fixture(&fx) != 0) {
		T_FATAL("setup_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	fx.ss.state = SESSION_CLOSE_WAIT;

	g_wire_wait_eof_result = WIRE_EOF_PENDING;
	close_wait_cb(&fx.ss);
	g_wire_wait_eof_result = WIRE_EOF_CONFIRMED;
	T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_CLOSED);

	fx.fds[0] = -1;
	teardown_fixture(&fx);
}

/* connect_cb after TCP connect: TLS start failure resets; a live TLS connection
 * advances to the mux handshake. */
T_DECLARE_CASE(test_connect_cb_tls_paths)
{
#if WITH_TLS
	{
		static struct session_fixture fx;
		if (setup_fixture(&fx) != 0) {
			T_FATAL("setup_fixture failed");
			return;
		}
		T_CLEANUP(cleanup_fixture, &fx);
		fx.ss.state = SESSION_CONNECT;
		g_wire_tls_start_result = false;
		connect_cb(&fx.ss);
		g_wire_tls_start_result = true;
		T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_CLOSED);
		fx.fds[0] = -1;
		teardown_fixture(&fx);
	}
	{
		static struct session_fixture fx;
		if (setup_handshake_fixture(&fx) != 0) {
			T_FATAL("setup_handshake_fixture failed");
			return;
		}
		T_CLEANUP(cleanup_fixture, &fx);
		fx.ss.state = SESSION_CONNECT;
		connect_cb(&fx.ss);
		T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_HANDSHAKE);
		teardown_fixture(&fx);
	}
#else /* WITH_TLS */
	T_SKIP();
#endif /* WITH_TLS */
}

/* A connect that fails after the SYN is out reports its errno only through
 * SO_ERROR at connect completion; connect_cb used to log it and drop it, so the
 * CLOSED event told the owner nothing about why the transport never came up and
 * its reconnect policy could not tell an unreachable path from a peer that
 * declined.  Drive socket_cb (where the CLOSED emit lives) over a non-socket
 * fd: getsockopt(SO_ERROR) fails on one, so socket_get_error reports a
 * deterministic ENOTSOCK in place of a routing-dependent errno. */
T_DECLARE_CASE(test_connect_cb_reports_socket_error_on_closed)
{
	static struct session_fixture fx;
	if (setup_fixture(&fx) != 0) {
		T_FATAL("setup_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	int pipefd[2];
	if (pipe(pipefd) != 0) {
		teardown_fixture(&fx);
		T_FATAL("pipe failed");
		return;
	}
	fx.ss.state = SESSION_CONNECT;
	ev_io_set(&fx.ss.w_socket, pipefd[0], EV_READ);
	fx.ss.callbacks.on_event = session_test_on_event;
	g_closed_event_count = 0;
	g_last_closed_err = 0;

	socket_cb(fx.ss.loop, &fx.ss.w_socket, EV_WRITE);

	const int recorded = fx.ss.wire.err;
	const int closed_events = g_closed_event_count;
	const int reported = g_last_closed_err;
	const enum session_state state = fx.ss.state;
	fx.ss.callbacks.on_event = NULL;

	/* mux_session_reset closed pipefd[0] with the rest of the transport. */
	(void)close(pipefd[1]);
	teardown_fixture(&fx);

	T_EXPECT_EQ(state, (enum session_state)SESSION_CLOSED);
	T_EXPECT_EQ(closed_events, 1);
	/* Kept on the session... */
	T_EXPECT_EQ(recorded, ENOTSOCK);
	/* ...and handed to the owner with the close. */
	T_EXPECT_EQ(reported, ENOTSOCK);
}

/* A stale transport errno must not outlive its transport: every attach clears
 * it, or the next close of a session that dialed successfully would report the
 * previous attempt's failure and mis-pace the retry after it. */
T_DECLARE_CASE(test_attach_fd_clears_stale_transport_error)
{
	static struct session_fixture fx;
	if (setup_fixture(&fx) != 0) {
		T_FATAL("setup_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	int fds[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) {
		teardown_fixture(&fx);
		T_FATAL("socketpair failed");
		return;
	}
	fx.ss.state = SESSION_CLOSED;
	fx.ss.wire.err = EHOSTUNREACH;

	mux_session_attach_fd(&fx.ss, fds[0]);

	const int after_attach = fx.ss.wire.err;
	const union mux_event_data data = session_closed_data(&fx.ss, false);

	(void)close(fds[1]);
	teardown_fixture(&fx);

	T_EXPECT_EQ(after_attach, 0);
	T_EXPECT_EQ(data.closed.err, 0);
}

static void session_test_cancel_connect(
	void *data, struct mux_session *ss, const enum mux_event event,
	const union mux_event_data edata)
{
	if (event == MUX_EVENT_CONNECT) {
		g_connect_event_count++;
		mux_session_initiate_shutdown(ss);
		return;
	}
	session_test_on_event(data, ss, event, edata);
}

T_DECLARE_CASE(test_attach_fd_connect_callback_cancels_from_every_source_state)
{
	const enum session_state states[] = {
		SESSION_INIT,
		SESSION_SUSPENDED,
		SESSION_CLOSED,
	};
	for (size_t i = 0; i < ARRAY_SIZE(states); i++) {
		static struct session_fixture fx;
		if (setup_handshake_fixture(&fx) != 0) {
			T_FATAL("setup_handshake_fixture failed");
			return;
		}
		T_CLEANUP(cleanup_fixture, &fx);
		(void)close(fx.fds[0]);
		fx.fds[0] = -1;
		fx.ss.w_socket.fd = -1;
		fx.ss.state = states[i];
		fx.ss.conf.connect_timeout = 15;
		fx.ss.callbacks.on_event = session_test_cancel_connect;
		g_connect_event_count = 0;
		g_closed_event_count = 0;

		mux_session_attach_fd(&fx.ss, fx.fds[1]);
		fx.fds[1] = -1; /* the cancellation closed the supplied fd */

		T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_CLOSED);
		T_EXPECT_EQ(fx.ss.w_socket.fd, -1);
		T_EXPECT(!ev_is_active(&fx.ss.w_socket));
		T_EXPECT(!ev_is_active(&fx.ss.w_connect_timeout));
		T_EXPECT_EQ(g_connect_event_count, 1);
		T_EXPECT_EQ(g_closed_event_count, 1);
		teardown_fixture(&fx);
	}
}

/* The graceful-close and resume deadlines are one-shot reuses of
 * w_connect_timeout that leave repeat at 0.0, and a dialed session either one
 * closed is redialed from CLOSED. That attach must still arm the connect
 * deadline, or a blackholed SYN or a stalled handshake wedges the redial. */
T_DECLARE_CASE(test_attach_fd_from_closed_arms_connect_deadline)
{
	for (int i = 0; i < 2; i++) {
		static struct session_fixture fx;
		if (setup_handshake_fixture(&fx) != 0) {
			T_FATAL("setup_handshake_fixture failed");
			return;
		}
		T_CLEANUP(cleanup_fixture, &fx);
		fx.ss.state = SESSION_ESTABLISHED;
		fx.ss.conf.connect_timeout = 15;
		fx.ss.conf.resume_timeout = 30;
		/* As mux_session_new arms it. */
		ev_timer_set(&fx.ss.w_connect_timeout, 0.0, 15.0);
		if (i == 0) {
			/* Graceful close: CLOSING -> CLOSE_WAIT -> CLOSED. */
			mux_session_initiate_shutdown(&fx.ss);
			T_CHECK(fx.ss.state == SESSION_CLOSING);
			closing_cb(&fx.ss);
			T_CHECK(fx.ss.state == SESSION_CLOSE_WAIT);
			close_wait_cb(&fx.ss);
		} else {
			/* Resume-deadline expiry: SUSPENDED -> CLOSED. */
			fx.ss.handshake.has_session_id = true;
			mux_session_suspend(&fx.ss);
			T_CHECK(fx.ss.state == SESSION_SUSPENDED);
			connect_timeout_cb(
				fx.ss.loop, &fx.ss.w_connect_timeout, EV_TIMER);
		}
		T_CHECK(fx.ss.state == SESSION_CLOSED);
		fx.fds[0] = -1; /* closed with the old transport */

		mux_session_attach_fd(&fx.ss, fx.fds[1]);

		const enum session_state state = fx.ss.state;
		const bool active = ev_is_active(&fx.ss.w_connect_timeout);
		const ev_tstamp repeat = fx.ss.w_connect_timeout.repeat;
		ev_timer_stop(fx.ss.loop, &fx.ss.w_connect_timeout);
		teardown_fixture(&fx);

		T_EXPECT_EQ(state, (enum session_state)SESSION_CONNECT);
		T_EXPECT(active);
		T_EXPECT_EQ(repeat, 15.0);
	}
}

/* mux_session_attach_fd un-drains only a genuinely fresh (re)connect: a drain
 * requested on a CLOSED client is dropped by the next attach, which starts a new
 * session rather than resuming the drained one. */
T_DECLARE_CASE(test_attach_fd_fresh_connect_clears_draining)
{
	static struct session_fixture fx;
	if (setup_handshake_fixture(&fx) != 0) {
		T_FATAL("setup_handshake_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	fx.ss.state = SESSION_CLOSED;
	mux_session_drain(&fx.ss);
	const bool draining_before = fx.ss.draining;

	mux_session_attach_fd(&fx.ss, fx.fds[1]);
	const enum session_state state_after = fx.ss.state;
	const bool draining_after = fx.ss.draining;

	teardown_fixture(&fx);

	T_EXPECT(draining_before);
	T_EXPECT_EQ(state_after, (enum session_state)SESSION_CONNECT);
	T_EXPECT(!draining_after);
}

/* ...while a reattach from SESSION_SUSPENDED is a resume attempt and keeps the
 * pending drain, so a transport blip cannot cancel a reload drain. */
T_DECLARE_CASE(test_attach_fd_resume_keeps_draining)
{
	static struct session_fixture fx;
	if (setup_handshake_fixture(&fx) != 0) {
		T_FATAL("setup_handshake_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	fx.ss.state = SESSION_SUSPENDED;
	mux_session_drain(&fx.ss);
	const bool draining_before = fx.ss.draining;

	mux_session_attach_fd(&fx.ss, fx.fds[1]);
	const enum session_state state_after = fx.ss.state;
	const bool draining_after = fx.ss.draining;

	teardown_fixture(&fx);

	T_EXPECT(draining_before);
	T_EXPECT_EQ(state_after, (enum session_state)SESSION_CONNECT);
	T_EXPECT(draining_after);
}

/* session_on_dead_link: a negotiated session id suspends for resume; without
 * one the session is closed.  The suspend path also captures a sendbuf with one
 * frame equal to retransmit_copy (reclaimed) and one tracked for replay. */
T_DECLARE_CASE(test_dead_link_suspend_for_resume)
{
	static struct session_fixture fx;
	if (setup_handshake_fixture(&fx) != 0) {
		T_FATAL("setup_handshake_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	fx.ss.state = SESSION_ESTABLISHED;
	fx.ss.handshake.has_session_id = true;

	struct mux_frame *const copy =
		mux_frame_get(&fx.ss.pool, fx.ss.max_payload);
	struct mux_frame *const tracked =
		mux_frame_get(&fx.ss.pool, fx.ss.max_payload);
	if (copy == NULL || tracked == NULL) {
		T_FATAL("frame alloc failed");
		teardown_fixture(&fx);
		return;
	}
	copy->len = tracked->len = MUX_FRAME_HEADER_SIZE;
	copy->pos = tracked->pos = 0;
	mux_frame_list_push(&fx.ss.wire.sendbuf, copy);
	mux_frame_list_push(&fx.ss.wire.sendbuf, tracked);
	fx.ss.unacked.retransmit_copy = copy;
	g_unacked_track_sent_calls = 0;
	g_last_track_sent_frame = NULL;
	const int frees_before = fx.pool_ctx.free_calls;

	session_on_dead_link(&fx.ss, "send timeout");
	const int track_calls = g_unacked_track_sent_calls;
	const struct mux_frame *const tracked_frame = g_last_track_sent_frame;
	const int frees_after = fx.pool_ctx.free_calls;

	T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_SUSPENDED);
	/* Only `tracked` enters the resume ring: `copy` is already the replay
	 * copy, so re-tracking it would double-enter it. */
	T_EXPECT_EQ(track_calls, 1);
	T_EXPECT(tracked_frame == tracked);
	/* Both frames released exactly once -- `copy` straight back to the pool,
	 * `tracked` through the mock that stands in for the ring. */
	T_EXPECT_EQ(frees_after - frees_before, 2);

	fx.fds[0] = -1; /* mux_session_suspend closed it */
	teardown_fixture(&fx);
}

/* Capture must stop tracking as soon as a post-flush ring allocation
 * failure resets the session; the detached capture list still owns its tail. */
T_DECLARE_CASE(test_capture_frame_list_skips_frames_once_session_closed)
{
	static struct session_fixture fx;
	if (setup_fixture(&fx) != 0) {
		T_FATAL("setup_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);

	struct mux_frame *const frame =
		mux_frame_get(&fx.ss.pool, fx.ss.max_payload);
	T_CHECK(frame != NULL);
	mux_write_header(
		frame->data,
		&(struct mux_header){ .version = MUX_PROTOCOL_VERSION,
				      .stream_id = 33 });
	frame->len = MUX_FRAME_HEADER_SIZE;
	mux_frame_list_push(&fx.ss.wire.sendbuf, frame);

	g_unacked_track_sent_calls = 0;
	fx.ss.state = SESSION_CLOSED;
	session_capture_sendbuf(&fx.ss);

	T_EXPECT(fx.ss.wire.sendbuf.head == NULL);
	T_EXPECT_EQ(g_unacked_track_sent_calls, 0);

	teardown_fixture(&fx);
}

T_DECLARE_CASE(test_suspend_capture_memory_budget)
{
	for (int over = 0; over <= 1; over++) {
		static struct session_fixture fx;
		T_CHECK(setup_handshake_fixture(&fx) == 0);
		T_CLEANUP(cleanup_fixture, &fx);
		fx.ss.state = SESSION_ESTABLISHED;
		use_real_unacked = true;
		const size_t frame_bytes =
			MUX_FRAME_OBJECT_SIZE(fx.ss.max_payload);
		const size_t limit =
			fx.ss.unacked.memory_bytes + 2 * frame_bytes;
		fx.ss.unacked.memory_limit = limit;
		/* One partially sent physical frame, then one OOB reliable control. */
		for (int i = 0; i < 2 + over; i++) {
			struct mux_frame *const frame =
				mux_frame_get(&fx.ss.pool, fx.ss.max_payload);
			T_CHECK(frame != NULL);
			mux_write_header(
				frame->data,
				&(struct mux_header){
					.version = MUX_PROTOCOL_VERSION,
					.flags = MUX_FLAG_RST,
					.stream_id = 33,
				});
			frame->len = MUX_FRAME_HEADER_SIZE;
			frame->pos = i == 0 ? 1 : 0;
			mux_frame_list_push(
				i == 0 ? &fx.ss.wire.sendbuf :
					 &fx.ss.wire.oobbuf,
				frame);
		}
		mux_session_suspend(&fx.ss);
		T_EXPECT_EQ(fx.ss.unacked.memory_limit, limit);
		T_EXPECT_EQ(fx.ss.unacked.bytes, (size_t)0);
		T_EXPECT_EQ(
			fx.ss.state, over ? SESSION_CLOSED : SESSION_SUSPENDED);
		if (!over) {
			T_EXPECT_EQ(fx.ss.unacked.memory_bytes, limit);
			T_EXPECT_EQ(fx.ss.unacked.frames, (size_t)2);
			T_EXPECT_EQ(fx.ss.unacked.retransmit_off, (size_t)0);
			struct mux_session_config updated =
				mux_session_config_default;
			updated.unacked_memory_limit = limit + frame_bytes;
			mux_session_set_config(&fx.ss, &updated);
			T_EXPECT_EQ(fx.ss.unacked.memory_limit, limit);
			struct mux_transport transport = { .fd = fx.fds[1] };
			session_resume_attach(&fx.ss, &transport, 0);
			T_CHECK(transport.fd == -1);
			fx.fds[0] = fx.fds[1];
			fx.fds[1] = -1;
			T_EXPECT_EQ(fx.ss.state, SESSION_ESTABLISHED);
			T_EXPECT_EQ(fx.ss.unacked.memory_limit, limit);
			T_EXPECT_EQ(fx.ss.unacked.memory_bytes, limit);
		} else {
			T_EXPECT_EQ(fx.ss.unacked.memory_bytes, (size_t)0);
			T_EXPECT(fx.ss.unacked.ring == NULL);
			T_EXPECT_EQ(
				fx.pool_ctx.alloc_calls,
				fx.pool_ctx.free_calls);
		}
		teardown_fixture(&fx);
	}
}

T_DECLARE_CASE(test_capture_ring_allocation_failure_stops_after_reset)
{
#if defined(MUX_TEST_WRAP_MALLOC)
	for (int growing = 0; growing <= 1; growing++) {
		static struct session_fixture fx;
		T_CHECK(setup_fixture(&fx) == 0);
		T_CLEANUP(cleanup_fixture, &fx);
		static mux_gauge gauge;
		gauge = 0;
		fx.ss.cnt.buffers.unacked_frames = &gauge;
		use_real_unacked = true;
		if (!growing) {
			real_mux_unacked_free_all(&fx.ss);
		}
		const size_t retained =
			growing ? (size_t)MUX_FRAME_RING_MIN : 0;
		for (size_t i = 0; i < retained + 3; i++) {
			struct mux_frame *const frame =
				mux_frame_get(&fx.ss.pool, fx.ss.max_payload);
			T_CHECK(frame != NULL);
			mux_write_header(
				frame->data,
				&(struct mux_header){
					.version = MUX_PROTOCOL_VERSION,
					.stream_id = 33,
					.length = 1 });
			frame->len = MUX_FRAME_HEADER_SIZE + 1;
			if (i < retained) {
				real_mux_unacked_track_sent(&fx.ss, frame);
			} else {
				mux_frame_list_push(&fx.ss.wire.sendbuf, frame);
			}
		}
		fail_ring_alloc_size = sizeof(struct mux_frame_ring) +
				       (size_t)MUX_FRAME_RING_MIN *
					       (growing ? 2u : 1u) *
					       sizeof(struct mux_frame *);
		failed_ring_allocs = 0;
		g_unacked_track_sent_calls = 0;
		session_capture_sendbuf(&fx.ss);
		clear_ring_alloc_failure(NULL);
		fx.fds[0] = -1; /* reset closed the session socket */
		T_EXPECT_EQ(failed_ring_allocs, 1u);
		T_EXPECT_EQ(g_unacked_track_sent_calls, 1);
		T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_CLOSED);
		T_EXPECT(fx.ss.wire.sendbuf.head == NULL);
		T_EXPECT(fx.ss.unacked.ring == NULL);
		T_EXPECT_EQ(fx.ss.unacked.frames, (size_t)0);
		T_EXPECT_EQ(fx.ss.unacked.bytes, (size_t)0);
		T_EXPECT_EQ(COUNTER_LOAD(fx.ss.cnt.buffers.unacked_frames), 0);
		T_EXPECT_EQ(fx.pool_ctx.alloc_calls, fx.pool_ctx.free_calls);
		teardown_fixture(&fx);
	}
#else
	T_SKIPNOW();
#endif /* MUX_TEST_WRAP_MALLOC */
}

T_DECLARE_CASE(test_dead_link_close_without_session_id)
{
	static struct session_fixture fx;
	if (setup_fixture(&fx) != 0) {
		T_FATAL("setup_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	fx.ss.state = SESSION_ESTABLISHED;
	fx.ss.handshake.has_session_id = false;

	session_on_dead_link(&fx.ss, "send timeout");
	T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_CLOSED);

	fx.fds[0] = -1;
	teardown_fixture(&fx);
}

/* mux_session_reset on a client (!accepted) session must clear has_session_id,
 * mirroring send.c's send_handle_rx_closed. A full reset destroys streams and
 * the unacked ring, so there is nothing left locally to resume; leaving
 * has_session_id set would make the next connect attempt request resume with a
 * stale id, which a still-suspended server session could accept as a ghost
 * resume. */
T_DECLARE_CASE(test_session_reset_clears_has_session_id_for_client)
{
	static struct session_fixture fx;
	if (setup_fixture(&fx) != 0) {
		T_FATAL("setup_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	fx.ss.state = SESSION_ESTABLISHED;
	fx.ss.accepted = false;
	fx.ss.handshake.has_session_id = true;

	mux_session_reset(&fx.ss);

	T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_CLOSED);
	T_EXPECT(!fx.ss.handshake.has_session_id);

	fx.fds[0] = -1;
	teardown_fixture(&fx);
}

/* mux_session_reset on a server (accepted) session must leave has_session_id
 * alone: the client, not this struct, decides whether to request resume
 * on its own next connect. */
T_DECLARE_CASE(test_session_reset_preserves_has_session_id_for_server)
{
	static struct session_fixture fx;
	if (setup_fixture(&fx) != 0) {
		T_FATAL("setup_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	fx.ss.state = SESSION_ESTABLISHED;
	fx.ss.accepted = true;
	fx.ss.handshake.has_session_id = true;

	mux_session_reset(&fx.ss);

	T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_CLOSED);
	T_EXPECT(fx.ss.handshake.has_session_id);

	fx.fds[0] = -1;
	teardown_fixture(&fx);
}

/* mux_session_notify_closed on an already-CLOSED session (mux_session_reset is a
 * documented no-op there) must not re-emit MUX_EVENT_CLOSED: the event
 * signals a real transition, and a spurious repeat would make
 * tunnel_on_event's handle_closed double-schedule a reconnect. Exercises
 * the same no-op path mux_session_attach_fd's reconnect-retry OOM branch
 * hits when a dialed session is already closed. */
T_DECLARE_CASE(test_notify_closed_on_already_closed_session_does_not_reemit)
{
	static struct session_fixture fx;
	if (setup_fixture(&fx) != 0) {
		T_FATAL("setup_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	fx.ss.callbacks.on_event = session_test_on_event;
	g_closed_event_count = 0;

	fx.ss.state = SESSION_CLOSED;
	mux_session_notify_closed(&fx.ss, false);
	T_EXPECT_EQ(g_closed_event_count, 0);

	/* Contrast: a real ESTABLISHED -> CLOSED transition must still emit. */
	fx.ss.state = SESSION_ESTABLISHED;
	mux_session_notify_closed(&fx.ss, false);
	T_EXPECT_EQ(g_closed_event_count, 1);

	fx.fds[0] = -1;
	teardown_fixture(&fx);
}

/* Leaving ESTABLISHED must clear the estimator's in-flight probe/sample
 * state, else a stale pre-outage byte count could pair with a post-resume
 * RTT and produce a bogus bandwidth sample. */
T_DECLARE_CASE(test_established_exit_suspends_estimator)
{
	static struct session_fixture fx;
	if (setup_fixture(&fx) != 0) {
		T_FATAL("setup_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	fx.ss.state = SESSION_ESTABLISHED;
	fx.ss.handshake.has_session_id = false;

	g_estimator_suspend_calls = 0;
	session_on_dead_link(&fx.ss, "send timeout");
	T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_CLOSED);
	T_EXPECT_EQ(g_estimator_suspend_calls, 1);

	fx.fds[0] = -1;
	teardown_fixture(&fx);
}

/* Leaving ESTABLISHED must stop w_idle_timeout together with the other liveness
 * timers.  Regression: send.c's send_handle_rx_closed moves ESTABLISHED ->
 * CLOSING directly and stops nothing itself, so a still-armed idle deadline
 * firing in CLOSING would abort() on idle_cb's ESTABLISHED precondition. */
T_DECLARE_CASE(test_established_exit_stops_idle_timeout)
{
	static struct session_fixture fx;
	if (setup_fixture(&fx) != 0) {
		T_FATAL("setup_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	fx.ss.state = SESSION_ESTABLISHED;
	ev_timer_start(fx.ss.loop, &fx.ss.w_idle_timeout);
	const bool idle_armed_before = ev_is_active(&fx.ss.w_idle_timeout);

	/* CLOSING keeps the socket, so the fd is not closed here; teardown owns it. */
	mux_session_set_state(&fx.ss, SESSION_CLOSING);

	const bool state_closing = (fx.ss.state == SESSION_CLOSING);
	const bool idle_active_after = ev_is_active(&fx.ss.w_idle_timeout);
	teardown_fixture(&fx);
	T_EXPECT(idle_armed_before);
	T_EXPECT(state_closing);
	T_EXPECT(!idle_active_after);
}

/* session_reset_stream_window_floor re-probes only in auto mode: a manually
 * configured mux.stream_window must survive an ESTABLISHED exit unchanged (only
 * mux_session_set_config, which runs on reload, would ever restore it), while an
 * auto window is floored back down.  mux_estimator_rx_window_size is mocked to 0
 * here, so the auto floor is exactly MUX_INITIAL_SEND_WINDOW / MUX_WINDOW_UNIT. */
T_DECLARE_CASE(test_established_exit_stream_window_floor_respects_mode)
{
	const uint_least32_t floor_frames =
		MUX_INITIAL_SEND_WINDOW / MUX_WINDOW_UNIT;
	/* Manual mode: the configured value is preserved. */
	{
		static struct session_fixture fx;
		if (setup_fixture(&fx) != 0) {
			T_FATAL("setup_fixture failed");
			return;
		}
		T_CLEANUP(cleanup_fixture, &fx);
		fx.ss.state = SESSION_ESTABLISHED;
		fx.ss.auto_stream_window = false;
		session_set_stream_window(&fx.ss, floor_frames + 100u);
		mux_session_set_state(&fx.ss, SESSION_CLOSING);
		const uint_least32_t window_after = fx.ss.stream_window;
		teardown_fixture(&fx);
		T_EXPECT_EQ(window_after, floor_frames + 100u);
	}
	/* Auto mode: the window is re-floored on exit. */
	{
		static struct session_fixture fx;
		if (setup_fixture(&fx) != 0) {
			T_FATAL("setup_fixture failed");
			return;
		}
		T_CLEANUP(cleanup_fixture, &fx);
		fx.ss.state = SESSION_ESTABLISHED;
		fx.ss.auto_stream_window = true;
		session_set_stream_window(&fx.ss, floor_frames + 100u);
		mux_session_set_state(&fx.ss, SESSION_CLOSING);
		const uint_least32_t window_after = fx.ss.stream_window;
		teardown_fixture(&fx);
		T_EXPECT_EQ(window_after, floor_frames);
	}
}

/* Liveness timer callbacks all funnel into session_on_dead_link. */
T_DECLARE_CASE(test_timeout_and_send_timeout_callbacks)
{
	{
		static struct session_fixture fx;
		if (setup_handshake_fixture(&fx) != 0) {
			T_FATAL("setup_handshake_fixture failed");
			return;
		}
		T_CLEANUP(cleanup_fixture, &fx);
		fx.ss.state = SESSION_ESTABLISHED;
		fx.ss.handshake.has_session_id = false;
		timeout_cb(fx.ss.loop, &fx.ss.w_timeout, EV_TIMER);
		T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_CLOSED);
		fx.fds[0] = -1;
		teardown_fixture(&fx);
	}
	{
		static struct session_fixture fx;
		if (setup_handshake_fixture(&fx) != 0) {
			T_FATAL("setup_handshake_fixture failed");
			return;
		}
		T_CLEANUP(cleanup_fixture, &fx);
		fx.ss.state = SESSION_ESTABLISHED;
		fx.ss.handshake.has_session_id = false;
		send_timeout_cb(fx.ss.loop, &fx.ss.w_send_timeout, EV_TIMER);
		T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_CLOSED);
		fx.fds[0] = -1;
		teardown_fixture(&fx);
	}
}

/* keepalive_cb emits an empty PING (or logs and skips on pool exhaustion) and
 * re-arms the keepalive timer; the session stays ESTABLISHED either way.  The
 * PING, unlike a one-way PROBE, obliges the peer to answer, so an idle
 * session's inbound deadline never depends on the peer's keepalive setting;
 * the empty payload keeps its PONG out of the estimator's RTT cycle. */
T_DECLARE_CASE(test_keepalive_cb_emits_and_rearms)
{
	static struct session_fixture fx;
	if (setup_handshake_fixture(&fx) != 0) {
		T_FATAL("setup_handshake_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	fx.ss.state = SESSION_ESTABLISHED;
	fx.ss.conf.keepalive = 5;
	/* mux_keepalive_interval jitters the base down by up to
	 * MUX_KEEPALIVE_JITTER, so the re-armed period is bounded, not exact. */
	const double lo = 5.0 * (1.0 - MUX_KEEPALIVE_JITTER);
	g_session_send_oob_calls = 0;

	g_session_send_oob_result = false; /* exhausted-pool skip branch */
	keepalive_cb(fx.ss.loop, &fx.ss.w_keepalive, EV_TIMER);
	const int calls_after_skip = g_session_send_oob_calls;
	const bool armed_after_skip = ev_is_active(&fx.ss.w_keepalive);
	const double repeat_after_skip = fx.ss.w_keepalive.repeat;

	g_session_send_oob_result = true; /* normal PING branch */
	g_last_send_oob_len = SIZE_MAX;
	keepalive_cb(fx.ss.loop, &fx.ss.w_keepalive, EV_TIMER);
	const int calls_after_probe = g_session_send_oob_calls;
	const uint_fast8_t probe_extra = g_last_send_oob_extra;
	const size_t probe_len = g_last_send_oob_len;
	const bool armed_after_probe = ev_is_active(&fx.ss.w_keepalive);
	const double repeat_after_probe = fx.ss.w_keepalive.repeat;
	const enum session_state state = fx.ss.state;
	/* Teardown up front; a failing check below must not leak it. */
	teardown_fixture(&fx);

	T_EXPECT_EQ(state, (enum session_state)SESSION_ESTABLISHED);
	/* A PING is emitted on both branches; only the pool result differs. */
	T_EXPECT_EQ(calls_after_skip, 1);
	T_EXPECT_EQ(calls_after_probe, 2);
	T_EXPECT_EQ(probe_extra, (uint_fast8_t)MUX_CTRL_PING);
	T_EXPECT_EQ(probe_len, (size_t)0);
	/* Re-armed for the next cycle on both branches -- a skipped PING must
	 * not stop keepalive. */
	T_EXPECT(armed_after_skip);
	T_EXPECT(armed_after_probe);
	T_EXPECT(repeat_after_skip > lo && repeat_after_skip <= 5.0);
	T_EXPECT(repeat_after_probe > lo && repeat_after_probe <= 5.0);
}

/* connect_timeout_cb covers the resume-timeout (SUSPENDED) and close-timeout
 * (CLOSING) arms; both close the session. */
T_DECLARE_CASE(test_connect_timeout_cb_states)
{
	{
		static struct session_fixture fx;
		if (setup_handshake_fixture(&fx) != 0) {
			T_FATAL("setup_handshake_fixture failed");
			return;
		}
		T_CLEANUP(cleanup_fixture, &fx);
		fx.ss.state = SESSION_SUSPENDED;
		connect_timeout_cb(
			fx.ss.loop, &fx.ss.w_connect_timeout, EV_TIMER);
		T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_CLOSED);
		fx.fds[0] = -1;
		teardown_fixture(&fx);
	}
	{
		static struct session_fixture fx;
		if (setup_handshake_fixture(&fx) != 0) {
			T_FATAL("setup_handshake_fixture failed");
			return;
		}
		T_CLEANUP(cleanup_fixture, &fx);
		fx.ss.state = SESSION_CLOSING;
		connect_timeout_cb(
			fx.ss.loop, &fx.ss.w_connect_timeout, EV_TIMER);
		T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_CLOSED);
		fx.fds[0] = -1;
		teardown_fixture(&fx);
	}
	{
		/* A resumable (has_session_id, dialed) session whose resume
		 * attempt is merely slow -- not dead -- must suspend rather
		 * than being destroyed, mirroring session_on_dead_link() and
		 * the send.c I/O-error paths for the same HANDSHAKE state. */
		static struct session_fixture fx;
		if (setup_handshake_fixture(&fx) != 0) {
			T_FATAL("setup_handshake_fixture failed");
			return;
		}
		T_CLEANUP(cleanup_fixture, &fx);
		fx.ss.accepted = false;
		fx.ss.handshake.has_session_id = true;
		connect_timeout_cb(
			fx.ss.loop, &fx.ss.w_connect_timeout, EV_TIMER);
		T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_SUSPENDED);
		teardown_fixture(&fx);
	}
	{
		/* Likewise a resume attempt whose SYN was blackholed: the
		 * server still holds the session, so timing out in CONNECT
		 * must not destroy it either. */
		static struct session_fixture fx;
		if (setup_handshake_fixture(&fx) != 0) {
			T_FATAL("setup_handshake_fixture failed");
			return;
		}
		T_CLEANUP(cleanup_fixture, &fx);
		fx.ss.state = SESSION_CONNECT;
		fx.ss.accepted = false;
		fx.ss.handshake.has_session_id = true;
		connect_timeout_cb(
			fx.ss.loop, &fx.ss.w_connect_timeout, EV_TIMER);
		T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_SUSPENDED);
		T_EXPECT(fx.ss.handshake.has_session_id);
		fx.fds[0] = -1; /* mux_session_suspend closed it */
		teardown_fixture(&fx);
	}
	{
		/* A fresh connect (no session id yet) has nothing to resume
		 * and still closes. */
		static struct session_fixture fx;
		if (setup_handshake_fixture(&fx) != 0) {
			T_FATAL("setup_handshake_fixture failed");
			return;
		}
		T_CLEANUP(cleanup_fixture, &fx);
		fx.ss.state = SESSION_CONNECT;
		fx.ss.accepted = false;
		fx.ss.handshake.has_session_id = false;
		connect_timeout_cb(
			fx.ss.loop, &fx.ss.w_connect_timeout, EV_TIMER);
		T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_CLOSED);
		fx.fds[0] = -1;
		teardown_fixture(&fx);
	}
}

/* Events a failed resume attempt reports, recorded by
 * session_test_on_event_record. */
struct recorded_events {
	int connect_failed;
	int connect_failed_err;
	int suspended;
	int closed;
};
static struct recorded_events g_recorded;

static void session_test_on_event_record(
	void *data, struct mux_session *ss, const enum mux_event event,
	const union mux_event_data edata)
{
	(void)data;
	(void)ss;
	switch (event) {
	case MUX_EVENT_CONNECT_FAILED:
		g_recorded.connect_failed++;
		g_recorded.connect_failed_err = edata.connect_failed.err;
		break;
	case MUX_EVENT_SUSPENDED:
		g_recorded.suspended++;
		break;
	case MUX_EVENT_CLOSED:
		g_recorded.closed++;
		break;
	default:
		break;
	}
}

/* A dialed session whose resume attempt fails -- timing out in CONNECT or in
 * HANDSHAKE -- returns to SUSPENDED and reports the attempt as
 * MUX_EVENT_CONNECT_FAILED (what mux.h promises for any attempt that ends
 * before ESTABLISHED), not as a fresh SUSPENDED: the owner paces its retry by
 * that event.  The resume deadline keeps counting from the transport loss
 * instead of restarting, so repeated failures cannot hold the session past
 * resume_timeout. */
T_DECLARE_CASE(test_resume_attempt_failure_reports_connect_failed)
{
	static const enum session_state attempt_states[] = {
		SESSION_CONNECT,
		SESSION_HANDSHAKE,
	};
	for (size_t i = 0; i < ARRAY_SIZE(attempt_states); i++) {
		static struct session_fixture fx;
		if (setup_handshake_fixture(&fx) != 0) {
			T_FATAL("setup_handshake_fixture failed");
			return;
		}
		T_CLEANUP(cleanup_fixture, &fx);
		mux_gauge halfopen = 1; /* the attempt's CONNECT-entry +1 */
		fx.ss.cnt.session.num_session_halfopen = &halfopen;
		fx.ss.state = attempt_states[i];
		fx.ss.accepted = false;
		fx.ss.handshake.has_session_id = true;
		fx.ss.conf.resume_timeout = 600;
		/* The established transport was lost 100 s ago. */
		fx.ss.suspended_at = ev_now(fx.loop) - 100.0;
		fx.ss.callbacks.on_event = session_test_on_event_record;
		g_recorded = (struct recorded_events){ 0 };

		connect_timeout_cb(
			fx.ss.loop, &fx.ss.w_connect_timeout, EV_TIMER);

		const enum session_state state = fx.ss.state;
		const bool deadline_armed =
			ev_is_active(&fx.ss.w_connect_timeout);
		const double remaining =
			ev_timer_remaining(fx.loop, &fx.ss.w_connect_timeout);
		const uint_least64_t halfopen_after = halfopen;

		fx.ss.callbacks.on_event = NULL;
		fx.fds[0] = -1; /* mux_session_suspend closed it */
		teardown_fixture(&fx);

		T_LOGF("from %s: remaining %.17g s",
		       session_state_str[attempt_states[i]], remaining);
		T_EXPECT_EQ(state, (enum session_state)SESSION_SUSPENDED);
		T_EXPECT_EQ(g_recorded.connect_failed, 1);
		T_EXPECT_EQ(g_recorded.suspended, 0);
		T_EXPECT_EQ(g_recorded.closed, 0);
		T_EXPECT_EQ(halfopen_after, (uint_least64_t)0);
		T_EXPECT(deadline_armed);
		T_EXPECT(fabs(remaining - 500.0) < timer_tolerance);
	}
}

/* Start a non-blocking loopback connect(2) that the peer answers with RST:
 * the port is bound but not listening.  Returns the connecting socket once it
 * is writable (its SO_ERROR then pending), or -1; *bound_out receives the
 * bound socket, which the caller closes. */
static int connect_refused_async(int *restrict bound_out)
{
	struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	socklen_t addrlen = sizeof(addr);
	const int bound = socket(AF_INET, SOCK_STREAM, 0);
	*bound_out = bound;
	if (bound < 0 ||
	    bind(bound, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
	    getsockname(bound, (struct sockaddr *)&addr, &addrlen) != 0) {
		return -1;
	}
	const int fd = socket(AF_INET, SOCK_STREAM, 0);
	if (fd < 0) {
		return -1;
	}
	struct pollfd pfd = { .fd = fd, .events = POLLOUT };
	/* Only an EINPROGRESS connect takes the asynchronous path under test. */
	if (socket_set_nonblock(fd) != 0 ||
	    connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0 ||
	    errno != EINPROGRESS || poll(&pfd, 1, 1000) != 1) {
		(void)close(fd);
		return -1;
	}
	return fd;
}

/* A resume attempt whose connect(2) returned EINPROGRESS and then failed --
 * here a loopback RST -- must re-suspend like one that failed synchronously
 * (which never left SUSPENDED), keeping its streams and session id, and hand
 * the owner the errno so its backoff can classify the failure. */
T_DECLARE_CASE(test_connect_async_failure_resuspends)
{
	int bound = -1;
	const int fd = connect_refused_async(&bound);
	if (fd < 0) {
		if (bound >= 0) {
			(void)close(bound);
		}
		T_FATAL("could not start an asynchronously refused connect");
		return;
	}

	static struct session_fixture fx;
	if (setup_handshake_fixture(&fx) != 0) {
		(void)close(fd);
		(void)close(bound);
		T_FATAL("setup_handshake_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	(void)close(fx.fds[0]);
	fx.fds[0] = -1;
	ev_io_set(&fx.ss.w_socket, fd, EV_WRITE);
	mux_gauge halfopen = 1;
	fx.ss.cnt.session.num_session_halfopen = &halfopen;
	fx.ss.state = SESSION_CONNECT;
	fx.ss.accepted = false;
	fx.ss.handshake.has_session_id = true;
	fx.ss.conf.resume_timeout = 600;
	fx.ss.suspended_at = ev_now(fx.loop);
	fx.ss.callbacks.on_event = session_test_on_event_record;
	g_recorded = (struct recorded_events){ 0 };

	connect_cb(&fx.ss);

	const enum session_state state = fx.ss.state;
	const bool has_session_id = fx.ss.handshake.has_session_id;
	const bool streams_kept = fx.ss.sched.streams != NULL;
	const int socket_fd = fx.ss.w_socket.fd;
	const bool deadline_armed = ev_is_active(&fx.ss.w_connect_timeout);
	const uint_least64_t halfopen_after = halfopen;

	fx.ss.callbacks.on_event = NULL;
	if (socket_fd >= 0) {
		/* A failure path that kept the transport would leak it. */
		fx.fds[0] = socket_fd;
	}
	teardown_fixture(&fx);
	(void)close(bound);

	T_EXPECT_EQ(state, (enum session_state)SESSION_SUSPENDED);
	T_EXPECT(has_session_id);
	T_EXPECT(streams_kept);
	T_EXPECT_EQ(socket_fd, -1);
	T_EXPECT(deadline_armed);
	T_EXPECT_EQ(halfopen_after, (uint_least64_t)0);
	T_EXPECT_EQ(g_recorded.connect_failed, 1);
	T_EXPECT_EQ(g_recorded.connect_failed_err, ECONNREFUSED);
	T_EXPECT_EQ(g_recorded.suspended, 0);
	T_EXPECT_EQ(g_recorded.closed, 0);
}

/* Re-suspending out of SESSION_HANDSHAKE must pay back the attempt's
 * num_session_halfopen increment: if this session is later torn down straight
 * from SUSPENDED, oldstate is SUSPENDED then, so nothing else pays the debt. */
T_DECLARE_CASE(test_session_suspend_pays_back_halfopen_from_handshake)
{
	static struct session_fixture fx;
	if (setup_handshake_fixture(&fx) != 0) {
		T_FATAL("setup_handshake_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	/* num_session_halfopen is a mux_gauge* (atomic_size_t), not mux_counter*;
	 * declare the backing storage with the matching type. */
	mux_gauge halfopen = 1; /* simulates the earlier CONNECT-entry +1 */
	fx.ss.cnt.session.num_session_halfopen = &halfopen;
	fx.ss.accepted = false;
	fx.ss.handshake.has_session_id = true;

	mux_session_suspend(&fx.ss);

	T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_SUSPENDED);
	const uint_least64_t halfopen_after = halfopen;
	T_EXPECT_EQ(halfopen_after, (uint_least64_t)0);

	fx.fds[0] = -1; /* mux_session_suspend closed it */
	teardown_fixture(&fx);
}

/* resume_timeout == 0 means disabled (held suspended indefinitely). The
 * resume-deadline arm is ev_timer_set+ev_timer_start with an explicit at-delay,
 * not ev_timer_again -- an unconditional arm with at=0 would fire immediately
 * (the opposite of "never") instead of not arming at all. */
T_DECLARE_CASE(test_session_suspend_skips_resume_deadline_when_disabled)
{
	static struct session_fixture fx;
	if (setup_handshake_fixture(&fx) != 0) {
		T_FATAL("setup_handshake_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	fx.ss.accepted = false;
	fx.ss.handshake.has_session_id = true;
	fx.ss.conf.resume_timeout = 0;

	mux_session_suspend(&fx.ss);

	T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_SUSPENDED);
	T_EXPECT(!ev_is_active(&fx.ss.w_connect_timeout));

	fx.fds[0] = -1; /* mux_session_suspend closed it */
	teardown_fixture(&fx);
}

/* A real-stream-id control frame mux_session_send_ctrl deferred in wire.oobbuf
 * behind an in-progress replay must survive a second suspend intervening before
 * it flushes — migrated into the resume log via mux_unacked_track_sent, not
 * silently freed like genuine OOB traffic (PING/PONG/PROBE) still is. */
T_DECLARE_CASE(test_session_suspend_migrates_pending_oobbuf_frame)
{
	static struct session_fixture fx;
	if (setup_fixture(&fx) != 0) {
		T_FATAL("setup_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);

	struct mux_frame *const deferred =
		mux_frame_get(&fx.ss.pool, fx.ss.max_payload);
	T_CHECK(deferred != NULL);
	mux_write_header(
		deferred->data,
		&(struct mux_header){ .version = MUX_PROTOCOL_VERSION,
				      .flags = MUX_FLAG_RST,
				      .stream_id = 33 });
	deferred->len = MUX_FRAME_HEADER_SIZE;
	mux_frame_list_push(&fx.ss.wire.oobbuf, deferred);

	g_unacked_track_sent_calls = 0;
	mux_session_suspend(&fx.ss);

	T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_SUSPENDED);
	T_EXPECT(fx.ss.wire.oobbuf.head == NULL);
	/* The mock frees the frame it receives, so a leak-free teardown below
	 * is itself proof the deferred frame reached mux_unacked_track_sent rather
	 * than being dropped by some other path. */
	T_EXPECT_EQ(g_unacked_track_sent_calls, 1);

	fx.fds[0] = -1; /* mux_session_suspend closed it */
	teardown_fixture(&fx);
}

/* lossymux datagrams are best effort (spec §5.2.3.3): a suspend drops whatever
 * is still queued rather than carrying it into the resume log. */
T_DECLARE_CASE(test_session_suspend_drops_queued_dgrams)
{
	static struct session_fixture fx;
	if (setup_fixture(&fx) != 0) {
		T_FATAL("setup_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);

	struct mux_frame *const dgram =
		mux_frame_get(&fx.ss.pool, fx.ss.max_payload);
	T_CHECK(dgram != NULL);
	mux_write_header(
		dgram->data,
		&(struct mux_header){ .version = MUX_PROTOCOL_VERSION,
				      .flags = MUX_FLAG_PUSH,
				      .extra = 7 });
	dgram->len = MUX_FRAME_HEADER_SIZE;
	mux_frame_list_push(&fx.ss.wire.dgrambuf, dgram);

	g_drop_dgrams_calls = 0;
	g_unacked_track_sent_calls = 0;
	mux_session_suspend(&fx.ss);

	T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_SUSPENDED);
	T_EXPECT_EQ(g_drop_dgrams_calls, 1);
	T_EXPECT(fx.ss.wire.dgrambuf.head == NULL);
	/* Dropped, never handed to the resume log. */
	T_EXPECT_EQ(g_unacked_track_sent_calls, 0);

	fx.fds[0] = -1; /* mux_session_suspend closed it */
	teardown_fixture(&fx);
}

struct resume_failure_probe {
	struct mux_session *live;
	bool release;
	size_t failed;
	size_t closed;
};

static void close_on_resume_failure(
	void *data, struct mux_session *ss, const enum mux_event event,
	const union mux_event_data edata)
{
	(void)edata;
	struct resume_failure_probe *const probe = data;
	if (event == MUX_EVENT_CONNECT_FAILED) {
		probe->failed++;
		if (probe->release) {
			probe->live = NULL;
			mux_session_close(ss);
		}
	} else if (event == MUX_EVENT_CLOSED) {
		probe->closed++;
	}
}

T_DECLARE_CASE(test_resume_hello_failure_survives_owner_release)
{
	for (int release = 0; release < 2; release++) {
		struct ev_loop *const loop = ev_loop_new(EVFLAG_AUTO);
		T_CHECK(loop != NULL);
		int fds[2];
		T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
		struct frame_pool_ctx pool = { 0 };
		struct resume_failure_probe probe = { .release = release != 0 };
		const struct mux_callbacks callbacks = {
			.on_event = close_on_resume_failure
		};
		const unsigned char id[MUX_SESSION_ID_LEN] = { 0 };
		const struct mux_session_opts opts = {
			.callbacks = &callbacks,
			.userdata = &probe,
			.conf = &mux_session_config_default,
			.pool = make_pool(&pool),
			.fd = -1,
			.id = id,
		};
		struct mux_session *const ss = mux_session_new(loop, &opts);
		T_CHECK(ss != NULL);
		probe.live = ss;
		ss->accepted = true;
		ss->state = SESSION_SUSPENDED;
		struct mux_transport transport = { .fd = fds[0] };
		g_fail_server_hello = true;
		mux_resume_attach(ss, &transport, 0);
		g_fail_server_hello = false;
		const bool consumed = transport.fd == -1;
		if (probe.live != NULL) {
			mux_session_close(probe.live);
		}
		(void)close(fds[1]);
		ev_loop_destroy(loop);
		T_EXPECT(consumed);
		T_EXPECT_EQ(probe.failed, (size_t)1);
		T_EXPECT_EQ(probe.closed, release ? (size_t)0 : (size_t)1);
		T_EXPECT_EQ(pool.alloc_calls, pool.free_calls);
	}
}

struct invalid_resume_probe {
	struct ev_loop *loop;
	struct mux_session *live;
	struct frame_pool_ctx pool;
	struct mux_transport transport;
	int peer_fd;
	bool release;
	bool reset_before_closed;
	bool transport_pending_at_closed;
	size_t closed;
	size_t connected;
	size_t failed;
#if WITH_TLS
	unsigned char tls_token;
#endif
};

static void cleanup_invalid_resume(void *data)
{
	struct invalid_resume_probe *const probe = data;
	if (probe->live != NULL) {
		mux_session_close(probe->live);
		probe->live = NULL;
	}
	mux_transport_discard(&probe->transport);
	if (probe->peer_fd != -1) {
		(void)close(probe->peer_fd);
		probe->peer_fd = -1;
	}
	if (probe->loop != NULL) {
		ev_loop_destroy(probe->loop);
		probe->loop = NULL;
	}
	use_real_unacked = false;
}

static void invalid_resume_event(
	void *data, struct mux_session *ss, const enum mux_event event,
	const union mux_event_data edata)
{
	(void)edata;
	struct invalid_resume_probe *const probe = data;
	if (event == MUX_EVENT_CLOSED) {
		probe->closed++;
		probe->reset_before_closed =
			ss->state == SESSION_CLOSED && ss->w_socket.fd == -1 &&
			!ev_is_active(&ss->w_socket) &&
			ss->unacked.ring == NULL && ss->unacked.frames == 0;
		int type = 0;
		socklen_t len = sizeof(type);
		probe->transport_pending_at_closed =
			getsockopt(
				probe->transport.fd, SOL_SOCKET, SO_TYPE, &type,
				&len) == 0;
		if (probe->release) {
			probe->live = NULL;
			mux_session_close(ss);
		}
	} else if (event == MUX_EVENT_CONNECT) {
		probe->connected++;
	} else if (event == MUX_EVENT_CONNECT_FAILED) {
		probe->failed++;
	}
}

static void setup_invalid_resume(struct invalid_resume_probe *probe)
{
	probe->loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(probe->loop != NULL);
	int fds[2];
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
	probe->transport.fd = fds[0];
	probe->peer_fd = fds[1];
	probe->transport.peer_identity = strdup("incoming identity");
	T_CHECK(probe->transport.peer_identity != NULL);
#if WITH_TLS
	probe->transport.tlsconn = (struct tls_connection *)&probe->tls_token;
#endif
	static const struct mux_callbacks callbacks = {
		.on_event = invalid_resume_event
	};
	const unsigned char id[MUX_SESSION_ID_LEN] = { 0 };
	const struct mux_session_opts opts = {
		.callbacks = &callbacks,
		.userdata = probe,
		.conf = &mux_session_config_default,
		.pool = make_pool(&probe->pool),
		.fd = -1,
		.id = id,
	};
	probe->live = mux_session_new(probe->loop, &opts);
	T_CHECK(probe->live != NULL);
	probe->live->accepted = true;
	probe->live->state = SESSION_SUSPENDED;
	probe->live->unacked.last_ack_recv = 4;
	struct mux_frame *const frame = mux_frame_get(&probe->live->pool, 1);
	T_CHECK(frame != NULL);
	mux_write_header(
		frame->data, &(struct mux_header){
				     .version = MUX_PROTOCOL_VERSION,
				     .stream_id = 1,
				     .length = 1,
			     });
	frame->len = MUX_FRAME_HEADER_SIZE + 1;
	real_mux_unacked_track_sent(probe->live, frame);
}

T_DECLARE_SUBCASE(
	expect_invalid_resume_transport, struct invalid_resume_probe *probe)
{
	T_EXPECT_EQ(probe->transport.fd, -1);
	T_EXPECT(probe->transport.peer_identity == NULL);
#if WITH_TLS
	T_EXPECT(probe->transport.tlsconn == NULL);
	T_EXPECT_EQ(g_tlsconn_free_calls, (size_t)1);
	T_EXPECT(
		g_last_freed_tlsconn ==
		(struct tls_connection *)&probe->tls_token);
#endif
	unsigned char byte;
	T_EXPECT_EQ(recv(probe->peer_fd, &byte, 1, MSG_DONTWAIT), (ssize_t)0);
	mux_transport_discard(&probe->transport);
#if WITH_TLS
	T_EXPECT_EQ(g_tlsconn_free_calls, (size_t)1);
#endif
}

T_DECLARE_CASE(test_resume_invalid_ack_resets_before_owner_release)
{
	for (int release = 0; release < 2; release++) {
		for (uint_least32_t ack = 3; ack <= 6; ack += 3) {
			static struct invalid_resume_probe probe;
			probe = (struct invalid_resume_probe){
				.transport = { .fd = -1 },
				.peer_fd = -1,
				.release = release != 0,
			};
			T_CLEANUP(cleanup_invalid_resume, &probe);
			setup_invalid_resume(&probe);
			use_real_unacked = true;
			g_adopt_tlsconn_calls = 0;
			g_tlsconn_free_calls = 0;
			g_last_freed_tlsconn = NULL;
			g_unacked_track_sent_calls = 0;
			mux_resume_attach(probe.live, &probe.transport, ack);
			T_EXPECT_EQ(probe.closed, (size_t)1);
			T_EXPECT_EQ(probe.connected, (size_t)0);
			T_EXPECT_EQ(probe.failed, (size_t)0);
			T_EXPECT(probe.reset_before_closed);
			T_EXPECT(probe.transport_pending_at_closed);
			T_EXPECT_EQ(g_adopt_tlsconn_calls, 0);
			T_EXPECT_EQ(g_unacked_track_sent_calls, 0);
			T_EXPECT_EQ(
				probe.pool.alloc_calls, probe.pool.free_calls);
			T_CALL_SUBCASE(expect_invalid_resume_transport, &probe);
			ev_run(probe.loop, EVRUN_NOWAIT);
			T_EXPECT_EQ(probe.closed, (size_t)1);
			T_EXPECT_EQ(probe.connected, (size_t)0);
			cleanup_invalid_resume(&probe);
		}
	}
}

/* session_resume_attach must clear wire.rx_eof the way the fresh-attach path
 * does: the FIN that suspended the session belongs to the transport that just
 * died, so carrying it across makes every later teardown of the resumed session
 * report MUX_EVENT_CLOSED with clean=true. */
T_DECLARE_CASE(test_resume_attach_clears_stale_rx_eof)
{
	static struct session_fixture fx;
	if (setup_handshake_fixture(&fx) != 0) {
		T_FATAL("setup_handshake_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	fx.ss.state = SESSION_ESTABLISHED;
	fx.ss.handshake.has_session_id = true;
	mux_session_suspend(&fx.ss);
	fx.fds[0] = -1; /* mux_session_suspend closed it */
	T_CHECK(fx.ss.state == SESSION_SUSPENDED);
	/* Suspended by a peer FIN: send_handle_rx_closed left rx_eof set. */
	fx.ss.wire.rx_eof = true;

	struct mux_transport t = { .fd = fx.fds[1] };
	session_resume_attach(&fx.ss, &t, 0);

	const bool rx_eof = fx.ss.wire.rx_eof;
	const enum session_state state = fx.ss.state;

	fx.fds[1] = -1; /* the resumed session owns it now */
	teardown_fixture(&fx);

	T_EXPECT(state != (enum session_state)SESSION_SUSPENDED);
	T_EXPECT(!rx_eof);
}

/* A reload while SUSPENDED re-derives kernel_send_timeout with no fd to install
 * TCP_USER_TIMEOUT on, clearing it. The resumed transport is a TCP socket that
 * can carry the option, so the resume must derive the flag again for it, or the
 * userspace watchdog suspends a peer that is merely applying backpressure. */
T_DECLARE_CASE(test_resume_attach_rederives_kernel_send_timeout)
{
	static struct session_fixture fx;
	if (setup_handshake_fixture(&fx) != 0) {
		T_FATAL("setup_handshake_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	fx.ss.state = SESSION_ESTABLISHED;
	fx.ss.accepted = true;
	fx.ss.handshake.has_session_id = true;
	mux_session_suspend(&fx.ss);
	fx.fds[0] = -1; /* mux_session_suspend closed it */
	T_CHECK(fx.ss.state == SESSION_SUSPENDED);

	const struct mux_session_config conf = {
		.timeout = 30,
		.keepalive = 15,
		.send_timeout = 10,
		.connect_timeout = 10,
		.resume_timeout = 30,
	};
	mux_session_set_config(&fx.ss, &conf);
	T_CHECK(!fx.ss.wire.kernel_send_timeout);

	const int fd = socket(AF_INET, SOCK_STREAM, 0);
	T_CHECK(fd >= 0);
	struct mux_transport t = { .fd = fd };
	session_resume_attach(&fx.ss, &t, 0);

	const enum session_state state = fx.ss.state;
	const bool kernel = fx.ss.wire.kernel_send_timeout;
	const ev_tstamp repeat = fx.ss.w_send_timeout.repeat;
#if WITH_TCP_USER_TIMEOUT
	int user_timeout = 0;
	socklen_t len = sizeof(user_timeout);
	const int got = getsockopt(
		fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &user_timeout, &len);
#endif /* WITH_TCP_USER_TIMEOUT */

	ev_io_stop(fx.ss.loop, &fx.ss.w_socket);
	(void)close(fd); /* the resumed session owns it now */
	teardown_fixture(&fx);

	T_EXPECT_EQ(state, (enum session_state)SESSION_ESTABLISHED);
#if WITH_TCP_USER_TIMEOUT
	T_EXPECT(kernel);
	T_EXPECT_EQ(repeat, 0.0);
	T_EXPECT_EQ(got, 0);
	T_EXPECT_EQ(user_timeout, 10000);
#else /* WITH_TCP_USER_TIMEOUT */
	T_EXPECT(!kernel);
	T_EXPECT_EQ(repeat, 10.0);
#endif /* WITH_TCP_USER_TIMEOUT */
}

/* Spec §5.2.2 defines the active extension set from the hello exchange, and a
 * resume is one. The resume ClientHello's extensions are parsed into the
 * transient session that mux_transport_detach then discards, so they ride
 * across on the transport: otherwise a client toggling reject_inbound or
 * changing its claim across a reconnect is silently ignored, and the resumed
 * session keeps reporting the original hello's identity. */
T_DECLARE_CASE(test_resume_attach_adopts_hello_extensions)
{
	static struct session_fixture fx;
	if (setup_handshake_fixture(&fx) != 0) {
		T_FATAL("setup_handshake_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	fx.ss.state = SESSION_ESTABLISHED;
	fx.ss.handshake.has_session_id = true;
	fx.ss.handshake.peer_rejects_inbound_streams = false;
	fx.ss.handshake.peer_lossymux = false;
	fx.ss.handshake.peer_identity = strdup("old-peer");
	T_CHECK(fx.ss.handshake.peer_identity != NULL);
	mux_session_suspend(&fx.ss);
	fx.fds[0] = -1; /* mux_session_suspend closed it */
	T_CHECK(fx.ss.state == SESSION_SUSPENDED);

	char *const fresh = strdup("new-peer");
	T_CHECK(fresh != NULL);
	struct mux_transport t = {
		.fd = fx.fds[1],
		.peer_identity = fresh,
		.reject_inbound = true,
		.lossymux = true,
	};
	session_resume_attach(&fx.ss, &t, 0);

	const bool rejects = fx.ss.handshake.peer_rejects_inbound_streams;
	const bool lossymux = fx.ss.handshake.peer_lossymux;
	char identity[32] = { 0 };
	if (fx.ss.handshake.peer_identity != NULL) {
		(void)snprintf(
			identity, sizeof(identity), "%s",
			fx.ss.handshake.peer_identity);
	}
	/* Ownership moved to the session, so the transport must not free it. */
	const bool transport_consumed = (t.peer_identity == NULL);

	fx.fds[1] = -1; /* the resumed session owns it now */
	free(fx.ss.handshake.peer_identity);
	fx.ss.handshake.peer_identity = NULL;
	mux_transport_discard(&t);
	teardown_fixture(&fx);

	T_EXPECT(rejects);
	T_EXPECT(lossymux);
	T_EXPECT_STREQ(identity, "new-peer");
	T_EXPECT(transport_consumed);
}

/* A TLS connection's I/O mode (socket offload vs memory transport) describes
 * how the connection was built, so it is latched on the wire, not read from
 * ss->conf: a reload's mux_session_set_config must leave it alone, and a resume
 * handoff must carry it from the transient session that built the connection
 * to the resumed one, which may have been created under a different config. */
T_DECLARE_CASE(test_tls_offload_mode_latched_across_reload_and_resume)
{
#if WITH_TLS
	static struct session_fixture fx;
	if (setup_handshake_fixture(&fx) != 0) {
		T_FATAL("setup_handshake_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	fx.ss.state = SESSION_ESTABLISHED;
	fx.ss.conf.tls_socket_offload = true;
	fx.ss.wire.tls_offload = true;

	struct mux_session_config conf = fx.ss.conf;
	conf.tls_socket_offload = false;
	mux_session_set_config(&fx.ss, &conf);
	const bool kept_on_reload = fx.ss.wire.tls_offload;

	/* Detach moves the mode out with the connection; reattach restores it. */
	unsigned char sentinel;
	fx.ss.wire.tlsconn = (struct tls_connection *)&sentinel;
	struct mux_transport t = { .fd = -1 };
	mux_transport_detach(&fx.ss, &t);
	const bool detached_mode = t.tls_offload;
	fx.ss.wire.tls_offload = false;
	mux_transport_reattach(&fx.ss, &t);
	const bool reattached_mode = fx.ss.wire.tls_offload;
	fx.ss.wire.tlsconn = NULL;

	/* A resume installs the transport's mode on the suspended session. */
	mux_session_suspend(&fx.ss);
	fx.fds[0] = -1; /* mux_session_suspend closed it */
	T_CHECK(fx.ss.state == SESSION_SUSPENDED);
	g_adopt_tlsconn_calls = 0;
	g_last_adopt_offload = false;
	struct mux_transport rt = { .fd = fx.fds[1], .tls_offload = true };
	session_resume_attach(&fx.ss, &rt, 0);
	const int adopt_calls = g_adopt_tlsconn_calls;
	const bool adopted_mode = g_last_adopt_offload;

	fx.fds[1] = -1; /* the resumed session owns it now */
	teardown_fixture(&fx);

	T_EXPECT(kept_on_reload);
	T_EXPECT(detached_mode);
	T_EXPECT(reattached_mode);
	T_EXPECT_EQ(adopt_calls, 1);
	T_EXPECT(adopted_mode);
#else /* WITH_TLS */
	T_SKIP();
#endif /* WITH_TLS */
}

/* A stream can independently abort/close while a session is SUSPENDED, queuing
 * a fresh frame into wire.sendbuf via mux_session_send_ctrl. mux_session_attach_fd (the
 * client-side re-dial path) must capture it into the retransmit ring the same
 * way session_resume_attach (server-side) already does, instead of leaving it
 * to trip mux_handshake_enqueue_hello's ASSERT(sendbuf.head == NULL) on the next
 * handshake. */
T_DECLARE_CASE(test_session_attach_fd_captures_pending_sendbuf_frame)
{
	static struct session_fixture fx;
	if (setup_handshake_fixture(&fx) != 0) {
		T_FATAL("setup_handshake_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	fx.ss.state = SESSION_SUSPENDED;

	struct mux_frame *const deferred =
		mux_frame_get(&fx.ss.pool, fx.ss.max_payload);
	T_CHECK(deferred != NULL);
	mux_write_header(
		deferred->data,
		&(struct mux_header){ .version = MUX_PROTOCOL_VERSION,
				      .flags = MUX_FLAG_RST,
				      .stream_id = 33 });
	deferred->len = MUX_FRAME_HEADER_SIZE;
	mux_frame_list_push(&fx.ss.wire.sendbuf, deferred);

	g_unacked_track_sent_calls = 0;
	mux_session_attach_fd(&fx.ss, fx.fds[1]);

	T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_CONNECT);
	T_EXPECT(fx.ss.wire.sendbuf.head == NULL);
	/* The mock frees the frame it receives, so a leak-free teardown below
	 * is itself proof the deferred frame reached mux_unacked_track_sent rather
	 * than being dropped or left dangling in sendbuf. */
	T_EXPECT_EQ(g_unacked_track_sent_calls, 1);

	teardown_fixture(&fx);
}

/* The sibling of the case above for wire.oobbuf: a stream RST that aborts during
 * the suspension window lands in wire.oobbuf rather than wire.sendbuf once a
 * replay is pending (mux_session_send_ctrl routes real-stream-id frames there). The
 * re-attach path must capture that list too, or mux_wire_discard_buffers silently
 * frees the RST -- and with rst_sent already latched, the stream never re-emits
 * it, stranding the peer's half-open stream. */
T_DECLARE_CASE(test_session_attach_fd_captures_pending_oobbuf_frame)
{
	static struct session_fixture fx;
	if (setup_handshake_fixture(&fx) != 0) {
		T_FATAL("setup_handshake_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	fx.ss.state = SESSION_SUSPENDED;

	struct mux_frame *const deferred =
		mux_frame_get(&fx.ss.pool, fx.ss.max_payload);
	T_CHECK(deferred != NULL);
	mux_write_header(
		deferred->data,
		&(struct mux_header){ .version = MUX_PROTOCOL_VERSION,
				      .flags = MUX_FLAG_RST,
				      .stream_id = 33 });
	deferred->len = MUX_FRAME_HEADER_SIZE;
	mux_frame_list_push(&fx.ss.wire.oobbuf, deferred);

	g_unacked_track_sent_calls = 0;
	mux_session_attach_fd(&fx.ss, fx.fds[1]);

	T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_CONNECT);
	T_EXPECT(fx.ss.wire.oobbuf.head == NULL);
	/* Captured into the retransmit ring (mock frees it), not dropped by
	 * mux_wire_discard_buffers: without the oobbuf capture this stays 0. */
	T_EXPECT_EQ(g_unacked_track_sent_calls, 1);

	teardown_fixture(&fx);
}

/* Regression (commit 2c397eb): session_on_dead_link's post-mux_session_suspend
 * check must be `== SESSION_CLOSED`, not `!= SESSION_SUSPENDED` -- a
 * successful reentrant reconnect (below) legitimately lands on CONNECT,
 * neither of those states. */
T_DECLARE_CASE(test_dead_link_reentrant_reconnect_reaches_connect)
{
	static struct session_fixture fx;
	if (setup_handshake_fixture(&fx) != 0) {
		T_FATAL("setup_handshake_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	fx.ss.state = SESSION_ESTABLISHED;
	fx.ss.accepted = false;
	fx.ss.handshake.has_session_id = true;
	fx.ss.callbacks.on_event = session_test_on_event_reentrant_reconnect;

	g_reentrant_attach_fd = fx.fds[1];
	g_suspended_event_count = 0;
	g_connect_failed_event_count = 0;
	g_connect_event_count = 0;
	g_closed_event_count = 0;

	session_on_dead_link(&fx.ss, "test reentrant reconnect");

	/* Reentrant mux_session_attach_fd already ran inside mux_session_suspend's own
	 * SUSPENDED emit, landing on CONNECT before this call returns. */
	T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_CONNECT);
	T_EXPECT_EQ(fx.ss.w_socket.fd, fx.fds[1]);
	T_EXPECT_EQ(g_suspended_event_count, 1);
	T_EXPECT_EQ(g_connect_event_count, 1);
	/* Must not mistake SESSION_CONNECT for closed and double-emit. */
	T_EXPECT_EQ(g_closed_event_count, 0);

	fx.ss.callbacks.on_event = NULL;
	fx.fds[0] = -1; /* mux_session_suspend closed it */
	teardown_fixture(&fx);
}

/* MUX_EVENT_LOST is synchronous.  A callback that resets the session must see
 * the target state already published; otherwise the nested reset observes the
 * old ESTABLISHED state and emits LOST a second time. */
T_DECLARE_CASE(test_lost_callback_reentrant_reset_is_single_transition)
{
	static struct session_fixture fx;
	if (setup_fixture(&fx) != 0) {
		T_FATAL("setup_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	fx.ss.callbacks.on_event = session_test_on_event_reentrant_reset;
	g_reentrant_lost_event_count = 0;
	g_reentrant_lost_observed_state = SESSION_INIT;
	g_reentrant_connect_failed_event_count = 0;
	g_reentrant_connect_failed_observed_state = SESSION_INIT;

	mux_session_set_state(&fx.ss, SESSION_CLOSED);

	T_EXPECT_EQ(g_reentrant_lost_event_count, 1);
	T_EXPECT_EQ(
		g_reentrant_lost_observed_state,
		(enum session_state)SESSION_CLOSED);
	T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_CLOSED);

	fx.fds[0] = -1;
	teardown_fixture(&fx);

	/* The pre-establishment failure path has the same synchronous callback
	 * ordering requirement. */
	if (setup_fixture(&fx) != 0) {
		T_FATAL("setup_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	fx.ss.state = SESSION_HANDSHAKE;
	fx.ss.callbacks.on_event = session_test_on_event_reentrant_reset;
	mux_session_set_state(&fx.ss, SESSION_CLOSED);

	T_EXPECT_EQ(g_reentrant_connect_failed_event_count, 1);
	T_EXPECT_EQ(
		g_reentrant_connect_failed_observed_state,
		(enum session_state)SESSION_CLOSED);
	T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_CLOSED);

	fx.fds[0] = -1;
	teardown_fixture(&fx);
}

/* Same scenario as test_dead_link_reentrant_reconnect_reaches_connect, through
 * connect_timeout_cb's SESSION_HANDSHAKE case -- the other caller commit
 * 2c397eb's reentrancy fix touched. */
T_DECLARE_CASE(test_connect_timeout_cb_reentrant_reconnect_reaches_connect)
{
	static struct session_fixture fx;
	if (setup_handshake_fixture(&fx) != 0) {
		T_FATAL("setup_handshake_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	fx.ss.accepted = false;
	fx.ss.handshake.has_session_id = true;
	fx.ss.callbacks.on_event = session_test_on_event_reentrant_reconnect;

	g_reentrant_attach_fd = fx.fds[1];
	g_suspended_event_count = 0;
	g_connect_failed_event_count = 0;
	g_connect_event_count = 0;
	g_closed_event_count = 0;

	connect_timeout_cb(fx.ss.loop, &fx.ss.w_connect_timeout, EV_TIMER);

	/* A resume attempt that times out reports CONNECT_FAILED, and the
	 * reentrant redial from it lands on CONNECT. */
	T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_CONNECT);
	T_EXPECT_EQ(fx.ss.w_socket.fd, fx.fds[1]);
	T_EXPECT_EQ(g_suspended_event_count, 0);
	T_EXPECT_EQ(g_connect_failed_event_count, 1);
	T_EXPECT_EQ(g_connect_event_count, 1);
	T_EXPECT_EQ(g_closed_event_count, 0);

	fx.ss.callbacks.on_event = NULL;
	fx.fds[0] = -1; /* mux_session_suspend closed it */
	teardown_fixture(&fx);
}

/* mux_session_open_stream rejection paths: closed, not-established, draining,
 * peer rejects inbound, halfopen backlog full, max_streams cap, stream-id
 * exhaustion, mux_stream_new OOM, and sched_add failure. */
T_DECLARE_CASE(test_open_stream_rejections)
{
	static struct session_fixture fx;
	if (setup_fixture(&fx) != 0) {
		T_FATAL("setup_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);

	/* Open the success path first -- a valid stream id, a stream that
	 * allocates, a sched_add that succeeds -- so each gate below is the sole
	 * cause of the NULL it returns; g_alloc_stream_id_result's inert default
	 * would otherwise short-circuit every one of them into ID exhaustion. */
	struct mux_stream dummy = { .id = 5 };
	g_alloc_stream_id_result = 5;
	g_stream_new_result = &dummy;
	g_sched_add_stream_result = true;

	fx.ss.state = SESSION_CLOSED;
	T_EXPECT(mux_session_open_stream(&fx.ss) == NULL);

	fx.ss.state = SESSION_HANDSHAKE;
	T_EXPECT(mux_session_open_stream(&fx.ss) == NULL);

	fx.ss.state = SESSION_ESTABLISHED;
	fx.ss.draining = true;
	T_EXPECT(mux_session_open_stream(&fx.ss) == NULL);
	fx.ss.draining = false;

	fx.ss.handshake.peer_rejects_inbound_streams = true;
	T_EXPECT(mux_session_open_stream(&fx.ss) == NULL);
	fx.ss.handshake.peer_rejects_inbound_streams = false;

	fx.ss.conf.max_halfopen = 1;
	fx.ss.num_halfopen = 1;
	T_EXPECT(mux_session_open_stream(&fx.ss) == NULL);
	fx.ss.conf.max_halfopen = 0;
	fx.ss.num_halfopen = 0;

	/* One live stream in the table, no tombstone: the max_streams cap bites. */
	void *elem = (void *)(uintptr_t)1;
	fx.ss.sched.streams = table_set(
		fx.ss.sched.streams, (const void *)(uintptr_t)7, &elem);
	T_CHECK(fx.ss.sched.streams != NULL);
	fx.ss.conf.max_streams = 1;
	T_EXPECT(mux_session_open_stream(&fx.ss) == NULL);
	fx.ss.conf.max_streams = 0;

	/* Positive control: every gate clear now yields a stream, so each NULL
	 * above was its gate rather than a fixture that can never succeed. */
	T_EXPECT(mux_session_open_stream(&fx.ss) == &dummy);

	/* mux_sched_alloc_stream_id returns STREAMID_CTRL: IDs exhausted. */
	g_alloc_stream_id_result = STREAMID_CTRL;
	T_EXPECT(mux_session_open_stream(&fx.ss) == NULL);

	/* A valid id, but mux_stream_new fails (OOM). */
	g_alloc_stream_id_result = 5;
	g_stream_new_result = NULL;
	T_EXPECT(mux_session_open_stream(&fx.ss) == NULL);

	/* mux_stream_new succeeds, but mux_sched_add_stream fails. */
	g_stream_new_result = &dummy;
	g_sched_add_stream_result = false;
	T_EXPECT(mux_session_open_stream(&fx.ss) == NULL);
	g_stream_new_result = NULL;
	g_sched_add_stream_result = true;
	g_alloc_stream_id_result = STREAMID_CTRL;

	teardown_fixture(&fx);
}

/* mux_session_set_config on a live session: auto session-window floor, timer
 * stop/restart for timeout/keepalive/send/connect/idle. */
T_DECLARE_CASE(test_set_config_live_session_branches)
{
	static struct session_fixture fx;
	if (setup_handshake_fixture(&fx) != 0) {
		T_FATAL("setup_handshake_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	fx.ss.state = SESSION_ESTABLISHED;
	fx.ss.auto_session_window = true;
	fx.ss.session_window = 1; /* below the initial floor */

	ev_timer_again(fx.ss.loop, &fx.ss.w_timeout);
	ev_timer_again(fx.ss.loop, &fx.ss.w_keepalive);
	T_EXPECT(ev_is_active(&fx.ss.w_timeout));
	T_EXPECT(ev_is_active(&fx.ss.w_keepalive));

	/* Arm the timers whose "active -> ev_timer_again" arms we want to hit. */
	ev_timer_set(&fx.ss.w_send_timeout, 0.0, 5.0);
	ev_timer_again(fx.ss.loop, &fx.ss.w_send_timeout);
	ev_timer_set(&fx.ss.w_connect_timeout, 0.0, 5.0);
	ev_timer_again(fx.ss.loop, &fx.ss.w_connect_timeout);
	ev_timer_set(&fx.ss.w_idle_timeout, 0.0, 5.0);
	ev_timer_again(fx.ss.loop, &fx.ss.w_idle_timeout);

	struct mux_session_config conf = fx.ss.conf;
	conf.session_window =
		0; /* auto: enforce floor (covers the floor branch) */
	conf.stream_window = 4; /* manual */
	conf.timeout = 0; /* established: stop w_timeout */
	conf.keepalive = 0; /* established: stop w_keepalive */
	conf.send_timeout =
		5; /* AF_UNIX: TCP_USER_TIMEOUT fails, repeat kept */
	conf.connect_timeout = 9;
	conf.idle_timeout = 5;
	mux_session_set_config(&fx.ss, &conf);

	T_EXPECT(
		fx.ss.session_window >=
		MUX_INITIAL_SEND_WINDOW / MUX_WINDOW_UNIT);

	T_EXPECT(!ev_is_active(&fx.ss.w_timeout));
	T_EXPECT(!ev_is_active(&fx.ss.w_keepalive));
	T_EXPECT_EQ(fx.ss.w_timeout.repeat, 0.0);
	T_EXPECT_EQ(fx.ss.w_keepalive.repeat, 0.0);
	T_EXPECT(ev_is_active(&fx.ss.w_send_timeout));
	T_EXPECT_EQ(fx.ss.w_send_timeout.repeat, 5.0);
	T_EXPECT(
		fabs(ev_timer_remaining(fx.loop, &fx.ss.w_send_timeout) - 5.0) <
		timer_tolerance);
	T_EXPECT(ev_is_active(&fx.ss.w_connect_timeout));
	T_EXPECT_EQ(fx.ss.w_connect_timeout.repeat, 9.0);
	T_EXPECT(
		fabs(ev_timer_remaining(fx.loop, &fx.ss.w_connect_timeout) -
		     9.0) < timer_tolerance);
	T_EXPECT(ev_is_active(&fx.ss.w_idle_timeout));

	conf.timeout = 17;
	conf.keepalive = 3;
	conf.send_timeout = 7;
	conf.connect_timeout = 11;
	mux_session_set_config(&fx.ss, &conf);
	T_EXPECT(ev_is_active(&fx.ss.w_timeout));
	T_EXPECT_EQ(fx.ss.w_timeout.repeat, 17.0);
	T_EXPECT(
		fabs(ev_timer_remaining(fx.loop, &fx.ss.w_timeout) - 17.0) <
		timer_tolerance);
	T_EXPECT(ev_is_active(&fx.ss.w_keepalive));
	T_EXPECT(fx.ss.w_keepalive.repeat <= 3.0);
	T_EXPECT(
		fx.ss.w_keepalive.repeat >= 3.0 * (1.0 - MUX_KEEPALIVE_JITTER));
	T_EXPECT(
		fabs(ev_timer_remaining(fx.loop, &fx.ss.w_keepalive) -
		     fx.ss.w_keepalive.repeat) < timer_tolerance);
	T_EXPECT_EQ(fx.ss.w_send_timeout.repeat, 7.0);
	T_EXPECT(
		fabs(ev_timer_remaining(fx.loop, &fx.ss.w_send_timeout) - 7.0) <
		timer_tolerance);
	T_EXPECT_EQ(fx.ss.w_connect_timeout.repeat, 11.0);
	T_EXPECT(
		fabs(ev_timer_remaining(fx.loop, &fx.ss.w_connect_timeout) -
		     11.0) < timer_tolerance);
	conf.send_timeout = 0;
	mux_session_set_config(&fx.ss, &conf);
	T_EXPECT(!ev_is_active(&fx.ss.w_send_timeout));

	ev_timer_stop(fx.ss.loop, &fx.ss.w_send_timeout);
	ev_timer_stop(fx.ss.loop, &fx.ss.w_connect_timeout);
	ev_timer_stop(fx.ss.loop, &fx.ss.w_idle_timeout);
	teardown_fixture(&fx);
}

/* Reload must decide from live eligibility, including a disabled-to-enabled
 * timeout, tombstone-only tables, and states in which idle closing is invalid. */
T_DECLARE_CASE(test_set_config_rederives_idle_eligibility)
{
	static struct session_fixture fx;
	T_CHECK(setup_handshake_fixture(&fx) == 0);
	T_CLEANUP(cleanup_fixture, &fx);
	fx.ss.state = SESSION_ESTABLISHED;
	struct mux_session_config conf = fx.ss.conf;
	conf.idle_timeout = 0;
	mux_session_set_config(&fx.ss, &conf);
	T_EXPECT(!ev_is_active(&fx.ss.w_idle_timeout));
	conf.idle_timeout = 5;
	mux_session_set_config(&fx.ss, &conf);
	T_EXPECT(ev_is_active(&fx.ss.w_idle_timeout));
	T_EXPECT(
		fabs(ev_timer_remaining(fx.loop, &fx.ss.w_idle_timeout) - 5.0) <
		timer_tolerance);

	/* One active stream prevents the timer, even if it was armed before. */
	struct mux_stream stream = { .id = 1 };
	void *entry = &stream;
	fx.ss.sched.streams =
		table_set(fx.ss.sched.streams, (void *)(uintptr_t)1, &entry);
	T_CHECK(fx.ss.sched.streams != NULL);
	T_CHECK(entry == NULL);
	mux_session_set_config(&fx.ss, &conf);
	T_EXPECT(!ev_is_active(&fx.ss.w_idle_timeout));
	/* A tombstone carries no live traffic and must not suppress idle closing. */
	stream.state = STREAM_CLOSED;
	fx.ss.sched.num_tombstones = 1;
	fx.ss.sched.num_closed = 1;
	mux_session_set_config(&fx.ss, &conf);
	T_EXPECT(ev_is_active(&fx.ss.w_idle_timeout));
	/* Expiry leaves an application-held CLOSED entry inactive. Reload
	 * must re-arm idle closing despite there being no tombstone timer. */
	fx.ss.sched.num_tombstones = 0;
	mux_session_set_config(&fx.ss, &conf);
	T_EXPECT(ev_is_active(&fx.ss.w_idle_timeout));
	conf.idle_timeout = 7;
	mux_session_set_config(&fx.ss, &conf);
	T_EXPECT(
		fabs(ev_timer_remaining(fx.loop, &fx.ss.w_idle_timeout) - 7.0) <
		timer_tolerance);
	conf.idle_timeout = 0;
	mux_session_set_config(&fx.ss, &conf);
	T_EXPECT(!ev_is_active(&fx.ss.w_idle_timeout));
	conf.idle_timeout = 5;
	fx.ss.accepted = true;
	mux_session_set_config(&fx.ss, &conf);
	T_EXPECT(!ev_is_active(&fx.ss.w_idle_timeout));
	fx.ss.accepted = false;
	const enum session_state ineligible[] = {
		SESSION_INIT,	   SESSION_CONNECT, SESSION_HANDSHAKE,
		SESSION_SUSPENDED, SESSION_CLOSING, SESSION_CLOSE_WAIT,
		SESSION_CLOSED
	};
	for (size_t i = 0; i < ARRAY_SIZE(ineligible); i++) {
		fx.ss.state = ineligible[i];
		ev_timer_again(fx.loop, &fx.ss.w_idle_timeout);
		mux_session_set_config(&fx.ss, &conf);
		T_EXPECT(!ev_is_active(&fx.ss.w_idle_timeout));
	}
	teardown_fixture(&fx);
}

struct connected_shutdown {
	bool reset;
	int connected_events;
	enum mux_event event;
};

static void shutdown_on_connected_event(
	void *data, struct mux_session *ss, const enum mux_event event,
	const union mux_event_data edata)
{
	(void)edata;
	if (event != MUX_EVENT_ESTABLISHED && event != MUX_EVENT_RESUMED) {
		return;
	}
	struct connected_shutdown *const action = data;
	action->connected_events++;
	action->event = event;
	if (action->reset) {
		mux_session_reset(ss);
	} else {
		mux_session_initiate_shutdown(ss);
	}
}

T_DECLARE_SUBCASE(
	check_connected_callback_stops_completion, bool reset, bool resume)
{
	struct session_fixture fx;
	T_CHECK(setup_handshake_fixture(&fx) == 0);
	struct connected_shutdown action = { .reset = reset };
	fx.ss.callbacks.on_event = shutdown_on_connected_event;
	fx.ss.userdata = &action;
	fx.ss.conf.connect_timeout = 5;
	fx.ss.conf.idle_timeout = 5;
	fx.ss.w_idle_timeout.repeat = 5.0;
	if (resume) {
		fx.ss.peer_addr.sa.sa_family = AF_INET;
	}
	mux_session_handshake_done(&fx.ss);
	const enum session_state state = fx.ss.state;
	const bool timeout_active = ev_is_active(&fx.ss.w_timeout);
	const bool keepalive_active = ev_is_active(&fx.ss.w_keepalive);
	const bool idle_active = ev_is_active(&fx.ss.w_idle_timeout);
	const bool coalesce_active = ev_is_active(&fx.ss.sched.w_coalesce);
	if (reset) {
		fx.fds[0] = -1;
	}
	teardown_fixture(&fx);
	T_EXPECT_EQ(action.connected_events, 1);
	T_EXPECT_EQ(
		action.event,
		resume ? MUX_EVENT_RESUMED : MUX_EVENT_ESTABLISHED);
	T_EXPECT_EQ(state, reset ? SESSION_CLOSED : SESSION_CLOSING);
	T_EXPECT(
		!timeout_active && !keepalive_active && !idle_active &&
		!coalesce_active);
}

/* An allocation retry must never outlive the transport it would wake. */
T_DECLARE_CASE(test_session_stop_timers_cancels_send_retry)
{
	static struct session_fixture fx;
	T_CHECK(setup_handshake_fixture(&fx) == 0);
	T_CLEANUP(cleanup_fixture, &fx);
	ev_timer_init(&fx.ss.w_send_retry, session_test_timer_cb, 60.0, 0.0);
	ev_timer_start(fx.loop, &fx.ss.w_send_retry);
	session_stop_timers(&fx.ss);
	const bool stopped = !ev_is_active(&fx.ss.w_send_retry);
	teardown_fixture(&fx);
	T_EXPECT(stopped);
}

T_DECLARE_CASE(test_handshake_callback_shutdown_leaves_timers_stopped)
{
	T_CALL_SUBCASE(check_connected_callback_stops_completion, false, false);
	T_CALL_SUBCASE(check_connected_callback_stops_completion, false, true);
}

T_DECLARE_CASE(test_handshake_callback_reset_leaves_timers_stopped)
{
	T_CALL_SUBCASE(check_connected_callback_stops_completion, true, false);
	T_CALL_SUBCASE(check_connected_callback_stops_completion, true, true);
}

T_DECLARE_CASE(test_resume_callback_reset_does_not_restart_socket)
{
	static struct session_fixture fx;
	T_CHECK(setup_handshake_fixture(&fx) == 0);
	T_CLEANUP(cleanup_fixture, &fx);
	fx.ss.state = SESSION_ESTABLISHED;
	fx.ss.accepted = true;
	fx.ss.handshake.has_session_id = true;
	mux_session_suspend(&fx.ss);
	fx.fds[0] = -1;
	fx.ss.peer_addr.sa.sa_family = AF_INET;
	struct connected_shutdown action = { .reset = true };
	fx.ss.callbacks.on_event = shutdown_on_connected_event;
	fx.ss.userdata = &action;
	struct mux_transport transport = { .fd = fx.fds[1] };
	mux_resume_attach(&fx.ss, &transport, 0);
	fx.fds[1] = -1;
	const enum session_state state = fx.ss.state;
	const bool socket_active = ev_is_active(&fx.ss.w_socket);
	const bool timeout_active = ev_is_active(&fx.ss.w_timeout);
	const int fd = fx.ss.w_socket.fd;
	teardown_fixture(&fx);
	T_EXPECT_EQ(action.connected_events, 1);
	T_EXPECT_EQ(action.event, MUX_EVENT_RESUMED);
	T_EXPECT_EQ(state, SESSION_CLOSED);
	T_EXPECT_EQ(fd, -1);
	T_EXPECT(!socket_active && !timeout_active);
	T_EXPECT_EQ(transport.fd, -1);
}

/* mux_session_start aborts and resets when the TLS layer fails to start. */
T_DECLARE_CASE(test_session_start_tls_failed)
{
#if WITH_TLS
	static struct session_fixture fx;
	if (setup_handshake_fixture(&fx) != 0) {
		T_FATAL("setup_handshake_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	fx.ss.state = SESSION_INIT;
	fx.ss.callbacks.on_event = session_test_on_event;
	g_closed_event_count = 0;
	g_wire_tls_start_result = false;
	mux_session_start(&fx.ss);
	g_wire_tls_start_result = true;
	T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_CLOSED);
	/* The owner (mux_start) is not inside socket_cb's dispatch, so nothing
	 * catches a bare reset from SESSION_INIT; mux_session_start must emit
	 * MUX_EVENT_CLOSED itself or the owning tunnel leaks. */
	T_EXPECT_EQ(g_closed_event_count, 1);
	fx.ss.callbacks.on_event = NULL;
	fx.fds[0] = -1;
	teardown_fixture(&fx);
#else /* WITH_TLS */
	T_SKIP();
#endif /* WITH_TLS */
}

/* mux_session_handshake_done: pending egress arms tx_pending; a drain request with
 * no active streams initiates an immediate graceful shutdown. */
T_DECLARE_CASE(test_handshake_done_sched_head_and_drain)
{
	{
		static struct session_fixture fx;
		if (setup_handshake_fixture(&fx) != 0) {
			T_FATAL("setup_handshake_fixture failed");
			return;
		}
		T_CLEANUP(cleanup_fixture, &fx);
		struct mux_stream s = { .id = 1 };
		fx.ss.sched.sched_head = &s;
		mux_session_handshake_done(&fx.ss);
		T_EXPECT(fx.ss.wire.tx_pending);
		fx.ss.sched.sched_head = NULL;
		teardown_fixture(&fx);
	}
	{
		static struct session_fixture fx;
		if (setup_handshake_fixture(&fx) != 0) {
			T_FATAL("setup_handshake_fixture failed");
			return;
		}
		T_CLEANUP(cleanup_fixture, &fx);
		fx.ss.draining =
			true; /* no active streams -> graceful shutdown */
		mux_session_handshake_done(&fx.ss);
		T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_CLOSING);
		teardown_fixture(&fx);
	}
}

/* The drain arm in mux_session_handshake_done must subtract tombstones like the
 * idle arm ten lines above it already does -- a resume completing with one
 * lingering (CLOSED-but-not-yet-swept) tombstone must still initiate shutdown
 * immediately, not wait up to MUX_TOMBSTONE_PERIOD_S for it to expire and be
 * swept. */
T_DECLARE_CASE(test_handshake_done_drain_subtracts_tombstones)
{
	static struct session_fixture fx;
	if (setup_handshake_fixture(&fx) != 0) {
		T_FATAL("setup_handshake_fixture failed");
		return;
	}
	T_CLEANUP(cleanup_fixture, &fx);
	void *elem = (void *)(uintptr_t)1;
	fx.ss.sched.streams = table_set(
		fx.ss.sched.streams, (const void *)(uintptr_t)7, &elem);
	T_CHECK(fx.ss.sched.streams != NULL);
	fx.ss.sched.num_tombstones = 1;
	fx.ss.sched.num_closed = 1;
	fx.ss.draining = true;

	mux_session_handshake_done(&fx.ss);

	T_EXPECT_EQ(fx.ss.state, (enum session_state)SESSION_CLOSING);
	teardown_fixture(&fx);
}

/* An accepted transport occupies startup capacity before its worker runs.
 * Starting the handshake transfers that reservation without adding another;
 * every exit, including a failure before HANDSHAKE, pays it back once. */
T_DECLARE_CASE(test_accepted_startup_reservation_lifecycle)
{
	for (int phase = 0; phase < 4; phase++) {
		struct ev_loop *const loop = ev_loop_new(EVFLAG_AUTO);
		T_CHECK(loop != NULL);
		int fds[2];
		if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) {
			ev_loop_destroy(loop);
			T_FATAL("socketpair failed");
		}
		struct frame_pool_ctx pool = { 0 };
		mux_gauge halfopen = 0;
		mux_gauge established = 0;
		mux_counter connects = 0;
		const struct mux_callbacks callbacks = { 0 };
		const unsigned char id[MUX_SESSION_ID_LEN] = { 0 };
		const struct mux_session_opts opts = {
			.callbacks = &callbacks,
			.conf = &mux_session_config_default,
			.pool = make_pool(&pool),
			.fd = fds[0],
			.id = id,
			.cnt.session = {
				.num_session_halfopen = &halfopen,
				.num_sessions = &established,
				.num_session_connect = &connects,
			},
		};
		struct mux_session *const ss = mux_session_new(loop, &opts);
		if (ss == NULL) {
			(void)close(fds[1]);
			ev_loop_destroy(loop);
			T_FATAL("mux_session_new failed");
		}
		const size_t queued = halfopen;
		const uint_least64_t connects_queued = connects;
		if (phase > 0) {
#if WITH_TLS
			g_wire_tls_start_result = phase != 3;
#endif
			mux_session_start(ss);
#if WITH_TLS
			g_wire_tls_start_result = true;
#endif
		}
		const enum session_state started_state = ss->state;
		const size_t started = halfopen;
		if (phase == 2) {
			mux_session_handshake_done(ss);
		}
		const size_t after_establish = established;
		const size_t before_reset = halfopen;
		mux_session_reset(ss);
		const size_t after_reset = halfopen;
		mux_session_reset(ss);
		const size_t after_second_reset = halfopen;
		mux_session_close(ss);
		const size_t after_close = halfopen;
		(void)close(fds[1]);
		ev_loop_destroy(loop);

		T_EXPECT_EQ(queued, (size_t)1);
		T_EXPECT_EQ(connects_queued, (uint_least64_t)0);
		if (phase == 0) {
			T_EXPECT_EQ(
				started_state,
				(enum session_state)SESSION_INIT);
			T_EXPECT_EQ(started, (size_t)1);
#if WITH_TLS
		} else if (phase == 3) {
			T_EXPECT_EQ(
				started_state,
				(enum session_state)SESSION_CLOSED);
			T_EXPECT_EQ(started, (size_t)0);
#endif
		} else {
			T_EXPECT_EQ(
				started_state,
				(enum session_state)SESSION_HANDSHAKE);
			T_EXPECT_EQ(started, (size_t)1);
		}
		T_EXPECT_EQ(after_establish, (size_t)(phase == 2));
		T_EXPECT_EQ(before_reset, phase == 2 ? (size_t)0 : started);
		T_EXPECT_EQ(after_reset, (size_t)0);
		T_EXPECT_EQ(after_second_reset, (size_t)0);
		T_EXPECT_EQ(after_close, (size_t)0);
		T_EXPECT_EQ(pool.alloc_calls, pool.free_calls);
	}
}

static const struct testing_suite suite[] = {
	T_CASE(test_suspend_capture_memory_budget),
	T_CASE(test_resume_invalid_ack_resets_before_owner_release),
	T_CASE(test_resume_hello_failure_survives_owner_release),
	T_CASE(test_accepted_startup_reservation_lifecycle),
	T_CASE(test_capture_ring_allocation_failure_stops_after_reset),
	T_CASE(test_session_handshake_done_rearms_coalesce_for_delay_list),
	T_CASE(test_session_handshake_done_rearms_coalesce_for_ack_backlog),
	T_CASE(test_session_handshake_done_no_coalesce_without_backlog),
	T_CASE(test_session_initiate_shutdown_transitions_to_closed),
	T_CASE(test_session_initiate_shutdown_force_close_resets_outbound_state),
	T_CASE(test_session_initiate_shutdown_no_reemit_when_closed),
	T_CASE(test_session_set_config_preserves_suspended_resume_deadline),
	T_CASE(test_session_set_config_preserves_graceful_close_deadline),
	T_CASE(test_session_initiate_shutdown_skips_close_deadline_when_disabled),
	T_CASE(test_peer_close_pending_shutdown_deadline),
	T_CASE(test_session_drain_sets_draining_flag),
	T_CASE(test_socket_user_timeout_sets_option),
	T_CASE(test_session_log_frame_header_formats_flags),
	T_CASE(test_closing_cb_pending_then_error),
	T_CASE(test_close_wait_cb_unexpected),
	T_CASE(test_close_wait_cb_confirmed_reports_clean),
	T_CASE(test_close_wait_cb_pending),
	T_CASE(test_connect_cb_tls_paths),
	T_CASE(test_connect_cb_reports_socket_error_on_closed),
	T_CASE(test_attach_fd_clears_stale_transport_error),
	T_CASE(test_attach_fd_connect_callback_cancels_from_every_source_state),
	T_CASE(test_attach_fd_from_closed_arms_connect_deadline),
	T_CASE(test_attach_fd_fresh_connect_clears_draining),
	T_CASE(test_attach_fd_resume_keeps_draining),
	T_CASE(test_dead_link_suspend_for_resume),
	T_CASE(test_capture_frame_list_skips_frames_once_session_closed),
	T_CASE(test_dead_link_close_without_session_id),
	T_CASE(test_session_reset_clears_has_session_id_for_client),
	T_CASE(test_session_reset_preserves_has_session_id_for_server),
	T_CASE(test_notify_closed_on_already_closed_session_does_not_reemit),
	T_CASE(test_established_exit_suspends_estimator),
	T_CASE(test_established_exit_stops_idle_timeout),
	T_CASE(test_established_exit_stream_window_floor_respects_mode),
	T_CASE(test_timeout_and_send_timeout_callbacks),
	T_CASE(test_keepalive_cb_emits_and_rearms),
	T_CASE(test_connect_timeout_cb_states),
	T_CASE(test_resume_attempt_failure_reports_connect_failed),
	T_CASE(test_connect_async_failure_resuspends),
	T_CASE(test_session_suspend_pays_back_halfopen_from_handshake),
	T_CASE(test_session_suspend_skips_resume_deadline_when_disabled),
	T_CASE(test_session_suspend_migrates_pending_oobbuf_frame),
	T_CASE(test_session_suspend_drops_queued_dgrams),
	T_CASE(test_resume_attach_clears_stale_rx_eof),
	T_CASE(test_resume_attach_rederives_kernel_send_timeout),
	T_CASE(test_resume_attach_adopts_hello_extensions),
	T_CASE(test_tls_offload_mode_latched_across_reload_and_resume),
	T_CASE(test_session_attach_fd_captures_pending_sendbuf_frame),
	T_CASE(test_session_attach_fd_captures_pending_oobbuf_frame),
	T_CASE(test_dead_link_reentrant_reconnect_reaches_connect),
	T_CASE(test_lost_callback_reentrant_reset_is_single_transition),
	T_CASE(test_connect_timeout_cb_reentrant_reconnect_reaches_connect),
	T_CASE(test_open_stream_rejections),
	T_CASE(test_set_config_live_session_branches),
	T_CASE(test_set_config_rederives_idle_eligibility),
	T_CASE(test_session_stop_timers_cancels_send_retry),
	T_CASE(test_handshake_callback_shutdown_leaves_timers_stopped),
	T_CASE(test_handshake_callback_reset_leaves_timers_stopped),
	T_CASE(test_resume_callback_reset_does_not_restart_socket),
	T_CASE(test_session_start_tls_failed),
	T_CASE(test_handshake_done_sched_head_and_drain),
	T_CASE(test_handshake_done_drain_subtracts_tombstones),
	T_SUITE_END,
};

int main(int argc, char **argv)
{
	slog_level_ = LOG_LEVEL_VERYVERBOSE;

	return testing_main(argc, argv, suite);
}
