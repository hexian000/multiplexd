/* multiplexd (c) 2022-2026 He Xian <hexian000@outlook.com>
 * This code is licensed under MIT license (see LICENSE for details) */

/* tunnel_test.c - white-box tests for tunnel lifecycle, reconnect, reload,
 * resume and identity handling.  tunnel.c is #included, so cases call its
 * static functions directly and read or write tunnel and mux session
 * internals; a refactor of those internals can break the suite.  The real
 * util/conf/listener/server/api_server code and the mux library are linked. */

#include "tunnel.h"

#include "conf.h"
#include "mux/mux.h"
#include "mux/sched.h"
#include "mux/session.h"
#include "mux/stream.h"
#if WITH_TLS
#include "mux/wire.h"
#include "shim/tls.h"
#endif
#include "server.h"
#include "shim/util.h"
#include "udp.h"

#include "algo/hashtable.h"
#include "meta/arraysize.h"
#include "os/socket.h"
#if WITH_THREADS
#include "sync/dispatcher.h"
#include "sync/task.h"
#endif
#include "utils/slog.h"
#include "utils/testing.h"

#include <ev.h>

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netinet/in.h>
#if WITH_TCP_NOTSENT_LOWAT
#include <netinet/tcp.h>
#endif
#include <poll.h>
#if WITH_THREADS
#include <stdatomic.h>
#endif
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#if WITH_THREADS
#include <threads.h>
#include <time.h>
#endif
#include <unistd.h>

#if defined(TUNNEL_TEST_WRAP_TABLE_NEW)
static bool fail_stream_table_new;
static size_t stream_table_failures;
struct hashtable *tunnel_test_real_table_new(
	const struct table_opts *opts) __asm__("__real_table_new");
struct hashtable *tunnel_test_wrap_table_new(
	const struct table_opts *opts) __asm__("__wrap_table_new");
struct hashtable *tunnel_test_wrap_table_new(const struct table_opts *opts)
{
	if (fail_stream_table_new && opts == &mux_stream_table_opts) {
		stream_table_failures++;
		return NULL;
	}
	return tunnel_test_real_table_new(opts);
}
#endif

static _Thread_local bool watch_tunnel_allocations;
static _Thread_local size_t tunnel_malloc_calls;
static _Thread_local size_t tunnel_strdup_calls;
#if WITH_THREADS
static _Thread_local bool relay_fail_allocations;
static _Thread_local size_t relay_failed_allocations;
static _Thread_local size_t resume_attach_posts;
#endif

static void *relay_test_malloc(const size_t size)
{
	if (watch_tunnel_allocations) {
		tunnel_malloc_calls++;
	}
#if WITH_THREADS
	if (relay_fail_allocations) {
		relay_failed_allocations++;
		errno = ENOMEM;
		return NULL;
	}
#endif
	return malloc(size);
}

#define malloc relay_test_malloc
#if WITH_THREADS
static bool
ring_probe_dispatcher_invoke(struct dispatcher *d, struct task task);

/* Observe enqueue refusal inside tunnel_post without replacing the real ring. */
#define dispatcher_invoke ring_probe_dispatcher_invoke
#endif /* WITH_THREADS */
static const char *capacity_fail_strdup;
static char *capacity_test_strdup(const char *text)
{
	if (watch_tunnel_allocations) {
		tunnel_strdup_calls++;
	}
	if (text == capacity_fail_strdup) {
		capacity_fail_strdup = NULL;
		errno = ENOMEM;
		return NULL;
	}
	return strdup(text);
}

#if WITH_THREADS
static unsigned char dgram_delivered[8];
static size_t dgram_delivered_count;
static size_t dgram_freed_count;
static void
dgram_probe_input(struct udp_flows *flows, const struct udp_dgram_view *d);
static void dgram_probe_free(struct udp_dgram *d);
#define udp_flows_input_borrowed dgram_probe_input
#define udp_dgram_free dgram_probe_free
#endif /* WITH_THREADS */
#define strdup capacity_test_strdup
#include "tunnel.c"
#undef strdup
#if WITH_THREADS
#undef udp_flows_input_borrowed
#undef udp_dgram_free
static void
dgram_probe_input(struct udp_flows *flows, const struct udp_dgram_view *d)
{
	if (d->len > 0 && dgram_delivered_count < ARRAY_SIZE(dgram_delivered)) {
		dgram_delivered[dgram_delivered_count] = d->data[0];
	}
	dgram_delivered_count++;
	udp_flows_input_borrowed(flows, d);
}

static void dgram_probe_free(struct udp_dgram *d)
{
	dgram_freed_count++;
	udp_dgram_free(d);
}

#undef dispatcher_invoke
#endif /* WITH_THREADS */
#undef malloc

static const struct mux_session_config g_conf = {
	.timeout = 30,
	.keepalive = 1,
	.send_timeout = 1,
	.connect_timeout = 1,
	.max_streams = 8,
	.stream_window = 2,
	.session_window = 2,
	.max_frame_payload = 16384 - MUX_FRAME_HEADER_SIZE,
	.unacked_memory_limit = 67108864,
};

static const struct conf_socket_opts g_mux_socket = { .backlog = 1 };
static const struct conf_socket_opts g_local_socket = { .backlog = 1 };

static const struct tunnel_callbacks g_empty_cbs = { 0 };

/* Collects every log record slog emits while registered as its writer sink. */
struct log_capture {
	size_t len;
	bool overflow;
	char buf[4096];
};

static void
log_capture_write(void *ud, const unsigned char *buf, const size_t len)
{
	struct log_capture *const restrict cap = ud;
	/* One byte is reserved for the NUL the string searches need. */
	if (cap->len + len >= sizeof(cap->buf)) {
		cap->overflow = true;
		return;
	}
	memcpy(cap->buf + cap->len, buf, len);
	cap->len += len;
	cap->buf[cap->len] = '\0';
}

/* The suite runs at LOG_LEVEL_SILENCE with no sink; log_capture_stop puts it
 * back that way. */
static void log_capture_start(struct log_capture *restrict cap)
{
	slog_setoutput(SLOG_OUTPUT_WRITER, log_capture_write, cap);
	slog_setlevel(LOG_LEVEL_VERBOSE);
}

static void log_capture_stop(void)
{
	slog_setlevel(LOG_LEVEL_SILENCE);
	slog_setoutput(SLOG_OUTPUT_DISCARD);
}

#if WITH_THREADS
struct resume_lookup_probe {
	struct tunnel *old_t;
	size_t lookups;
	size_t unpins;
};

static struct tunnel *test_resume_lookup(
	void *data, struct tunnel *new_t, const unsigned char *session_id)
{
	(void)new_t;
	(void)session_id;
	struct resume_lookup_probe *const probe = data;
	probe->lookups++;
	return probe->old_t;
}

static void test_resume_unpin(void *data, struct tunnel *new_t)
{
	(void)new_t;
	((struct resume_lookup_probe *)data)->unpins++;
}
#endif /* WITH_THREADS */

/* Frame allocator and callback table for the bare mux session that stands in
 * for the peer of an accepted tunnel. */
static struct mux_frame *test_frame_alloc(void *data, const size_t size)
{
	(void)data;
	return malloc(size);
}

static void test_frame_free(void *data, struct mux_frame *frame)
{
	(void)data;
	free(frame);
}

static const struct mux_callbacks g_peer_mux_cbs = { 0 };

/* ── tunnel_context helpers for tests ────────────────────────────────── */

#if WITH_THREADS
static bool test_post_task(void *user, struct task task)
{
	struct server *const restrict s = user;
	if (!dispatcher_invoke(s->disp, task)) {
		return false;
	}
	ev_async_send(s->loop, &s->w_async);
	return true;
}

static void test_flush_tasks(void *user)
{
	dispatcher_tick(((struct server *)user)->disp);
}
#endif /* WITH_THREADS */

static bool test_verify_peer(void *user, const char *peer_identity)
{
	(void)user;
	(void)peer_identity;
	return false;
}

static uint_least64_t test_alloc_index(void *user)
{
	return ++((struct server *)user)->next_tunnel_index;
}

static struct tunnel_session_counters
test_make_tunnel_counters(struct server *restrict srv)
{
	return (struct tunnel_session_counters){
		.num_session_created = &srv->counters.num_session_created,
		.num_session_connect = &srv->counters.num_session_connect,
		.num_session_connected = &srv->counters.num_session_connected,
		.num_session_disconnected =
			&srv->counters.num_session_disconnected,
		.num_session_finalized = &srv->counters.num_session_finalized,
		.num_sessions = &srv->counters.num_sessions,
		.num_session_halfopen = &srv->counters.num_session_halfopen,
	};
}

static struct tunnel_context
test_make_tunnel_context(struct server *restrict srv)
{
	return (struct tunnel_context){
#if WITH_THREADS
		.post_task = test_post_task,
		.flush_tasks = test_flush_tasks,
#endif
		.verify_peer = test_verify_peer,
		.alloc_index = test_alloc_index,
		.user = srv,
#if !WITH_THREADS
		.loop = srv->loop,
#endif
	};
}

/* ─────────────────────────────────────────────────────────────────────── */

static const unsigned char g_zero_id[MUX_SESSION_ID_LEN];

struct storage_fixture {
	struct server srv;
	struct tunnel *t;
	int peer[2];
};

static void storage_fixture_cleanup(void *data)
{
	struct storage_fixture *const fx = data;
	watch_tunnel_allocations = false;
	if (fx->t != NULL) {
		tunnel_close(fx->t);
		fx->t = NULL;
	}
	for (size_t i = 0; i < ARRAY_SIZE(fx->peer); i++) {
		if (fx->peer[i] >= 0) {
			(void)close(fx->peer[i]);
			fx->peer[i] = -1;
		}
	}
	if (fx->srv.loop != NULL) {
		ev_loop_destroy(fx->srv.loop);
		fx->srv.loop = NULL;
	}
}

static bool storage_fixture_setup(
	struct storage_fixture *fx, const char *identity,
	const char *connect_addr)
{
	*fx = (struct storage_fixture){ .peer = { -1, -1 } };
	fx->srv.loop = ev_loop_new(EVFLAG_AUTO);
	if (fx->srv.loop == NULL) {
		return false;
	}
	const struct tunnel_session_counters cnt =
		test_make_tunnel_counters(&fx->srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&fx->srv);
	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.mux_conf = &g_conf,
		.fd = -1,
		.id = g_zero_id,
		.identity = identity,
		.connect_addr = connect_addr,
		.cnt = &cnt,
	};
	fx->t = tunnel_new(&ctx, &opts);
	return fx->t != NULL;
}

T_DECLARE_CASE(test_tunnel_identity_storage_follows_session_and_publication)
{
	static struct storage_fixture fx;
	fx = (struct storage_fixture){ .peer = { -1, -1 } };
	T_CLEANUP(storage_fixture_cleanup, &fx);
	char identity[] = "local-a";
	tunnel_malloc_calls = tunnel_strdup_calls = 0;
	watch_tunnel_allocations = true;
	const bool created = storage_fixture_setup(&fx, identity, NULL);
	watch_tunnel_allocations = false;
	const size_t creation_copies = tunnel_strdup_calls;
	T_EXPECT(created);
	memset(identity, 'x', sizeof(identity) - 1);
	char peer[] = "peer-a";
	tunnel_malloc_calls = tunnel_strdup_calls = 0;
	watch_tunnel_allocations = true;
	handle_connected(
		fx.t, fx.t->ss,
		(union mux_event_data){ .connected.peer_identity = peer });
	watch_tunnel_allocations = false;
	memset(peer, 'y', sizeof(peer) - 1);
	char published[256];
	const bool present =
		tunnel_peer_identity_copy(fx.t, published, sizeof(published));
	const bool frozen = strstr(fx.t->pub.tag, "local-a => peer-a") != NULL;
	const size_t event_copies = tunnel_strdup_calls;
	peer[0] = '\0';
	handle_connected(
		fx.t, fx.t->ss,
		(union mux_event_data){ .connected.peer_identity = peer });
	char empty[256] = "not empty";
	const bool empty_present =
		tunnel_peer_identity_copy(fx.t, empty, sizeof(empty));
	handle_connected(
		fx.t, fx.t->ss,
		(union mux_event_data){ .connected.peer_identity = NULL });
	const bool absent =
		!tunnel_peer_identity_copy(fx.t, empty, sizeof(empty));

	T_EXPECT_EQ(creation_copies, (size_t)0);
	T_EXPECT_EQ(event_copies, (size_t)0);
	T_EXPECT(present && frozen);
	T_EXPECT_STREQ(published, "peer-a");
	T_EXPECT(empty_present);
	T_EXPECT_STREQ(empty, "");
	T_EXPECT(absent);
}

T_DECLARE_CASE(test_tunnel_pending_open_storage_transfers_to_parked)
{
	static struct storage_fixture fx;
	fx = (struct storage_fixture){ .peer = { -1, -1 } };
	T_CLEANUP(storage_fixture_cleanup, &fx);
	T_EXPECT(storage_fixture_setup(&fx, NULL, "127.0.0.1:9"));
	fx.t->ss->conf.idle_timeout = 1;
	const enum session_state previous = fx.t->ss->state;
	fx.t->ss->state = SESSION_CLOSING;
	PUB_STORE(fx.t->ss->_pub_state, SESSION_CLOSING);
	fx.t->redial_on_closed = true;
	int local[2];
	tunnel_malloc_calls = 0;
	watch_tunnel_allocations = true;
	for (size_t i = 0; i < ARRAY_SIZE(fx.peer); i++) {
		int pair[2];
		T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
		local[i] = pair[0];
		fx.peer[i] = pair[1];
		tunnel_open_stream(fx.t, pair[0]);
	}
#if WITH_THREADS
	const uintptr_t head = (uintptr_t)fx.t->open_head;
	const uintptr_t tail = (uintptr_t)fx.t->open_tail;
	tunnel_malloc_calls = 0;
	tunnel_drain_pending_opens(fx.t);
#endif
	watch_tunnel_allocations = false;
	const size_t allocations = tunnel_malloc_calls;
	const bool fifo = fx.t->park_head != NULL && fx.t->park_tail != NULL &&
			  fx.t->park_head->fd == local[0] &&
			  fx.t->park_head->next == fx.t->park_tail &&
			  fx.t->park_tail->fd == local[1] &&
			  fx.t->park_tail->next == NULL;
#if WITH_THREADS
	const bool reused = (uintptr_t)fx.t->park_head == head &&
			    (uintptr_t)fx.t->park_tail == tail;
#endif
	fx.t->ss->state = previous;
	PUB_STORE(fx.t->ss->_pub_state, previous);
	fx.t->redial_on_closed = false;
	tunnel_flush_parked(fx.t);
	unsigned char byte;
	const bool first_closed = recv(fx.peer[0], &byte, 1, MSG_DONTWAIT) == 0;
	const bool second_closed =
		recv(fx.peer[1], &byte, 1, MSG_DONTWAIT) == 0;
#if WITH_THREADS
	T_EXPECT_EQ(allocations, (size_t)0);
	T_EXPECT(reused);
#else
	T_EXPECT_EQ(allocations, (size_t)2);
#endif
	T_EXPECT(fifo);
	T_EXPECT(first_closed && second_closed);
}

static uint_least64_t test_num_reconnects(const struct tunnel *t)
{
	struct tunnel_stats snap;
	tunnel_stats(t, &snap);
	return snap.num_reconnects;
}

static void reconnect_timeout_cb(struct ev_loop *loop, ev_timer *w, int revents)
{
	(void)loop;
	(void)revents;
	*(bool *)w->data = true;
}

#if !WITH_THREADS
static bool wait_for_reconnects(
	struct ev_loop *loop, const struct tunnel *t, uint_least64_t minimum)
{
	/* Drive the shared event loop with EVRUN_ONCE so no sleep is needed;
	 * a 10-second guard prevents an infinite hang if no reconnect fires. */
	bool timed_out = false;
	ev_timer tw;
	tw.data = &timed_out;
	ev_timer_init(&tw, reconnect_timeout_cb, 10.0, 0.0);
	ev_timer_start(loop, &tw);
	while (!timed_out && test_num_reconnects(t) < minimum) {
		ev_run(loop, EVRUN_ONCE);
	}
	ev_timer_stop(loop, &tw);
	return !timed_out && test_num_reconnects(t) >= minimum;
}
#endif /* !WITH_THREADS */

#if !WITH_THREADS
static void listener_ready_cb(struct ev_loop *loop, ev_io *w, int revents)
{
	(void)revents;
	*(bool *)w->data = true;
	ev_break(loop, EVBREAK_ONE);
}

static bool wait_for_listener(struct ev_loop *loop, int fd, double timeout)
{
	bool ready = false;
	bool timed_out = false;
	ev_io io;
	ev_io_init(&io, listener_ready_cb, fd, EV_READ);
	io.data = &ready;
	ev_timer guard;
	ev_timer_init(&guard, reconnect_timeout_cb, timeout, 0.0);
	guard.data = &timed_out;
	ev_io_start(loop, &io);
	ev_timer_start(loop, &guard);
	while (!ready && !timed_out) {
		ev_run(loop, EVRUN_ONCE);
	}
	ev_timer_stop(loop, &guard);
	ev_io_stop(loop, &io);
	return ready;
}
#endif

/* Capacity callbacks run only on these unstarted tunnels' test-owned loops. */
static bool capacity_test_reserve(void *user)
{
	struct server *const srv = user;
	if (srv->session_slots >= srv->session_limit) {
		return false;
	}
	srv->session_slots++;
	return true;
}

static void capacity_test_release(void *user)
{
	struct server *const srv = user;
	srv->session_slots--;
	srv->counters.num_rejected++;
}

T_DECLARE_CASE(test_tunnel_capacity_creation_failure_and_teardown)
{
	struct server srv = { .session_limit = 1 };
#if !WITH_THREADS
	srv.loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(srv.loop != NULL);
#endif
	const struct tunnel_session_counters cnt =
		test_make_tunnel_counters(&srv);
	struct tunnel_context ctx = test_make_tunnel_context(&srv);
	ctx.reserve_session = capacity_test_reserve;
	ctx.release_session = capacity_test_release;
	static const char target[] = "127.0.0.1:1";
	struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.mux_conf = &g_conf,
		.fd = -1,
		.id = g_zero_id,
		.cnt = &cnt,
		.connect_addr = target,
	};
	capacity_fail_strdup = target;
	struct tunnel *const failed = tunnel_new(&ctx, &opts);
	capacity_fail_strdup = NULL;
	const bool creation_failed = failed == NULL;
	if (failed != NULL) {
		tunnel_close(failed);
	}
	const size_t slots_after_failure = srv.session_slots;
	const uint_least64_t rejected_after_failure = srv.counters.num_rejected;
	struct tunnel *const outbound = tunnel_new(&ctx, &opts);
	T_CHECK(outbound != NULL);
	const size_t slots_after_create = srv.session_slots;
	struct tunnel *const blocked = tunnel_new(&ctx, &opts);
	const int blocked_error = errno;
	if (blocked != NULL) {
		tunnel_close(blocked);
	}
	const bool capacity_blocked = blocked == NULL;

	const bool admitted = tunnel_admit_session(outbound);
	const size_t slots_after_admit = srv.session_slots;
	tunnel_close(outbound);
	const size_t slots_after_close = srv.session_slots;
	const uint_least64_t rejected_after_close = srv.counters.num_rejected;
#if !WITH_THREADS
	ev_loop_destroy(srv.loop);
#endif
	T_EXPECT(creation_failed);
	T_EXPECT_EQ(slots_after_failure, (size_t)0);
	T_EXPECT_EQ(rejected_after_failure, (uint_least64_t)1);
	T_EXPECT_EQ(slots_after_create, (size_t)1);
	T_EXPECT(capacity_blocked);
	T_EXPECT_EQ(blocked_error, ENOSPC);
	T_EXPECT(admitted);
	T_EXPECT_EQ(slots_after_admit, (size_t)1);
	T_EXPECT_EQ(slots_after_close, (size_t)0);
	T_EXPECT_EQ(rejected_after_close, (uint_least64_t)2);
}

T_DECLARE_CASE(test_tunnel_new_close_no_start)
{
	(void)_t_;
	/* Verify that a tunnel can be destroyed before tunnel_start() without
	 * crashing or leaking resources. */
	int fds[2];
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);

	/* A zero-initialized server is safe for the no-start close path:
	 * tunnel_close never touches srv->disp/loop when !t->started, and stats
	 * are read via pre-captured pointers. */
	struct server srv;
	memset(&srv, 0, sizeof(srv));

#if !WITH_THREADS
	/* Without threads the tunnel borrows srv->loop; give it a real one
	 * so that ev_*_stop calls in session_stop are safe. */
	struct ev_loop *const loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(loop != NULL);
	srv.loop = loop;
#endif /* !WITH_THREADS */

	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);

	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.data = NULL,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = fds[0],
		.id = g_zero_id,
		.cnt = &cnts,
	};

	struct tunnel *const t = tunnel_new(&ctx, &opts);
	T_CHECK(t != NULL);
	const size_t queued_startups = srv.counters.num_session_halfopen;

	/* fds[0] is owned by the tunnel; close only the other end. */
	(void)close(fds[1]);

	tunnel_close(t);
	const size_t closed_startups = srv.counters.num_session_halfopen;

#if !WITH_THREADS
	ev_loop_destroy(loop);
#endif
	T_EXPECT_EQ(queued_startups, (size_t)1);
	T_EXPECT_EQ(closed_startups, (size_t)0);
}

T_DECLARE_CASE(test_tunnel_accessors_after_new)
{
	/* Verify that accessors return correct values after tunnel_new()
	 * and before tunnel_start(). */
	int fds[2];
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);

	struct server srv;
	memset(&srv, 0, sizeof(srv));

#if !WITH_THREADS
	struct ev_loop *const loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(loop != NULL);
	srv.loop = loop;
#endif

	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);

	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.data = NULL,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = fds[0],
		.id = g_zero_id,
		.cnt = &cnts,
	};

	struct tunnel *const t = tunnel_new(&ctx, &opts);
	T_CHECK(t != NULL);
	(void)close(fds[1]);

	/* Capture the accessor reads before teardown frees the tunnel, so a
	 * failed assertion cannot longjmp out with the tunnel still live. */
	const bool accepted = tunnel_is_accepted(t);
	const int fd = tunnel_fd(t);
	const bool has_session = tunnel_session(t) != NULL;

	tunnel_close(t);

#if !WITH_THREADS
	ev_loop_destroy(loop);
#endif

	/* An accepted tunnel (fd >= 0) must be flagged as accepted. */
	T_EXPECT(accepted);
	/* tunnel_fd must return the fd passed at creation. */
	T_EXPECT_EQ(fd, fds[0]);
	/* Session accessor must return a non-NULL session. */
	T_EXPECT(has_session);
}

/* A resume handoff may fail before its attach task reaches the suspended
 * tunnel: the per-tunnel dispatcher ring can be full, and allocation of the
 * task argument can also fail.  Such a transient must be reported unhandled so
 * the mux layer keeps it alive as a fresh connection instead of tearing it down
 * as a successfully handled resume -- and reporting it unhandled is only sound
 * while the transient still owns the transport the handshake continues on. */
T_DECLARE_CASE(test_tunnel_resume_handoff_failure_keeps_transport)
{
#if !WITH_THREADS
	(void)_t_;
	T_SKIPNOW();
#else
	struct server srv;
	memset(&srv, 0, sizeof(srv));

	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);
	int old_fds[2];
	int new_fds[2];
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, old_fds) == 0);
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, new_fds) == 0);

	const struct tunnel_callbacks old_cbs = { 0 };
	const struct tunnel_opts old_opts = {
		.cb = &old_cbs,
		.data = NULL,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = old_fds[0],
		.id = g_zero_id,
		.cnt = &cnts,
	};
	struct tunnel *const old_t = tunnel_new(&ctx, &old_opts);
	T_CHECK(old_t != NULL);
	old_fds[0] = -1;

	struct resume_lookup_probe probe = { .old_t = old_t };
	const struct tunnel_callbacks new_cbs = {
		.on_resume_lookup = test_resume_lookup,
		.on_resume_unpin = test_resume_unpin,
	};
	const struct tunnel_opts new_opts = {
		.cb = &new_cbs,
		.data = &probe,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = new_fds[0],
		.id = g_zero_id,
		.cnt = &cnts,
	};
	struct tunnel *const new_t = tunnel_new(&ctx, &new_opts);
	T_CHECK(new_t != NULL);
	new_fds[0] = -1;

	/* Keep the match in the suspended state while making its task ring full. */
	old_t->ss->state = SESSION_SUSPENDED;
	PUB_STORE(old_t->ss->_pub_state, SESSION_SUSPENDED);
	enum { RING_CAPACITY = 16 };
	for (int i = 0; i < RING_CAPACITY; i++) {
		tunnel_drop_transport(old_t);
	}

	/* The failure is reported from new_t's thread while old_t's own thread
	 * -- busy, which is why its ring is full -- may be rewriting its working
	 * tag between tunnel_set_tag and publishing it.  Stand in for that
	 * mid-rewrite state: the record must carry old_t's published tag, never
	 * read the working buffer another thread owns. */
	char pub_tag[TUNNEL_TAG_SIZE];
	(void)memcpy(pub_tag, old_t->pub.tag, sizeof(pub_tag));
	static const char working_tag[] = "owner-thread-working-tag";
	(void)snprintf(old_t->tag, sizeof(old_t->tag), "%s", working_tag);

	struct log_capture cap = { 0 };
	log_capture_start(&cap);
	const bool handled = tunnel_on_resume(new_t, new_t->ss, g_zero_id, 0);
	log_capture_stop();
	const int transient_fd = mux_fd(new_t->ss);

	/* Close both tunnels before asserting so a failed check cannot leave
	 * detached transports or dispatcher tasks alive. */
	tunnel_close(new_t);
	tunnel_close(old_t);
	(void)close(old_fds[1]);
	(void)close(new_fds[1]);

	T_EXPECT(!handled);
	/* The failed hand-off gave the transport back: an unhandled resume whose
	 * session lost its transport cannot be served fresh. */
	T_EXPECT(transient_fd >= 0);
	T_EXPECT_EQ(probe.unpins, (size_t)1);

	char want[TUNNEL_TAG_SIZE + 64];
	(void)snprintf(
		want, sizeof(want), "%s: failed to dispatch resume attach",
		pub_tag);
	T_EXPECT(!cap.overflow);
	T_EXPECT(strstr(cap.buf, want) != NULL);
	T_EXPECT(strstr(cap.buf, working_tag) == NULL);
#endif /* WITH_THREADS */
}

#if WITH_THREADS
struct resume_handoff_fixture {
	struct tunnel *old_t;
	struct tunnel *new_t;
	int fds[2][2];
};

static void resume_handoff_cleanup(void *data)
{
	struct resume_handoff_fixture *const fx = data;
	if (fx->new_t != NULL) {
		tunnel_close(fx->new_t);
		fx->new_t = NULL;
	}
	if (fx->old_t != NULL) {
		tunnel_close(fx->old_t);
		fx->old_t = NULL;
	}
	for (size_t i = 0; i < ARRAY_SIZE(fx->fds); i++) {
		for (size_t j = 0; j < ARRAY_SIZE(fx->fds[i]); j++) {
			if (fx->fds[i][j] >= 0) {
				(void)close(fx->fds[i][j]);
				fx->fds[i][j] = -1;
			}
		}
	}
}
#endif /* WITH_THREADS */

T_DECLARE_CASE(test_tunnel_resume_handoff_alloc_failure_keeps_transport)
{
#if !WITH_THREADS
	T_SKIPNOW();
#else
	static struct resume_handoff_fixture fx;
	fx = (struct resume_handoff_fixture){ .fds = { { -1, -1 },
						       { -1, -1 } } };
	T_CLEANUP(resume_handoff_cleanup, &fx);
	static struct server srv;
	srv = (struct server){ 0 };
	const struct tunnel_session_counters cnt =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fx.fds[0]) == 0);
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fx.fds[1]) == 0);
	struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = fx.fds[0][0],
		.id = g_zero_id,
		.cnt = &cnt,
	};
	fx.old_t = tunnel_new(&ctx, &opts);
	T_CHECK(fx.old_t != NULL);
	fx.fds[0][0] = -1;
	struct resume_lookup_probe probe = { .old_t = fx.old_t };
	const struct tunnel_callbacks cb = {
		.on_resume_lookup = test_resume_lookup,
		.on_resume_unpin = test_resume_unpin,
	};
	opts.cb = &cb;
	opts.data = &probe;
	opts.fd = fx.fds[1][0];
	fx.new_t = tunnel_new(&ctx, &opts);
	T_CHECK(fx.new_t != NULL);
	fx.fds[1][0] = -1;
#if WITH_TLS
	static const unsigned char key[TLS_PSK_MIN_LEN] = { 1 };
	const struct tls_config tls_conf = { .psk = key,
					     .psk_len = sizeof(key) };
	struct tls_context *const tlsctx = tls_ctx_client(&tls_conf);
	T_CHECK(tlsctx != NULL);
	struct tls_connection *const conn =
		tls_client(tlsctx, mux_fd(fx.new_t->ss));
	tls_ctx_free(tlsctx);
	T_CHECK(conn != NULL);
	static const struct tls_callback tls_cb = { 0 };
	tls_set_callback(conn, &tls_cb);
	fx.new_t->ss->wire.tlsconn = conn;
#endif /* WITH_TLS */
	fx.old_t->ss->state = SESSION_SUSPENDED;
	PUB_STORE(fx.old_t->ss->_pub_state, SESSION_SUSPENDED);
	fx.old_t->ss->unacked.last_ack_recv = 7;
	const int old_fd = mux_fd(fx.old_t->ss);
	const int new_fd = mux_fd(fx.new_t->ss);
	relay_failed_allocations = 0;
	resume_attach_posts = 0;
	relay_fail_allocations = true;
	const bool handled =
		tunnel_on_resume(fx.new_t, fx.new_t->ss, g_zero_id, 11);
	relay_fail_allocations = false;
	/* No tunnel thread is running: drain the old queue explicitly so a
	 * mistakenly enqueued attach cannot hide behind an unstarted owner. */
	dispatcher_tick(fx.old_t->disp);
	T_EXPECT(!handled);
	T_EXPECT_EQ(relay_failed_allocations, (size_t)1);
	T_EXPECT_EQ(probe.lookups, (size_t)1);
	T_EXPECT_EQ(probe.unpins, probe.lookups);
	T_EXPECT_EQ(resume_attach_posts, (size_t)0);
	T_EXPECT_EQ(mux_fd(fx.new_t->ss), new_fd);
	T_EXPECT(fcntl(new_fd, F_GETFD) >= 0);
#if WITH_TLS
	T_EXPECT(fx.new_t->ss->wire.tlsconn == conn);
#endif
	T_EXPECT_EQ(fx.old_t->ss->state, SESSION_SUSPENDED);
	T_EXPECT_EQ(mux_state(fx.old_t->ss), MUX_STATE_SUSPENDED);
	T_EXPECT_EQ(mux_fd(fx.old_t->ss), old_fd);
	T_EXPECT_EQ(fx.old_t->ss->unacked.last_ack_recv, (uint_least32_t)7);
#endif
}

/* The same hand-off failure, driven through the real handshake instead of a
 * direct call: a resume ClientHello arrives on an accepted tunnel, the lookup
 * matches a suspended tunnel whose task ring is full, and the attach cannot be
 * dispatched.  The peer must come up as a fresh session on the very transport
 * the hand-off attempt borrowed.  Reporting the resume handled would tear the
 * transient session down and leave the peer with a dead connection; reporting
 * it unhandled after taking its transport away is worse still -- the handshake
 * continues and re-arms the session watcher on a closed fd. */
#if WITH_THREADS
static struct mux_frame *capacity_fail_hello_alloc(void *data, size_t size)
{
	(void)data;
	(void)size;
	return NULL;
}
#endif

T_DECLARE_SUBCASE(resume_handoff_capacity, bool at_capacity, bool fail_hello)
{
#if !WITH_THREADS
	(void)_t_;
	(void)at_capacity;
	(void)fail_hello;
	/* Without threads the attach runs inline and cannot be refused. */
	T_SKIPNOW();
#else
	struct server srv;
	memset(&srv, 0, sizeof(srv));
	srv.disp = dispatcher_create(4);
	T_CHECK(srv.disp != NULL);

	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	struct tunnel_context ctx = test_make_tunnel_context(&srv);
	if (at_capacity || fail_hello) {
		srv.session_limit = 1;
		ctx.reserve_session = capacity_test_reserve;
		ctx.release_session = capacity_test_release;
	}
	int old_fds[2];
	int new_fds[2];
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, old_fds) == 0);
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, new_fds) == 0);
	T_CHECK(socket_set_nonblock(new_fds[0]) == 0);
	T_CHECK(socket_set_nonblock(new_fds[1]) == 0);

	const struct tunnel_callbacks old_cbs = { 0 };
	const struct tunnel_opts old_opts = {
		.cb = &old_cbs,
		.data = NULL,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = old_fds[0],
		.id = g_zero_id,
		.cnt = &cnts,
	};
	struct tunnel *const old_t = tunnel_new(&ctx, &old_opts);
	T_CHECK(old_t != NULL);
	old_fds[0] = -1;
	if (at_capacity) {
		T_CHECK(tunnel_admit_session(old_t));
	}

	struct resume_lookup_probe probe = { .old_t = old_t };
	const struct tunnel_callbacks new_cbs = {
		.on_resume_lookup = test_resume_lookup,
		.on_resume_unpin = test_resume_unpin,
	};
	const struct tunnel_opts new_opts = {
		.cb = &new_cbs,
		.data = &probe,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = new_fds[0],
		.id = g_zero_id,
		.cnt = &cnts,
	};
	struct tunnel *const new_t = tunnel_new(&ctx, &new_opts);
	T_CHECK(new_t != NULL);
	new_fds[0] = -1;
	if (fail_hello) {
		new_t->ss->pool.alloc = capacity_fail_hello_alloc;
	}

	/* Keep the match in the suspended state while making its task ring full. */
	old_t->ss->state = SESSION_SUSPENDED;
	PUB_STORE(old_t->ss->_pub_state, SESSION_SUSPENDED);
	enum { RING_CAPACITY = 16 };
	for (int i = 0; i < RING_CAPACITY; i++) {
		tunnel_drop_transport(old_t);
	}

	/* The peer end of the accepted tunnel: a client session claiming a session
	 * id of its own, which is what makes its hello a resume request.  It shares
	 * the tunnel's loop, whose thread is deliberately not started, so this test
	 * drives both sides itself. */
	unsigned char peer_id[MUX_SESSION_ID_LEN];
	memset(peer_id, 0x5a, sizeof(peer_id));
	const struct mux_session_opts peer_opts = {
		.callbacks = &g_peer_mux_cbs,
		.conf = &g_conf,
		.pool = { test_frame_alloc, test_frame_free, NULL },
		.fd = -1,
		.id = peer_id,
		.tag = "[peer]:",
	};
	struct mux_session *const peer = mux_new(new_t->loop, &peer_opts);
	T_CHECK(peer != NULL);
	peer->handshake.has_session_id = true;

	mux_start(new_t->ss);
	mux_attach_fd(peer, new_fds[1]);
	new_fds[1] = -1;

	/* Both sessions run on this loop, so polling it without blocking drives the
	 * whole exchange; the bound turns a stalled handshake into a failed check
	 * rather than a hang. */
	enum { MAX_POLLS = 1000 };
	bool established = false;
	bool rejected = false;
	for (int i = 0; i < MAX_POLLS && !established && !rejected; i++) {
		ev_run(new_t->loop, EVRUN_NOWAIT);
		established = mux_state(peer) == MUX_STATE_ESTABLISHED &&
			      mux_state(new_t->ss) == MUX_STATE_ESTABLISHED;
		rejected = mux_state(new_t->ss) == MUX_STATE_CLOSED &&
			   mux_state(peer) == MUX_STATE_SUSPENDED;
	}
	const int transient_fd = mux_fd(new_t->ss);
	const size_t unpins = probe.unpins;
	const enum mux_state old_state = mux_state(old_t->ss);

	mux_close(peer);
	tunnel_close(new_t);
	tunnel_close(old_t);
	(void)close(old_fds[1]);
	dispatcher_destroy(srv.disp);

	/* The refused hand-off was attempted exactly once... */
	T_EXPECT_EQ(unpins, (size_t)1);
	/* ...it left the suspended tunnel to its own resume timeout... */
	T_EXPECT(old_state == MUX_STATE_SUSPENDED);
	/* ...and the peer got a working fresh session on the same transport. */
	if (at_capacity || fail_hello) {
		T_EXPECT(rejected);
		T_EXPECT(!established);
		T_EXPECT(transient_fd < 0);
		T_EXPECT_EQ(srv.session_slots, (size_t)0);
		T_EXPECT_EQ(srv.counters.num_rejected, (uint_least64_t)1);
	} else {
		T_EXPECT(established);
		T_EXPECT(transient_fd >= 0);
	}
#endif /* WITH_THREADS */
}

T_DECLARE_CASE(test_tunnel_resume_handoff_failure_completes_fresh_handshake)
{
	T_CALL_SUBCASE(resume_handoff_capacity, false, false);
}

T_DECLARE_CASE(test_tunnel_resume_handoff_failure_obeys_capacity)
{
	T_CALL_SUBCASE(resume_handoff_capacity, true, false);
}

T_DECLARE_CASE(test_tunnel_capacity_failed_hello_releases_reservation)
{
	T_CALL_SUBCASE(resume_handoff_capacity, false, true);
}

T_DECLARE_CASE(test_tunnel_retries_after_reset_stream_table_allocation_failure)
{
#if !defined(TUNNEL_TEST_WRAP_TABLE_NEW)
	T_SKIPNOW();
#else
	struct server srv = { 0 };
#if WITH_THREADS
	srv.disp = dispatcher_create(4);
	T_CHECK(srv.disp != NULL);
#else
	srv.loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(srv.loop != NULL);
#endif
	const int listener = socket(AF_INET, SOCK_STREAM, 0);
	T_CHECK(listener >= 0);
	const struct sockaddr_in bind_addr = {
		.sin_family = AF_INET,
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	T_CHECK(bind(listener, (const struct sockaddr *)&bind_addr,
		     sizeof(bind_addr)) == 0);
	T_CHECK(listen(listener, 4) == 0);
	union sockaddr_max addr;
	T_CHECK(socket_get_addr(listener, &addr) == 0);
	char target[64];
	T_CHECK(sa_format(target, sizeof(target), &addr.sa) > 0);
	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);
	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = -1,
		.id = g_zero_id,
		.connect_addr = target,
		.cnt = &cnts,
	};
	struct tunnel *const t = tunnel_new(&ctx, &opts);
	T_CHECK(t != NULL);
	mux_session_reset(t->ss);
	const bool reset_table = t->ss->sched.streams == NULL;
	stream_table_failures = 0;
	fail_stream_table_new = true;
	tunnel_reconnect_cb(t->loop, &t->w_reconnect, EV_TIMER);
	fail_stream_table_new = false;
	const bool retry = ev_is_active(&t->w_reconnect);
	const bool unattached =
		t->ss->w_socket.fd == -1 && t->ss->state == SESSION_CLOSED;
	const size_t failures = stream_table_failures;
	tunnel_reconnect_cb(t->loop, &t->w_reconnect, EV_TIMER);
	const bool attached =
		t->ss->state == SESSION_CONNECT && t->ss->w_socket.fd >= 0;
	const uint_least64_t attempts = test_num_reconnects(t);
	tunnel_close(t);
	(void)close(listener);
#if WITH_THREADS
	dispatcher_destroy(srv.disp);
#else
	ev_loop_destroy(srv.loop);
#endif
	T_EXPECT(reset_table);
	T_EXPECT_EQ(failures, (size_t)1);
	T_EXPECT(unattached);
	T_EXPECT(retry);
	T_EXPECT(attached);
	T_EXPECT_EQ(attempts, (uint_least64_t)2);
#endif
}

T_DECLARE_CASE(test_tunnel_reconnect_rearms_after_failed_retry)
{
	struct server srv;
	memset(&srv, 0, sizeof(srv));

#if WITH_THREADS
	srv.disp = dispatcher_create(4);
	T_CHECK(srv.disp != NULL);
#else
	struct ev_loop *const loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(loop != NULL);
	srv.loop = loop;
#endif

	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);

	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.data = NULL,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = -1,
		.id = g_zero_id,
		.connect_addr = "invalid",
		.cnt = &cnts,
	};

	struct tunnel *const t = tunnel_new(&ctx, &opts);
	T_CHECK(t != NULL);

	/* Drive the initial connect and one timer callback directly.  This test
	 * covers the retry re-arm path; no tunnel thread or scheduler timing is
	 * needed to exercise it. */
	tunnel_initial_connect_task(t);
	tunnel_reconnect_cb(t->loop, &t->w_reconnect, EV_TIMER);
	/* The initial dial is not a reconnect; the timer's dial is. */
	const uint_least64_t num_reconnects = test_num_reconnects(t);
	const bool rearmed = ev_is_active(&t->w_reconnect);

	tunnel_close(t);

#if WITH_THREADS
	dispatcher_destroy(srv.disp);
#else
	ev_loop_destroy(loop);
#endif

	T_EXPECT_EQ(num_reconnects, (uint_least64_t)1);
	T_EXPECT(rearmed);
}

/* tunnel_schedule_reconnect jitters every rung by a factor in [0.8, 1.2). */
static bool jittered_from(const double delay, const double rung)
{
	return delay >= rung * 0.8 && delay < rung * 1.2;
}

/* The ladder used to be driven by attempt count alone, so a dial that failed
 * because the local path is gone was paced exactly like one the peer refused:
 * its first rungs put eight attempts in the opening minute, every one of them
 * futile, and on a mobile link every one a radio wakeup.  A connect(2) errno
 * from the no-route family now enters the ladder at its first 15s rung. */
T_DECLARE_CASE(test_tunnel_reconnect_backoff_skips_fast_rungs_when_unreachable)
{
	struct server srv;
	memset(&srv, 0, sizeof(srv));

#if !WITH_THREADS
	struct ev_loop *const loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(loop != NULL);
	srv.loop = loop;
#endif

	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);

	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.data = NULL,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = -1,
		.id = g_zero_id,
		.connect_addr = "invalid",
		.cnt = &cnts,
	};

	/* Deliberately not started: tunnel_new leaves the loop and the backoff
	 * timer initialized, and with no thread behind them the backoff state is
	 * this thread's alone to drive and read. */
	struct tunnel *const t = tunnel_new(&ctx, &opts);
	T_CHECK(t != NULL);

	/* A peer that answers with RST is reachable, so the fast rung stands. */
	tunnel_schedule_reconnect(t, ECONNREFUSED);
	const double refused_delay = t->w_reconnect.repeat;
	const int refused_count = t->reconnect_count;

	static const int no_route[] = { ENETDOWN, ENETUNREACH, EHOSTUNREACH };
	double jumped_delay[ARRAY_SIZE(no_route)];
	int jumped_count[ARRAY_SIZE(no_route)];
	for (size_t i = 0; i < ARRAY_SIZE(no_route); i++) {
		t->reconnect_count = 0;
		tunnel_schedule_reconnect(t, no_route[i]);
		jumped_delay[i] = t->w_reconnect.repeat;
		jumped_count[i] = t->reconnect_count;
	}

	/* Having jumped, the ladder keeps climbing on the next failure instead
	 * of dropping back to the rungs it just skipped. */
	t->reconnect_count = 0;
	tunnel_schedule_reconnect(t, ENETUNREACH);
	tunnel_schedule_reconnect(t, ECONNREFUSED);
	const double next_delay = t->w_reconnect.repeat;
	const int next_count = t->reconnect_count;

	const double fast_rung = tunnel_reconnect_delays[0];
	const double no_route_rung =
		tunnel_reconnect_delays[TUNNEL_RECONNECT_UNREACHABLE_IDX];

	tunnel_close(t);

#if !WITH_THREADS
	ev_loop_destroy(loop);
#endif

	/* TUNNEL_RECONNECT_UNREACHABLE_IDX must still name a rung worth jumping to:
	 * the first one at or above 15s. */
	T_EXPECT(no_route_rung >= 15.0);
	T_EXPECT(
		tunnel_reconnect_delays[TUNNEL_RECONNECT_UNREACHABLE_IDX - 1] <
		15.0);

	T_LOGF("refused: %.3fs (rung %.1fs)", refused_delay, fast_rung);
	T_EXPECT(jittered_from(refused_delay, fast_rung));
	T_EXPECT_EQ(refused_count, 1);

	for (size_t i = 0; i < ARRAY_SIZE(no_route); i++) {
		T_LOGF("errno %d: %.3fs (rung %.1fs)", no_route[i],
		       jumped_delay[i], no_route_rung);
		T_EXPECT(jittered_from(jumped_delay[i], no_route_rung));
		T_EXPECT_EQ(
			jumped_count[i], TUNNEL_RECONNECT_UNREACHABLE_IDX + 1);
	}

	T_EXPECT(next_delay >= no_route_rung * 0.8);
	T_EXPECT_EQ(next_count, TUNNEL_RECONNECT_UNREACHABLE_IDX + 2);
}

/* Only a failure the routing table settles comes back on connect(2) itself; a
 * no-route error raised after the SYN went out arrives asynchronously and
 * reaches the tunnel solely as MUX_EVENT_CLOSED.  While that event carried no
 * errno the ladder had nothing to classify and restarted at 0.2 s, giving the
 * offline case the very burst the synchronous path already avoids. */
T_DECLARE_CASE(test_tunnel_reconnect_backoff_reads_closed_event_errno)
{
	struct server srv;
	memset(&srv, 0, sizeof(srv));

#if !WITH_THREADS
	struct ev_loop *const loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(loop != NULL);
	srv.loop = loop;
#endif

	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);

	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.data = NULL,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = -1,
		.id = g_zero_id,
		.connect_addr = "invalid",
		.cnt = &cnts,
	};

	/* Never started, so the close handler and the backoff state it drives are
	 * this thread's alone; g_conf leaves idle_timeout at 0, which is the mode
	 * that arms the ladder from a close. */
	struct tunnel *const t = tunnel_new(&ctx, &opts);
	T_CHECK(t != NULL);

	tunnel_on_event(
		t, t->ss, MUX_EVENT_CLOSED,
		(union mux_event_data){ .closed.err = ECONNREFUSED });
	const double refused_delay = t->w_reconnect.repeat;
	const int refused_count = t->reconnect_count;

	t->reconnect_count = 0;
	tunnel_on_event(
		t, t->ss, MUX_EVENT_CLOSED,
		(union mux_event_data){ .closed.err = ENETUNREACH });
	const double jumped_delay = t->w_reconnect.repeat;
	const int jumped_count = t->reconnect_count;

	/* A close that names no errno keeps the fast rung: a clean peer FIN or a
	 * timeout says nothing about the path. */
	t->reconnect_count = 0;
	tunnel_on_event(
		t, t->ss, MUX_EVENT_CLOSED, (union mux_event_data){ 0 });
	const double silent_delay = t->w_reconnect.repeat;

	const double fast_rung = tunnel_reconnect_delays[0];
	const double no_route_rung =
		tunnel_reconnect_delays[TUNNEL_RECONNECT_UNREACHABLE_IDX];

	tunnel_close(t);

#if !WITH_THREADS
	ev_loop_destroy(loop);
#endif

	T_LOGF("refused: %.3fs | unreachable: %.3fs | silent: %.3fs",
	       refused_delay, jumped_delay, silent_delay);
	T_EXPECT(jittered_from(refused_delay, fast_rung));
	T_EXPECT_EQ(refused_count, 1);
	T_EXPECT(jittered_from(jumped_delay, no_route_rung));
	T_EXPECT_EQ(jumped_count, TUNNEL_RECONNECT_UNREACHABLE_IDX + 1);
	T_EXPECT(jittered_from(silent_delay, fast_rung));
}

/* A resume attempt that fails leaves the session SUSPENDED and emits no
 * MUX_EVENT_CLOSED, so its MUX_EVENT_CONNECT_FAILED is the only signal that
 * paces the next attempt: it must arm the backoff ladder with the attempt's
 * errno.  A CONNECT_FAILED on a session that closed must not, since the CLOSED
 * that follows it schedules the retry itself. */
T_DECLARE_CASE(test_tunnel_reconnect_backoff_after_failed_resume_attempt)
{
	struct server srv;
	memset(&srv, 0, sizeof(srv));

#if !WITH_THREADS
	struct ev_loop *const loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(loop != NULL);
	srv.loop = loop;
#endif

	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);

	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.data = NULL,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = -1,
		.id = g_zero_id,
		.connect_addr = "invalid",
		.cnt = &cnts,
	};

	/* Never started, so the session and the backoff state are this
	 * thread's alone. */
	struct tunnel *const t = tunnel_new(&ctx, &opts);
	T_CHECK(t != NULL);

	t->ss->state = SESSION_CLOSED;
	PUB_STORE(t->ss->_pub_state, SESSION_CLOSED);
	tunnel_on_event(
		t, t->ss, MUX_EVENT_CONNECT_FAILED,
		(union mux_event_data){ .connect_failed.err = ECONNREFUSED });
	const bool armed_on_close = ev_is_active(&t->w_reconnect);
	const int close_count = t->reconnect_count;

	t->ss->state = SESSION_SUSPENDED;
	PUB_STORE(t->ss->_pub_state, SESSION_SUSPENDED);
	tunnel_on_event(
		t, t->ss, MUX_EVENT_CONNECT_FAILED,
		(union mux_event_data){ .connect_failed.err = ENETUNREACH });
	const bool armed = ev_is_active(&t->w_reconnect);
	const double delay = t->w_reconnect.repeat;
	const int count = t->reconnect_count;

	t->ss->state = SESSION_CLOSED;
	PUB_STORE(t->ss->_pub_state, SESSION_CLOSED);
	tunnel_close(t);

#if !WITH_THREADS
	ev_loop_destroy(loop);
#endif

	const double no_route_rung =
		tunnel_reconnect_delays[TUNNEL_RECONNECT_UNREACHABLE_IDX];
	T_LOGF("suspended: armed=%d delay=%.3fs count=%d", armed, delay, count);
	T_EXPECT(!armed_on_close);
	T_EXPECT_EQ(close_count, 0);
	T_EXPECT(armed);
	T_EXPECT(jittered_from(delay, no_route_rung));
	T_EXPECT_EQ(count, TUNNEL_RECONNECT_UNREACHABLE_IDX + 1);
}

/* An on-demand tunnel's idle close runs the graceful shutdown exchange, so the
 * session sits in CLOSING until the peer answers.  A local connection arriving
 * then cannot be served and the session cannot take a new fd yet; the demand
 * must still redial once the close completes rather than being lost, or the
 * next connection meets a closed session with no dial under way.  The
 * connection itself is the first one after idle, so it waits for that redial
 * like any other: parked through the close and the dial, closed only once the
 * attempt ends without a session. */
T_DECLARE_CASE(test_tunnel_on_demand_redials_after_close_in_flight)
{
	struct sockaddr_in laddr;
	memset(&laddr, 0, sizeof(laddr));
	laddr.sin_family = AF_INET;
	laddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	laddr.sin_port = 0;
	const int lfd = socket(AF_INET, SOCK_STREAM, 0);
	T_CHECK(lfd >= 0);
	T_CHECK(bind(lfd, (struct sockaddr *)&laddr, sizeof(laddr)) == 0);
	T_CHECK(listen(lfd, 1) == 0);
	socklen_t laddrlen = sizeof(laddr);
	T_CHECK(getsockname(lfd, (struct sockaddr *)&laddr, &laddrlen) == 0);
	char connect_addr[32];
	(void)snprintf(
		connect_addr, sizeof(connect_addr), "127.0.0.1:%" PRIu16,
		ntohs(laddr.sin_port));

	struct server srv;
	memset(&srv, 0, sizeof(srv));
#if !WITH_THREADS
	struct ev_loop *const loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(loop != NULL);
	srv.loop = loop;
#endif
	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);

	struct mux_session_config conf = g_conf;
	conf.idle_timeout = 1;
	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.data = NULL,
		.mux_conf = &conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = -1,
		.id = g_zero_id,
		.connect_addr = connect_addr,
		.cnt = &cnts,
	};
	/* Never started: the session and its close handler are this thread's
	 * alone, so the states can be set directly. */
	struct tunnel *const t = tunnel_new(&ctx, &opts);
	T_CHECK(t != NULL);

	int local[2];
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, local) == 0);
	t->ss->state = SESSION_CLOSING;
	PUB_STORE(t->ss->_pub_state, SESSION_CLOSING);
	(void)tunnel_open_fd(t, local[0], NULL);
	struct pollfd lpfd = { .fd = local[1], .events = POLLIN };
	const bool parked = t->park_head != NULL && poll(&lpfd, 1, 0) == 0;
	/* A lifecycle event while still closing must not give up on it. */
	tunnel_settle_parked(t);
	const bool parked_through_close =
		t->park_head != NULL && poll(&lpfd, 1, 0) == 0;
	struct pollfd pfd = { .fd = lfd, .events = POLLIN };
	const bool dialed_while_closing = poll(&pfd, 1, 0) > 0;

	/* The close completes. */
	t->ss->state = SESSION_CLOSED;
	PUB_STORE(t->ss->_pub_state, SESSION_CLOSED);
	tunnel_on_event(
		t, t->ss, MUX_EVENT_CLOSED, (union mux_event_data){ 0 });
	const enum mux_state after_closed = mux_state(t->ss);
	const bool dialed = poll(&pfd, 1, 5000) > 0;
	if (dialed) {
		const int cfd = accept(lfd, NULL, NULL);
		if (cfd >= 0) {
			(void)close(cfd);
		}
	}
	tunnel_settle_parked(t);
	const bool parked_through_dial =
		t->park_head != NULL && poll(&lpfd, 1, 0) == 0;

	/* One-shot: a later close with no new demand behind it stays down
	 * until the next connection asks for the tunnel. */
	t->ss->state = SESSION_CLOSED;
	PUB_STORE(t->ss->_pub_state, SESSION_CLOSED);
	tunnel_on_event(
		t, t->ss, MUX_EVENT_CLOSED, (union mux_event_data){ 0 });
	const bool redialed_again = poll(&pfd, 1, 0) > 0;
	/* That attempt ended without a session: the parked connection is closed. */
	tunnel_settle_parked(t);
	char byte;
	const bool closed_after_attempt = t->park_head == NULL &&
					  poll(&lpfd, 1, 0) > 0 &&
					  read(local[1], &byte, 1) == 0;
	(void)close(local[1]);

	tunnel_close(t);
	(void)close(lfd);
#if !WITH_THREADS
	ev_loop_destroy(loop);
#endif

	T_EXPECT(parked);
	T_EXPECT(parked_through_close);
	T_EXPECT(!dialed_while_closing);
	T_EXPECT_EQ(after_closed, MUX_STATE_CONNECT);
	T_EXPECT(dialed);
	T_EXPECT(parked_through_dial);
	T_EXPECT(!redialed_again);
	T_EXPECT(closed_after_attempt);
}

#if WITH_TLS
T_DECLARE_CASE(test_tunnel_reload_clears_tls_context_for_next_connection)
{
	static const unsigned char key[TLS_PSK_MIN_LEN] = { 1 };
	const struct tls_config tls_conf = { .psk = key,
					     .psk_len = sizeof(key) };
	struct tls_context *const original = tls_ctx_client(&tls_conf);
	T_CHECK(original != NULL);
	struct server srv = { 0 };
#if !WITH_THREADS
	srv.loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(srv.loop != NULL);
#endif
	const struct tunnel_session_counters cnt =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);
	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.mux_conf = &g_conf,
		.fd = -1,
		.id = g_zero_id,
		.connect_addr = "127.0.0.1:1",
		.cnt = &cnt,
		.tlsctx = original,
	};
	struct tunnel *const t = tunnel_new(&ctx, &opts);
	T_CHECK(t != NULL);
	struct tls_connection *const live = tls_client(original, -1);
	T_CHECK(live != NULL);
	const struct tls_callback callback = { 0 };
	tls_set_callback(live, &callback);
	t->ss->wire.tlsconn = live;
	struct tunnel_reload_opts reload = { .conf = g_conf };
	/* An omitted replacement preserves the context, including callers that
	 * only reload socket/session options. */
	tunnel_reload(t, &reload);
#if WITH_THREADS
	dispatcher_tick(t->disp);
#endif
	const bool preserved =
		t->tlsctx == original && t->ss->wire.tlsctx == original;
	/* Existing callers supplying a non-NULL handle still transfer it without
	 * having to set the new flag. */
	reload.tlsctx = tls_ctx_client(&tls_conf);
	T_CHECK(reload.tlsctx != NULL);
	tunnel_reload(t, &reload);
#if WITH_THREADS
	dispatcher_tick(t->disp);
#endif
	const bool adopted = t->tlsctx == reload.tlsctx &&
			     t->ss->wire.tlsctx == reload.tlsctx;
	/* Clearing twice is safe, and neither replacement changes the active
	 * connection whose credentials it already owns. */
	reload.tlsctx = NULL;
	reload.update_tlsctx = true;
	bool cleared = true;
	bool live_preserved = true;
	for (int i = 0; i < 2; i++) {
		tunnel_reload(t, &reload);
#if WITH_THREADS
		dispatcher_tick(t->disp);
#endif
		cleared = cleared && t->tlsctx == NULL &&
			  t->ss->wire.tlsctx == NULL;
		live_preserved = live_preserved && t->ss->wire.tlsconn == live;
	}
	/* The old connection still works after both context handles were freed;
	 * once it is gone, the next connection takes the plaintext path. */
	const enum tls_error handshake = tls_handshake(live);
	mux_wire_conn_free(t->ss);
	const bool next_plain =
		mux_wire_tls_start(t->ss) && t->ss->wire.tlsconn == NULL;
	tunnel_close(t);
#if !WITH_THREADS
	ev_loop_destroy(srv.loop);
#endif
	T_EXPECT(preserved);
	T_EXPECT(adopted);
	T_EXPECT(cleared);
	T_EXPECT(live_preserved);
	T_EXPECT(
		handshake == TLS_ERROR_WANT_READ ||
		handshake == TLS_ERROR_WANT_WRITE);
	T_EXPECT(next_plain);
}
#endif /* WITH_TLS */

/* tunnel.h documents update_connect_addr with a NULL address as "clears and
 * disables reconnect", but reload_task only cleared it -- a backoff timer armed
 * before the reload then fired into tunnel_do_connect with no address, and that
 * is the one reconnect entry point with no NULL guard, so resolve_addr walked
 * into strlen(NULL). Drive exactly the documented usage: arm the reconnect
 * timer, clear the address through reload_apply, then verify the timer is gone
 * and that a tick already due when the reload ran dials nothing. */
T_DECLARE_CASE(test_tunnel_reload_null_addr_disables_reconnect)
{
	struct server srv;
	memset(&srv, 0, sizeof(srv));

#if WITH_THREADS
	srv.disp = dispatcher_create(4);
	T_CHECK(srv.disp != NULL);
#else
	struct ev_loop *const loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(loop != NULL);
	srv.loop = loop;
#endif

	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);
	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.data = NULL,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = -1,
		.id = g_zero_id,
		.connect_addr = "invalid",
		.cnt = &cnts,
	};

	struct tunnel *const t = tunnel_new(&ctx, &opts);
	T_CHECK(t != NULL);
	/* Let the initial connect fail and arm the backoff timer directly.  The
	 * tunnel.c white-box inclusion makes the timer state deterministic without
	 * starting a worker thread. */
	tunnel_initial_connect_task(t);
	const bool armed = ev_is_active(&t->w_reconnect);

	/* The documented "clears and disables reconnect" form. */
	struct reload_arg *const reload = calloc(1, sizeof(*reload));
	T_CHECK(reload != NULL);
	*reload = (struct reload_arg){
		.t = t,
		.ss = t->ss,
		.conf = g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.update_connect_addr = true,
	};
	tunnel_psk_update_begin(reload->t);
	reload_apply(reload);
	free(reload);
	/* Verify that reload_apply stopped the pending timer rather than relying on
	 * elapsed wall time to let a surviving timer fire. */
	const bool timer_stopped = !ev_is_active(&t->w_reconnect);
	/* A tick that was already due when the reload ran still reaches the
	 * callback: model it directly.  It must neither dial the cleared address
	 * nor schedule another attempt. */
	const uint_least64_t before = test_num_reconnects(t);
	tunnel_reconnect_cb(t->loop, &t->w_reconnect, EV_TIMER);
	const uint_least64_t after = test_num_reconnects(t);
	const bool rearmed = ev_is_active(&t->w_reconnect);
	const int fd_after_tick = mux_fd(t->ss);

	tunnel_close(t);

#if WITH_THREADS
	dispatcher_destroy(srv.disp);
#else
	ev_loop_destroy(loop);
#endif

	T_EXPECT(armed);
	T_EXPECT(timer_stopped);
	/* The late tick dialed nothing and left reconnect disabled. */
	T_EXPECT_EQ(after, before);
	T_EXPECT(!rearmed);
	T_EXPECT_EQ(fd_after_tick, -1);
}

/* num_reconnects counts dials, not schedulings: a backoff that a shutdown or a
 * reload-disabled reconnect cancels before it fires never dialed anything. */
T_DECLARE_CASE(test_tunnel_reconnect_count_skips_canceled_backoff)
{
	struct server srv;
	memset(&srv, 0, sizeof(srv));

#if WITH_THREADS
	srv.disp = dispatcher_create(4);
	T_CHECK(srv.disp != NULL);
#else
	struct ev_loop *const loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(loop != NULL);
	srv.loop = loop;
#endif

	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);
	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.data = NULL,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = -1,
		.id = g_zero_id,
		.connect_addr = "invalid",
		.cnt = &cnts,
	};

	/* Canceled by tunnel_shutdown's task. */
	struct tunnel *const t_shut = tunnel_new(&ctx, &opts);
	T_CHECK(t_shut != NULL);
	tunnel_initial_connect_task(t_shut);
	const bool shut_armed = ev_is_active(&t_shut->w_reconnect);
	task_shutdown(t_shut);
	const bool shut_stopped = !ev_is_active(&t_shut->w_reconnect);
	const uint_least64_t shut_count = test_num_reconnects(t_shut);
	tunnel_close(t_shut);

	/* Canceled by a reload that disables reconnect. */
	struct tunnel *const t_reload = tunnel_new(&ctx, &opts);
	T_CHECK(t_reload != NULL);
	tunnel_initial_connect_task(t_reload);
	const bool reload_armed = ev_is_active(&t_reload->w_reconnect);
	struct reload_arg *const reload = calloc(1, sizeof(*reload));
	T_CHECK(reload != NULL);
	*reload = (struct reload_arg){
		.t = t_reload,
		.ss = t_reload->ss,
		.conf = g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.disable_reconnect = true,
	};
	tunnel_psk_update_begin(reload->t);
	reload_apply(reload);
	free(reload);
	const bool reload_stopped = !ev_is_active(&t_reload->w_reconnect);
	const uint_least64_t reload_count = test_num_reconnects(t_reload);
	tunnel_close(t_reload);

#if WITH_THREADS
	dispatcher_destroy(srv.disp);
#else
	ev_loop_destroy(loop);
#endif

	T_EXPECT(shut_armed);
	T_EXPECT(shut_stopped);
	T_EXPECT_EQ(shut_count, (uint_least64_t)0);
	T_EXPECT(reload_armed);
	T_EXPECT(reload_stopped);
	T_EXPECT_EQ(reload_count, (uint_least64_t)0);
}

/* An idle_timeout tunnel has no backoff timer after a close: the next local
 * connection redials it from tunnel_open_fd, and that dial is a reconnect like
 * any other. */
T_DECLARE_CASE(test_tunnel_reconnect_count_includes_demand_redial)
{
	struct sockaddr_in laddr;
	memset(&laddr, 0, sizeof(laddr));
	laddr.sin_family = AF_INET;
	laddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	laddr.sin_port = 0;
	const int lfd = socket(AF_INET, SOCK_STREAM, 0);
	T_CHECK(lfd >= 0);
	T_CHECK(bind(lfd, (struct sockaddr *)&laddr, sizeof(laddr)) == 0);
	T_CHECK(listen(lfd, 4) == 0);
	socklen_t laddrlen = sizeof(laddr);
	T_CHECK(getsockname(lfd, (struct sockaddr *)&laddr, &laddrlen) == 0);
	char connect_addr[32];
	(void)snprintf(
		connect_addr, sizeof(connect_addr), "127.0.0.1:%" PRIu16,
		ntohs(laddr.sin_port));

	struct server srv;
	memset(&srv, 0, sizeof(srv));

#if WITH_THREADS
	srv.disp = dispatcher_create(4);
	T_CHECK(srv.disp != NULL);
#else
	struct ev_loop *const loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(loop != NULL);
	srv.loop = loop;
#endif

	struct mux_session_config conf = g_conf;
	conf.idle_timeout = 60;
	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);
	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.data = NULL,
		.mux_conf = &conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = -1,
		.id = g_zero_id,
		.connect_addr = connect_addr,
		.cnt = &cnts,
	};

	/* Never started, so its loop is this thread's to drive. */
	struct tunnel *const t = tunnel_new(&ctx, &opts);
	T_CHECK(t != NULL);

	/* Initial dial; the listener takes it and hangs up, which closes the
	 * session with no backoff armed (idle_timeout mode). */
	tunnel_initial_connect_task(t);
	struct pollfd pfd = { .fd = lfd, .events = POLLIN };
	const bool first_ready = poll(&pfd, 1, 5000) > 0;
	if (first_ready) {
		const int cfd = accept(lfd, NULL, NULL);
		if (cfd >= 0) {
			(void)close(cfd);
		}
	}
	bool timed_out = false;
	ev_timer tw;
	tw.data = &timed_out;
	ev_timer_init(&tw, reconnect_timeout_cb, 10.0, 0.0);
	ev_timer_start(t->loop, &tw);
	while (!timed_out && first_ready &&
	       mux_state(t->ss) != MUX_STATE_CLOSED &&
	       mux_state(t->ss) != MUX_STATE_SUSPENDED) {
		ev_run(t->loop, EVRUN_ONCE);
	}
	ev_timer_stop(t->loop, &tw);
	const bool closed = !timed_out && first_ready;
	const bool unarmed = !ev_is_active(&t->w_reconnect);
	const uint_least64_t before = test_num_reconnects(t);

	/* A local connection arrives: no session to open it on, so it is closed
	 * and the tunnel redials. */
	int sp[2];
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
	(void)tunnel_open_fd(t, sp[1], NULL);
	(void)close(sp[0]);
	pfd = (struct pollfd){ .fd = lfd, .events = POLLIN };
	const bool redialed = poll(&pfd, 1, 5000) > 0;
	const uint_least64_t after = test_num_reconnects(t);

	tunnel_close(t);
	(void)close(lfd);

#if WITH_THREADS
	dispatcher_destroy(srv.disp);
#else
	ev_loop_destroy(loop);
#endif

	T_EXPECT(closed);
	T_EXPECT(unarmed);
	T_EXPECT_EQ(before, (uint_least64_t)0);
	T_EXPECT(redialed);
	T_EXPECT_EQ(after, (uint_least64_t)1);
}

T_DECLARE_CASE(test_tunnel_reconnect_on_transport_lost)
{
	/* MUX_EVENT_CLOSED must schedule a reconnect even with no relay on_event
	 * callback — a regression where tunnel_on_event was not registered when
	 * cb->on_event was NULL. */
	struct sockaddr_in laddr;
	memset(&laddr, 0, sizeof(laddr));
	laddr.sin_family = AF_INET;
	laddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	laddr.sin_port = 0;
	const int lfd = socket(AF_INET, SOCK_STREAM, 0);
	T_CHECK(lfd >= 0);
	T_CHECK(bind(lfd, (struct sockaddr *)&laddr, sizeof(laddr)) == 0);
	T_CHECK(listen(lfd, 1) == 0);
	T_CHECK(socket_set_nonblock(lfd) == 0);
	socklen_t laddrlen = sizeof(laddr);
	T_CHECK(getsockname(lfd, (struct sockaddr *)&laddr, &laddrlen) == 0);
	char connect_addr[32];
	(void)snprintf(
		connect_addr, sizeof(connect_addr), "127.0.0.1:%" PRIu16,
		ntohs(laddr.sin_port));

	struct server srv;
	memset(&srv, 0, sizeof(srv));

#if WITH_THREADS
	srv.disp = dispatcher_create(4);
	T_CHECK(srv.disp != NULL);
#else
	struct ev_loop *const loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(loop != NULL);
	srv.loop = loop;
#endif

	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);

	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.data = NULL,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = -1,
		.id = g_zero_id,
		.connect_addr = connect_addr,
		.cnt = &cnts,
	};

	struct tunnel *const t = tunnel_new(&ctx, &opts);
	T_CHECK(t != NULL);
	T_CHECK(tunnel_start(t));

	/* Accept the initial connection and immediately close it. */
	bool accept_ready;
	{
#if !WITH_THREADS
		accept_ready = wait_for_listener(srv.loop, lfd, 1.0);
		if (accept_ready) {
			const int cfd = accept(lfd, NULL, NULL);
			accept_ready = cfd >= 0;
			if (cfd >= 0) {
				(void)close(cfd);
			}
		}
#else /* WITH_THREADS */
		struct pollfd pfd = { .fd = lfd, .events = POLLIN };
		accept_ready = poll(&pfd, 1, 1000) > 0;
		/* Wait for readiness rather than assuming the worker has
		 * connected already. The nonblocking listener also bounds accept
		 * if the pending connection disappears after poll returns. */
		if (accept_ready) {
			const int cfd = accept(lfd, NULL, NULL);
			if (cfd >= 0) {
				(void)close(cfd);
			}
		}
#endif /* WITH_THREADS */
	}

	/* MUX_EVENT_CLOSED fires: tunnel_on_event schedules a reconnect.  Observe
	 * the next TCP connection directly rather than polling the tunnel's stats
	 * with scheduler-dependent sleeps. */
	bool reconnected = false;
#if WITH_THREADS
	struct pollfd reconnect_pfd = { .fd = lfd, .events = POLLIN };
	if (poll(&reconnect_pfd, 1, 10000) > 0) {
		const int cfd = accept(lfd, NULL, NULL);
		if (cfd >= 0) {
			(void)close(cfd);
			reconnected = test_num_reconnects(t) >= 1;
		}
	}
#else /* !WITH_THREADS */
	reconnected = wait_for_reconnects(srv.loop, t, 1);
#endif /* WITH_THREADS */
	(void)close(lfd);

	tunnel_close(t);

#if WITH_THREADS
	dispatcher_destroy(srv.disp);
#else
	ev_loop_destroy(loop);
#endif
	T_EXPECT(accept_ready);
	T_EXPECT(reconnected);
}

T_DECLARE_CASE(test_tunnel_reconnect_after_connect_timeout)
{
	/* connect_timeout must cover the whole CONNECT+HANDSHAKE phase: the
	 * server accepts TCP but never sends the hello, so the timeout fires,
	 * delivers MUX_EVENT_CLOSED, and drives backoff.  Asserts >= 2 reconnects. */
	struct sockaddr_in laddr;
	memset(&laddr, 0, sizeof(laddr));
	laddr.sin_family = AF_INET;
	laddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	laddr.sin_port = 0;
	const int lfd = socket(AF_INET, SOCK_STREAM, 0);
	T_CHECK(lfd >= 0);
	T_CHECK(bind(lfd, (struct sockaddr *)&laddr, sizeof(laddr)) == 0);
	T_CHECK(listen(lfd, 4) == 0);
	socklen_t laddrlen = sizeof(laddr);
	T_CHECK(getsockname(lfd, (struct sockaddr *)&laddr, &laddrlen) == 0);
	char connect_addr[32];
	(void)snprintf(
		connect_addr, sizeof(connect_addr), "127.0.0.1:%" PRIu16,
		ntohs(laddr.sin_port));
	{
		const int flags = fcntl(lfd, F_GETFL, 0);
		T_CHECK(flags >= 0);
		T_CHECK(fcntl(lfd, F_SETFL, flags | O_NONBLOCK) == 0);
	}

	struct server srv;
	memset(&srv, 0, sizeof(srv));

#if WITH_THREADS
	srv.disp = dispatcher_create(4);
	T_CHECK(srv.disp != NULL);
#else
	struct ev_loop *const loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(loop != NULL);
	srv.loop = loop;
#endif

	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);

	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.data = NULL,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = -1,
		.id = g_zero_id,
		.connect_addr = connect_addr,
		.cnt = &cnts,
	};

	struct tunnel *const t = tunnel_new(&ctx, &opts);
	T_CHECK(t != NULL);
	T_CHECK(tunnel_start(t));

	/* Accept and hold incoming connections without replying; connect_timeout
	 * (1 s) fires, triggering MUX_EVENT_CLOSED and reconnect backoff. */
	int held_fds[8];
	int num_held = 0;
	bool ok = false;
#if WITH_THREADS
	/* Each accepted connection is held until connect_timeout fires.  The third
	 * listener event proves that two timeout-driven reconnects were scheduled,
	 * without polling a shared counter or sleeping between attempts. */
	while (num_held < 3) {
		struct pollfd pfd = { .fd = lfd, .events = POLLIN };
		if (poll(&pfd, 1, 10000) <= 0) {
			break;
		}
		const int cfd = accept(lfd, NULL, NULL);
		if (cfd < 0) {
			break;
		}
		if (num_held < (int)ARRAY_SIZE(held_fds)) {
			held_fds[num_held++] = cfd;
		} else {
			(void)close(cfd);
		}
	}
	ok = num_held >= 3 && test_num_reconnects(t) >= 2;
#else /* !WITH_THREADS */
	{
		/* Drive the event loop one event at a time; accept between steps so
		 * each TCP connect is captured before the next timer fires.  The
		 * 10-second guard prevents an infinite hang if connect_timeout or
		 * the reconnect timer never fires. */
		bool timed_out = false;
		ev_timer tw;
		tw.data = &timed_out;
		ev_timer_init(&tw, reconnect_timeout_cb, 10.0, 0.0);
		ev_timer_start(srv.loop, &tw);
		while (!timed_out && test_num_reconnects(t) < 2) {
			const int cfd = accept(lfd, NULL, NULL);
			if (cfd >= 0) {
				if (num_held < (int)ARRAY_SIZE(held_fds)) {
					held_fds[num_held++] = cfd;
				} else {
					(void)close(cfd);
				}
			}
			ev_run(srv.loop, EVRUN_ONCE);
		}
		ev_timer_stop(srv.loop, &tw);
		ok = !timed_out && test_num_reconnects(t) >= 2;
	}
#endif /* WITH_THREADS */
	/* ok was captured above while the tunnel thread was live; join the thread
	 * via tunnel_close and release the fixture before asserting, so a failed
	 * assertion cannot longjmp out with the thread still running. */
	tunnel_close(t);

	for (int i = 0; i < num_held; i++) {
		(void)close(held_fds[i]);
	}
	(void)close(lfd);

#if WITH_THREADS
	dispatcher_destroy(srv.disp);
#else
	ev_loop_destroy(loop);
#endif

	T_EXPECT(ok);
}

T_DECLARE_CASE(test_tunnel_stream_connect_applies_notsent_lowat)
{
#if !WITH_TCP_NOTSENT_LOWAT
	(void)_t_;
	T_SKIPNOW();
#else
	struct sockaddr_in laddr;
	memset(&laddr, 0, sizeof(laddr));
	laddr.sin_family = AF_INET;
	laddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	laddr.sin_port = 0;
	const int lfd = socket(AF_INET, SOCK_STREAM, 0);
	T_CHECK(lfd >= 0);
	T_CHECK(bind(lfd, (struct sockaddr *)&laddr, sizeof(laddr)) == 0);
	T_CHECK(listen(lfd, 1) == 0);
	socklen_t laddrlen = sizeof(laddr);
	T_CHECK(getsockname(lfd, (struct sockaddr *)&laddr, &laddrlen) == 0);
	const int lfd_flags = fcntl(lfd, F_GETFL, 0);
	T_CHECK(lfd_flags >= 0);
	T_CHECK(fcntl(lfd, F_SETFL, lfd_flags | O_NONBLOCK) == 0);
	char forward_addr[32];
	(void)snprintf(
		forward_addr, sizeof(forward_addr), "127.0.0.1:%" PRIu16,
		ntohs(laddr.sin_port));

	struct server srv;
	memset(&srv, 0, sizeof(srv));
#if !WITH_THREADS
	struct ev_loop *const loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(loop != NULL);
	srv.loop = loop;
#endif
	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);
	struct conf_socket_opts local_socket = g_local_socket;
	local_socket.tcp_notsent_lowat = 12345;
	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.data = NULL,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = local_socket,
		.fd = -1,
		.id = g_zero_id,
		.forward_addr = forward_addr,
		.cnt = &cnts,
	};

	struct tunnel *const t = tunnel_new(&ctx, &opts);
	T_CHECK(t != NULL);
	struct mux_stream *const stream = mux_stream_new(t->ss, 2, false);
	T_CHECK(stream != NULL);

	const bool accepted = tunnel_on_accept(t, t->ss, stream);
	const int stream_fd = stream->socket.w_io.fd;
	const int accepted_fd = accept(lfd, NULL, NULL);
	int lowat = 0;
	socklen_t lowat_len = sizeof(lowat);
	const bool option_read =
		accepted && stream_fd >= 0 &&
		getsockopt(
			stream_fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &lowat,
			&lowat_len) == 0;

	mux_stream_free(stream);
	tunnel_close(t);
	if (accepted_fd >= 0) {
		(void)close(accepted_fd);
	}
	(void)close(lfd);
#if !WITH_THREADS
	ev_loop_destroy(loop);
#endif

	T_EXPECT(accepted);
	T_EXPECT(option_read);
	if (option_read) {
		T_EXPECT_EQ(lowat, local_socket.tcp_notsent_lowat);
	}
#endif /* WITH_TCP_NOTSENT_LOWAT */
}

T_DECLARE_CASE(test_tunnel_state_returns_connecting_after_new)
{
	/* Freshly created outbound tunnel (fd=-1, not started) must report
	 * MUX_STATE_CONNECT. */
	struct server srv;
	memset(&srv, 0, sizeof(srv));

#if !WITH_THREADS
	struct ev_loop *const loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(loop != NULL);
	srv.loop = loop;
#endif

	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);

	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.data = NULL,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = -1,
		.id = g_zero_id,
		.cnt = &cnts,
	};

	struct tunnel *const t = tunnel_new(&ctx, &opts);
	T_CHECK(t != NULL);

	/* Capture the state before teardown frees the tunnel. */
	const enum mux_state state = tunnel_state(t);

	tunnel_close(t);

#if !WITH_THREADS
	ev_loop_destroy(loop);
#endif

	T_EXPECT_EQ(state, (enum mux_state)MUX_STATE_CONNECT);
}

T_DECLARE_CASE(test_tunnel_stats_initial_zero)
{
	/* All stream/traffic counters must be zero after tunnel_new()
	 * and before tunnel_start(). */
	struct server srv;
	memset(&srv, 0, sizeof(srv));

#if !WITH_THREADS
	struct ev_loop *const loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(loop != NULL);
	srv.loop = loop;
#endif

	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);

	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.data = NULL,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = -1,
		.id = g_zero_id,
		.cnt = &cnts,
	};

	struct tunnel *const t = tunnel_new(&ctx, &opts);
	T_CHECK(t != NULL);

	/* tunnel_stats snapshots into the local stats, so it is safe to tear the
	 * tunnel down before asserting on the captured copy. */
	struct tunnel_stats stats;
	/* A writer publishes the count after storing a sample. Simulate a
	 * store beyond the captured count and reuse a nonzero destination. */
	const size_t last = ARRAY_SIZE(t->stream_establish_ns) - 1;
	TPUB_STORE(t->stream_establish_ns[0], 99);
	memset(stats.stream_establish_ns, 1, sizeof(stats.stream_establish_ns));
	tunnel_stats(t, &stats);
	const int_least64_t empty_first = stats.stream_establish_ns[0];
	handle_stream_established(t, 42);
	TPUB_STORE(t->stream_establish_ns[1], 99);
	tunnel_stats(t, &stats);
	const int_least64_t first = stats.stream_establish_ns[0];
	const int_least64_t next = stats.stream_establish_ns[1];
	const int_least64_t tail = stats.stream_establish_ns[last];
	for (size_t i = 1; i <= last + 1; i++) {
		handle_stream_established(t, (int_fast64_t)i);
	}
	tunnel_stats(t, &stats);

	tunnel_close(t);

#if !WITH_THREADS
	ev_loop_destroy(loop);
#endif

	T_EXPECT_EQ(empty_first, (int_least64_t)0);
	T_EXPECT_EQ(first, (int_least64_t)42);
	T_EXPECT_EQ(next, (int_least64_t)0);
	T_EXPECT_EQ(tail, (int_least64_t)0);
	T_EXPECT_EQ(stats.stream_establish_ns[0], (int_least64_t)(last + 1));
	T_EXPECT_EQ(stats.stream_establish_ns[last], (int_least64_t)last);
	T_EXPECT_EQ(stats.num_streams, (size_t)0);
	T_EXPECT_EQ(stats.num_stream_opened, (uint_least64_t)0);
	T_EXPECT_EQ(stats.byt_mux_recv, (uint_least64_t)0);
	T_EXPECT_EQ(stats.byt_mux_sent, (uint_least64_t)0);
	T_EXPECT_EQ(stats.num_reconnects, (uint_least64_t)0);
	T_EXPECT_EQ(stats.num_rst_sent, (uint_least64_t)0);
	T_EXPECT_EQ(stats.num_rst_recv, (uint_least64_t)0);
	T_EXPECT_EQ(stats.num_stream_errors, (uint_least64_t)0);
	T_EXPECT_EQ(stats.recv_buffered_bytes, (size_t)0);
	T_EXPECT_EQ(stats.send_buffered_frames, (size_t)0);
	T_EXPECT_EQ(stats.unacked_frames, (size_t)0);
}

T_DECLARE_CASE(test_tunnel_open_stream_burst_not_dropped)
{
#if !WITH_THREADS
	(void)_t_;
	/* Without threads tunnel_open_stream opens inline; there is no bounded task
	 * ring to overflow, so the drop this pins cannot occur. */
	T_SKIPNOW();
#else
	/* A burst of concurrent opens larger than the tunnel's task-ring capacity
	 * (16) must not drop any accepted connection.  Create an accepted tunnel but
	 * do NOT start its thread, so nothing drains the queue, then hand it a burst
	 * well above the ring capacity and confirm every accepted connection is
	 * still open (held for later service), not closed.  Pre-fix, each open was
	 * posted onto the 16-slot ring and the fd was closed once the ring filled,
	 * dropping the burst's tail; the peer end then saw EOF. */
	enum { BURST = 64 };
	struct server srv;
	memset(&srv, 0, sizeof(srv));
	srv.disp = dispatcher_create(4);
	T_CHECK(srv.disp != NULL);

	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);

	int tpair[2];
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, tpair) == 0);
	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.data = NULL,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = tpair[0],
		.id = g_zero_id,
		.cnt = &cnts,
	};
	struct tunnel *const t = tunnel_new(&ctx, &opts);
	T_CHECK(t != NULL);
	(void)close(tpair[1]);

	/* ours[] is the end we keep (to observe closure); sp[1] is handed to the
	 * tunnel, which now owns and eventually closes it. */
	int ours[BURST];
	int made = 0;
	for (; made < BURST; made++) {
		int sp[2];
		if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0) {
			break;
		}
		ours[made] = sp[0];
		tunnel_open_stream(t, sp[1]);
	}

	/* Probe every handed-off connection via the retained peer while the tunnel
	 * is still live -- immune to fd-number reuse, unlike probing the handed-off
	 * descriptor directly.  A closed (dropped) peer reads EOF (recv == 0); a
	 * held one would block, so recv returns -1/EAGAIN. */
	int dropped = 0;
	for (int i = 0; i < made; i++) {
		char b;
		if (recv(ours[i], &b, 1, MSG_DONTWAIT) == 0) {
			dropped++;
		}
	}

	tunnel_close(t); /* flushes and closes any still-queued opens */
	for (int i = 0; i < made; i++) {
		(void)close(ours[i]);
	}
	dispatcher_destroy(srv.disp);

	/* The whole burst was issued, and none of it was dropped. */
	T_EXPECT_EQ(made, (int)BURST);
	T_EXPECT_EQ(dropped, 0);
#endif /* WITH_THREADS */
}

/* The owner side of a relay: the events on_event received, in order. */
struct relay_probe {
	enum mux_event events[4];
	size_t num_events;
	size_t num_closed;
	int closed_error;
};

static void relay_probe_on_event(
	void *data, struct tunnel *t, const enum mux_event event,
	const union mux_event_data edata)
{
	(void)t;
	struct relay_probe *const restrict probe = data;
	if (event == MUX_EVENT_CLOSED) {
		probe->num_closed++;
		probe->closed_error = edata.closed.err;
	}
	if (probe->num_events < ARRAY_SIZE(probe->events)) {
		probe->events[probe->num_events] = event;
	}
	probe->num_events++;
}

#if WITH_THREADS
static void relay_filler_task(void *p)
{
	(void)p;
}

static void
relay_owner_async_cb(struct ev_loop *loop, ev_async *w, const int revents)
{
	(void)loop;
	(void)w;
	(void)revents;
}

static void relay_guard_cb(struct ev_loop *loop, ev_timer *w, const int revents)
{
	(void)loop;
	(void)revents;
	*(bool *)w->data = true;
}
#endif /* WITH_THREADS */

/* The owner's task ring is bounded and shared by every tunnel, so a burst of
 * session events can fill it.  An event the full ring refuses must be retried,
 * not dropped: a lost CLOSED leaves the owner holding a dead tunnel for good.
 * It must also still reach the owner ahead of the events relayed after it.
 * Events the owner does not act on are not relayed at all. */
T_DECLARE_CASE(test_tunnel_relay_retries_events_a_full_ring_refused)
{
#if !WITH_THREADS
	(void)_t_;
	/* Without threads events are delivered inline; there is no ring. */
	T_SKIPNOW();
#else
	struct server srv;
	memset(&srv, 0, sizeof(srv));
	srv.loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(srv.loop != NULL);
	ev_async_init(&srv.w_async, relay_owner_async_cb);
	ev_async_start(srv.loop, &srv.w_async);
	srv.disp = dispatcher_create(4);
	T_CHECK(srv.disp != NULL);

	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);
	struct relay_probe probe = { .num_events = 0 };
	const struct tunnel_callbacks cbs = {
		.on_event = relay_probe_on_event,
	};
	int tpair[2];
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, tpair) == 0);
	const struct tunnel_opts opts = {
		.cb = &cbs,
		.data = &probe,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = tpair[0],
		.id = g_zero_id,
		.cnt = &cnts,
	};
	/* An accepted tunnel, so its CLOSED is the terminal one it relays.  Its
	 * thread is not started: this test plays both loops itself. */
	struct tunnel *const t = tunnel_new(&ctx, &opts);
	T_CHECK(t != NULL);

	const union mux_event_data none = { 0 };
	tunnel_on_event(t, t->ss, MUX_EVENT_CONNECT, none);
	dispatcher_tick(srv.disp);
	const size_t after_connect = probe.num_events;

	/* Fill the ring, relay LOST into it, then make room before CLOSED. */
	enum { MAX_FILL = 1024 };
	for (int i = 0; i < MAX_FILL; i++) {
		if (!dispatcher_invoke(
			    srv.disp,
			    (struct task){ relay_filler_task, NULL })) {
			break;
		}
	}
	tunnel_on_event(t, t->ss, MUX_EVENT_LOST, none);
	dispatcher_tick(srv.disp);
	tunnel_on_event(t, t->ss, MUX_EVENT_CLOSED, none);
	dispatcher_tick(srv.disp);
	const size_t before_retry = probe.num_events;

	/* Run the tunnel's loop so its retry re-posts what the ring refused. */
	bool timed_out = false;
	ev_timer guard;
	ev_timer_init(&guard, relay_guard_cb, 5.0, 0.0);
	guard.data = &timed_out;
	ev_timer_start(t->loop, &guard);
	while (!timed_out && probe.num_events < 2) {
		ev_run(t->loop, EVRUN_ONCE);
		dispatcher_tick(srv.disp);
	}
	ev_timer_stop(t->loop, &guard);

	tunnel_close(t);
	(void)close(tpair[1]);
	dispatcher_destroy(srv.disp);
	ev_async_stop(srv.loop, &srv.w_async);
	ev_loop_destroy(srv.loop);

	T_EXPECT_EQ(after_connect, (size_t)0);
	/* CLOSED found the ring free, but it waits behind the refused LOST. */
	T_EXPECT_EQ(before_retry, (size_t)0);
	T_EXPECT(!timed_out);
	T_EXPECT_EQ(probe.num_events, (size_t)2);
	T_EXPECT_EQ((int)probe.events[0], (int)MUX_EVENT_LOST);
	T_EXPECT_EQ((int)probe.events[1], (int)MUX_EVENT_CLOSED);
#endif /* WITH_THREADS */
}

#if WITH_THREADS
static void
relay_probe_on_connected(void *data, struct tunnel *t, int_fast64_t ns)
{
	(void)t;
	(void)ns;
	((struct relay_probe *)data)->num_events++;
}
#endif

/* Keep allocation failure armed through reset, refused terminal posting and
 * retry. Both accepted and dialed instances must become terminal even if the
 * allocation that failed was not itself for CLOSED. */
T_DECLARE_CASE(test_tunnel_relay_oom_is_terminal_and_retries_without_allocation)
{
#if !WITH_THREADS
	(void)_t_;
	T_SKIPNOW();
#else
	const enum mux_event events[] = { MUX_EVENT_CLOSED,
					  MUX_EVENT_ESTABLISHED,
					  MUX_EVENT_RESUMED, MUX_EVENT_LOST };
	for (size_t i = 0; i < ARRAY_SIZE(events); i++) {
		for (int accepted = 1; accepted >= 0; accepted--) {
			struct server srv = { .session_limit = 1 };
			srv.loop = ev_loop_new(EVFLAG_AUTO);
			T_CHECK(srv.loop != NULL);
			ev_async_init(&srv.w_async, relay_owner_async_cb);
			ev_async_start(srv.loop, &srv.w_async);
			srv.disp = dispatcher_create(4);
			T_CHECK(srv.disp != NULL);
			struct tunnel_context ctx =
				test_make_tunnel_context(&srv);
			ctx.reserve_session = capacity_test_reserve;
			ctx.release_session = capacity_test_release;
			const struct tunnel_session_counters cnt =
				test_make_tunnel_counters(&srv);
			struct relay_probe probe = { 0 };
			const struct tunnel_callbacks cb = {
				.on_event = relay_probe_on_event,
				.on_established = relay_probe_on_connected,
				.on_resumed = relay_probe_on_connected
			};
			int pair[2];
			T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
			const struct tunnel_opts opts = {
				.cb = &cb,
				.data = &probe,
				.mux_conf = &g_conf,
				.fd = accepted ? pair[0] : -1,
				.id = g_zero_id,
				.cnt = &cnt,
				.connect_addr = accepted ? NULL : "127.0.0.1:9"
			};
			struct tunnel *const t = tunnel_new(&ctx, &opts);
			T_CHECK(t != NULL);
			T_CHECK(tunnel_admit_session(t));
			if (!accepted) {
				(void)close(pair[0]);
			}
			/* Queue an ordinary callback, fill the ring, then leave an
			 * allocated backlog. All intermediate callbacks may be dropped. */
			relay_event(
				t, MUX_EVENT_LOST, (union mux_event_data){ 0 });
			for (int n = 0; n < 16; n++) {
				if (!dispatcher_invoke(
					    srv.disp,
					    (struct task){ relay_filler_task,
							   NULL })) {
					break;
				}
			}
			relay_event(
				t, MUX_EVENT_LOST, (union mux_event_data){ 0 });
			ev_timer_again(t->loop, &t->w_reconnect);
			t->redial_on_closed = true;
			struct log_capture cap = { 0 };
			log_capture_start(&cap);
			relay_failed_allocations = 0;
			relay_fail_allocations = true;
			relay_event(t, events[i], (union mux_event_data){ 0 });
			log_capture_stop();
			const bool stopped = t->shutting_down &&
					     !t->redial_on_closed &&
					     !ev_is_active(&t->w_reconnect);
			/* Exercise the real timer callback directly, without waiting. */
			relay_retry_cb(t->loop, &t->w_relay_retry, EV_TIMER);
			const bool retrying = ev_is_active(&t->w_relay_retry);
			dispatcher_tick(srv.disp);
			const size_t before_retry = probe.num_events;
			relay_retry_cb(t->loop, &t->w_relay_retry, EV_TIMER);
			dispatcher_tick(srv.disp);
			const bool retry_stopped =
				!ev_is_active(&t->w_relay_retry);
			/* Further events cannot allocate or report another terminal. */
			tunnel_on_event(
				t, t->ss, MUX_EVENT_SUSPENDED,
				(union mux_event_data){ 0 });
			relay_event(
				t, MUX_EVENT_CLOSED,
				(union mux_event_data){ 0 });
			const size_t allocations = relay_failed_allocations;
			relay_fail_allocations = false;
			const bool closed =
				mux_state(t->ss) == MUX_STATE_CLOSED;
			const uint_least64_t reconnects =
				test_num_reconnects(t);
			tunnel_close(t);
			(void)close(pair[1]);
			dispatcher_destroy(srv.disp);
			ev_async_stop(srv.loop, &srv.w_async);
			ev_loop_destroy(srv.loop);
			T_EXPECT_EQ(probe.num_closed, (size_t)1);
			T_EXPECT(stopped);
			T_EXPECT(retrying);
			T_EXPECT(retry_stopped);
			T_EXPECT(closed);
			T_EXPECT_EQ(before_retry, (size_t)0);
			T_EXPECT_EQ(probe.num_events, (size_t)1);
			T_EXPECT_EQ(
				(int)probe.events[0], (int)MUX_EVENT_CLOSED);
			T_EXPECT_EQ(probe.closed_error, ENOMEM);
			T_EXPECT_EQ(allocations, (size_t)1);
			T_EXPECT_EQ(reconnects, (uint_least64_t)0);
			T_EXPECT_EQ(srv.session_slots, (size_t)0);
			T_EXPECT_EQ(
				srv.counters.num_rejected, (uint_least64_t)1);
			T_EXPECT(
				strstr(cap.buf,
				       "OOM relaying lifecycle event") != NULL);
		}
	}
#endif
}

#if WITH_THREADS
static struct config *relay_oom_config(const char *claim, const char *peer)
{
	struct config *const conf = conf_new_default();
	T_CHECK(conf != NULL);
	conf->max_sessions = 1;
	conf->identity.claim = strdup(claim);
	conf->identity.peers = calloc(1, sizeof(*conf->identity.peers));
	T_CHECK(conf->identity.claim != NULL && conf->identity.peers != NULL);
	conf->identity.peers_count = 1;
	conf->identity.peers[0].id = strdup(peer);
	T_CHECK(conf->identity.peers[0].id != NULL);
	return conf;
}

static void relay_arm_oom_task(void *p)
{
	(void)p;
	/* Fault injection only. tunnel_shutdown below drives the real lifecycle. */
	relay_fail_allocations = true;
}
#endif /* WITH_THREADS */

/* A real plaintext handshake creates identity pool membership and a session
 * reservation on both ends. Public shutdown with relay allocation unavailable
 * must drive the real server CLOSED handler, remove the registration/pool,
 * join the tunnel, and release capacity, for both accepted and dialed tunnels. */
T_DECLARE_CASE(test_tunnel_relay_oom_server_cleanup)
{
#if !WITH_THREADS
	(void)_t_;
	T_SKIPNOW();
#else
	for (int accepted = 0; accepted < 2; accepted++) {
		struct ev_loop *const loop = ev_loop_new(EVFLAG_AUTO);
		T_CHECK(loop != NULL);
		struct config *const passive_conf =
			relay_oom_config("owner", "dialer");
		passive_conf->mux_listen = strdup("127.0.0.1:0");
		T_CHECK(passive_conf->mux_listen != NULL);
		struct server *const passive = server_new(loop, passive_conf);
		T_CHECK(passive != NULL && server_start(passive));
		struct sockaddr_in addr = { 0 };
		socklen_t len = sizeof(addr);
		T_CHECK(getsockname(
				passive->mux_listener.w_accept.fd,
				(struct sockaddr *)&addr, &len) == 0);
		char target[64];
		(void)snprintf(
			target, sizeof(target), "127.0.0.1:%u",
			(unsigned)ntohs(addr.sin_port));
		struct config *const dialed_conf =
			relay_oom_config("dialer", "owner");
		/* Keep the healthy peer on demand so its normal reconnect policy
		 * cannot create a replacement while we observe failed-owner cleanup. */
		dialed_conf->mux.idle_timeout = 60;
		dialed_conf->mux_connect = strdup(target);
		T_CHECK(dialed_conf->mux_connect != NULL);
		struct server *const dialed = server_new(loop, dialed_conf);
		T_CHECK(dialed != NULL && server_start(dialed));
		void *elem = NULL;
		T_CHECK(table_find(passive->identities, "dialer", &elem));
		struct identity_listener *const passive_pool = elem;
		T_CHECK(table_find(dialed->identities, "owner", &elem));
		struct identity_listener *const dialed_pool = elem;
		bool timed_out = false;
		ev_timer guard;
		ev_timer_init(&guard, relay_guard_cb, 5.0, 0.0);
		guard.data = &timed_out;
		ev_timer_start(loop, &guard);
		while (!timed_out && (passive_pool->num_tunnels != 1 ||
				      dialed_pool->num_tunnels != 1)) {
			ev_run(loop, EVRUN_ONCE);
		}
		const bool established = !timed_out;
		struct server *const owner = accepted ? passive : dialed;
		struct identity_listener *const pool =
			accepted ? passive_pool : dialed_pool;
		if (established) {
			struct tunnel *const t = pool->tunnels[0];
			T_CHECK(tunnel_post(
				t, (struct task){ relay_arm_oom_task, NULL }));
			tunnel_shutdown(t);
			while (!timed_out && pool->num_tunnels != 0) {
				ev_run(loop, EVRUN_ONCE);
			}
		}
		const bool cleaned = established && !timed_out &&
				     pool->num_tunnels == 0 &&
				     owner->session_slots == 0 &&
				     owner->mux_tunnel == NULL &&
				     table_size(owner->accepted_tunnels) == 0;
		const uint_least64_t finalized =
			owner->counters.num_session_finalized;
		ev_timer_stop(loop, &guard);
		server_stop(dialed);
		server_stop(passive);
		server_free(dialed);
		server_free(passive);
		conf_free(dialed_conf);
		conf_free(passive_conf);
		ev_loop_destroy(loop);
		T_EXPECT(established);
		T_EXPECT(cleaned);
		T_EXPECT_EQ(finalized, (uint_least64_t)1);
	}
#endif
}

#if WITH_THREADS
struct startup_fixture {
	struct ev_loop *loop;
	struct config *conf;
	struct server *srv;
	struct tunnel *pending;
	int peers[3];
};

static void startup_fixture_cleanup(void *data)
{
	struct startup_fixture *const fx = data;
	if (fx->pending != NULL) {
		tunnel_close(fx->pending);
		fx->pending = NULL;
	}
	if (fx->srv != NULL) {
		server_stop(fx->srv);
		server_free(fx->srv);
		fx->srv = NULL;
	}
	conf_free(fx->conf);
	fx->conf = NULL;
	for (size_t i = 0; i < ARRAY_SIZE(fx->peers); i++) {
		if (fx->peers[i] >= 0) {
			(void)close(fx->peers[i]);
			fx->peers[i] = -1;
		}
	}
	if (fx->loop != NULL) {
		ev_loop_destroy(fx->loop);
		fx->loop = NULL;
	}
}
#endif /* WITH_THREADS */

/* A real accepted tunnel whose worker has not started must block another
 * accept at the startup cap, even though it owns no max_sessions slot yet. */
T_DECLARE_CASE(test_server_startup_limit_counts_queued_tunnel)
{
#if !WITH_THREADS
	T_SKIPNOW();
#else
	static struct startup_fixture fx;
	fx = (struct startup_fixture){ .peers = { -1, -1, -1 } };
	T_CLEANUP(startup_fixture_cleanup, &fx);
	fx.loop = ev_loop_new(EVFLAG_AUTO);
	T_EXPECT(fx.loop != NULL);
	fx.conf = conf_new_default();
	T_EXPECT(fx.conf != NULL);
	fx.conf->max_sessions = 1;
	fx.conf->startup_limit_start = 0;
	fx.conf->startup_limit_rate = 0;
	fx.conf->startup_limit_full = 1;
	fx.conf->mux_listen = strdup("127.0.0.1:0");
	T_EXPECT(fx.conf->mux_listen != NULL);
	fx.srv = server_new(fx.loop, fx.conf);
	T_EXPECT(fx.srv != NULL);
	T_EXPECT(server_start(fx.srv));
	int fds[2];
	T_EXPECT(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
	fx.peers[0] = fds[1];
	const struct tunnel_session_counters cnt =
		test_make_tunnel_counters(fx.srv);
	const struct tunnel_context ctx = test_make_tunnel_context(fx.srv);
	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.mux_conf = &g_conf,
		.fd = fds[0],
		.id = g_zero_id,
		.cnt = &cnt,
	};
	fx.pending = tunnel_new(&ctx, &opts);
	T_EXPECT(fx.pending != NULL);
	const size_t queued = fx.srv->counters.num_session_halfopen;
	const size_t session_slots = fx.srv->session_slots;
	struct sockaddr_in addr = { 0 };
	socklen_t addrlen = sizeof(addr);
	T_EXPECT(
		getsockname(
			fx.srv->mux_listener.w_accept.fd,
			(struct sockaddr *)&addr, &addrlen) == 0);
	bool timed_out = false;
	ev_timer guard;
	ev_timer_init(&guard, relay_guard_cb, 5.0, 0.0);
	guard.data = &timed_out;
	ev_timer_start(fx.loop, &guard);
	for (int probe = 1; probe <= 2; probe++) {
		fx.peers[probe] = socket(AF_INET, SOCK_STREAM, 0);
		T_EXPECT(fx.peers[probe] >= 0);
		T_EXPECT(socket_set_nonblock(fx.peers[probe]) == 0);
		const int rc =
			connect(fx.peers[probe], (struct sockaddr *)&addr,
				sizeof(addr));
		T_EXPECT(rc == 0 || errno == EINPROGRESS);
		while (!timed_out &&
		       fx.srv->counters.num_accepted < (uint_least64_t)probe) {
			ev_run(fx.loop, EVRUN_ONCE);
		}
		if (probe == 1) {
			tunnel_close(fx.pending);
			fx.pending = NULL;
		}
	}
	ev_timer_stop(fx.loop, &guard);
	const uint_least64_t served = fx.srv->counters.num_served;
	const uint_least64_t rejected = fx.srv->counters.num_rejected;
	server_stop(fx.srv);
	const size_t stopped = fx.srv->counters.num_session_halfopen;
	startup_fixture_cleanup(&fx);
	T_EXPECT(!timed_out);
	T_EXPECT_EQ(queued, (size_t)1);
	T_EXPECT_EQ(session_slots, (size_t)0);
	T_EXPECT_EQ(served, (uint_least64_t)1);
	T_EXPECT_EQ(rejected, (uint_least64_t)1);
	T_EXPECT_EQ(stopped, (size_t)0);
#endif /* WITH_THREADS */
}

/* A resume selected before OOM may already be queued, and a later lookup may
 * still find the failed instance before owner cleanup. Neither may revive it. */
T_DECLARE_CASE(test_tunnel_relay_oom_refuses_resume)
{
#if !WITH_THREADS
	(void)_t_;
	T_SKIPNOW();
#else
	struct server srv = { 0 };
	const struct tunnel_session_counters cnt =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);
	const struct tunnel_callbacks cb = { .on_event = relay_probe_on_event };
	const struct tunnel_opts opts = { .cb = &cb,
					  .mux_conf = &g_conf,
					  .fd = -1,
					  .id = g_zero_id,
					  .cnt = &cnt };
	struct tunnel *const t = tunnel_new(&ctx, &opts);
	T_CHECK(t != NULL);
	relay_fail_allocations = true;
	relay_event(t, MUX_EVENT_LOST, (union mux_event_data){ 0 });
	relay_fail_allocations = false;
	/* The failure arms the retry timer; do not run it or the owner here. */
	int pair[2];
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
	struct mux_session transient = { .w_socket.fd = pair[0] };
	const bool handed_off = tunnel_handoff_resume(t, &transient, 1);
	const bool retained = transient.w_socket.fd == pair[0];
	struct resume_attach_arg *const arg = calloc(1, sizeof(*arg));
	T_CHECK(arg != NULL);
	arg->old_t = t;
	arg->transport.fd = pair[0];
	tunnel_resume_attach_task(arg);
	const bool discarded = fcntl(pair[0], F_GETFD) == -1 && errno == EBADF;
	tunnel_close(t);
	(void)close(pair[1]);
	T_EXPECT(!handed_off);
	T_EXPECT(retained);
	T_EXPECT(discarded);
#endif
}

/* A reload that turns reconnect off for a dialed tunnel waiting out its backoff
 * must end it and relay its CLOSED: the session is idle -- CLOSED after a
 * failed dial, or never started after a failed resolve -- so it has no
 * transition of its own left, and the owner would otherwise keep the dead
 * tunnel for good.  Pinned for both ways a reload retires a tunnel (its slot
 * dropped, or its connect address cleared) and for both idle states. */
T_DECLARE_CASE(test_tunnel_reload_retiring_idle_tunnel_relays_closed)
{
	struct server srv;
	memset(&srv, 0, sizeof(srv));
	srv.loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(srv.loop != NULL);
#if WITH_THREADS
	ev_async_init(&srv.w_async, relay_owner_async_cb);
	ev_async_start(srv.loop, &srv.w_async);
	srv.disp = dispatcher_create(4);
	T_CHECK(srv.disp != NULL);
#endif

	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);
	const struct tunnel_callbacks cbs = {
		.on_event = relay_probe_on_event,
	};
	static const struct {
		bool closed;
		bool disable_reconnect;
	} modes[] = {
		{ .closed = false, .disable_reconnect = true },
		{ .closed = false, .disable_reconnect = false },
		{ .closed = true, .disable_reconnect = true },
		{ .closed = true, .disable_reconnect = false },
	};
	struct relay_probe probes[ARRAY_SIZE(modes)];
	bool in_backoff[ARRAY_SIZE(modes)];
	size_t before[ARRAY_SIZE(modes)];
	for (size_t i = 0; i < ARRAY_SIZE(modes); i++) {
		probes[i] = (struct relay_probe){ .num_events = 0 };
		const struct tunnel_opts opts = {
			.cb = &cbs,
			.data = &probes[i],
			.mux_conf = &g_conf,
			.mux_socket = g_mux_socket,
			.local_socket = g_local_socket,
			.fd = -1,
			.id = g_zero_id,
			.connect_addr = "invalid",
			.cnt = &cnts,
		};
		struct tunnel *const t = tunnel_new(&ctx, &opts);
		T_CHECK(t != NULL);
		/* The failed resolve leaves the session unstarted and arms the
		 * backoff timer. */
		tunnel_initial_connect_task(t);
		if (modes[i].closed) {
			/* A close while reconnect is on stays local and re-arms
			 * the backoff, as a failed dial's does. */
			mux_shutdown(t->ss);
		}
		in_backoff[i] = ev_is_active(&t->w_reconnect) &&
				(mux_state(t->ss) == MUX_STATE_CLOSED) ==
					modes[i].closed;
		before[i] = probes[i].num_events;

		struct reload_arg *const reload = calloc(1, sizeof(*reload));
		T_CHECK(reload != NULL);
		*reload = (struct reload_arg){
			.t = t,
			.ss = t->ss,
			.conf = g_conf,
			.mux_socket = g_mux_socket,
			.local_socket = g_local_socket,
			.disable_reconnect = modes[i].disable_reconnect,
			.update_connect_addr = !modes[i].disable_reconnect,
		};
		tunnel_psk_update_begin(reload->t);
		reload_apply(reload);
		free(reload);
#if WITH_THREADS
		dispatcher_tick(srv.disp);
#endif
		tunnel_close(t);
	}

#if WITH_THREADS
	dispatcher_destroy(srv.disp);
	ev_async_stop(srv.loop, &srv.w_async);
#endif
	ev_loop_destroy(srv.loop);

	for (size_t i = 0; i < ARRAY_SIZE(modes); i++) {
		T_EXPECT(in_backoff[i]);
		T_EXPECT_EQ(before[i], (size_t)0);
		T_EXPECT_EQ(probes[i].num_events, (size_t)1);
		T_EXPECT_EQ((int)probes[i].events[0], (int)MUX_EVENT_CLOSED);
	}
}

/* Fires when the tunnel's loop has had its chance to run what was due. */
static void retire_guard_cb(struct ev_loop *loop, ev_timer *w, int revents)
{
	(void)loop;
	(void)revents;
	*(bool *)w->data = true;
}

/* A dialed tunnel a reload retires can never resume again: only the dialing
 * side resumes, and it no longer dials.  So a session left suspended must be
 * ended and its CLOSED relayed, or the owner holds the dead tunnel until
 * resume_timeout -- for good when that is 0, as g_conf leaves it.  Three ways
 * a retired session ends up suspended with no backoff armed to find it: an
 * on-demand tunnel whose transport was lost (it waits for demand, not a
 * timer), a resume attempt in flight at the reload that then fails, and a
 * session live at the reload (draining) that then loses its transport.  The
 * first must end at the reload itself; the others once they suspend, from
 * the loop rather than inside the session's own transition.  Each is pinned
 * for both ways a reload retires a tunnel. */
T_DECLARE_CASE(test_tunnel_reload_retiring_suspended_tunnel_relays_closed)
{
	struct server srv;
	memset(&srv, 0, sizeof(srv));
	srv.loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(srv.loop != NULL);
#if WITH_THREADS
	ev_async_init(&srv.w_async, relay_owner_async_cb);
	ev_async_start(srv.loop, &srv.w_async);
	srv.disp = dispatcher_create(4);
	T_CHECK(srv.disp != NULL);
#endif

	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);
	const struct tunnel_callbacks cbs = {
		.on_event = relay_probe_on_event,
	};
	enum retire_at {
		RETIRE_SUSPENDED, /* on-demand, suspended with no transport */
		RETIRE_IN_FLIGHT, /* a resume attempt that then fails */
		RETIRE_LIVE, /* established, then its transport is lost */
	};
	static const struct {
		enum retire_at at;
		bool disable_reconnect;
	} modes[] = {
		{ .at = RETIRE_SUSPENDED, .disable_reconnect = true },
		{ .at = RETIRE_SUSPENDED, .disable_reconnect = false },
		{ .at = RETIRE_IN_FLIGHT, .disable_reconnect = true },
		{ .at = RETIRE_IN_FLIGHT, .disable_reconnect = false },
		{ .at = RETIRE_LIVE, .disable_reconnect = true },
		{ .at = RETIRE_LIVE, .disable_reconnect = false },
	};
	struct relay_probe probes[ARRAY_SIZE(modes)];
	size_t at_reload[ARRAY_SIZE(modes)];
	size_t at_failure[ARRAY_SIZE(modes)];
	enum mux_state end_state[ARRAY_SIZE(modes)];
	bool timed_out[ARRAY_SIZE(modes)];
	for (size_t i = 0; i < ARRAY_SIZE(modes); i++) {
		probes[i] = (struct relay_probe){ .num_events = 0 };
		struct mux_session_config conf = g_conf;
		conf.idle_timeout = (modes[i].at == RETIRE_SUSPENDED) ? 1 : 0;
		if (modes[i].at == RETIRE_LIVE) {
			/* An established session arms these on reload; this
			 * one has no peer to keep alive. */
			conf.timeout = 0;
			conf.keepalive = 0;
		}
		const struct tunnel_opts opts = {
			.cb = &cbs,
			.data = &probes[i],
			.mux_conf = &conf,
			.mux_socket = g_mux_socket,
			.local_socket = g_local_socket,
			.fd = -1,
			.id = g_zero_id,
			.connect_addr = "invalid",
			.cnt = &cnts,
		};
		/* Never started: the session is this thread's alone, so its
		 * states can be set directly. */
		struct tunnel *const t = tunnel_new(&ctx, &opts);
		T_CHECK(t != NULL);
		int sp[2];
		T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0);
		switch (modes[i].at) {
		case RETIRE_SUSPENDED:
			t->ss->state = SESSION_SUSPENDED;
			PUB_STORE(t->ss->_pub_state, SESSION_SUSPENDED);
			break;
		case RETIRE_IN_FLIGHT:
			/* A resume attempt: its transport is attached. */
			t->ss->w_socket.fd = sp[0];
			t->ss->state = SESSION_CONNECT;
			PUB_STORE(t->ss->_pub_state, SESSION_CONNECT);
			break;
		case RETIRE_LIVE:
			t->ss->w_socket.fd = sp[0];
			t->ss->state = SESSION_ESTABLISHED;
			PUB_STORE(t->ss->_pub_state, SESSION_ESTABLISHED);
			break;
		}

		struct reload_arg *const reload = calloc(1, sizeof(*reload));
		T_CHECK(reload != NULL);
		*reload = (struct reload_arg){
			.t = t,
			.ss = t->ss,
			.conf = conf,
			.mux_socket = g_mux_socket,
			.local_socket = g_local_socket,
			.disable_reconnect = modes[i].disable_reconnect,
			.update_connect_addr = !modes[i].disable_reconnect,
		};
		tunnel_psk_update_begin(reload->t);
		reload_apply(reload);
		free(reload);
#if WITH_THREADS
		dispatcher_tick(srv.disp);
#endif
		at_reload[i] = probes[i].num_events;

		if (modes[i].at != RETIRE_SUSPENDED) {
			/* The attempt fails, or the live transport is lost, and
			 * the session (re-)suspends, as mux_session_suspend()
			 * leaves it. */
			t->ss->w_socket.fd = -1;
			t->ss->state = SESSION_SUSPENDED;
			PUB_STORE(t->ss->_pub_state, SESSION_SUSPENDED);
			if (modes[i].at == RETIRE_IN_FLIGHT) {
				tunnel_on_event(
					t, t->ss, MUX_EVENT_CONNECT_FAILED,
					(union mux_event_data){
						.connect_failed.err =
							ECONNREFUSED });
			} else {
				tunnel_on_event(
					t, t->ss, MUX_EVENT_SUSPENDED,
					(union mux_event_data){ 0 });
			}
#if WITH_THREADS
			dispatcher_tick(srv.disp);
#endif
		}
		at_failure[i] = probes[i].num_events;

		/* Give the tunnel's loop its turn at whatever came due. */
		timed_out[i] = false;
		ev_timer guard;
		ev_timer_init(&guard, retire_guard_cb, 0.5, 0.0);
		guard.data = &timed_out[i];
		ev_timer_start(t->loop, &guard);
		while (!timed_out[i] && probes[i].num_events == 0) {
			ev_run(t->loop, EVRUN_ONCE);
#if WITH_THREADS
			dispatcher_tick(srv.disp);
#endif
		}
		ev_timer_stop(t->loop, &guard);
		end_state[i] = mux_state(t->ss);

		if (end_state[i] != MUX_STATE_CLOSED) {
			t->ss->state = SESSION_CLOSED;
			PUB_STORE(t->ss->_pub_state, SESSION_CLOSED);
		}
		tunnel_close(t);
		(void)close(sp[0]);
		(void)close(sp[1]);
	}

#if WITH_THREADS
	dispatcher_destroy(srv.disp);
	ev_async_stop(srv.loop, &srv.w_async);
#endif
	ev_loop_destroy(srv.loop);

	for (size_t i = 0; i < ARRAY_SIZE(modes); i++) {
		T_LOGF("mode %zu: at_reload=%zu at_failure=%zu events=%zu "
		       "state=%d timed_out=%d",
		       i, at_reload[i], at_failure[i], probes[i].num_events,
		       (int)end_state[i], timed_out[i]);
	}
	for (size_t i = 0; i < ARRAY_SIZE(modes); i++) {
		if (modes[i].at != RETIRE_SUSPENDED) {
			/* Neither the reload nor the suspending event itself
			 * ends it: the transport was attached, and the end is
			 * deferred. */
			T_EXPECT_EQ(at_reload[i], (size_t)0);
			T_EXPECT_EQ(at_failure[i], (size_t)0);
		} else {
			T_EXPECT_EQ(at_reload[i], (size_t)1);
		}
		T_EXPECT(!timed_out[i]);
		T_EXPECT_EQ(end_state[i], MUX_STATE_CLOSED);
		T_EXPECT_EQ(probes[i].num_events, (size_t)1);
		T_EXPECT_EQ((int)probes[i].events[0], (int)MUX_EVENT_CLOSED);
	}
}

/* Stands in for the owner's PSK table, which the tunnel only ever sees as an
 * opaque resolver context: it counts the holds handed back through it. */
struct psk_hold_probe {
	size_t releases;
};

static const char *psk_probe_identity_of(void *ctx, const char *label)
{
	(void)ctx;
	(void)label;
	return NULL;
}

static void psk_probe_release(void *ctx)
{
	((struct psk_hold_probe *)ctx)->releases++;
}

#if !WITH_THREADS
static void storage_close_on_event(
	void *data, struct tunnel *t, const enum mux_event event,
	const union mux_event_data edata)
{
	(void)edata;
	if (event == MUX_EVENT_CLOSED) {
		((struct storage_fixture *)data)->t = NULL;
		tunnel_close(t);
	}
}
#endif

T_DECLARE_CASE(test_tunnel_synchronous_updates_use_no_envelopes)
{
#if WITH_THREADS
	T_SKIPNOW();
#else
	static struct storage_fixture fx;
	static struct psk_hold_probe first, replacement;
	fx = (struct storage_fixture){ .peer = { -1, -1 } };
	first = replacement = (struct psk_hold_probe){ 0 };
	T_CLEANUP(storage_fixture_cleanup, &fx);
	T_EXPECT(storage_fixture_setup(&fx, NULL, NULL));
	char connect_addr[] = "127.0.0.1:9";
	char forward_addr[] = "127.0.0.1:10";
	const struct tunnel_reload_opts opts = {
		.conf = g_conf,
		.update_connect_addr = true,
		.connect_addr = connect_addr,
		.update_forward_addr = true,
		.forward_addr = forward_addr,
		.psk_identity_of = psk_probe_identity_of,
		.psk_ctx = &replacement,
		.psk_ctx_release = psk_probe_release,
	};
	tunnel_malloc_calls = tunnel_strdup_calls = 0;
	watch_tunnel_allocations = true;
	const bool adopted = tunnel_set_psk(
		fx.t, psk_probe_identity_of, &first, psk_probe_release);
	tunnel_reload(fx.t, &opts);
	watch_tunnel_allocations = false;
	const size_t envelopes = tunnel_malloc_calls;
	const size_t copies = tunnel_strdup_calls;
	memset(connect_addr, 'x', sizeof(connect_addr) - 1);
	memset(forward_addr, 'y', sizeof(forward_addr) - 1);
	const bool retained_addresses =
		strcmp(fx.t->connect_addr, "127.0.0.1:9") == 0 &&
		strcmp(fx.t->forward_addr, "127.0.0.1:10") == 0;
	const bool current = tunnel_psk_is_current(fx.t, &replacement);
	const size_t first_releases = first.releases;
	const size_t held_releases = replacement.releases;
	storage_fixture_cleanup(&fx);
	const size_t final_releases = replacement.releases;

	/* Retirement can destroy the tunnel inside the synchronous call. */
	T_EXPECT(storage_fixture_setup(&fx, NULL, "127.0.0.1:9"));
	fx.t->callback_data = &fx;
	fx.t->relay.cb.on_event = storage_close_on_event;
	const struct tunnel_reload_opts retire = {
		.conf = g_conf,
		.disable_reconnect = true,
	};
	tunnel_reload(fx.t, &retire);
	const bool destroyed = fx.t == NULL;

	T_EXPECT(adopted && current && retained_addresses && destroyed);
	T_EXPECT_EQ(envelopes, (size_t)0);
	T_EXPECT_EQ(copies, (size_t)2);
	T_EXPECT_EQ(first_releases, (size_t)1);
	T_EXPECT_EQ(held_releases, (size_t)0);
	T_EXPECT_EQ(final_releases, (size_t)1);
#endif /* WITH_THREADS */
}

/* Uses the existing narrow-dispatch API: adopting a resolver must keep its
 * owning reference until replacement or destruction, rather than release it
 * as soon as the queued update runs. */
T_DECLARE_CASE(test_tunnel_psk_adopted_reference_lasts_until_replacement)
{
#if !WITH_THREADS
	T_SKIPNOW();
#else
	struct server srv = { 0 };
	struct psk_hold_probe first = { 0 };
	struct psk_hold_probe second = { 0 };
	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);
	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.mux_conf = &g_conf,
		.fd = -1,
		.id = g_zero_id,
		.cnt = &cnts,
	};
	struct tunnel *const t = tunnel_new(&ctx, &opts);
	T_CHECK(t != NULL);
	const bool queued_first = tunnel_set_psk(
		t, psk_probe_identity_of, &first, psk_probe_release);
	dispatcher_tick(t->disp);
	const size_t first_adopted = first.releases;
	const bool queued_second = tunnel_set_psk(
		t, psk_probe_identity_of, &second, psk_probe_release);
	dispatcher_tick(t->disp);
	const size_t first_replaced = first.releases;
	const size_t second_adopted = second.releases;
	tunnel_close(t);
	T_EXPECT(queued_first && queued_second);
	T_EXPECT_EQ(first_adopted, (size_t)0);
	T_EXPECT_EQ(first_replaced, (size_t)1);
	T_EXPECT_EQ(second_adopted, (size_t)0);
	T_EXPECT_EQ(second.releases, (size_t)1);
#endif /* WITH_THREADS */
}

#if WITH_THREADS && WITH_TLS
static struct config *psk_retry_conf(const unsigned char byte)
{
	struct config *const conf = conf_new_default();
	if (conf == NULL) {
		return NULL;
	}
	conf->mux_connect = strdup("127.0.0.1:9");
	conf->tls_psk = calloc(1, sizeof(*conf->tls_psk));
	if (conf->mux_connect == NULL || conf->tls_psk == NULL) {
		conf_free(conf);
		return NULL;
	}
	conf->tls_psk_count = 1;
	conf->tls_psk_cap = 1;
	conf->tls_psk[0].id = strdup("peer");
	conf->tls_psk[0].hex = malloc(65);
	if (conf->tls_psk[0].id == NULL || conf->tls_psk[0].hex == NULL) {
		conf_free(conf);
		return NULL;
	}
	for (size_t i = 0; i < 32; i++) {
		(void)snprintf(conf->tls_psk[0].hex + i * 2, 3, "%02x", byte);
	}
	return conf;
}

static void psk_retry_release(void *ctx)
{
	server_psk_table_release(ctx);
}

static void psk_retry_filler(void *ctx)
{
	(void)ctx;
}
#endif /* WITH_THREADS && WITH_TLS */

/* Keep the tunnel unstarted so a full ring and every maintenance step are
 * deterministic. A refused full reload and refused narrow retry must preserve
 * the old adopted reference, then the next retry must converge and disarm. */
T_DECLARE_CASE(test_server_psk_retry_survives_full_dispatch_ring)
{
#if !WITH_THREADS || !WITH_TLS
	T_SKIPNOW();
#else
	struct ev_loop *const loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(loop != NULL);
	struct config *const conf = psk_retry_conf(1);
	T_CHECK(conf != NULL);
	struct server *const srv = server_new(loop, conf);
	T_CHECK(srv != NULL);
	struct psk_table *const old = srv->psk;
	server_psk_table_hold(old);
	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(srv);
	const struct tunnel_context ctx = test_make_tunnel_context(srv);
	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.mux_conf = &g_conf,
		.fd = -1,
		.id = g_zero_id,
		.connect_addr = "127.0.0.1:9",
		.cnt = &cnts,
		.psk_ctx = old,
		.psk_ctx_release = psk_retry_release,
	};
	struct tunnel *const t = tunnel_new(&ctx, &opts);
	T_CHECK(t != NULL);
	srv->mux_tunnel = t;
	struct server_tunnel *const owned = calloc(1, sizeof(*owned));
	T_CHECK(owned != NULL);
	owned->t = t;
	void *slot = owned;
	srv->live_tunnels = table_set(srv->live_tunnels, t, &slot);
	T_CHECK(slot == NULL);
	for (size_t i = 0; i < 16; i++) {
		T_CHECK(tunnel_post(t, (struct task){ psk_retry_filler, NULL }));
	}
	struct config *const next = psk_retry_conf(2);
	T_CHECK(next != NULL);
	const bool applied = server_apply_config(srv, next);
	const bool old_after_reload = tunnel_psk_ctx(t) == old;
	ev_invoke(loop, &srv->w_maintenance, EV_TIMER);
	const bool retry_waiting = srv->psk_updates_pending &&
				   tunnel_psk_ctx(t) == old && old->holds > 0;
	dispatcher_tick(t->disp);
	ev_invoke(loop, &srv->w_maintenance, EV_TIMER);
	const bool retry_queued = !tunnel_psk_is_current(t, srv->psk);
	dispatcher_tick(t->disp);
	ev_invoke(loop, &srv->w_maintenance, EV_TIMER);
	const bool complete = tunnel_psk_is_current(t, srv->psk) &&
			      !srv->psk_updates_pending &&
			      !ev_is_active(&srv->w_maintenance);
	server_stop(srv);
	struct config *const final_conf = srv->conf;
	server_free(srv);
	conf_free(final_conf);
	ev_loop_destroy(loop);
	T_EXPECT(applied && old_after_reload && retry_waiting && retry_queued);
	T_EXPECT(complete);
#endif /* !WITH_THREADS || !WITH_TLS */
}

/* A resolver is owned for its entire adopted lifetime, including successive
 * narrow updates, full reloads, same-pointer updates and unstarted teardown. */
T_DECLARE_CASE(test_tunnel_psk_resolvers_remain_owned_after_adoption)
{
	struct server srv = { .loop = ev_loop_new(EVFLAG_AUTO) };
	T_CHECK(srv.loop != NULL);
	struct psk_hold_probe initial = { 0 };
	struct psk_hold_probe repoint = { 0 };
	struct psk_hold_probe reload = { 0 };
	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);
	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.mux_conf = &g_conf,
		.fd = -1,
		.id = g_zero_id,
		.cnt = &cnts,
		.psk_identity_of = psk_probe_identity_of,
		.psk_ctx = &initial,
		.psk_ctx_release = psk_probe_release,
	};
	struct tunnel *const t = tunnel_new(&ctx, &opts);
	T_CHECK(t != NULL);
	const bool queued = tunnel_set_psk(
		t, psk_probe_identity_of, &repoint, psk_probe_release);
#if WITH_THREADS
	dispatcher_tick(t->disp);
#endif
	const size_t initial_replaced = initial.releases;
	const size_t repoint_adopted = repoint.releases;
	const struct tunnel_reload_opts update = {
		.conf = g_conf,
		.psk_identity_of = psk_probe_identity_of,
		.psk_ctx = &reload,
		.psk_ctx_release = psk_probe_release,
	};
	tunnel_reload(t, &update);
#if WITH_THREADS
	dispatcher_tick(t->disp);
#endif
	const size_t repoint_replaced = repoint.releases;
	const size_t reload_adopted = reload.releases;
	/* A fresh reference to the same resolver must replace the old reference. */
	const bool same = tunnel_set_psk(
		t, psk_probe_identity_of, &reload, psk_probe_release);
#if WITH_THREADS
	dispatcher_tick(t->disp);
#endif
	const size_t same_replaced = reload.releases;
	tunnel_close(t);
	ev_loop_destroy(srv.loop);
	T_EXPECT(queued && same);
	T_EXPECT_EQ(initial_replaced, (size_t)1);
	T_EXPECT_EQ(repoint_adopted, (size_t)0);
	T_EXPECT_EQ(repoint_replaced, (size_t)1);
	T_EXPECT_EQ(reload_adopted, (size_t)0);
	T_EXPECT_EQ(same_replaced, (size_t)1);
	T_EXPECT_EQ(reload.releases, (size_t)2);
}

/* The adopted pointer may already match the latest config while an older
 * queued update will still move it away. NULL -> resolver -> NULL exercises
 * this without any address reuse or worker scheduling. */
T_DECLARE_CASE(test_tunnel_psk_progress_includes_queued_intermediate_updates)
{
#if !WITH_THREADS
	T_SKIPNOW();
#else
	struct server srv = { 0 };
	struct psk_hold_probe intermediate = { 0 };
	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);
	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.mux_conf = &g_conf,
		.fd = -1,
		.id = g_zero_id,
		.cnt = &cnts,
	};
	struct tunnel *const t = tunnel_new(&ctx, &opts);
	T_CHECK(t != NULL);
	const bool before = tunnel_psk_is_current(t, NULL);
	const bool queued = tunnel_set_psk(
		t, psk_probe_identity_of, &intermediate, psk_probe_release);
	const bool prematurely_current = tunnel_psk_is_current(t, NULL);
	const bool final_queued = tunnel_set_psk(t, NULL, NULL, NULL);
	dispatcher_tick(t->disp);
	const bool after = tunnel_psk_is_current(t, NULL);
	tunnel_close(t);
	T_EXPECT(before && queued && final_queued && after);
	T_EXPECT(!prematurely_current);
	T_EXPECT_EQ(intermediate.releases, (size_t)1);
#endif
}

T_DECLARE_CASE(test_tunnel_psk_dispatch_holds_resolver_until_adopted)
{
#if !WITH_THREADS
	(void)_t_;
	/* Without threads a dispatch runs inline, so it is never queued and the
	 * window this pins does not exist. */
	T_SKIPNOW();
#else
	/* A repoint the tunnel has been sent but not yet run names the resolver
	 * while the tunnel itself still reports the previous one, so asking the
	 * tunnel is not enough to tell whether the resolver has a reader left: the
	 * dispatch must hold it, and give the hold back only once the tunnel
	 * reports it.  Pre-fix the dispatch carried no hold, so an owner that
	 * freed on the tunnel's answer alone freed a table this dispatch was about
	 * to install. */
	struct server srv;
	memset(&srv, 0, sizeof(srv));
	srv.disp = dispatcher_create(4);
	T_CHECK(srv.disp != NULL);

	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);
	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.data = NULL,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = -1,
		.id = g_zero_id,
		.connect_addr = "invalid",
		.cnt = &cnts,
	};
	struct tunnel *const t = tunnel_new(&ctx, &opts);
	T_CHECK(t != NULL);

	/* Queued with no thread to run it yet. */
	struct psk_hold_probe probe = { 0 };
	T_CHECK(tunnel_set_psk(
		t, psk_probe_identity_of, &probe, psk_probe_release));
	const size_t releases_queued = probe.releases;

	/* The thread drains the ring in order and tunnel_close() queues its
	 * teardown behind the repoint, so the join it performs orders the count
	 * read below after the repoint has run. */
	T_CHECK(tunnel_start(t));
	tunnel_close(t);
	const size_t releases_adopted = probe.releases;

	dispatcher_destroy(srv.disp);

	/* Held for as long as the dispatch is queued... */
	T_EXPECT_EQ(releases_queued, (size_t)0);
	/* ...and handed back once the tunnel has the resolver itself. */
	T_EXPECT_EQ(releases_adopted, (size_t)1);
#endif /* WITH_THREADS */
}

T_DECLARE_CASE(test_tunnel_psk_dispatch_returns_hold_when_dropped)
{
#if !WITH_THREADS
	(void)_t_;
	/* Without threads a dispatch runs inline and cannot be refused. */
	T_SKIPNOW();
#else
	/* A dispatch the ring refuses must give its hold back rather than take it
	 * along: the owner is left holding the resolver on the tunnel's behalf
	 * forever otherwise. Fill the unstarted tunnel's ring with transport
	 * drops to exercise refusal without allocating other dispatch payloads. */
	enum { RING_CAPACITY = 16 };
	struct server srv;
	memset(&srv, 0, sizeof(srv));

	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);

	int tpair[2];
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, tpair) == 0);
	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.data = NULL,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = tpair[0],
		.id = g_zero_id,
		.cnt = &cnts,
	};
	struct tunnel *const t = tunnel_new(&ctx, &opts);
	T_CHECK(t != NULL);
	(void)close(tpair[1]);

	for (int i = 0; i < RING_CAPACITY; i++) {
		tunnel_drop_transport(t);
	}
	struct psk_hold_probe probe = { 0 };
	const bool queued = tunnel_set_psk(
		t, psk_probe_identity_of, &probe, psk_probe_release);
	const size_t releases = probe.releases;
	const bool still_current = tunnel_psk_is_current(t, NULL);

	tunnel_close(t);

	/* The ring was full, so the repoint never reached the tunnel.  A failure
	 * here means the ring grew past RING_CAPACITY, not that the dispatch was
	 * accepted when it should not have been. */
	T_EXPECT(!queued);
	T_EXPECT(still_current);
	/* The hold went back to the caller rather than with the dispatch. */
	T_EXPECT_EQ(releases, (size_t)1);
#endif /* WITH_THREADS */
}

#if WITH_THREADS
struct queued_fixture {
	struct psk_hold_probe psk;
	struct psk_hold_probe reload;
	struct server srv;
	struct tunnel *t;
	struct udp_listener *listener;
	struct udp_dgram *datagrams[5];
	size_t received;
	int sender;
};

static void queued_fixture_cleanup(void *data)
{
	struct queued_fixture *const fx = data;
	if (fx->t != NULL) {
		tunnel_close(fx->t);
		fx->t = NULL;
	}
	udp_listener_free(fx->listener);
	fx->listener = NULL;
	for (size_t i = 0; i < ARRAY_SIZE(fx->datagrams); i++) {
		if (fx->datagrams[i] != NULL) {
			udp_dgram_free(fx->datagrams[i]);
			fx->datagrams[i] = NULL;
		}
	}
	if (fx->sender >= 0) {
		(void)close(fx->sender);
		fx->sender = -1;
	}
	if (fx->srv.loop != NULL) {
		ev_loop_destroy(fx->srv.loop);
		fx->srv.loop = NULL;
	}
}

static void *queued_pick(void *data)
{
	return data;
}

static void queued_deliver(void *data, void *target, struct udp_dgram *d)
{
	(void)target;
	struct queued_fixture *const fx = data;
	if (fx->received < ARRAY_SIZE(fx->datagrams)) {
		fx->datagrams[fx->received++] = d;
	} else {
		udp_dgram_free(d);
	}
}
#endif /* WITH_THREADS */

T_DECLARE_CASE(test_tunnel_close_unstarted_returns_dispatch_holds)
{
#if !WITH_THREADS
	T_SKIPNOW();
#else
	static struct queued_fixture fx;
	fx = (struct queued_fixture){ .sender = -1 };
	T_CLEANUP(queued_fixture_cleanup, &fx);
	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&fx.srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&fx.srv);
	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = -1,
		.id = g_zero_id,
		.cnt = &cnts,
	};
	fx.t = tunnel_new(&ctx, &opts);
	T_EXPECT(fx.t != NULL);
	T_EXPECT(tunnel_set_psk(
		fx.t, psk_probe_identity_of, &fx.psk, psk_probe_release));
	struct tunnel_reload_opts update = {
		.conf = g_conf,
		.update_connect_addr = true,
		.connect_addr = "127.0.0.1:9",
		.update_forward_addr = true,
		.forward_addr = "127.0.0.1:10",
		.psk_ctx = &fx.reload,
		.psk_ctx_release = psk_probe_release,
	};
#if WITH_TLS
	static const unsigned char key[TLS_PSK_MIN_LEN] = { 1 };
	const struct tls_config tls_conf = { .psk = key,
					     .psk_len = sizeof(key) };
	update.tlsctx = tls_ctx_client(&tls_conf);
	T_EXPECT(update.tlsctx != NULL);
#endif
	tunnel_reload(fx.t, &update);
	const size_t before = fx.psk.releases + fx.reload.releases;
	tunnel_close(fx.t);
	fx.t = NULL;
	T_EXPECT_EQ(before, (size_t)0);
	T_EXPECT_EQ(fx.psk.releases, (size_t)1);
	T_EXPECT_EQ(fx.reload.releases, (size_t)1);
#endif
}

T_DECLARE_CASE(test_tunnel_pending_datagrams_limits_fifo_and_teardown)
{
#if !WITH_THREADS
	T_SKIPNOW();
#else
	static struct queued_fixture fx;
	fx = (struct queued_fixture){ .sender = -1 };
	T_CLEANUP(queued_fixture_cleanup, &fx);
	fx.srv.loop = ev_loop_new(EVFLAG_AUTO);
	T_EXPECT(fx.srv.loop != NULL);
	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&fx.srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&fx.srv);
	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = -1,
		.id = g_zero_id,
		.cnt = &cnts,
	};
	fx.t = tunnel_new(&ctx, &opts);
	T_EXPECT(fx.t != NULL);
	const struct sockaddr_in bind_addr = {
		.sin_family = AF_INET,
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	const struct udp_listener_cb cb = {
		.pick = queued_pick,
		.deliver = queued_deliver,
		.ctx = &fx,
	};
	uint_least64_t listener_drops = 0;
	fx.listener = udp_listener_new(
		fx.srv.loop, (const struct sockaddr *)&bind_addr, false, &cb,
		60, &listener_drops);
	T_EXPECT(fx.listener != NULL);
	union sockaddr_max addr;
	T_EXPECT(udp_listener_get_addr(fx.listener, &addr));
	fx.sender = socket(AF_INET, SOCK_DGRAM, 0);
	T_EXPECT(fx.sender >= 0);
	for (size_t i = 0; i < ARRAY_SIZE(fx.datagrams); i++) {
		const unsigned char value = (unsigned char)i;
		T_EXPECT_EQ(
			sendto(fx.sender, &value, 1, 0, &addr.sa,
			       sa_len(&addr.sa)),
			(ssize_t)1);
	}
	bool timed_out = false;
	ev_timer guard;
	ev_timer_init(&guard, reconnect_timeout_cb, 1, 0);
	guard.data = &timed_out;
	ev_timer_start(fx.srv.loop, &guard);
	while (!timed_out && fx.received < ARRAY_SIZE(fx.datagrams)) {
		ev_run(fx.srv.loop, EVRUN_ONCE);
	}
	ev_timer_stop(fx.srv.loop, &guard);
	T_EXPECT_EQ(fx.received, ARRAY_SIZE(fx.datagrams));
	/* The datagrams now own every socket reference: drops, drain and close
	 * must release them exactly once even after the listener has gone. */
	udp_listener_free(fx.listener);
	fx.listener = NULL;
	dgram_delivered_count = dgram_freed_count = 0;
	for (size_t i = 0; i < 4; i++) {
		struct udp_dgram *const d = fx.datagrams[i];
		fx.datagrams[i] = NULL;
		tunnel_send_dgram(fx.t, d, i == 0 ? 0 : 2);
	}
	T_EXPECT_EQ(fx.t->dgram_count, (size_t)2);
	T_EXPECT_EQ(dgram_freed_count, (size_t)2);
	T_EXPECT_EQ(
		TPUB_LOAD(fx.t->dgram_cnt.pkt_dgram_dropped),
		(uint_least64_t)2);
	T_EXPECT_EQ(fx.t->dgram_head->data[0], 1);
	T_EXPECT_EQ(fx.t->dgram_tail->data[0], 2);
	tunnel_drain_pending_dgrams(fx.t);
	T_EXPECT_EQ(fx.t->dgram_count, (size_t)0);
	T_EXPECT(fx.t->dgram_head == NULL && fx.t->dgram_tail == NULL);
	T_EXPECT_EQ(dgram_delivered_count, (size_t)2);
	T_EXPECT_EQ(dgram_freed_count, (size_t)4);
	T_EXPECT_EQ(dgram_delivered[0], 1);
	T_EXPECT_EQ(dgram_delivered[1], 2);
	struct udp_dgram *const last = fx.datagrams[4];
	fx.datagrams[4] = NULL;
	tunnel_send_dgram(fx.t, last, 1);
	T_EXPECT_EQ(fx.t->dgram_count, (size_t)1);
	tunnel_close(fx.t);
	fx.t = NULL;
	T_EXPECT_EQ(dgram_freed_count, (size_t)5);
#endif
}

T_DECLARE_CASE(test_tunnel_listener_wait_has_deadline)
{
#if WITH_THREADS
	T_SKIPNOW();
#else
	struct ev_loop *const loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(loop != NULL);
	const int fd = socket(AF_INET, SOCK_STREAM, 0);
	T_CHECK(fd >= 0);
	const struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_addr.s_addr = htonl(INADDR_LOOPBACK),
	};
	T_CHECK(bind(fd, (const struct sockaddr *)&addr, sizeof(addr)) == 0);
	T_CHECK(listen(fd, 1) == 0);
	T_CHECK(socket_set_nonblock(fd) == 0);
	const bool ready = wait_for_listener(loop, fd, 0);
	(void)close(fd);
	ev_loop_destroy(loop);
	T_EXPECT(!ready);
#endif /* WITH_THREADS */
}

/* An identity rejection names the transport it happened on.  On a dialed
 * tunnel the check also runs client-side, on the ServerHello, before the
 * session is established -- when the tunnel's published fd is still the -1 it
 * was created with (or, after a reconnect, the previous transport's, possibly
 * already reused).  The record must carry the live transport's fd and the
 * tunnel tag, like every other record of this session. */
#if WITH_TLS
struct psk_binding_probe {
	unsigned char key[TLS_PSK_MIN_LEN];
	char label[TLS_PSK_LABEL_MAX + 1];
	size_t lookups;
	size_t resolutions;
	bool resolved_label_matches;
	bool unknown_owner;
	const char *owner;
};

static bool psk_binding_lookup(
	void *data, const char *label, unsigned char *key, size_t *key_len)
{
	struct psk_binding_probe *const probe = data;
	probe->lookups++;
	if (strcmp(label, probe->label) != 0 || *key_len < sizeof(probe->key)) {
		return false;
	}
	memcpy(key, probe->key, sizeof(probe->key));
	*key_len = sizeof(probe->key);
	return true;
}

static const char *psk_binding_identity(void *data, const char *label)
{
	struct psk_binding_probe *const probe = data;
	probe->resolutions++;
	probe->resolved_label_matches = strcmp(label, probe->label) == 0;
	return probe->resolved_label_matches && !probe->unknown_owner ?
		       probe->owner :
		       NULL;
}

T_DECLARE_SUBCASE(
	psk_binding_log, const struct log_capture *cap, const char *claim,
	const char *owner, bool rejected)
{
	T_EXPECT(!cap->overflow);
	if (!rejected) {
		return;
	}
	char claim_esc[IDENTITY_ESCAPED_MAX];
	char owner_esc[IDENTITY_ESCAPED_MAX];
	char want[2 * IDENTITY_ESCAPED_MAX + 96];
	escape_identity(claim_esc, sizeof(claim_esc), claim, ESCAPE_PLAIN);
	escape_identity(owner_esc, sizeof(owner_esc), owner, ESCAPE_PLAIN);
	(void)snprintf(
		want, sizeof(want),
		"peer claims identity \"%s\" but authenticated with the key of \"%s\"",
		claim_esc, owner_esc);
	const char *const diagnostic = strstr(cap->buf, want);
	T_EXPECT(diagnostic != NULL);
	T_EXPECT(diagnostic[strlen(want)] == '\n');
	T_EXPECT(strchr(cap->buf, '\r') == NULL);
	T_EXPECT(strchr(cap->buf, '\x1b') == NULL);
}

T_DECLARE_SUBCASE(
	psk_identity_binding, const char *claim, const char *owner,
	bool unknown_owner, bool accept)
{
	struct psk_binding_probe probe = {
		.unknown_owner = unknown_owner,
		.owner = owner,
	};
	memset(probe.key, 1, sizeof(probe.key));
	size_t label_len = sizeof(probe.label);
	T_CHECK(tls_psk_label(
		probe.key, sizeof(probe.key), probe.label, &label_len));
	const struct tls_config server_tls = {
		.psk_lookup = psk_binding_lookup,
		.psk_lookup_ctx = &probe,
	};
	const struct tls_config client_tls = {
		.psk = probe.key,
		.psk_len = sizeof(probe.key),
	};
	struct tls_context *const server_ctx = tls_ctx_server(&server_tls);
	struct tls_context *const client_ctx = tls_ctx_client(&client_tls);
	T_CHECK(server_ctx != NULL && client_ctx != NULL);
	int fds[2];
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
	T_CHECK(socket_set_nonblock(fds[0]) == 0);
	T_CHECK(socket_set_nonblock(fds[1]) == 0);
	struct tls_connection *const conn = tls_server(server_ctx, fds[0]);
	T_CHECK(conn != NULL);

	struct server srv = { 0 };
#if !WITH_THREADS
	srv.loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(srv.loop != NULL);
#endif
	const struct tunnel_session_counters counters =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context context = test_make_tunnel_context(&srv);
	struct mux_session_config conf = g_conf;
	conf.tls_socket_offload = true;
	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.mux_conf = &conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = fds[0],
		.id = g_zero_id,
		.identity = "server",
		.cnt = &counters,
		.psk_identity_of = psk_binding_identity,
		.psk_ctx = &probe,
		.conn = conn,
	};
	struct tunnel *const t = tunnel_new(&context, &opts);
	T_CHECK(t != NULL);
	const struct mux_session_opts peer_opts = {
		.callbacks = &g_peer_mux_cbs,
		.conf = &conf,
		.pool = { test_frame_alloc, test_frame_free, NULL },
		.fd = -1,
		.id = g_zero_id,
		.identity = claim,
		.tag = "[psk-peer]:",
		.tlsctx = client_ctx,
	};
	struct mux_session *const peer = mux_new(t->loop, &peer_opts);
	T_CHECK(peer != NULL);
	mux_start(t->ss);
	mux_attach_fd(peer, fds[1]);
	bool established = false;
	bool rejected = false;
	struct log_capture cap = { 0 };
	log_capture_start(&cap);
	slog_setlevel(LOG_LEVEL_ERROR);
	for (size_t i = 0; i < 1000 && !established && !rejected; i++) {
		(void)ev_run(t->loop, EVRUN_NOWAIT);
		established = mux_state(t->ss) == MUX_STATE_ESTABLISHED &&
			      mux_state(peer) == MUX_STATE_ESTABLISHED;
		rejected = mux_state(t->ss) == MUX_STATE_CLOSED;
	}
	log_capture_stop();
	/* A label returned by the real backend proves the PSK handshake passed,
	 * independently of whether the later mux Hello claim is authorized. */
	bool authenticated =
		probe.resolutions > 0 && probe.resolved_label_matches;
	if (claim == NULL && established) {
		char authenticated_label[TLS_PSK_LABEL_MAX + 1];
		size_t authenticated_len = sizeof(authenticated_label);
		authenticated =
			tls_peer_psk_label(
				mux_tls_conn(t->ss), authenticated_label,
				&authenticated_len) &&
			strcmp(authenticated_label, probe.label) == 0;
	}
	char published_identity[256];
	const bool has_identity = tunnel_peer_identity_copy(
		t, published_identity, sizeof(published_identity));
	const bool identity_matches = claim != NULL && has_identity &&
				      strcmp(published_identity, claim) == 0;
	const bool unidentified = !has_identity;
	const uint_least64_t connected =
		COUNTER_LOAD(counters.num_session_connected);
	mux_close(peer);
	tunnel_close(t);
#if !WITH_THREADS
	ev_loop_destroy(srv.loop);
#endif
	tls_ctx_free(client_ctx);
	tls_ctx_free(server_ctx);

	T_EXPECT(probe.lookups > 0);
	T_EXPECT_EQ(established, accept);
	T_EXPECT_EQ(rejected, !accept);
	T_EXPECT(authenticated);
	T_EXPECT_EQ(connected, (uint_least64_t)(accept ? 1 : 0));
	/* Only an authorized, established Hello may publish an identity for the
	 * server to admit into its forwarding pool. No claim stays unidentified. */
	T_EXPECT_EQ(identity_matches, accept && claim != NULL);
	T_EXPECT_EQ(unidentified, !accept || claim == NULL);
	T_EXPECT_EQ(probe.resolutions, (size_t)(claim != NULL ? 1 : 0));
	T_CALL_SUBCASE(
		psk_binding_log, &cap, claim,
		unknown_owner ? "(unknown)" : owner, !accept);
}
#endif /* WITH_TLS */

T_DECLARE_CASE(test_tunnel_psk_identity_binding)
{
#if WITH_TLS
	T_CALL_SUBCASE(psk_identity_binding, "alice", "alice", false, true);
	T_CALL_SUBCASE(psk_identity_binding, "bob", "alice", false, false);
	T_CALL_SUBCASE(psk_identity_binding, NULL, "alice", false, true);
	T_CALL_SUBCASE(psk_identity_binding, "alice", "alice", true, false);
#else
	T_SKIPNOW();
#endif
}

T_DECLARE_CASE(test_tunnel_psk_identity_diagnostics_escape_owner)
{
#if WITH_TLS
	static const char owner[] = "alice\r\n\x1b[31m\"\\";
	static const char claim[] = "bob\r\n\x1b[32m\"\\";
	T_CALL_SUBCASE(psk_identity_binding, claim, owner, false, false);
	T_CALL_SUBCASE(psk_identity_binding, owner, owner, false, true);
#else
	T_SKIPNOW();
#endif
}

T_DECLARE_CASE(test_tunnel_verify_identity_logs_live_transport)
{
	struct sockaddr_in laddr;
	memset(&laddr, 0, sizeof(laddr));
	laddr.sin_family = AF_INET;
	laddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	const int lfd = socket(AF_INET, SOCK_STREAM, 0);
	T_CHECK(lfd >= 0);
	T_CHECK(bind(lfd, (struct sockaddr *)&laddr, sizeof(laddr)) == 0);
	T_CHECK(listen(lfd, 1) == 0);
	socklen_t laddrlen = sizeof(laddr);
	T_CHECK(getsockname(lfd, (struct sockaddr *)&laddr, &laddrlen) == 0);
	char connect_addr[32];
	(void)snprintf(
		connect_addr, sizeof(connect_addr), "127.0.0.1:%" PRIu16,
		ntohs(laddr.sin_port));

	struct server srv;
	memset(&srv, 0, sizeof(srv));
#if !WITH_THREADS
	struct ev_loop *const loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(loop != NULL);
	srv.loop = loop;
#endif
	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);
	/* identity.verify on a plaintext session: the check fails closed (or,
	 * built without TLS, cannot run at all) and logs the rejection. */
	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.data = NULL,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = -1,
		.id = g_zero_id,
		.connect_addr = connect_addr,
		.verify_identity = true,
		.cnt = &cnts,
	};
	struct tunnel *const t = tunnel_new(&ctx, &opts);
	T_CHECK(t != NULL);

	/* Never started, so the dial runs here rather than on a tunnel thread;
	 * the handshake never has to progress for the check to be reached. */
	int err;
	const bool dialed = tunnel_do_connect(t, &err);
	const int live_fd = mux_fd(t->ss);
	char tag[TUNNEL_TAG_SIZE];
	(void)memcpy(tag, t->tag, sizeof(tag));

	struct log_capture cap = { 0 };
	log_capture_start(&cap);
	const bool accepted = tunnel_on_verify_identity(t, t->ss, "alice");
	log_capture_stop();

	tunnel_close(t);
	(void)close(lfd);
#if !WITH_THREADS
	ev_loop_destroy(loop);
#endif

	T_EXPECT(dialed);
	T_EXPECT(live_fd >= 0);
	T_EXPECT(!accepted);
	char want[TUNNEL_TAG_SIZE + 64];
	(void)snprintf(
		want, sizeof(want),
		"%s: [fd:%d] identity \"alice\" cannot be verified", tag,
		live_fd);
	T_EXPECT(!cap.overflow);
	T_EXPECT(strstr(cap.buf, want) != NULL);
	T_EXPECT(strstr(cap.buf, "[fd:-1]") == NULL);
}

/* A resume refused for an identity mismatch is logged from the transient
 * session's own thread, so it carries that session's tag and transport fd. */
T_DECLARE_CASE(test_tunnel_resume_identity_mismatch_logs_tag)
{
	struct server srv;
	memset(&srv, 0, sizeof(srv));
#if !WITH_THREADS
	struct ev_loop *const loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(loop != NULL);
	srv.loop = loop;
#endif
	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);
	int old_fds[2];
	int new_fds[2];
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, old_fds) == 0);
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, new_fds) == 0);

	const struct tunnel_opts old_opts = {
		.cb = &g_empty_cbs,
		.data = NULL,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = old_fds[0],
		.id = g_zero_id,
		.cnt = &cnts,
	};
	struct tunnel *const old_t = tunnel_new(&ctx, &old_opts);
	T_CHECK(old_t != NULL);
	const struct tunnel_opts new_opts = {
		.cb = &g_empty_cbs,
		.data = NULL,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = new_fds[0],
		.id = g_zero_id,
		.verify_identity = true,
		.cnt = &cnts,
	};
	struct tunnel *const new_t = tunnel_new(&ctx, &new_opts);
	T_CHECK(new_t != NULL);

	/* The resuming peer claims an identity the suspended session never
	 * carried. */
	new_t->ss->handshake.peer_identity = strdup("alice");
	T_CHECK(new_t->ss->handshake.peer_identity != NULL);
	const int live_fd = mux_fd(new_t->ss);
	char tag[TUNNEL_TAG_SIZE];
	(void)memcpy(tag, new_t->tag, sizeof(tag));

	struct log_capture cap = { 0 };
	log_capture_start(&cap);
	const bool ok = tunnel_resume_identity_ok(new_t, new_t->ss, old_t);
	log_capture_stop();

	tunnel_close(new_t);
	tunnel_close(old_t);
	(void)close(old_fds[1]);
	(void)close(new_fds[1]);
#if !WITH_THREADS
	ev_loop_destroy(loop);
#endif

	T_EXPECT(!ok);
	char want[TUNNEL_TAG_SIZE + 64];
	(void)snprintf(
		want, sizeof(want), "%s: [fd:%d] resume rejected", tag,
		live_fd);
	T_EXPECT(!cap.overflow);
	T_EXPECT(strstr(cap.buf, want) != NULL);
}

/* Stands in for a PSK table: its presence alone puts a tunnel in PSK mode.
 * The resume check never calls it, the claim having been bound to the PSK
 * label at hello time. */
static const char *test_psk_identity_none(void *ctx, const char *label)
{
	(void)ctx;
	(void)label;
	return NULL;
}

/* Sets the identity new_t's transport claims and the one old_t's suspended
 * session published, NULL meaning none.  False on OOM. */
static bool test_set_resume_identities(
	struct tunnel *restrict new_t, struct tunnel *restrict old_t,
	const char *restrict claimed, const char *restrict resumed)
{
	struct mux_session *const restrict ss = new_t->ss;
	free(ss->handshake.peer_identity);
	ss->handshake.peer_identity = claimed != NULL ? strdup(claimed) : NULL;
	tunnel_publish_pub(old_t, resumed);
	return claimed == NULL || ss->handshake.peer_identity != NULL;
}

/* A resume must keep the session's identity continuous under either binding
 * mechanism.  PSK mode binds identity with verify_identity clear, so a check
 * keyed on verify_identity alone would let a transport that authenticated as
 * one principal resume another's session.  Equal claims, or none on either
 * side, pass; a different claim, one the session never carried, or one the
 * resume hello dropped fails.  With neither mechanism there is no identity to
 * keep, and any pairing passes. */
T_DECLARE_CASE(test_tunnel_resume_identity_continuity)
{
	struct server srv;
	memset(&srv, 0, sizeof(srv));
#if !WITH_THREADS
	struct ev_loop *const loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(loop != NULL);
	srv.loop = loop;
#endif
	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);
	int old_fds[2];
	int new_fds[2];
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, old_fds) == 0);
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, new_fds) == 0);

	const struct tunnel_opts old_opts = {
		.cb = &g_empty_cbs,
		.data = NULL,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = old_fds[0],
		.id = g_zero_id,
		.cnt = &cnts,
	};
	struct tunnel *const old_t = tunnel_new(&ctx, &old_opts);
	T_CHECK(old_t != NULL);
	const struct tunnel_opts new_opts = {
		.cb = &g_empty_cbs,
		.data = NULL,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = new_fds[0],
		.id = g_zero_id,
		.psk_identity_of = test_psk_identity_none,
		.cnt = &cnts,
	};
	struct tunnel *const new_t = tunnel_new(&ctx, &new_opts);
	T_CHECK(new_t != NULL);
	struct mux_session *const new_ss = new_t->ss;

	/* PSK mode. */
	T_CHECK(test_set_resume_identities(new_t, old_t, "alice", "alice"));
	const bool psk_equal = tunnel_resume_identity_ok(new_t, new_ss, old_t);
	T_CHECK(test_set_resume_identities(new_t, old_t, "bob", "alice"));
	const bool psk_different =
		tunnel_resume_identity_ok(new_t, new_ss, old_t);
	T_CHECK(test_set_resume_identities(new_t, old_t, NULL, "alice"));
	const bool psk_dropped =
		tunnel_resume_identity_ok(new_t, new_ss, old_t);
	T_CHECK(test_set_resume_identities(new_t, old_t, "alice", NULL));
	const bool psk_added = tunnel_resume_identity_ok(new_t, new_ss, old_t);
	T_CHECK(test_set_resume_identities(new_t, old_t, NULL, NULL));
	const bool psk_absent = tunnel_resume_identity_ok(new_t, new_ss, old_t);

	/* Certificate mode with identity.verify. */
	new_t->psk_identity_of = NULL;
	new_t->verify_identity = true;
	T_CHECK(test_set_resume_identities(new_t, old_t, "alice", "alice"));
	const bool verify_equal =
		tunnel_resume_identity_ok(new_t, new_ss, old_t);
	T_CHECK(test_set_resume_identities(new_t, old_t, NULL, "alice"));
	const bool verify_dropped =
		tunnel_resume_identity_ok(new_t, new_ss, old_t);

	/* Neither mechanism. */
	new_t->verify_identity = false;
	T_CHECK(test_set_resume_identities(new_t, old_t, "bob", "alice"));
	const bool unbound_different =
		tunnel_resume_identity_ok(new_t, new_ss, old_t);

	tunnel_close(new_t);
	tunnel_close(old_t);
	(void)close(old_fds[1]);
	(void)close(new_fds[1]);
#if !WITH_THREADS
	ev_loop_destroy(loop);
#endif

	T_EXPECT(psk_equal);
	T_EXPECT(!psk_different);
	T_EXPECT(!psk_dropped);
	T_EXPECT(!psk_added);
	T_EXPECT(psk_absent);
	T_EXPECT(verify_equal);
	T_EXPECT(!verify_dropped);
	T_EXPECT(unbound_different);
}

/* A dialed tunnel is reused across reconnects.  When the session to a peer
 * that claimed an identity is replaced by one to a peer claiming none, the tag
 * (and its published copy) names the dialed address again rather than the
 * earlier peer's claim. */
T_DECLARE_CASE(test_tunnel_reconnect_unclaimed_peer_retags)
{
	struct server srv;
	memset(&srv, 0, sizeof(srv));
#if !WITH_THREADS
	struct ev_loop *const loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(loop != NULL);
	srv.loop = loop;
#endif
	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);
	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.data = NULL,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = -1,
		.id = g_zero_id,
		.connect_addr = "127.0.0.1:9",
		.identity = "cli",
		.cnt = &cnts,
	};
	struct tunnel *const t = tunnel_new(&ctx, &opts);
	T_CHECK(t != NULL);

	/* Never started, so the connected handler runs here rather than on a
	 * tunnel thread. */
	handle_connected(
		t, t->ss,
		(union mux_event_data){ .connected.peer_identity = "alice" });
	char claimed_tag[TUNNEL_TAG_SIZE];
	(void)memcpy(claimed_tag, t->tag, sizeof(claimed_tag));
	handle_connected(
		t, t->ss,
		(union mux_event_data){ .connected.peer_identity = NULL });
	char tag[TUNNEL_TAG_SIZE];
	(void)memcpy(tag, t->tag, sizeof(tag));
	char pub_tag[TUNNEL_TAG_SIZE];
	(void)memcpy(pub_tag, t->pub.tag, sizeof(pub_tag));

	tunnel_close(t);
#if !WITH_THREADS
	ev_loop_destroy(loop);
#endif

	T_EXPECT_STREQ(claimed_tag, "cli => alice");
	T_EXPECT_STREQ(tag, "cli => 127.0.0.1:9");
	T_EXPECT_STREQ(pub_tag, "cli => 127.0.0.1:9");
}

#if WITH_THREADS
/* Parks the tunnel thread until the caller has actually tried and failed to
 * enqueue its teardown behind a full ring. Every wait has a failure deadline. */
struct ring_stall {
	struct tunnel *t;
	mtx_t mu;
	cnd_t progress;
	bool running;
	bool teardown_refused;
	bool released;
	bool fail_relay;
	atomic_size_t fillers_run;
};

/* Set before starting the thread, cleared after close joins it. */
static struct ring_stall *g_ring_stall;

static bool ring_probe_dispatcher_invoke(struct dispatcher *d, struct task task)
{
	if (task.func == tunnel_resume_attach_task) {
		resume_attach_posts++;
	}
	const bool accepted = dispatcher_invoke(d, task);
	struct ring_stall *const st = g_ring_stall;
	if (st != NULL && d == st->t->disp &&
	    task.func == task_tunnel_teardown && !accepted) {
		THRD_CHECK(mtx_lock(&st->mu));
		st->teardown_refused = true;
		THRD_CHECK(cnd_signal(&st->progress));
		THRD_CHECK(mtx_unlock(&st->mu));
	}
	return accepted;
}

/* The caller holds mu; the predicate is protected by that same mutex. */
static void ring_stall_wait(struct ring_stall *st, const bool *ready)
{
	struct timespec deadline;
	T_CHECK(timespec_get(&deadline, TIME_UTC) == TIME_UTC);
	deadline.tv_sec += 5;
	while (!*ready) {
		THRD_CHECK(cnd_timedwait(&st->progress, &st->mu, &deadline));
	}
}

static void ring_stall_task(void *p)
{
	struct ring_stall *const restrict st = p;
	if (st->fail_relay) {
		relay_fail_allocations = true;
		relay_event(
			st->t, MUX_EVENT_CLOSED, (union mux_event_data){ 0 });
		relay_fail_allocations = false;
	}
	THRD_CHECK(mtx_lock(&st->mu));
	st->running = true;
	THRD_CHECK(cnd_signal(&st->progress));
	ring_stall_wait(st, &st->teardown_refused);
	st->released = true;
	THRD_CHECK(mtx_unlock(&st->mu));
}

static void ring_filler_task(void *p)
{
	struct ring_stall *const restrict st = p;
	(void)atomic_fetch_add(&st->fillers_run, 1);
}
#endif /* WITH_THREADS */

T_DECLARE_CASE(test_tunnel_close_final_waits_out_a_full_ring)
{
#if !WITH_THREADS
	(void)_t_;
	/* Without threads the teardown runs inline; there is no ring to fill. */
	T_SKIPNOW();
#else
	/* A full task ring only means the tunnel thread is behind; the close must
	 * wait for it to drain rather than give up and leave the thread running on
	 * a tunnel its owner has forgotten.  Park the started thread in one task,
	 * fill the ring behind it, and close: the close may only return once the
	 * parked task and every queued one have run and the thread is joined. */
	struct ring_stall st = { 0 };
	struct server srv;
	memset(&srv, 0, sizeof(srv));
	srv.disp = dispatcher_create(4);
	T_CHECK(srv.disp != NULL);

	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);

	int tpair[2];
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, tpair) == 0);
	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.data = NULL,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = tpair[0],
		.id = g_zero_id,
		.cnt = &cnts,
	};
	struct tunnel *const t = tunnel_new(&ctx, &opts);
	T_CHECK(t != NULL);
	st.t = t;
	THRD_CHECK(mtx_init(&st.mu, mtx_plain));
	THRD_CHECK(cnd_init(&st.progress));
	atomic_init(&st.fillers_run, 0);
	g_ring_stall = &st;
	T_CHECK(tunnel_start(t));

	T_CHECK(tunnel_post(t, (struct task){ ring_stall_task, &st }));
	THRD_CHECK(mtx_lock(&st.mu));
	ring_stall_wait(&st, &st.running);
	THRD_CHECK(mtx_unlock(&st.mu));
	size_t filled = 0;
	while (tunnel_post(t, (struct task){ ring_filler_task, &st })) {
		filled++;
	}

	tunnel_close(t);
	g_ring_stall = NULL;
	const bool released = st.released;
	const bool teardown_refused = st.teardown_refused;
	const size_t fillers_run = atomic_load(&st.fillers_run);

	cnd_destroy(&st.progress);
	mtx_destroy(&st.mu);
	(void)close(tpair[1]);
	dispatcher_destroy(srv.disp);

	T_EXPECT(filled > 0);
	T_EXPECT(teardown_refused);
	/* The close outlasted the stall instead of abandoning the thread... */
	T_EXPECT(released);
	/* ...and the queued tasks all ran before the teardown behind them. */
	T_EXPECT_EQ(fillers_run, filled);
#endif /* WITH_THREADS */
}

/* Failure is held inside the producing task until the owner has disconnected
 * the relay and tried teardown behind a full tunnel ring. The queued terminal
 * task must be canceled by the close, which must still join without deadlock. */
T_DECLARE_CASE(test_tunnel_relay_oom_concurrent_owner_teardown)
{
#if !WITH_THREADS
	(void)_t_;
	T_SKIPNOW();
#else
	struct ring_stall st = { .fail_relay = true };
	struct server srv = { .session_limit = 1 };
	srv.loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(srv.loop != NULL);
	ev_async_init(&srv.w_async, relay_owner_async_cb);
	ev_async_start(srv.loop, &srv.w_async);
	srv.disp = dispatcher_create(4);
	T_CHECK(srv.disp != NULL);
	const struct tunnel_session_counters cnt =
		test_make_tunnel_counters(&srv);
	struct tunnel_context ctx = test_make_tunnel_context(&srv);
	ctx.reserve_session = capacity_test_reserve;
	ctx.release_session = capacity_test_release;
	struct relay_probe probe = { 0 };
	const struct tunnel_callbacks cb = { .on_event = relay_probe_on_event };
	int pair[2];
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
	const struct tunnel_opts opts = { .cb = &cb,
					  .data = &probe,
					  .mux_conf = &g_conf,
					  .fd = pair[0],
					  .id = g_zero_id,
					  .cnt = &cnt };
	struct tunnel *const t = tunnel_new(&ctx, &opts);
	T_CHECK(t != NULL);
	T_CHECK(tunnel_admit_session(t));
	/* This already-posted callback must be drained without touching a freed t. */
	relay_event(t, MUX_EVENT_LOST, (union mux_event_data){ 0 });
	st.t = t;
	THRD_CHECK(mtx_init(&st.mu, mtx_plain));
	THRD_CHECK(cnd_init(&st.progress));
	atomic_init(&st.fillers_run, 0);
	g_ring_stall = &st;
	T_CHECK(tunnel_start(t));
	T_CHECK(tunnel_post(t, (struct task){ ring_stall_task, &st }));
	THRD_CHECK(mtx_lock(&st.mu));
	ring_stall_wait(&st, &st.running);
	THRD_CHECK(mtx_unlock(&st.mu));
	size_t filled = 0;
	while (tunnel_post(t, (struct task){ ring_filler_task, &st })) {
		filled++;
	}
	tunnel_close(t);
	g_ring_stall = NULL;
	dispatcher_tick(srv.disp);
	cnd_destroy(&st.progress);
	mtx_destroy(&st.mu);
	(void)close(pair[1]);
	dispatcher_destroy(srv.disp);
	ev_async_stop(srv.loop, &srv.w_async);
	ev_loop_destroy(srv.loop);
	T_EXPECT(st.teardown_refused);
	T_EXPECT(st.released);
	T_EXPECT_EQ(atomic_load(&st.fillers_run), filled);
	T_EXPECT_EQ(probe.num_events, (size_t)0);
	T_EXPECT_EQ(srv.session_slots, (size_t)0);
	T_EXPECT_EQ(srv.counters.num_rejected, (uint_least64_t)1);
#endif
}

#if !WITH_THREADS
struct relay_event_probe {
	size_t events;
};

static void relay_event_probe_on_event(
	void *data, struct tunnel *t, const enum mux_event event,
	const union mux_event_data edata)
{
	(void)t;
	(void)event;
	(void)edata;
	((struct relay_event_probe *)data)->events++;
}
#endif /* !WITH_THREADS */

T_DECLARE_CASE(test_tunnel_close_relays_no_event_of_its_own)
{
#if WITH_THREADS
	(void)_t_;
	/* The threads build disconnects the relay before any teardown, so no
	 * event could reach the owner through it either way. */
	T_SKIPNOW();
#else
	/* Force-closing a live session must not report its loss to the owner
	 * that is closing it: the owner has already let go of the tunnel.  Bring
	 * an accepted tunnel up against a peer session on the shared loop, then
	 * close it and count what reaches the owner's on_event. */
	struct ev_loop *const loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(loop != NULL);
	struct server srv;
	memset(&srv, 0, sizeof(srv));
	srv.loop = loop;

	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);

	int fds[2];
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
	T_CHECK(socket_set_nonblock(fds[0]) == 0);
	T_CHECK(socket_set_nonblock(fds[1]) == 0);

	struct relay_event_probe probe = { 0 };
	const struct tunnel_callbacks cbs = {
		.on_event = relay_event_probe_on_event,
	};
	const struct tunnel_opts opts = {
		.cb = &cbs,
		.data = &probe,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = fds[0],
		.id = g_zero_id,
		.cnt = &cnts,
	};
	struct tunnel *const t = tunnel_new(&ctx, &opts);
	T_CHECK(t != NULL);

	unsigned char peer_id[MUX_SESSION_ID_LEN];
	memset(peer_id, 0x5a, sizeof(peer_id));
	const struct mux_session_opts peer_opts = {
		.callbacks = &g_peer_mux_cbs,
		.conf = &g_conf,
		.pool = { test_frame_alloc, test_frame_free, NULL },
		.fd = -1,
		.id = peer_id,
		.tag = "[peer]:",
	};
	struct mux_session *const peer = mux_new(loop, &peer_opts);
	T_CHECK(peer != NULL);

	T_CHECK(tunnel_start(t));
	mux_attach_fd(peer, fds[1]);

	/* Both sessions run on this loop; the bound turns a stalled handshake
	 * into a failed check rather than a hang. */
	enum { MAX_POLLS = 1000 };
	bool established = false;
	for (int i = 0; i < MAX_POLLS && !established; i++) {
		ev_run(loop, EVRUN_NOWAIT);
		established = mux_state(peer) == MUX_STATE_ESTABLISHED &&
			      mux_state(t->ss) == MUX_STATE_ESTABLISHED;
	}

	probe.events = 0;
	tunnel_close(t);
	const size_t events = probe.events;

	mux_close(peer);
	ev_loop_destroy(loop);

	T_EXPECT(established);
	T_EXPECT_EQ(events, (size_t)0);
#endif /* WITH_THREADS */
}

/* No tunnel worker is started: publish a changed claim while deliberately
 * retaining the server's old pool membership, exactly the relay window. */
T_DECLARE_CASE(test_server_stats_uses_actual_pool_membership)
{
	struct server srv = { .loop = ev_loop_new(EVFLAG_AUTO) };
	T_CHECK(srv.loop != NULL);
	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&srv);
	const struct tunnel_opts opts = {
		.cb = &g_empty_cbs,
		.mux_conf = &g_conf,
		.mux_socket = g_mux_socket,
		.local_socket = g_local_socket,
		.fd = -1,
		.id = g_zero_id,
		.connect_addr = "127.0.0.1:9",
		.cnt = &cnts,
	};
	struct tunnel *const t = tunnel_new(&ctx, &opts);
	T_CHECK(t != NULL);
	t->stream_cnt.num_stream_opened = 7;
	tunnel_publish_pub(t, "alice");
	struct tunnel *members[] = { t };
	struct identity_listener alice = {
		.peer_identity = "alice",
		.tunnels = members,
		.num_tunnels = 1,
	};
	struct identity_listener bob = { .peer_identity = "bob" };
	struct server_tunnel owned = { .t = t, .pool = &alice };
	srv.live_tunnels = table_new(&TABLE_OPTS_PTR);
	T_CHECK(srv.live_tunnels != NULL);
	void *owner_slot = &owned;
	srv.live_tunnels = table_set(srv.live_tunnels, t, &owner_slot);
	T_CHECK(owner_slot == NULL);

	srv.identities = table_new(&TABLE_OPTS_STR);
	srv.accepted_tunnels = table_new(&TABLE_OPTS_PTR);
	T_CHECK(srv.identities != NULL && srv.accepted_tunnels != NULL);
	void *slot = &alice;
	srv.identities = table_set(srv.identities, alice.peer_identity, &slot);
	T_CHECK(slot == NULL);
	slot = &bob;
	srv.identities = table_set(srv.identities, bob.peer_identity, &slot);
	T_CHECK(slot == NULL);
	slot = t;
	srv.accepted_tunnels = table_set(srv.accepted_tunnels, t, &slot);
	T_CHECK(slot == NULL);

	size_t counts[6] = { 0 };
	uint_least64_t opened[6] = { 0 };
	for (size_t i = 0; i < ARRAY_SIZE(counts); i++) {
		if (i == 1) {
			tunnel_publish_pub(t, "bob");
		} else if (i == 2) {
			tunnel_publish_pub(t, NULL);
		} else if (i == 3) {
			alice.num_tunnels = 0;
			owned.pool = NULL;
		} else if (i == 4) {
			/* The same publication window for a staged dial-out. */
			table_free(srv.accepted_tunnels);
			srv.accepted_tunnels = NULL;
			srv.identity_tunnels = members;
			srv.num_identity_tunnels = 1;
			alice.num_tunnels = 1;
			owned.pool = &alice;
		} else if (i == 5) {
			/* A standalone dial-out may itself be pooled. */
			srv.mux_tunnel = t;
		}
		struct server_stats *const stats =
			server_stats(&srv, TUNNEL_LATENCY_ALL);
		if (stats != NULL) {
			counts[i] = stats->num_tunnels;
			opened[i] = stats->num_stream_opened;
			free(stats);
		}
	}
	table_free(srv.accepted_tunnels);
	table_free(srv.identities);
	table_free(srv.live_tunnels);
	tunnel_close(t);
	ev_loop_destroy(srv.loop);
	for (size_t i = 0; i < ARRAY_SIZE(counts); i++) {
		T_EXPECT_EQ(counts[i], (size_t)1);
		T_EXPECT_EQ(opened[i], (uint_least64_t)7);
	}
}

static const struct testing_suite suite[] = {
	T_CASE(test_tunnel_identity_storage_follows_session_and_publication),
	T_CASE(test_tunnel_pending_open_storage_transfers_to_parked),
	T_CASE(test_tunnel_synchronous_updates_use_no_envelopes),
	T_CASE(test_tunnel_retries_after_reset_stream_table_allocation_failure),
	T_CASE(test_server_startup_limit_counts_queued_tunnel),
	T_CASE(test_server_stats_uses_actual_pool_membership),
	T_CASE(test_tunnel_new_close_no_start),
	T_CASE(test_tunnel_capacity_creation_failure_and_teardown),
	T_CASE(test_tunnel_capacity_failed_hello_releases_reservation),
	T_CASE(test_tunnel_resume_handoff_failure_obeys_capacity),
	T_CASE(test_tunnel_accessors_after_new),
	T_CASE(test_tunnel_resume_handoff_failure_keeps_transport),
	T_CASE(test_tunnel_resume_handoff_alloc_failure_keeps_transport),
	T_CASE(test_tunnel_resume_handoff_failure_completes_fresh_handshake),
	T_CASE(test_tunnel_reconnect_rearms_after_failed_retry),
	T_CASE(test_tunnel_reconnect_backoff_skips_fast_rungs_when_unreachable),
	T_CASE(test_tunnel_reconnect_backoff_reads_closed_event_errno),
	T_CASE(test_tunnel_reconnect_backoff_after_failed_resume_attempt),
	T_CASE(test_tunnel_on_demand_redials_after_close_in_flight),
	T_CASE(test_tunnel_reload_null_addr_disables_reconnect),
#if WITH_TLS
	T_CASE(test_tunnel_reload_clears_tls_context_for_next_connection),
#endif
	T_CASE(test_tunnel_reconnect_count_skips_canceled_backoff),
	T_CASE(test_tunnel_reconnect_count_includes_demand_redial),
	T_CASE(test_tunnel_reconnect_on_transport_lost),
	T_CASE(test_tunnel_reconnect_after_connect_timeout),
	T_CASE(test_tunnel_stream_connect_applies_notsent_lowat),
	T_CASE(test_tunnel_state_returns_connecting_after_new),
	T_CASE(test_tunnel_stats_initial_zero),
	T_CASE(test_tunnel_open_stream_burst_not_dropped),
	T_CASE(test_tunnel_relay_retries_events_a_full_ring_refused),
	T_CASE(test_tunnel_relay_oom_is_terminal_and_retries_without_allocation),
	T_CASE(test_tunnel_relay_oom_server_cleanup),
	T_CASE(test_tunnel_relay_oom_refuses_resume),
	T_CASE(test_tunnel_reload_retiring_idle_tunnel_relays_closed),
	T_CASE(test_tunnel_reload_retiring_suspended_tunnel_relays_closed),
	T_CASE(test_tunnel_close_unstarted_returns_dispatch_holds),
	T_CASE(test_tunnel_pending_datagrams_limits_fifo_and_teardown),
	T_CASE(test_tunnel_listener_wait_has_deadline),
	T_CASE(test_server_psk_retry_survives_full_dispatch_ring),
	T_CASE(test_tunnel_psk_adopted_reference_lasts_until_replacement),
	T_CASE(test_tunnel_psk_resolvers_remain_owned_after_adoption),
	T_CASE(test_tunnel_psk_progress_includes_queued_intermediate_updates),
	T_CASE(test_tunnel_psk_dispatch_holds_resolver_until_adopted),
	T_CASE(test_tunnel_psk_dispatch_returns_hold_when_dropped),
	T_CASE(test_tunnel_psk_identity_binding),
	T_CASE(test_tunnel_psk_identity_diagnostics_escape_owner),
	T_CASE(test_tunnel_verify_identity_logs_live_transport),
	T_CASE(test_tunnel_resume_identity_mismatch_logs_tag),
	T_CASE(test_tunnel_resume_identity_continuity),
	T_CASE(test_tunnel_reconnect_unclaimed_peer_retags),
	T_CASE(test_tunnel_close_final_waits_out_a_full_ring),
	T_CASE(test_tunnel_relay_oom_concurrent_owner_teardown),
	T_CASE(test_tunnel_close_relays_no_event_of_its_own),
	T_SUITE_END,
};

int main(int argc, char **argv)
{
	return testing_main(argc, argv, suite);
}
