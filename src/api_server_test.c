/* multiplexd (c) 2022-2026 He Xian <hexian000@outlook.com>
 * This code is licensed under MIT license (see LICENSE for details) */

/* api_server_test.c - socket-driven tests for the REST API server (real stack
 * linked); each test drives a socketpair via api_serve(); covers healthy,
 * stats, metrics, 404/405/413, keep-alive, and Connection: close. */

#include "api_server.h"

#include "conf.h"
#include "mux/mux.h"
#include "mux/sched.h"
#include "mux/session.h"
#include "mux/stream.h"
#include "server.h"
#include "tunnel.h"

#include "algo/hashtable.h"
#include "meta/arraysize.h"
#include "net/http.h"
#include "os/clock.h"
#include "os/socket.h"
#include "strings/format.h"
#include "sync/task.h"
#include "utils/testing.h"

#include <ev.h>

#include <errno.h>
#include <fcntl.h>
#include <locale.h>
#if WITH_THREADS
#include <stdatomic.h>
#endif
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* Measure the work the receive loop submits to the real HTTP parsers. */
static struct {
	size_t request_calls, request_bytes;
	size_t header_calls, header_bytes;
} g_http_work;

static char *
api_test_http_parse(char *restrict buf, struct http_message *restrict msg)
{
	g_http_work.request_calls++;
	g_http_work.request_bytes += strlen(buf);
	return http_parse(buf, msg);
}

static char *api_test_http_parsehdr(
	char *restrict buf, char **restrict key, char **restrict value)
{
	g_http_work.header_calls++;
	g_http_work.header_bytes += strlen(buf);
	return http_parsehdr(buf, key, value);
}

static enum tunnel_latency_scope g_stats_latency_scope;

static struct server_stats *api_test_server_stats(
	const struct server *restrict s,
	const enum tunnel_latency_scope latency)
{
	g_stats_latency_scope = latency;
	return server_stats(s, latency);
}

/* Include the API implementation to observe request storage at destruction and
 * reuse, and to fire its real timeout callback without waiting 30 seconds. */
static void api_test_free(void *ptr);
static void *api_test_malloc(size_t size);
static void *api_test_realloc(void *ptr, size_t size);
#define free api_test_free
#define malloc api_test_malloc
#define realloc api_test_realloc
#define http_parse api_test_http_parse
#define http_parsehdr api_test_http_parsehdr
#define server_stats(s, latency) api_test_server_stats((s), (latency))
#include "api_server.c"
#undef server_stats
#undef http_parsehdr
#undef http_parse
#include "utils/buffer.h"
#undef realloc
#undef malloc
#undef free

static bool g_count_api_alloc;
static bool g_fail_api_realloc;
static size_t g_api_malloc_calls, g_api_realloc_calls;

static void *api_test_malloc(size_t size)
{
	if (g_count_api_alloc) {
		g_api_malloc_calls++;
	}
	return malloc(size);
}

static void *api_test_realloc(void *ptr, size_t size)
{
	if (g_count_api_alloc) {
		g_api_realloc_calls++;
	}
	return g_fail_api_realloc ? NULL : realloc(ptr, size);
}

static void reset_api_alloc(void *data)
{
	(void)data;
	g_count_api_alloc = false;
	g_fail_api_realloc = false;
	g_api_malloc_calls = g_api_realloc_calls = 0;
}

static struct api_ctx *g_watched_api_ctx;
static bool g_api_freed;
static bool g_api_erased;

static bool request_storage_erased(const struct api_ctx *ctx)
{
	for (size_t i = 0; i < ctx->rbuf.len; i++) {
		if (ctx->rbuf.data[i] != 0) {
			return false;
		}
	}
	return true;
}

static void api_test_free(void *ptr)
{
	if (ptr != NULL && ptr == g_watched_api_ctx) {
		g_api_erased = request_storage_erased(ptr);
		g_api_freed = true;
		g_watched_api_ctx = NULL;
	}
	free(ptr);
}

/* Test seam for the Date header's failure paths.  api_server.c formats the
 * header with contrib's http_date(), which calls time() then gmtime_r(), and
 * neither an unrepresentable clock nor a year outside IMF-fixdate's 4DIGIT
 * can be reached from the black-box API surface while the wall clock is real.
 * Defining time() here resolves ahead of libc's for every reference in this
 * test executable (ordinary static-link symbol resolution), so a case can set
 * g_force_time to make it return g_forced_time instead.  With the flag clear
 * it returns the real wall clock via clock_gettime(), so every other test's
 * Date header is unaffected. */
static bool g_force_time = false;
static time_t g_forced_time = 0;

time_t time(time_t *tloc)
{
	time_t now;
	if (g_force_time) {
		now = g_forced_time;
	} else {
		struct timespec ts = { 0, 0 };
		(void)clock_gettime(CLOCK_REALTIME, &ts);
		now = ts.tv_sec;
	}
	if (tloc != NULL) {
		*tloc = now;
	}
	return now;
}

/* Constants */

enum {
	/* Size of the buffer used to collect a single HTTP response. */
	RESP_BUF_SIZE = 16384,
	/* Timeout in milliseconds for a complete HTTP response. */
	API_RESP_TIMEOUT_MS = 2000,
	/* Re-poll cadence for the client fd while waiting (see wait_until). */
	API_POLL_INTERVAL_MS = 5,
	/* Timeout for a single blocked write to become writable again (do_send);
	 * matches server_test.c's IO_WAIT_TIMEOUT_MS for the same wait shape. */
	IO_WAIT_TIMEOUT_MS = 20000,
};

/* ── tunnel_context helpers for the test fixture ─────────────────────── */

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

#if WITH_THREADS
static bool test_post_task(void *user, struct task task)
{
	(void)user;
	(void)task;
	return false;
}

static void test_flush_tasks(void *user)
{
	(void)user;
}
#endif /* WITH_THREADS */

static struct tunnel_session_counters
test_make_tunnel_counters(struct server *srv)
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

static struct tunnel_context test_make_tunnel_context(struct server *srv)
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

/* Fixture */

/* Minimal fixture: struct server without server_start(); api_server only
 * reads conf, started, stats, and sessions. */
struct apifx {
	struct ev_loop *loop;
	struct config conf;
	struct server srv;
	struct listener api_listener;
	int cli_fd;
	/* Borrowed from api_serve, only inspected while the API context lives. */
	int srv_fd;
};

/* fd < 0 fabricates a dialed (client-role) tunnel; a non-negative fd is adopted
 * by tunnel_new and makes the tunnel accepted (server-role). */
static struct tunnel *
make_tunnel(struct apifx *restrict fx, const size_t num_streams, const int fd)
{
	static const struct tunnel_callbacks cb = { 0 };
	static const unsigned char session_id[MUX_SESSION_ID_LEN] = { 0 };
	fx->conf.mux.timeout = 600;
	fx->conf.mux.keepalive = 25;
	fx->conf.mux.send_timeout = 15;
	fx->conf.mux.connect_timeout = 15;
	fx->conf.mux.stream_window = 2;
	fx->conf.mux.session_window = 128;
	fx->conf.mux.max_streams = 32;
	fx->conf.mux.max_halfopen = 16;
	fx->conf.mux.nodelay = true;

	const struct mux_session_config mux_cfg = conf_get_mux(&fx->conf);
	const struct tunnel_session_counters cnts =
		test_make_tunnel_counters(&fx->srv);
	const struct tunnel_context ctx = test_make_tunnel_context(&fx->srv);
	const struct tunnel_opts opts = {
		.cb = &cb,
		.data = NULL,
		.mux_conf = &mux_cfg,
		.fd = fd,
		.id = session_id,
		.connect_addr = "127.0.0.1:1",
		.forward_addr = NULL,
		.identity = "self",
		.cnt = &cnts,
	};
	struct tunnel *const t = tunnel_new(&ctx, &opts);
	if (t == NULL) {
		return NULL;
	}
	struct mux_session *const ss = tunnel_session(t);
	/* White-box setup: use the setters / mirror so the stats path (which reads
	 * the relaxed-atomic mirrors) observes the fabricated state. */
	session_set_stream_window(ss, 2);
	session_set_peer_stream_window(ss, 4);
	ss->state = SESSION_ESTABLISHED;
	PUB_STORE(ss->_pub_state, SESSION_ESTABLISHED);
	for (size_t i = 0; i < num_streams; i++) {
		struct mux_stream *const s =
			mux_stream_new(ss, (uint_fast16_t)(i * 2u + 1u), true);
		if (s == NULL) {
			tunnel_close(t);
			return NULL;
		}
		if (!mux_sched_add_stream(ss, s)) {
			mux_stream_free(s);
			tunnel_close(t);
			return NULL;
		}
	}
	struct server_tunnel *const owned = calloc(1, sizeof(*owned));
	if (owned == NULL) {
		tunnel_close(t);
		return NULL;
	}
	owned->t = t;
	void *owner_slot = owned;
	fx->srv.live_tunnels = table_set(fx->srv.live_tunnels, t, &owner_slot);
	if (owner_slot != NULL) {
		free(owned);
		tunnel_close(t);
		return NULL;
	}

	return t;
}

static struct tunnel *
make_established_tunnel(struct apifx *restrict fx, const size_t num_streams)
{
	return make_tunnel(fx, num_streams, -1);
}

/* Fabricate a server-role tunnel.  tunnel_new only derives the tag from the fd
 * here (the tunnel's own loop never runs), so a socketpair end is enough to
 * make it accepted; tunnel_close() owns and closes it. */
static struct tunnel *make_accepted_tunnel(struct apifx *restrict fx)
{
	int fds[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) {
		return NULL;
	}
	(void)close(fds[1]);
	/* tunnel_new fully owns fds[0] from here, including on failure. */
	return make_tunnel(fx, 0, fds[0]);
}

static void set_fixture_pool(
	struct apifx *fx, struct tunnel *t, struct identity_listener *pool)
{
	void *elem = NULL;
	if (table_find(fx->srv.live_tunnels, t, &elem)) {
		((struct server_tunnel *)elem)->pool = pool;
	}
}

/* Register t in an identity pool keyed by peer_identity, creating the identities
 * table on first use, so the per-tunnel metric path treats t as identified.
 * peer_identity must outlive the fixture (a string literal).  Returns false on
 * allocation failure; apifx_teardown frees everything registered here. */
static bool pool_tunnel(
	struct apifx *restrict fx, struct tunnel *restrict t,
	const char *restrict peer_identity)
{
	if (fx->srv.identities == NULL) {
		fx->srv.identities = table_new(&(struct table_opts){
			.hash = TABLE_OPTS_STR.hash,
			.eq = TABLE_OPTS_STR.eq,
			.flags = TABLE_FAST,
		});
		if (fx->srv.identities == NULL) {
			return false;
		}
	}
	void *elem = NULL;
	struct identity_listener *sl = NULL;
	if (table_find(fx->srv.identities, peer_identity, &elem)) {
		sl = elem;
	} else {
		sl = calloc(1, sizeof(*sl));
		if (sl == NULL) {
			return false;
		}
		sl->peer_identity = peer_identity;
		void *slot = sl;
		fx->srv.identities =
			table_set(fx->srv.identities, peer_identity, &slot);
		if (slot != NULL) {
			free(sl);
			return false;
		}
	}
	/* cap_tunnels must stay a power of two (struct identity_listener), so grow
	 * geometrically the way identity_listener_add does. */
	if (sl->num_tunnels >= sl->cap_tunnels) {
		const size_t new_cap =
			sl->cap_tunnels > 0 ? sl->cap_tunnels * 2 : 4;
		struct tunnel **const tunnels = (struct tunnel **)realloc(
			(void *)sl->tunnels, new_cap * sizeof(*tunnels));
		if (tunnels == NULL) {
			return false;
		}
		sl->tunnels = tunnels;
		sl->cap_tunnels = new_cap;
	}
	sl->tunnels[sl->num_tunnels++] = t;
	set_fixture_pool(fx, t, sl);
	return true;
}

static int apifx_setup(struct apifx *restrict fx)
{
	*fx = (struct apifx){
		.cli_fd = -1,
		.srv_fd = -1,
	};

	fx->loop = ev_loop_new(EVFLAG_AUTO);
	if (fx->loop == NULL) {
		return -1;
	}

	fx->conf = (struct config){
		.mux_listen = NULL,
		.mux = { .max_frame_payload =
				 mux_session_config_default.max_frame_payload,
			 .unacked_memory_limit =
				 mux_session_config_default
					 .unacked_memory_limit },
	};

	fx->srv = (struct server){
		.conf = &fx->conf,
		.loop = fx->loop,
		.started = clock_monotonic_ns(),
		.accepted_tunnels = NULL,
	};

	fx->srv.live_tunnels = table_new(&TABLE_OPTS_PTR);
	if (fx->srv.live_tunnels == NULL) {
		ev_loop_destroy(fx->loop);
		fx->loop = NULL;
		return -1;
	}

	int fds[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, fds) != 0) {
		table_free(fx->srv.live_tunnels);
		fx->srv.live_tunnels = NULL;
		ev_loop_destroy(fx->loop);
		fx->loop = NULL;
		return -1;
	}
	/* fds[0] = server side (transferred to api_serve), fds[1] = client side */
	if (socket_set_nonblock(fds[0]) != 0 ||
	    socket_set_nonblock(fds[1]) != 0) {
		(void)close(fds[0]);
		(void)close(fds[1]);
		table_free(fx->srv.live_tunnels);
		fx->srv.live_tunnels = NULL;
		ev_loop_destroy(fx->loop);
		fx->loop = NULL;
		return -1;
	}

	fx->cli_fd = fds[1];
	fx->srv_fd = fds[0];
	fx->api_listener.srv = &fx->srv;
	api_serve(&fx->api_listener, fx->loop, fds[0], NULL);
	return 0;
}

struct teardown_waiter {
	bool ticked;
	bool timed_out;
	ev_timer w_tick;
	ev_timer w_timeout;
};

static void
teardown_waiter_tick_cb(struct ev_loop *loop, ev_timer *w, const int revents)
{
	(void)loop;
	(void)revents;
	struct teardown_waiter *const restrict tw = w->data;
	tw->ticked = true;
}

static void
teardown_waiter_timeout_cb(struct ev_loop *loop, ev_timer *w, const int revents)
{
	(void)loop;
	(void)revents;
	struct teardown_waiter *const restrict tw = w->data;
	tw->timed_out = true;
}

static void apifx_teardown(struct apifx *restrict fx)
{
	if (fx == NULL || fx->loop == NULL) {
		return;
	}
	{
		size_t cursor = 0;
		void *elem;
		while (table_next(fx->srv.live_tunnels, &cursor, NULL, &elem)) {
			struct server_tunnel *const owned = elem;
			tunnel_close(owned->t);
			free(owned);
		}
		table_free(fx->srv.live_tunnels);
		fx->srv.live_tunnels = NULL;
	}
	{
		size_t cursor = 0;
		void *elem;
		while (table_next(fx->srv.identities, &cursor, NULL, &elem)) {
			struct identity_listener *const sl = elem;
			free((void *)sl->tunnels);
			free(sl);
		}
		table_free(fx->srv.identities);
		fx->srv.identities = NULL;
	}
	free((void *)fx->srv.identity_tunnels);
	fx->srv.identity_tunnels = NULL;
	fx->srv.num_identity_tunnels = 0;
	fx->srv.mux_tunnel = NULL;
	if (fx->cli_fd >= 0) {
		(void)close(fx->cli_fd);
		fx->cli_fd = -1;
	}
	/* Drive one event-loop tick to process the EOF from the closed client fd.
	 * Timeout is a guard to keep teardown bounded if no event is pending. */
	struct teardown_waiter tw = {
		.ticked = false,
		.timed_out = false,
	};
	ev_timer_init(&tw.w_tick, teardown_waiter_tick_cb, 0.0, 0.0);
	ev_timer_init(&tw.w_timeout, teardown_waiter_timeout_cb, 0.1, 0.0);
	tw.w_tick.data = &tw;
	tw.w_timeout.data = &tw;
	ev_timer_start(fx->loop, &tw.w_tick);
	ev_timer_start(fx->loop, &tw.w_timeout);
	while (!tw.ticked && !tw.timed_out) {
		ev_run(fx->loop, EVRUN_ONCE);
	}
	ev_timer_stop(fx->loop, &tw.w_tick);
	ev_timer_stop(fx->loop, &tw.w_timeout);
	ev_loop_destroy(fx->loop);
	fx->loop = NULL;
}

/* Cleanup runs after a failed body unwinds; registered fixtures and locale
 * buffers below use static storage rather than expired stack locals. */
static void apifx_cleanup(void *data)
{
	apifx_teardown(data);
}

static void restore_time_locale(void *data)
{
	const char *const saved = data;
	(void)setlocale(LC_TIME, saved[0] != '\0' ? saved : "C");
}

static void restore_numeric_locale(void *data)
{
	const char *const saved = data;
	(void)setlocale(LC_NUMERIC, saved[0] != '\0' ? saved : "C");
}

struct real_api_owner {
	struct ev_loop *loop;
	struct server *srv;
	int cli_fd;
};

static void real_api_cleanup(void *data)
{
	struct real_api_owner *const owner = data;
	if (owner->loop == NULL) {
		return;
	}
	if (owner->cli_fd >= 0) {
		(void)close(owner->cli_fd);
		owner->cli_fd = -1;
	}
	server_stop(owner->srv);
	struct config *const conf = owner->srv->conf;
	server_free(owner->srv);
	owner->srv = NULL;
	conf_free(conf);
	ev_loop_destroy(owner->loop);
	owner->loop = NULL;
}

/* wait_until() helper (same predicate-driven pattern as server_test.c) */

typedef int (*apifx_predicate_fn)(void *ctx);

struct condition_waiter {
	bool timed_out;
	ev_timer w_timeout;
	ev_timer w_poll;
};

static void
condition_waiter_timer_cb(struct ev_loop *loop, ev_timer *w, const int revents)
{
	(void)loop;
	(void)revents;
	struct condition_waiter *const restrict cw = w->data;
	cw->timed_out = true;
}

static void
condition_waiter_poll_cb(struct ev_loop *loop, ev_timer *w, const int revents)
{
	(void)loop;
	(void)w;
	(void)revents;
	/* No state to update: this watcher exists only to bound how long
	 * ev_run() blocks so the loop re-polls the client fd (see wait_until). */
}

/* Drives fx->loop until predicate returns nonzero or timeout expires.
 * The poll timer re-enters the loop so the predicate re-checks the fd
 * on platforms where AF_UNIX delivery is asynchronous. */
static int wait_until(
	struct apifx *restrict fx, const double timeout_sec,
	apifx_predicate_fn predicate, void *ctx)
{
	struct condition_waiter cw = { .timed_out = false };
	ev_timer_init(
		&cw.w_timeout, condition_waiter_timer_cb, timeout_sec, 0.0);
	cw.w_timeout.data = &cw;
	ev_timer_start(fx->loop, &cw.w_timeout);

	const double poll_interval = (double)API_POLL_INTERVAL_MS / 1000.0;
	ev_timer_init(
		&cw.w_poll, condition_waiter_poll_cb, poll_interval,
		poll_interval);
	cw.w_poll.data = &cw;
	ev_timer_start(fx->loop, &cw.w_poll);

	while (!cw.timed_out) {
		const int status = predicate(ctx);
		if (status != 0) {
			ev_timer_stop(fx->loop, &cw.w_timeout);
			ev_timer_stop(fx->loop, &cw.w_poll);
			return status > 0 ? 0 : -1;
		}
		ev_run(fx->loop, EVRUN_ONCE);
	}

	ev_timer_stop(fx->loop, &cw.w_timeout);
	ev_timer_stop(fx->loop, &cw.w_poll);
	errno = ETIMEDOUT;
	return -1;
}

/* fd_waiter: wait for a specific fd event (or timeout), driving fx->loop so
 * the server side (sharing the same loop) gets a chance to drain the
 * socketpair -- same pattern as server_test.c's write_full/wait_fd_events. */

struct fd_waiter {
	bool done;
	bool timed_out;
	int revents;
	ev_io w_io;
	ev_timer w_timer;
};

static void fd_waiter_io_cb(struct ev_loop *loop, ev_io *w, const int revents)
{
	struct fd_waiter *const restrict waiter = w->data;
	waiter->revents = revents;
	waiter->done = true;
	ev_io_stop(loop, &waiter->w_io);
	ev_timer_stop(loop, &waiter->w_timer);
}

static void
fd_waiter_timer_cb(struct ev_loop *loop, ev_timer *w, const int revents)
{
	(void)revents;
	struct fd_waiter *const restrict waiter = w->data;
	waiter->timed_out = true;
	waiter->done = true;
	ev_timer_stop(loop, &waiter->w_timer);
	ev_io_stop(loop, &waiter->w_io);
}

static int wait_fd_events(
	struct apifx *restrict fx, const int fd, const int events,
	const double timeout_sec)
{
	struct fd_waiter waiter = {
		.done = false,
		.timed_out = false,
		.revents = 0,
	};
	ev_io_init(&waiter.w_io, fd_waiter_io_cb, fd, events);
	ev_timer_init(&waiter.w_timer, fd_waiter_timer_cb, timeout_sec, 0.0);
	waiter.w_io.data = &waiter;
	waiter.w_timer.data = &waiter;
	ev_io_start(fx->loop, &waiter.w_io);
	ev_timer_start(fx->loop, &waiter.w_timer);

	while (!waiter.done) {
		ev_run(fx->loop, EVRUN_ONCE);
	}

	/* Prefer reported I/O over the timeout: a clock jump can make libev fire
	 * the timeout and the io watcher in the same iteration, and the data must
	 * not be discarded in that case. */
	if (waiter.revents != 0) {
		return waiter.revents;
	}
	return 0;
}

/* do_send(): writes exactly len bytes to a non-blocking fd. On EAGAIN,
 * drives fx->loop via wait_fd_events (not busy-spin) so the server side
 * can drain the socketpair on the same loop. Returns 0 on success, else
 * the errno describing the failure (e.g. ETIMEDOUT, EPIPE). */

static int
do_send(struct apifx *restrict fx, const int fd, const void *restrict data,
	const size_t len)
{
	const char *const restrict ptr = data;
	size_t sent = 0;
	while (sent < len) {
		const ssize_t n =
			send(fd, ptr + sent, len - sent, MSG_NOSIGNAL);
		if (n < 0) {
			const int err = errno;
			if (err == EINTR) {
				continue;
			}
			if (err == EAGAIN || err == EWOULDBLOCK ||
			    err == ENOBUFS || err == ENOMEM) {
				if ((wait_fd_events(
					     fx, fd, EV_WRITE,
					     (double)IO_WAIT_TIMEOUT_MS /
						     1000.0) &
				     EV_WRITE) == 0) {
					return ETIMEDOUT;
				}
				continue;
			}
			return err;
		}
		if (n == 0) {
			return ECONNRESET;
		}
		sent += (size_t)n;
	}
	return 0;
}

/* Response collection predicate */

struct resp_wait_ctx {
	int fd;
	int read_error;
	char buf[RESP_BUF_SIZE];
	size_t nread;
};

static int parse_status(const char *restrict buf);

/* Non-blocking incremental response reader for the API's unencoded responses.
 * Returns +1 once framing is complete, 0 if pending, and -1 on error. */
static int resp_wait_predicate(void *ptr)
{
	struct resp_wait_ctx *const restrict ctx = ptr;
	bool eof = false;
	ctx->read_error = 0;

	if (ctx->nread < sizeof(ctx->buf) - 1u) {
		const ssize_t n =
			read(ctx->fd, ctx->buf + ctx->nread,
			     sizeof(ctx->buf) - 1u - ctx->nread);
		if (n < 0) {
			const int err = errno;
			if (err == EINTR || err == EAGAIN ||
			    err == EWOULDBLOCK || err == ENOBUFS ||
			    err == ENOMEM) {
				return 0;
			}
			ctx->read_error = err;
			return -1;
		}
		eof = n == 0;
		ctx->nread += (size_t)n;
		ctx->buf[ctx->nread] = '\0';
	}

	/* Check that the header section has arrived */
	const char *const restrict hend = strstr(ctx->buf, "\r\n\r\n");
	if (hend == NULL) {
		return eof || ctx->nread == sizeof(ctx->buf) - 1u ? -1 : 0;
	}
	const int status = parse_status(ctx->buf);
	if (status < 0) {
		return -1;
	}
	/* RFC 9112 6.3: these statuses have no body, regardless of headers. */
	if (status < 200 || status == 204 || status == 304) {
		return 1;
	}

	/* Determine body length from Content-Length header */
	const char *const restrict cl =
		strstr(ctx->buf, "\r\nContent-Length: ");
	if (cl == NULL || cl >= hend) {
		/* An unencoded response without a declared length ends at EOF. */
		if (eof) {
			return 1;
		}
		return ctx->nread == sizeof(ctx->buf) - 1u ? -1 : 0;
	}
	char *end;
	errno = 0;
	const unsigned long parsed = strtoul(cl + 18, &end, 10);
	if (errno != 0 || end == cl + 18 || end > hend ||
	    strncmp(end, "\r\n", 2) != 0 || parsed > sizeof(ctx->buf) - 1u) {
		return -1;
	}
	const size_t content_length = (size_t)parsed;

	const size_t body_offset = (size_t)(hend - ctx->buf) + 4u;
	if (content_length > sizeof(ctx->buf) - 1u - body_offset) {
		return -1;
	}
	if (ctx->nread - body_offset >= content_length) {
		return 1;
	}
	return eof ? -1 : 0;
}

/* EOF predicate — used by test_connection_close */

struct eof_wait_ctx {
	int fd;
};

static int eof_wait_predicate(void *ptr)
{
	const struct eof_wait_ctx *const restrict ctx = ptr;
	char buf[1];
	const ssize_t n = read(ctx->fd, buf, sizeof(buf));
	if (n < 0) {
		const int err = errno;
		if (err == EINTR || err == EAGAIN || err == EWOULDBLOCK ||
		    err == ENOBUFS || err == ENOMEM) {
			return 0;
		}
		return -1;
	}
	return n == 0 ? 1 : 0;
}

/* A reset may discard the queued 413. Other transport failures and invalid
 * framing must still fail the oversized-request regression. */
static int oversized_wait_predicate(void *ptr)
{
	struct resp_wait_ctx *const ctx = ptr;
	const int result = resp_wait_predicate(ctx);
	if (result < 0) {
		return ctx->read_error == ECONNRESET ? 1 : -1;
	}
	return result > 0 && parse_status(ctx->buf) != 413 ? -1 : result;
}

/* Response inspection helpers */

/* Returns the HTTP status code from the response in buf, or -1 on failure. */
static int parse_status(const char *restrict buf)
{
	static const char pfx[] = "HTTP/1.1 ";
	const size_t pfx_len = sizeof(pfx) - 1u;
	if (strncmp(buf, pfx, pfx_len) != 0) {
		return -1;
	}
	const char *const status = buf + pfx_len;
	int code = 0;
	for (size_t i = 0; i < 3; i++) {
		if (status[i] < '0' || status[i] > '9') {
			return -1;
		}
		code = code * 10 + status[i] - '0';
	}
	if (status[3] != ' ' || code < 100) {
		return -1;
	}
	return code;
}

T_DECLARE_CASE(test_status_parser_requires_three_digit_token)
{
	static const struct {
		const char *response;
		int status;
	} cases[] = {
		{ "HTTP/1.1 100 Continue\r\n\r\n", 100 },
		{ "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 200 },
		{ "HTTP/1.1 204 \r\n\r\n", 204 },
		{ "HTTP/1.1 999 Unrecognized\r\n\r\n", 999 },
		{ "", -1 },
		{ "HTTP/1.1 ", -1 },
		{ "HTTP/1.1 2", -1 },
		{ "HTTP/1.1 20", -1 },
		{ "HTTP/1.1 200", -1 },
		{ "HTTP/1.1 200garbage\r\n\r\n", -1 },
		{ "HTTP/1.1 +200 OK\r\n\r\n", -1 },
		{ "HTTP/1.1 -200 OK\r\n\r\n", -1 },
		{ "HTTP/1.1 0200 OK\r\n\r\n", -1 },
		{ "HTTP/1.1  200 OK\r\n\r\n", -1 },
		{ "HTTP/1.1 200\tOK\r\n\r\n", -1 },
		{ "HTTP/1.1 20x OK\r\n\r\n", -1 },
		{ "HTTP/1.1 099 Invalid\r\n\r\n", -1 },
		{ "HTTP/1.0 200 OK\r\n\r\n", -1 },
	};
	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		T_LOGF("status control %zu", i);
		T_EXPECT_EQ(parse_status(cases[i].response), cases[i].status);
	}
}

/* Returns true when needle appears anywhere in the NUL-terminated response;
 * sufficient here since the checked strings are unambiguous. */
static bool resp_contains(const char *restrict buf, const char *restrict needle)
{
	return strstr(buf, needle) != NULL;
}

static bool metric_sample_contains(const char *response, const char *sample)
{
	const size_t len = strlen(sample);
	const char *match = response;
	while ((match = strstr(match, sample)) != NULL) {
		if ((match == response || match[-1] == '\n') &&
		    (match[len] == '\n' || match[len] == '\0')) {
			return true;
		}
		match++;
	}
	return false;
}

T_DECLARE_CASE(test_metric_value_boundary_rejects_prefixes)
{
	static const char response[] =
		"multiplexd_rst_sent_total 110\n"
		"multiplexd_session_window_bytes{identity=\"peer\"} 327680\n"
		"multiplexd_session_rtt_seconds{identity=\"peer\"} 0.029\n";
	T_EXPECT(!metric_sample_contains(
		response, "multiplexd_rst_sent_total 11"));
	T_EXPECT(!metric_sample_contains(
		response,
		"multiplexd_session_window_bytes{identity=\"peer\"} 32768"));
	T_EXPECT(!metric_sample_contains(
		response,
		"multiplexd_session_rtt_seconds{identity=\"peer\"} 0.02"));
	T_EXPECT(metric_sample_contains(
		response, "multiplexd_rst_sent_total 110"));
	T_EXPECT(!metric_sample_contains(
		"other_multiplexd_rst_sent_total 11\n",
		"multiplexd_rst_sent_total 11"));
	T_EXPECT(metric_sample_contains(
		"multiplexd_rst_sent_total 110\nmultiplexd_rst_sent_total 11\n",
		"multiplexd_rst_sent_total 11"));
}

/* The Date header's day/month names must always be the RFC
 * 7231-mandated English abbreviations, regardless of the process locale
 * set by init()'s own setlocale(LC_ALL, ""). Parses the full IMF-fixdate
 * structure (not just the two name fields) so a malformed or empty Date
 * header fails this check too, not just a wrong-language one. */
static bool resp_date_is_english_imf_fixdate(const char *restrict buf)
{
	const char *const header = strstr(buf, "\r\nDate: ");
	if (header == NULL) {
		return false;
	}
	const char *const date = header + 8;
	const char *const end = strstr(date, "\r\n");
	if (end == NULL || end - date != 29 ||
	    strncmp(date + 3, ", ", 2) != 0 || date[7] != ' ' ||
	    date[11] != ' ' || date[16] != ' ' || date[19] != ':' ||
	    date[22] != ':' || strncmp(date + 25, " GMT", 4) != 0) {
		return false;
	}
	static const size_t digits[] = {
		5, 6, 12, 13, 14, 15, 17, 18, 20, 21, 23, 24,
	};
	for (size_t i = 0; i < ARRAY_SIZE(digits); i++) {
		if (date[digits[i]] < '0' || date[digits[i]] > '9') {
			return false;
		}
	}
	static const char *const wdays[] = {
		"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat",
	};
	static const char *const months[] = {
		"Jan", "Feb", "Mar", "Apr", "May", "Jun",
		"Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
	};
	bool wday_ok = false;
	for (size_t i = 0; i < ARRAY_SIZE(wdays); i++) {
		wday_ok = wday_ok || strncmp(date, wdays[i], 3) == 0;
	}
	bool month_ok = false;
	for (size_t i = 0; i < ARRAY_SIZE(months); i++) {
		month_ok = month_ok || strncmp(date + 8, months[i], 3) == 0;
	}
	const int day = (date[5] - '0') * 10 + date[6] - '0';
	const int hour = (date[17] - '0') * 10 + date[18] - '0';
	const int minute = (date[20] - '0') * 10 + date[21] - '0';
	const int second = (date[23] - '0') * 10 + date[24] - '0';
	/* RFC 9110 permits 60 for a leap second. */
	return wday_ok && month_ok && day >= 1 && day <= 31 && hour <= 23 &&
	       minute <= 59 && second <= 60;
}

T_DECLARE_CASE(test_response_reader_requires_complete_framing)
{
	static const struct {
		const char *response;
		int first, eof;
	} cases[] = {
		{ "", 0, -1 },
		{ "HTTP/1.1 200 OK\r\nContent-Len", 0, -1 },
		{ "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc", 0, -1 },
		{ "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nabc", 1, 1 },
		{ "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", 1, 1 },
		{ "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n", 0, 1 },
		{ "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nabc", 0, 1 },
		{ "HTTP/1.1 100 Continue\r\n\r\n", 1, 1 },
		{ "HTTP/1.1 204 No Content\r\n\r\n", 1, 1 },
		{ "HTTP/1.1 304 Not Modified\r\nContent-Length: 100\r\n\r\n", 1,
		  1 },
		{ "bad status\r\n\r\n", -1, -1 },
		{ "HTTP/1.1 200garbage\r\nContent-Length: 0\r\n\r\n", -1, -1 },
		{ "HTTP/1.1 +200 OK\r\nContent-Length: 0\r\n\r\n", -1, -1 },
		{ "HTTP/1.1 0200 OK\r\nContent-Length: 0\r\n\r\n", -1, -1 },
		{ "HTTP/1.1 200\tOK\r\nContent-Length: 0\r\n\r\n", -1, -1 },
		{ "HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n", -1, -1 },
		{ "HTTP/1.1 200 \r\nContent-Length: 0\r\n\r\n", 1, 1 },
		{ "HTTP/1.1 200 OK\r\nContent-Length: 999999999999999999999999\r\n\r\n",
		  -1, -1 },
	};
	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		int fds[2];
		T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
		T_CHECK(socket_set_nonblock(fds[0]) == 0);
		const size_t len = strlen(cases[i].response);
		T_CHECK(write(fds[1], cases[i].response, len) == (ssize_t)len);
		struct resp_wait_ctx ctx = { .fd = fds[0] };
		const int first = resp_wait_predicate(&ctx);
		T_CHECK(shutdown(fds[1], SHUT_WR) == 0);
		const int eof = resp_wait_predicate(&ctx);
		(void)close(fds[0]);
		(void)close(fds[1]);
		T_LOGF("framing control %zu", i);
		T_EXPECT_EQ(first, cases[i].first);
		T_EXPECT_EQ(eof, cases[i].eof);
	}
	/* A full capture cannot observe the EOF needed to finish this body. */
	struct resp_wait_ctx full = { .fd = -1,
				      .nread = sizeof(full.buf) - 1u };
	memset(full.buf, 'a', full.nread);
	static const char header[] = "HTTP/1.1 200 OK\r\n\r\n";
	memcpy(full.buf, header, sizeof(header) - 1u);
	full.buf[full.nread] = '\0';
	T_EXPECT_EQ(resp_wait_predicate(&full), -1);
}

T_DECLARE_CASE(test_oversized_reader_requires_413_or_reset)
{
	static const struct {
		const char *response;
		int first, eof;
	} cases[] = {
		{ "", 0, -1 },
		{ "garbage\r\n\r\n", -1, -1 },
		{ "HTTP/1.1 413 Too Large\r\nContent-Len", 0, -1 },
		{ "HTTP/1.1 413 Too Large\r\nContent-Length: 3\r\n\r\na", 0,
		  -1 },
		{ "HTTP/1.1 413 Too Large\r\nContent-Length: bad\r\n\r\n", -1,
		  -1 },
		{ "HTTP/1.1 413 Too Large\r\nContent-Length: 0\r\n\r\n", 1, 1 },
		{ "HTTP/1.1 413 Too Large\r\nConnection: close\r\n\r\nbody", 0,
		  1 },
		{ "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", -1, -1 },
	};
	for (size_t i = 0; i < ARRAY_SIZE(cases); i++) {
		int fds[2];
		T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
		T_CHECK(socket_set_nonblock(fds[0]) == 0);
		const size_t len = strlen(cases[i].response);
		T_CHECK(write(fds[1], cases[i].response, len) == (ssize_t)len);
		struct resp_wait_ctx ctx = { .fd = fds[0] };
		const int first = oversized_wait_predicate(&ctx);
		T_CHECK(shutdown(fds[1], SHUT_WR) == 0);
		const int eof = oversized_wait_predicate(&ctx);
		(void)close(fds[0]);
		(void)close(fds[1]);
		T_LOGF("oversized response control %zu", i);
		T_EXPECT_EQ(first, cases[i].first);
		T_EXPECT_EQ(eof, cases[i].eof);
		T_EXPECT_EQ(ctx.read_error, 0);
	}
	struct resp_wait_ctx invalid = { .fd = -1 };
	T_EXPECT_EQ(oversized_wait_predicate(&invalid), -1);
	T_EXPECT_EQ(invalid.read_error, EBADF);

	/* Closing with unread input produces the real reset allowed above. */
	int fds[2];
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
	T_CHECK(socket_set_nonblock(fds[0]) == 0);
	T_CHECK(write(fds[0], "unread", 6) == 6);
	(void)close(fds[1]);
	struct resp_wait_ctx reset = { .fd = fds[0] };
	const int result = oversized_wait_predicate(&reset);
	(void)close(fds[0]);
	T_EXPECT_EQ(result, 1);
	T_EXPECT_EQ(reset.read_error, ECONNRESET);
}

T_DECLARE_CASE(test_date_validator_rejects_malformed_fields)
{
	static const char *const invalid[] = {
		"Sun, 06 Nov nonsense",
		"Sun, 06 Nov 1994 08:49:37",
		"Sun, 6 Nov 1994 08:49:37 GMT",
		"Sun, 06 Nov 994 08:49:37 GMT",
		"Sun, 06 Nov 1994 8:49:37 GMT",
		"Sun, 06 Nov 1994 08:9:37 GMT",
		"Sun, 06 Nov 1994 08:49:7 GMT",
		"Sun, 06 Nov 1994 08:49:37 UTC",
		"Sun, 06 Nov 1994 08:49:37 GMT junk",
		"sun, 06 Nov 1994 08:49:37 GMT",
		"Sun, 06 Xxx 1994 08:49:37 GMT",
		"Sun, 00 Nov 1994 08:49:37 GMT",
		"Sun, 32 Nov 1994 08:49:37 GMT",
		"Sun, 06 Nov 1994 24:49:37 GMT",
		"Sun, 06 Nov 1994 08:60:37 GMT",
		"Sun, 06 Nov 1994 08:49:61 GMT",
		"Sun, 06 Nov 1994 08:49:37 GMT\n",
	};
	T_EXPECT(resp_date_is_english_imf_fixdate(
		"HTTP/1.1 200 OK\r\nDate: Sun, 06 Nov 1994 08:49:37 GMT\r\n\r\n"));
	T_EXPECT(resp_date_is_english_imf_fixdate(
		"HTTP/1.1 200 OK\r\nDate: Sat, 31 Dec 2016 23:59:60 GMT\r\n\r\n"));
	T_EXPECT(!resp_date_is_english_imf_fixdate("HTTP/1.1 200 OK\r\n\r\n"));
	for (size_t i = 0; i < ARRAY_SIZE(invalid); i++) {
		char response[128];
		(void)snprintf(
			response, sizeof(response),
			"HTTP/1.1 200 OK\r\nDate: %s\r\n\r\n", invalid[i]);
		T_LOGF("malformed Date: %s", invalid[i]);
		T_EXPECT(!resp_date_is_english_imf_fixdate(response));
	}
}

/* Individual test fixtures — small inline request strings */

#define REQ_HEALTHY_GET                                                        \
	"GET /healthy HTTP/1.1\r\n"                                            \
	"Host: test\r\n"                                                       \
	"\r\n"

#define REQ_STATS_GET                                                          \
	"GET /stats HTTP/1.1\r\n"                                              \
	"Host: test\r\n"                                                       \
	"\r\n"

#define REQ_STATS_GET_NOBANNER                                                 \
	"GET /stats?nobanner=1 HTTP/1.1\r\n"                                   \
	"Host: test\r\n"                                                       \
	"\r\n"

#define REQ_STATS_POST                                                         \
	"POST /stats HTTP/1.1\r\n"                                             \
	"Host: test\r\n"                                                       \
	"Content-Length: 0\r\n"                                                \
	"\r\n"

#define REQ_METRICS_GET                                                        \
	"GET /metrics HTTP/1.1\r\n"                                            \
	"Host: test\r\n"                                                       \
	"\r\n"

#define REQ_NOTFOUND_GET                                                       \
	"GET /nonexistent HTTP/1.1\r\n"                                        \
	"Host: test\r\n"                                                       \
	"\r\n"

#define REQ_STATS_DELETE                                                       \
	"DELETE /stats HTTP/1.1\r\n"                                           \
	"Host: test\r\n"                                                       \
	"\r\n"

#define REQ_HEALTHY_CLOSE                                                      \
	"GET /healthy HTTP/1.1\r\n"                                            \
	"Host: test\r\n"                                                       \
	"Connection: close\r\n"                                                \
	"\r\n"

#define REQ_HEALTHY_MULTI_TOKEN_CLOSE                                          \
	"GET /healthy HTTP/1.1\r\n"                                            \
	"Host: test\r\n"                                                       \
	"Connection: keep-alive, close\r\n"                                    \
	"\r\n"

/* A 34-octet token list whose trailing "close" lands past the old 32-byte
 * value buffer; truncation to "...cl" dropped the token and held the socket. */
#define REQ_HEALTHY_LONG_CLOSE                                                 \
	"GET /healthy HTTP/1.1\r\n"                                            \
	"Host: test\r\n"                                                       \
	"Connection: TE, Upgrade, HTTP2-Settings, close\r\n"                   \
	"\r\n"

/* RFC 7230 3.2.2: a repeated list-valued Connection header is the combined
 * list; the pre-fix last-one-wins overwrite served "close" then "TE" as
 * keep-alive. */
#define REQ_HEALTHY_REPEATED_CLOSE                                             \
	"GET /healthy HTTP/1.1\r\n"                                            \
	"Host: test\r\n"                                                       \
	"Connection: close\r\n"                                                \
	"Connection: TE\r\n"                                                   \
	"\r\n"

#define REQ_HEALTHY_HTTP10                                                     \
	"GET /healthy HTTP/1.0\r\n"                                            \
	"Host: test\r\n"                                                       \
	"\r\n"

#define REQ_TRANSFER_ENCODING_CHUNKED                                          \
	"PUT /config HTTP/1.1\r\n"                                             \
	"Host: test\r\n"                                                       \
	"Transfer-Encoding: chunked\r\n"                                       \
	"\r\n"

#define REQ_DUPLICATE_CONTENT_LENGTH                                           \
	"PUT /config HTTP/1.1\r\n"                                             \
	"Host: test\r\n"                                                       \
	"Content-Length: 5\r\n"                                                \
	"Content-Length: 5\r\n"                                                \
	"\r\n"                                                                 \
	"12345"

/* strtoul() accepts a leading '+' that RFC 7230 3.3.2's Content-Length =
 * 1*DIGIT grammar disallows. */
#define REQ_CONTENT_LENGTH_PLUS_SIGN                                           \
	"PUT /config HTTP/1.1\r\n"                                             \
	"Host: test\r\n"                                                       \
	"Content-Length: +29\r\n"                                              \
	"\r\n"                                                                 \
	"{\"mux_connect\":\"127.0.0.1:1\"}"

/* Network-path-reference request-target: url_parse() treats "config" as a
 * host with no further path segment, so .path is legitimately NULL. */
#define REQ_MALFORMED_URL_DOUBLE_SLASH                                         \
	"GET //config HTTP/1.1\r\n"                                            \
	"Host: test\r\n"                                                       \
	"\r\n"

/* No leading slash: url_parse() reports this via .defacto, leaving .path
 * NULL (zero-initialized). */
#define REQ_MALFORMED_URL_NO_SLASH                                             \
	"GET x HTTP/1.1\r\n"                                                   \
	"Host: test\r\n"                                                       \
	"\r\n"

#define REQ_CONFIG_GET                                                         \
	"GET /config HTTP/1.1\r\n"                                             \
	"Host: test\r\n"                                                       \
	"\r\n"

#define REQ_CONFIG_PUT_MALFORMED                                               \
	"PUT /config HTTP/1.1\r\n"                                             \
	"Host: test\r\n"                                                       \
	"Content-Length: 9\r\n"                                                \
	"\r\n"                                                                 \
	"{bad json"

/* A query component whose percent-encoding is invalid: url_query_component()'s
 * unescape() rejects "%ZZ", exercising handle_stats()'s malformed-query 400. */
#define REQ_STATS_MALFORMED_QUERY                                              \
	"GET /stats?%ZZ HTTP/1.1\r\n"                                          \
	"Host: test\r\n"                                                       \
	"\r\n"

/* PUT /config with neither Content-Length nor Transfer-Encoding reaches
 * handle_config_put()'s 411 Length Required branch. */
#define REQ_CONFIG_PUT_NO_LENGTH                                               \
	"PUT /config HTTP/1.1\r\n"                                             \
	"Host: test\r\n"                                                       \
	"\r\n"

/* PUT /config with an explicit empty body reaches the empty-body 400 branch. */
#define REQ_CONFIG_PUT_EMPTY_BODY                                              \
	"PUT /config HTTP/1.1\r\n"                                             \
	"Host: test\r\n"                                                       \
	"Content-Length: 0\r\n"                                                \
	"\r\n"

/* /healthy took any method; HEAD in particular got a body-bearing 503. */
#define REQ_HEALTHY_HEAD                                                       \
	"HEAD /healthy HTTP/1.1\r\n"                                           \
	"Host: test\r\n"                                                       \
	"Connection: close\r\n"                                                \
	"\r\n"

#define REQ_HEALTHY_PUT                                                        \
	"PUT /healthy HTTP/1.1\r\n"                                            \
	"Host: test\r\n"                                                       \
	"Connection: close\r\n"                                                \
	"Content-Length: 0\r\n"                                                \
	"\r\n"

#define REQ_METRICS_DELETE                                                     \
	"DELETE /metrics HTTP/1.1\r\n"                                         \
	"Host: test\r\n"                                                       \
	"Connection: close\r\n"                                                \
	"\r\n"

#define REQ_EXPECT_UNKNOWN                                                     \
	"GET /healthy HTTP/1.1\r\n"                                            \
	"Host: test\r\n"                                                       \
	"Connection: close\r\n"                                                \
	"Expect: something-else\r\n"                                           \
	"\r\n"

/* A pending 100-continue expectation must never displace a final response
 * queued before the interim was owed (RFC 9110 10.1.1: a final status answers
 * the expectation by itself). */
#define REQ_EXPECT_NO_BODY                                                     \
	"GET /healthy HTTP/1.1\r\n"                                            \
	"Host: test\r\n"                                                       \
	"Connection: close\r\n"                                                \
	"Expect: 100-continue\r\n"                                             \
	"\r\n"

#define REQ_EXPECT_CONFIG_EMPTY_BODY                                           \
	"PUT /config HTTP/1.1\r\n"                                             \
	"Host: test\r\n"                                                       \
	"Connection: close\r\n"                                                \
	"Expect: 100-continue\r\n"                                             \
	"Content-Length: 0\r\n"                                                \
	"\r\n"

#define REQ_EXPECT_OVERSIZED_BODY                                              \
	"PUT /config HTTP/1.1\r\n"                                             \
	"Host: test\r\n"                                                       \
	"Expect: 100-continue\r\n"                                             \
	"Content-Length: 99999999\r\n"                                         \
	"\r\n"

#define REQ_EXPECT_TRANSFER_ENCODING                                           \
	"PUT /config HTTP/1.1\r\n"                                             \
	"Host: test\r\n"                                                       \
	"Expect: 100-continue\r\n"                                             \
	"Transfer-Encoding: chunked\r\n"                                       \
	"\r\n"

/* The rejected framing must not be parsed past: the trailing bytes would
 * otherwise satisfy the first Content-Length and dispatch the handler. */
#define REQ_EXPECT_DUPLICATE_CONTENT_LENGTH                                    \
	"GET /healthy HTTP/1.1\r\n"                                            \
	"Host: test\r\n"                                                       \
	"Expect: 100-continue\r\n"                                             \
	"Content-Length: 1\r\n"                                                \
	"Content-Length: 2\r\n"                                                \
	"\r\n"                                                                 \
	"ab"

/* RFC 9110 10.1.1 / 15.2: an HTTP/1.0 request's expectation is ignored and
 * no 1xx is ever sent to an HTTP/1.0 client. */
#define REQ_EXPECT_HTTP10_HEADERS                                              \
	"GET /healthy HTTP/1.0\r\n"                                            \
	"Host: test\r\n"                                                       \
	"Expect: 100-continue\r\n"                                             \
	"Content-Length: 2\r\n"                                                \
	"\r\n"

#define REQ_EXPECT_UNKNOWN_HTTP10                                              \
	"GET /healthy HTTP/1.0\r\n"                                            \
	"Host: test\r\n"                                                       \
	"Expect: something-else\r\n"                                           \
	"\r\n"

/* http_parse() copies the request-line version verbatim without interpreting
 * it; recv_cb() must reject a token that is not a supported HTTP/1.x version
 * rather than dispatch it as a normal request. */

/* Trailing garbage on an otherwise HTTP/1.1 token: pre-fix, the prefix match
 * in api_should_keepalive() even treated it as a persistent HTTP/1.1. */
#define REQ_VERSION_JUNK_SUFFIX                                                \
	"GET /healthy HTTP/1.1junk\r\n"                                        \
	"Host: test\r\n"                                                       \
	"\r\n"

/* Empty version field: http_parse() accepts an empty third request-line field
 * and leaves the version check to the caller (see net/http.c). */
#define REQ_VERSION_EMPTY                                                      \
	"GET /healthy \r\n"                                                    \
	"Host: test\r\n"                                                       \
	"\r\n"

/* Well-formed grammar but an unsupported major version (RFC 9112 2.3 -> 505). */
#define REQ_VERSION_HTTP2                                                      \
	"GET /healthy HTTP/2.0\r\n"                                            \
	"Host: test\r\n"                                                       \
	"\r\n"

/* A NUL octet anywhere in the request head is a field value (or request
 * line) that RFC 9110 5.5 requires rejecting; the fixtures below carry it
 * embedded, so they are sent by explicit length rather than strlen(). */
#define REQ_NUL_IN_HEADER_VALUE                                                \
	"GET /healthy HTTP/1.1\r\n"                                            \
	"Host: x\0y\r\n"                                                       \
	"\r\n"

#define REQ_NUL_IN_REQUEST_LINE                                                \
	"GET /heal\0thy HTTP/1.1\r\n"                                          \
	"Host: test\r\n"                                                       \
	"\r\n"

/* The body is length-delimited, so a NUL there is legal payload and must not
 * be mistaken for one in the head when both arrive in one read. */
#define REQ_NUL_IN_BODY                                                        \
	"GET /healthy HTTP/1.1\r\n"                                            \
	"Host: test\r\n"                                                       \
	"Content-Length: 3\r\n"                                                \
	"\r\n"                                                                 \
	"a\0b"

/* Helper — perform a single HTTP exchange of len request bytes on fx and fill
 * rctx.  Returns 0 on success, -1 on timeout or error. */
static int do_exchange_len(
	struct apifx *restrict fx, struct resp_wait_ctx *restrict rctx,
	const char *restrict request, const size_t len)
{
	*rctx = (struct resp_wait_ctx){ .fd = fx->cli_fd, .nread = 0 };
	if (do_send(fx, fx->cli_fd, request, len) != 0) {
		return -1;
	}
	return wait_until(
		fx, (double)API_RESP_TIMEOUT_MS / 1000.0, resp_wait_predicate,
		rctx);
}

/* Helper — perform a single HTTP exchange on fx and fill rctx.
 * Returns 0 on success, -1 on timeout or error. */
static int do_exchange(
	struct apifx *restrict fx, struct resp_wait_ctx *restrict rctx,
	const char *restrict request)
{
	return do_exchange_len(fx, rctx, request, strlen(request));
}

static bool g_fail_api_expectation;
static struct apifx *g_failed_api_fixture;
static int g_failed_api_client_fd;
static int g_failed_api_server_fd;

/* Single HTTP exchange; T_FAILNOW on error. rctx->buf valid on return. */
T_DECLARE_SUBCASE(
	assert_exchange, struct apifx *restrict fx,
	struct resp_wait_ctx *restrict rctx, const char *restrict request)
{
	if (g_fail_api_expectation) {
		g_failed_api_fixture = fx;
		g_failed_api_client_fd = fx->cli_fd;
		g_failed_api_server_fd = fx->srv_fd;
		T_EXPECT(false);
	}
	if (do_exchange(fx, rctx, request) != 0) {
		T_LOG("response timeout or send error");
		T_FAILNOW();
	}
}

/* Single HTTP exchange of a request that may embed NUL octets; T_FAILNOW on
 * error.  rctx->buf valid on return. */
T_DECLARE_SUBCASE(
	assert_exchange_len, struct apifx *restrict fx,
	struct resp_wait_ctx *restrict rctx, const char *restrict request,
	const size_t len)
{
	if (do_exchange_len(fx, rctx, request, len) != 0) {
		T_LOG("response timeout or send error");
		T_FAILNOW();
	}
}

/* Test cases */

T_DECLARE_CASE(test_healthy_get)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	/* This test binary never calls init(), so LC_TIME is still "C" here
	 * -- switch to a genuinely non-English locale (best effort; a no-op
	 * if unavailable, matching how init()'s own setlocale(LC_ALL, "")
	 * silently keeps "C" when the environment's requested locale isn't
	 * installed) so the Date header's day/month names are checked under
	 * an LC_TIME whose %a/%b would differ from the RFC's English names,
	 * guarding against any locale-dependent formatting of the header. */
	const char *const prev_locale = setlocale(LC_TIME, NULL);
	static char saved_locale[64];
	memset(saved_locale, 0, sizeof(saved_locale));
	if (prev_locale != NULL) {
		(void)snprintf(
			saved_locale, sizeof(saved_locale), "%s", prev_locale);
	}
	T_CLEANUP(restore_time_locale, saved_locale);
	(void)setlocale(LC_TIME, "zh_CN.utf8");

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_HEALTHY_GET);
	/* Restore the locale and tear down before asserting so a failing T_EXPECT
	 * can't skip either (rctx.buf is a stack buffer, safe to read afterward). */
	(void)setlocale(LC_TIME, saved_locale[0] != '\0' ? saved_locale : "C");
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 200);
	T_EXPECT(resp_contains(rctx.buf, "Content-Length: 0"));
	T_EXPECT(resp_date_is_english_imf_fixdate(rctx.buf));
}

T_DECLARE_CASE(test_stats_get_text)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_STATS_GET);
	/* Teardown before asserting so a failing T_EXPECT can't skip it (rctx.buf
	 * is a stack buffer, safe to read afterward). */
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 200);
	T_EXPECT(resp_contains(rctx.buf, "text/plain"));
	T_EXPECT(resp_contains(rctx.buf, "Sessions"));
	T_EXPECT(resp_contains(rctx.buf, "Streams"));
	T_EXPECT(resp_contains(rctx.buf, "Stream Opens"));
	T_EXPECT(resp_contains(rctx.buf, "fastopen"));
	T_EXPECT(resp_contains(rctx.buf, "Stream Latency"));
#if WITH_TLS
	T_EXPECT(resp_contains(rctx.buf, "TLS Failures"));
#endif
	T_EXPECT(resp_contains(rctx.buf, "RST Frames"));
	T_EXPECT(resp_contains(rctx.buf, "Stream Errors"));
}

T_DECLARE_CASE(test_stats_buffered_data_uses_configured_frame_size)
{
	/* "Buffered Data" Tx must scale with the configured wire frame size
	 * (header + configured payload cap), not a hardcoded constant. */
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);
	fx.conf.mux.max_frame_payload = 65536 - MUX_FRAME_HEADER_SIZE;
	/* The buffer gauges live on the tunnel, so the figure has to come from one.
	 * Poking through the session's own counter block exercises the production
	 * write path and so also proves tunnel_new() wired the block per-tunnel.
	 * The tunnel carries no streams, so nothing decrements the gauge again. */
	struct tunnel *const t = make_established_tunnel(&fx, 0);
	T_CHECK(t != NULL);
	fx.srv.mux_tunnel = t;
	struct mux_session *const ss = tunnel_session(t);
	COUNTER_ADD(ss->cnt.buffers.send_buffered_frames, 10);

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_STATS_GET);
	/* Teardown before asserting so a failing T_EXPECT can't skip it (rctx.buf
	 * is a stack buffer and the expected/stale figures below derive only from
	 * constants, so all are safe to read afterward). */
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 200);

	char expect_tx[16];
	(void)format_iec_bytes(
		expect_tx, sizeof(expect_tx), (double)(10 * 65536));
	T_EXPECT(resp_contains(rctx.buf, expect_tx));

	/* The pre-fix hardcoded 16384 must not appear as the Tx figure. */
	char stale_tx[16];
	(void)format_iec_bytes(
		stale_tx, sizeof(stale_tx), (double)(10 * 16384));
	if (strcmp(expect_tx, stale_tx) != 0) {
		T_EXPECT(!resp_contains(rctx.buf, stale_tx));
	}
}

T_DECLARE_CASE(test_stats_get_nobanner)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_STATS_GET_NOBANNER);
	/* Teardown before asserting so a failing T_EXPECT can't skip it (rctx.buf
	 * is a stack buffer, safe to read afterward). */
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 200);
	T_EXPECT(resp_contains(rctx.buf, "text/plain"));
	T_EXPECT(resp_contains(rctx.buf, "Server Time"));
	T_EXPECT(!resp_contains(rctx.buf, "multiplexd "));
}

T_DECLARE_CASE(test_stats_post_text)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_STATS_POST);
	/* Teardown before asserting so a failing T_EXPECT can't skip it (rctx.buf
	 * is a stack buffer, safe to read afterward). */
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 200);
	T_EXPECT(resp_contains(rctx.buf, "text/plain"));
	T_EXPECT(resp_contains(rctx.buf, "Reconnects"));
	T_EXPECT(resp_contains(rctx.buf, "Server Load"));
}

T_DECLARE_CASE(test_metrics_get)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_METRICS_GET);
	/* Teardown before asserting so a failing T_EXPECT can't skip it (rctx.buf
	 * is a stack buffer, safe to read afterward). */
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 200);
	T_EXPECT(resp_contains(rctx.buf, "text/plain; version=0.0.4"));
	T_EXPECT(resp_contains(rctx.buf, "multiplexd_sessions "));
	T_EXPECT(resp_contains(rctx.buf, "multiplexd_stream_open_total"));
	T_EXPECT(resp_contains(rctx.buf, "multiplexd_stream_fastopen_total"));
	T_EXPECT(resp_contains(
		rctx.buf, "multiplexd_stream_establish_latency_seconds_count"));
}

T_DECLARE_CASE(test_not_found)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_NOTFOUND_GET);
	/* Teardown before asserting so a failing T_EXPECT can't skip it (rctx.buf
	 * is a stack buffer, safe to read afterward). */
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 404);
}

T_DECLARE_CASE(test_method_not_allowed)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_STATS_DELETE);
	/* Teardown before asserting so a failing T_EXPECT can't skip it (rctx.buf
	 * is a stack buffer, safe to read afterward). */
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 405);
}

/* Headers exceed HTTP_MAX_ENTITY with no terminator; server rejects with
 * 413 and closes. The close may surface as a reset (see
 * oversized_wait_predicate). */
T_DECLARE_CASE(test_request_too_large)
{
	static struct apifx fx;
	char *big_req = NULL;

	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	static const char pfx[] = "GET / HTTP/1.1\r\nX-Pad: ";
	const size_t pfx_len = sizeof(pfx) - 1u;
	/* pad_len exceeds HTTP_MAX_ENTITY and this system's default AF_UNIX
	 * send-buffer capacity, so do_send() blocks on EAGAIN and exercises
	 * wait_fd_events instead of a single uninterrupted write. */
	const size_t pad_len = 262144;
	const size_t total = pfx_len + pad_len;

	big_req = malloc(total);
	if (big_req == NULL) {
		T_LOG("malloc failed");
		T_FAIL();
		goto cleanup;
	}
	memcpy(big_req, pfx, pfx_len);
	memset(big_req + pfx_len, 'a', pad_len);

	/* A payload large enough to force EAGAIN may itself be cut short by
	 * the server aborting once it detects the oversized entity; a
	 * mid-send reset is valid, not just a mid-read one (see below). */
	const int send_err = do_send(&fx, fx.cli_fd, big_req, total);
	if (send_err != 0 && send_err != EPIPE && send_err != ECONNRESET) {
		T_LOG("do_send failed");
		T_FAIL();
		goto cleanup;
	}

	struct resp_wait_ctx rctx = { .fd = fx.cli_fd };
	if (wait_until(
		    &fx, (double)API_RESP_TIMEOUT_MS / 1000.0,
		    oversized_wait_predicate, &rctx) != 0) {
		T_LOG("response timeout");
		T_FAIL();
		goto cleanup;
	}
	/* Accept either a 413 or a connection reset before the response could be
	 * read; aborting the oversized request is valid server behavior. */
	const int status = parse_status(rctx.buf);
	/* Tear down before asserting so a failing T_EXPECT can't skip cleanup
	 * (status is captured above; rctx.buf is a stack buffer, safe afterward). */
	free(big_req);
	apifx_teardown(&fx);
	if (rctx.read_error != ECONNRESET) {
		T_EXPECT_EQ(status, 413);
	}
	return;

cleanup:
	free(big_req);
	apifx_teardown(&fx);
}

/* Two GET /healthy on the same HTTP/1.1 connection (keep-alive reuse);
 * both must return 200. */
T_DECLARE_CASE(test_keepalive)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	struct resp_wait_ctx rctx1;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx1, REQ_HEALTHY_GET);

	/* Second request on the same connection */
	struct resp_wait_ctx rctx2;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx2, REQ_HEALTHY_GET);
	/* Teardown after the last exchange but before asserting so a failing
	 * T_EXPECT can't skip it (both rctx buffers are stack buffers, safe to
	 * read afterward). */
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx1.buf), 200);
	T_EXPECT(resp_contains(rctx1.buf, "keep-alive"));
	T_EXPECT_EQ(parse_status(rctx2.buf), 200);
}

/* "Connection: close": server must close after sending the response. */
T_DECLARE_CASE(test_connection_close)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_HEALTHY_CLOSE);

	/* After the response the server must have closed srv_fd; expect EOF. */
	struct eof_wait_ctx ectx = { .fd = fx.cli_fd };
	const bool got_eof = wait_until(
				     &fx, (double)API_RESP_TIMEOUT_MS / 1000.0,
				     eof_wait_predicate, &ectx) == 0;

	/* Teardown after the last fx use (the EOF wait) but before asserting so a
	 * failing T_EXPECT can't skip it; rctx.buf is a stack buffer and the EOF
	 * result is captured above, both safe to read afterward. */
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 200);
	T_EXPECT(resp_contains(rctx.buf, "Connection: close"));
	if (!got_eof) {
		T_LOG("expected EOF after Connection: close not received");
		T_FAIL();
	}
}

/* RFC 7230 6.1: "close" as one token in a Connection list ("keep-alive, close")
 * must still close the connection; the pre-fix exact-string match treated the
 * whole value as keep-alive. */
T_DECLARE_CASE(test_connection_close_multi_token)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(
		assert_exchange, &fx, &rctx, REQ_HEALTHY_MULTI_TOKEN_CLOSE);

	struct eof_wait_ctx ectx = { .fd = fx.cli_fd };
	const bool got_eof = wait_until(
				     &fx, (double)API_RESP_TIMEOUT_MS / 1000.0,
				     eof_wait_predicate, &ectx) == 0;

	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 200);
	T_EXPECT(resp_contains(rctx.buf, "Connection: close"));
	if (!got_eof) {
		T_LOG("expected EOF after multi-token Connection: close");
		T_FAIL();
	}
}

/* A "close" token past the old 32-byte value buffer must still close: the
 * value is parsed at receipt now, not truncated into a fixed copy. */
T_DECLARE_CASE(test_connection_close_long_token_list)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_HEALTHY_LONG_CLOSE);

	struct eof_wait_ctx ectx = { .fd = fx.cli_fd };
	const bool got_eof = wait_until(
				     &fx, (double)API_RESP_TIMEOUT_MS / 1000.0,
				     eof_wait_predicate, &ectx) == 0;

	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 200);
	T_EXPECT(resp_contains(rctx.buf, "Connection: close"));
	if (!got_eof) {
		T_LOG("expected EOF after long-list Connection: close");
		T_FAIL();
	}
}

/* A repeated Connection header combines (RFC 7230 3.2.2): "close" then "TE"
 * must close, not be overwritten to keep-alive by the last line. */
T_DECLARE_CASE(test_connection_close_repeated_header)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_HEALTHY_REPEATED_CLOSE);

	struct eof_wait_ctx ectx = { .fd = fx.cli_fd };
	const bool got_eof = wait_until(
				     &fx, (double)API_RESP_TIMEOUT_MS / 1000.0,
				     eof_wait_predicate, &ectx) == 0;

	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 200);
	T_EXPECT(resp_contains(rctx.buf, "Connection: close"));
	if (!got_eof) {
		T_LOG("expected EOF after repeated Connection: close");
		T_FAIL();
	}
}

T_DECLARE_CASE(test_stats_get_includes_identity_rows)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	fx.srv.identities = table_new(&(struct table_opts){
		.hash = TABLE_OPTS_STR.hash,
		.eq = TABLE_OPTS_STR.eq,
		.flags = TABLE_FAST,
	});
	T_CHECK(fx.srv.identities != NULL);
	struct identity_listener *const sl0 = calloc(1, sizeof(*sl0));
	T_CHECK(sl0 != NULL);
	sl0->peer_identity = "peer-offline";
	struct tunnel *const t0 = make_established_tunnel(&fx, 0);
	T_CHECK(t0 != NULL);
	/* Reset to non-established so tunnel_stats() reports !established. */
	tunnel_session(t0)->state = SESSION_CONNECT;
	PUB_STORE(tunnel_session(t0)->_pub_state, SESSION_CONNECT);
	sl0->tunnels = (struct tunnel **)malloc(sizeof(struct tunnel *));
	T_CHECK(sl0->tunnels != NULL);
	sl0->tunnels[0] = t0;
	set_fixture_pool(&fx, t0, sl0);
	sl0->num_tunnels = 1;
	{
		void *slot = sl0;
		fx.srv.identities =
			table_set(fx.srv.identities, sl0->peer_identity, &slot);
		T_CHECK(slot == NULL);
	}
	struct identity_listener *const sl1 = calloc(1, sizeof(*sl1));
	T_CHECK(sl1 != NULL);
	sl1->peer_identity = "peer-online";
	struct tunnel *const restrict t1 = make_established_tunnel(&fx, 3);
	T_CHECK(t1 != NULL);
	sl1->tunnels = (struct tunnel **)malloc(sizeof(struct tunnel *));
	T_CHECK(sl1->tunnels != NULL);
	sl1->tunnels[0] = t1;
	set_fixture_pool(&fx, t1, sl1);
	sl1->num_tunnels = 1;
	{
		void *slot = sl1;
		fx.srv.identities =
			table_set(fx.srv.identities, sl1->peer_identity, &slot);
		T_CHECK(slot == NULL);
	}

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_STATS_GET);
	/* Tear the fixture down before asserting: a failing T_EXPECT longjmps out
	 * of the case, so running teardown first keeps the identity pool, tunnels,
	 * and fds from leaking on an assertion failure. rctx.buf is a stack buffer,
	 * unaffected by teardown. */
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 200);
	T_EXPECT(resp_contains(rctx.buf, "> Sessions"));
	T_EXPECT(resp_contains(rctx.buf, "\npeer-offline        : offline\n"));
	T_EXPECT(!resp_contains(rctx.buf, "peer-offline        : W=Rx"));
	T_EXPECT(resp_contains(rctx.buf, "\npeer-online         : W=Rx "));
	T_EXPECT(!resp_contains(rctx.buf, "peer-online         : offline"));
}

T_DECLARE_CASE(test_healthy_offline)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	fx.srv.identities = table_new(&(struct table_opts){
		.hash = TABLE_OPTS_STR.hash,
		.eq = TABLE_OPTS_STR.eq,
		.flags = TABLE_FAST,
	});
	T_CHECK(fx.srv.identities != NULL);

	/* An identity listener whose only tunnel is not established (peer
	 * unreachable).  tunnel_state() reads the relaxed-atomic _pub_state
	 * mirror, so the published state must be reset, not just ss->state. */
	struct identity_listener *const sl_down = calloc(1, sizeof(*sl_down));
	T_CHECK(sl_down != NULL);
	sl_down->peer_identity = "peer-down";
	struct tunnel *const t_down = make_established_tunnel(&fx, 0);
	T_CHECK(t_down != NULL);
	struct mux_session *const ss_down = tunnel_session(t_down);
	ss_down->state = SESSION_CONNECT;
	PUB_STORE(ss_down->_pub_state, SESSION_CONNECT);
	sl_down->tunnels = (struct tunnel **)malloc(sizeof(struct tunnel *));
	T_CHECK(sl_down->tunnels != NULL);
	sl_down->tunnels[0] = t_down;
	set_fixture_pool(&fx, t_down, sl_down);
	sl_down->num_tunnels = 1;
	{
		void *slot = sl_down;
		fx.srv.identities = table_set(
			fx.srv.identities, sl_down->peer_identity, &slot);
		T_CHECK(slot == NULL);
	}

	/* A second identity listener that is established stays healthy and must
	 * not be reported. */
	struct identity_listener *const sl_up = calloc(1, sizeof(*sl_up));
	T_CHECK(sl_up != NULL);
	sl_up->peer_identity = "peer-up";
	struct tunnel *const t_up = make_established_tunnel(&fx, 1);
	T_CHECK(t_up != NULL);
	sl_up->tunnels = (struct tunnel **)malloc(sizeof(struct tunnel *));
	T_CHECK(sl_up->tunnels != NULL);
	sl_up->tunnels[0] = t_up;
	set_fixture_pool(&fx, t_up, sl_up);
	sl_up->num_tunnels = 1;
	{
		void *slot = sl_up;
		fx.srv.identities = table_set(
			fx.srv.identities, sl_up->peer_identity, &slot);
		T_CHECK(slot == NULL);
	}

	struct identity_peer peers[] = {
		{ .id = "peer-down", .listen = "127.0.0.1:1" },
		{ .id = "peer-up", .listen = "127.0.0.1:2" },
	};
	fx.conf.identity.peers = peers;
	fx.conf.identity.peers_count = 2;

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_HEALTHY_GET);
	/* Teardown before asserting so a failing T_EXPECT can't skip it (rctx.buf
	 * is a stack buffer, safe to read afterward). */
	fx.conf.identity.peers = NULL;
	fx.conf.identity.peers_count = 0;
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 503);
	T_EXPECT(resp_contains(rctx.buf, "offline: peer-down"));
	T_EXPECT(!resp_contains(rctx.buf, "offline: peer-up"));
}

/* A peer identity carrying C0 control bytes must be escaped in the plaintext
 * /healthy status line, not emitted raw: TAB/CR keep their C-style \t/\r, and
 * any other control byte -- e.g. ESC, the primary ANSI cursor-motion trigger --
 * becomes an inert \xNN so a crafted identity cannot drive the operator's
 * terminal. */
T_DECLARE_CASE(test_healthy_escapes_control_chars_in_identity)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	fx.srv.identities = table_new(&(struct table_opts){
		.hash = TABLE_OPTS_STR.hash,
		.eq = TABLE_OPTS_STR.eq,
		.flags = TABLE_FAST,
	});
	T_CHECK(fx.srv.identities != NULL);

	/* TAB (\t), ESC (\x1b), and CR (\r) in an offline listener's identity. */
	static const char evil_id[] = "a\tb\033c\rd";
	struct identity_listener *const sl = calloc(1, sizeof(*sl));
	T_CHECK(sl != NULL);
	sl->peer_identity = evil_id;
	struct tunnel *const t = make_established_tunnel(&fx, 0);
	T_CHECK(t != NULL);
	struct mux_session *const ss = tunnel_session(t);
	ss->state = SESSION_CONNECT;
	PUB_STORE(ss->_pub_state, SESSION_CONNECT);
	sl->tunnels = (struct tunnel **)malloc(sizeof(struct tunnel *));
	T_CHECK(sl->tunnels != NULL);
	sl->tunnels[0] = t;
	set_fixture_pool(&fx, t, sl);
	sl->num_tunnels = 1;
	{
		void *slot = sl;
		fx.srv.identities =
			table_set(fx.srv.identities, sl->peer_identity, &slot);
		T_CHECK(slot == NULL);
	}

	struct identity_peer peers[] = {
		{ .id = "a\tb\033c\rd", .listen = "127.0.0.1:1" },
	};
	fx.conf.identity.peers = peers;
	fx.conf.identity.peers_count = 1;

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_HEALTHY_GET);
	/* Teardown before asserting so a failing T_EXPECT can't skip it. */
	fx.conf.identity.peers = NULL;
	fx.conf.identity.peers_count = 0;
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 503);
	/* TAB/CR keep their C-style escapes; ESC becomes an inert \x1b. */
	T_EXPECT(resp_contains(rctx.buf, "offline: a\\tb\\x1bc\\rd"));
	/* No raw ESC byte reaches the terminal. */
	T_EXPECT(!resp_contains(rctx.buf, "\033"));
}

T_DECLARE_CASE(test_healthy_all_online)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	static struct identity_peer peer = {
		.id = "peer-up",
		.listen = "127.0.0.1:1",
	};
	fx.conf.identity.peers = &peer;
	fx.conf.identity.peers_count = 1;
	struct tunnel *const t = make_established_tunnel(&fx, 1);
	T_CHECK(t != NULL);
	T_CHECK(pool_tunnel(&fx, t, peer.id));

	struct resp_wait_ctx online, offline;
	T_CALL_SUBCASE(assert_exchange, &fx, &online, REQ_HEALTHY_GET);
	struct mux_session *const ss = tunnel_session(t);
	ss->state = SESSION_CONNECT;
	PUB_STORE(ss->_pub_state, SESSION_CONNECT);
	T_CALL_SUBCASE(assert_exchange, &fx, &offline, REQ_HEALTHY_GET);
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(online.buf), 200);
	T_EXPECT(resp_contains(online.buf, "Content-Length: 0\r\n"));
	const char *const body = strstr(online.buf, "\r\n\r\n");
	T_EXPECT(body != NULL);
	T_EXPECT_EQ(body[4], '\0');
	T_EXPECT_EQ(parse_status(offline.buf), 503);
	T_EXPECT(resp_contains(offline.buf, "offline: peer-up"));
}

T_DECLARE_CASE(test_stats_identity_shows_window_when_rtt_known)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	fx.srv.identities = table_new(&(struct table_opts){
		.hash = TABLE_OPTS_STR.hash,
		.eq = TABLE_OPTS_STR.eq,
		.flags = TABLE_FAST,
	});
	T_CHECK(fx.srv.identities != NULL);
	struct identity_listener *const sl_rtt = calloc(1, sizeof(*sl_rtt));
	T_CHECK(sl_rtt != NULL);
	sl_rtt->peer_identity = "peer-rtt";
	struct tunnel *const restrict t1 = make_established_tunnel(&fx, 1);
	T_CHECK(t1 != NULL);
	struct mux_session *const ss = tunnel_session(t1);
	/* 20 ms RTT */
	ss->estimator.rtt = INT64_C(20000000);
	session_publish_estimate(ss);
	sl_rtt->tunnels = (struct tunnel **)malloc(sizeof(struct tunnel *));
	T_CHECK(sl_rtt->tunnels != NULL);
	sl_rtt->tunnels[0] = t1;
	set_fixture_pool(&fx, t1, sl_rtt);
	sl_rtt->num_tunnels = 1;
	{
		void *slot = sl_rtt;
		fx.srv.identities = table_set(
			fx.srv.identities, sl_rtt->peer_identity, &slot);
		T_CHECK(slot == NULL);
	}

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_STATS_GET);
	/* Teardown before asserting so a failing T_EXPECT can't skip it. */
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 200);
	T_EXPECT(resp_contains(rctx.buf, "peer-rtt"));
	T_EXPECT(resp_contains(rctx.buf, "W=Rx"));
	T_EXPECT(resp_contains(rctx.buf, "RTT"));
	T_EXPECT(!resp_contains(rctx.buf, "BW=Rx"));
}

/* server_stats must count a tunnel that is both s->mux_tunnel and an identity-
 * pool member exactly once: server_on_established pools every dialed tunnel
 * whose peer identity matches an identity.listen key, mux_tunnel included, so
 * without dedup it appears twice in tunnels[] and its streams/traffic/latency
 * are aggregated twice into /stats and /metrics. */
T_DECLARE_CASE(test_server_stats_dedups_mux_tunnel_in_identity_pool)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);
	fx.srv.identities = table_new(&(struct table_opts){
		.hash = TABLE_OPTS_STR.hash,
		.eq = TABLE_OPTS_STR.eq,
		.flags = TABLE_FAST,
	});
	T_CHECK(fx.srv.identities != NULL);
	struct tunnel *const t = make_established_tunnel(&fx, 3);
	T_CHECK(t != NULL);
	/* Same tunnel is in two routing views and owned by one registry entry. */
	fx.srv.mux_tunnel = t;
	struct identity_listener *const sl = calloc(1, sizeof(*sl));
	T_CHECK(sl != NULL);
	sl->peer_identity = "peer-dup";
	sl->tunnels = (struct tunnel **)malloc(sizeof(struct tunnel *));
	T_CHECK(sl->tunnels != NULL);
	sl->tunnels[0] = t;
	set_fixture_pool(&fx, t, sl);
	sl->num_tunnels = 1;
	{
		void *slot = sl;
		fx.srv.identities =
			table_set(fx.srv.identities, sl->peer_identity, &slot);
		T_CHECK(slot == NULL);
	}

	struct server_stats *const snap =
		server_stats(&fx.srv, TUNNEL_LATENCY_ALL);
	const size_t num_tunnels = snap != NULL ? snap->num_tunnels : 0;
	free(snap);
	fx.srv.mux_tunnel = NULL; /* still owned by the registry */
	apifx_teardown(&fx);
	T_EXPECT_EQ(num_tunnels, (size_t)1);
}

/* /metrics float samples must use a '.' decimal separator regardless of
 * LC_NUMERIC: the daemon's init() runs setlocale(LC_ALL, ""), and under a
 * comma-decimal operator locale a stdio %g would emit "0,02", which Prometheus
 * rejects, failing the whole scrape.  Best-effort like test_healthy_get: a
 * comma-decimal locale must be installed to actually exercise the hazard, but
 * the '.' assertion holds either way.  rtt = 20 ms -> session_rtt_seconds 0.02. */
T_DECLARE_CASE(test_metrics_floats_use_c_numeric_locale)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	fx.srv.identities = table_new(&(struct table_opts){
		.hash = TABLE_OPTS_STR.hash,
		.eq = TABLE_OPTS_STR.eq,
		.flags = TABLE_FAST,
	});
	T_CHECK(fx.srv.identities != NULL);
	struct identity_listener *const sl_rtt = calloc(1, sizeof(*sl_rtt));
	T_CHECK(sl_rtt != NULL);
	sl_rtt->peer_identity = "peer-loc";
	struct tunnel *const restrict t1 = make_established_tunnel(&fx, 1);
	T_CHECK(t1 != NULL);
	struct mux_session *const ss = tunnel_session(t1);
	ss->estimator.rtt = INT64_C(20000000); /* 20 ms */
	session_publish_estimate(ss);
	sl_rtt->tunnels = (struct tunnel **)malloc(sizeof(struct tunnel *));
	T_CHECK(sl_rtt->tunnels != NULL);
	sl_rtt->tunnels[0] = t1;
	set_fixture_pool(&fx, t1, sl_rtt);
	sl_rtt->num_tunnels = 1;
	{
		void *slot = sl_rtt;
		fx.srv.identities = table_set(
			fx.srv.identities, sl_rtt->peer_identity, &slot);
		T_CHECK(slot == NULL);
	}

	/* Best-effort switch to a comma-decimal locale; a no-op if none is
	 * installed (matching init()'s own silent fallback to "C"). */
	const char *const prev_locale = setlocale(LC_NUMERIC, NULL);
	static char saved_locale[64];
	memset(saved_locale, 0, sizeof(saved_locale));
	if (prev_locale != NULL) {
		(void)snprintf(
			saved_locale, sizeof(saved_locale), "%s", prev_locale);
	}
	T_CLEANUP(restore_numeric_locale, saved_locale);
	static const char *const comma_locales[] = {
		"de_DE.utf8", "de_DE.UTF-8", "fr_FR.utf8", "nl_NL.utf8", NULL
	};
	for (const char *const *loc = comma_locales; *loc != NULL; loc++) {
		if (setlocale(LC_NUMERIC, *loc) != NULL) {
			break;
		}
	}

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_METRICS_GET);
	(void)setlocale(
		LC_NUMERIC, saved_locale[0] != '\0' ? saved_locale : "C");
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 200);
	T_EXPECT(resp_contains(
		rctx.buf,
		"multiplexd_session_rtt_seconds{identity=\"peer-loc\",tunnel=\"1\"} 0.02\n"));
}

T_DECLARE_CASE(test_metrics_reports_identity_window_bytes)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	fx.srv.identities = table_new(&(struct table_opts){
		.hash = TABLE_OPTS_STR.hash,
		.eq = TABLE_OPTS_STR.eq,
		.flags = TABLE_FAST,
	});
	T_CHECK(fx.srv.identities != NULL);
	struct identity_listener *const sl_win = calloc(1, sizeof(*sl_win));
	T_CHECK(sl_win != NULL);
	sl_win->peer_identity = "peer-win";
	struct tunnel *const restrict t1 = make_established_tunnel(&fx, 1);
	T_CHECK(t1 != NULL);
	struct mux_session *const ss = tunnel_session(t1);
	session_set_stream_window(ss, 2);
	session_set_peer_stream_window(ss, 4);
	sl_win->tunnels = (struct tunnel **)malloc(sizeof(struct tunnel *));
	T_CHECK(sl_win->tunnels != NULL);
	sl_win->tunnels[0] = t1;
	set_fixture_pool(&fx, t1, sl_win);
	sl_win->num_tunnels = 1;
	{
		void *slot = sl_win;
		fx.srv.identities = table_set(
			fx.srv.identities, sl_win->peer_identity, &slot);
		T_CHECK(slot == NULL);
	}

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_METRICS_GET);
	/* Teardown before asserting so a failing T_EXPECT can't skip it. */
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 200);
	/* rx_window = 2 * 16384 = 32768, tx_window = 4 * 16384 = 65536.
	 * tunnel label is the server-wide monotonic index assigned at
	 * tunnel_new(); 1 for the first tunnel created in a fresh fixture. */
	T_EXPECT(resp_contains(
		rctx.buf,
		"multiplexd_session_window_bytes{identity=\"peer-win\",tunnel=\"1\",direction=\"rx\"} 32768\n"));
	T_EXPECT(resp_contains(
		rctx.buf,
		"multiplexd_session_window_bytes{identity=\"peer-win\",tunnel=\"1\",direction=\"tx\"} 65536\n"));
	/* The window rises and falls, so the series is a gauge, not a counter --
	 * a counter-typed gauge breaks rate()/increase() and reset detection. */
	T_EXPECT(resp_contains(
		rctx.buf, "# TYPE multiplexd_session_window_bytes gauge"));
}

/* Each tunnel series must expose samples under the exact name its # TYPE line
 * declares. Guards against a metric name diverging between the header and the
 * sample lines (a compile-clean break that would leave # TYPE naming a series
 * with no samples and the samples carrying an untyped name). */
T_DECLARE_CASE(test_metrics_session_counter_type_matches_samples)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	fx.srv.identities = table_new(&(struct table_opts){
		.hash = TABLE_OPTS_STR.hash,
		.eq = TABLE_OPTS_STR.eq,
		.flags = TABLE_FAST,
	});
	T_CHECK(fx.srv.identities != NULL);
	struct identity_listener *const sl = calloc(1, sizeof(*sl));
	T_CHECK(sl != NULL);
	sl->peer_identity = "peer-cnt";
	struct tunnel *const restrict t1 = make_established_tunnel(&fx, 1);
	T_CHECK(t1 != NULL);
	sl->tunnels = (struct tunnel **)malloc(sizeof(struct tunnel *));
	T_CHECK(sl->tunnels != NULL);
	sl->tunnels[0] = t1;
	set_fixture_pool(&fx, t1, sl);
	sl->num_tunnels = 1;
	{
		void *slot = sl;
		fx.srv.identities =
			table_set(fx.srv.identities, sl->peer_identity, &slot);
		T_CHECK(slot == NULL);
	}

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_METRICS_GET);
	/* Teardown before asserting so a failing T_EXPECT can't skip it. */
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 200);
	/* Both counter series (keep_cond is unconditionally true) must emit a
	 * sample under the same name their # TYPE line declares. */
	T_EXPECT(resp_contains(
		rctx.buf, "# TYPE multiplexd_session_bytes_total counter"));
	T_EXPECT(resp_contains(
		rctx.buf,
		"multiplexd_session_bytes_total{identity=\"peer-cnt\",tunnel=\"1\",direction=\"rx\"} "));
	T_EXPECT(resp_contains(
		rctx.buf,
		"multiplexd_session_bytes_total{identity=\"peer-cnt\",tunnel=\"1\",direction=\"tx\"} "));
	T_EXPECT(resp_contains(
		rctx.buf,
		"# TYPE multiplexd_session_payload_bytes_total counter"));
	T_EXPECT(resp_contains(
		rctx.buf,
		"multiplexd_session_payload_bytes_total{identity=\"peer-cnt\",tunnel=\"1\",direction=\"rx\"} "));
	T_EXPECT(resp_contains(
		rctx.buf,
		"multiplexd_session_payload_bytes_total{identity=\"peer-cnt\",tunnel=\"1\",direction=\"tx\"} "));
	/* lossymux datagram series, per tunnel and process-wide. */
	T_EXPECT(resp_contains(
		rctx.buf, "# TYPE multiplexd_session_datagrams_total counter"));
	T_EXPECT(resp_contains(
		rctx.buf,
		"multiplexd_session_datagrams_total{identity=\"peer-cnt\",tunnel=\"1\",direction=\"rx\"} 0\n"));
	T_EXPECT(resp_contains(
		rctx.buf,
		"multiplexd_session_datagram_bytes_total{identity=\"peer-cnt\",tunnel=\"1\",direction=\"tx\"} 0\n"));
	T_EXPECT(resp_contains(
		rctx.buf,
		"multiplexd_session_datagrams_dropped_total{identity=\"peer-cnt\",tunnel=\"1\"} 0\n"));
	T_EXPECT(resp_contains(
		rctx.buf,
		"multiplexd_session_udp_flows{identity=\"peer-cnt\",tunnel=\"1\"} 0\n"));
	T_EXPECT(resp_contains(
		rctx.buf, "multiplexd_datagrams_total{direction=\"rx\"} 0\n"));
	T_EXPECT(resp_contains(
		rctx.buf,
		"multiplexd_datagram_bytes_total{direction=\"tx\"} 0\n"));
	T_EXPECT(resp_contains(
		rctx.buf, "multiplexd_datagrams_dropped_total 0\n"));
	T_EXPECT(metric_sample_contains(rctx.buf, "multiplexd_udp_flows 0"));
}

/* A peer identity containing structural characters must be escaped in the
 * Prometheus label value; an unescaped one could corrupt the /metrics
 * exposition or inject spoofed lines. The Prometheus 0.0.4 text format defines
 * escapes for only \\, \", and \n -- \t, \r and \xNN are NOT valid escapes and
 * would make the whole scrape unparseable, so every other control byte is
 * substituted instead, keeping a scraped exposition inert on the terminal of
 * whoever curls the endpoint. */
T_DECLARE_CASE(test_metrics_escapes_special_chars_in_identity)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	/* Exercises every escape class: quote, newline, backslash (all
	 * Prometheus-legal) plus TAB, CR and a full ANSI color sequence, whose
	 * ESC is the byte that drives the reader's terminal. */
	static const char evil_id[] = "a\"b\nc\\d\te\rf\x1b[31m";
	fx.srv.identities = table_new(&(struct table_opts){
		.hash = TABLE_OPTS_STR.hash,
		.eq = TABLE_OPTS_STR.eq,
		.flags = TABLE_FAST,
	});
	T_CHECK(fx.srv.identities != NULL);
	struct identity_listener *const sl = calloc(1, sizeof(*sl));
	T_CHECK(sl != NULL);
	sl->peer_identity = evil_id;
	struct tunnel *const t = make_established_tunnel(&fx, 1);
	T_CHECK(t != NULL);
	sl->tunnels = (struct tunnel **)malloc(sizeof(struct tunnel *));
	T_CHECK(sl->tunnels != NULL);
	sl->tunnels[0] = t;
	set_fixture_pool(&fx, t, sl);
	sl->num_tunnels = 1;
	{
		void *slot = sl;
		fx.srv.identities =
			table_set(fx.srv.identities, sl->peer_identity, &slot);
		T_CHECK(slot == NULL);
	}

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_METRICS_GET);
	/* Teardown before asserting so a failing T_EXPECT can't skip it. */
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 200);
	/* No ESC anywhere in the response, so no cursor motion reaches the
	 * terminal reading it. Checked over the whole response rather than the
	 * label, which would miss an ESC reaching it by another interpolation. */
	T_EXPECT(!resp_contains(rctx.buf, "\x1b"));
	/* Quote/newline/backslash escaped; TAB, CR and ESC substituted. */
	T_EXPECT(resp_contains(
		rctx.buf, "identity=\"a\\\"b\\nc\\\\d?e?f?[31m\""));
	/* The raw (injection-capable) quote form absent. */
	T_EXPECT(!resp_contains(rctx.buf, "identity=\"a\"b"));
	/* No invalid Prometheus escape sequence anywhere. */
	T_EXPECT(!resp_contains(rctx.buf, "\\t"));
	T_EXPECT(!resp_contains(rctx.buf, "\\r"));
	T_EXPECT(!resp_contains(rctx.buf, "\\x"));
}

/* Start of the line following *line, or NULL at the end of the buffer. */
static const char *next_line(const char *restrict line)
{
	const char *const eol = strchr(line, '\n');
	return eol != NULL ? eol + 1 : NULL;
}

/* Match a complete sample key at the start of a newline-terminated line,
 * independent of its value, so duplicate samples with different values count. */
static size_t
metric_sample_count(const char *restrict buf, const char *restrict key)
{
	const size_t len = strlen(key);
	size_t count = 0;
	for (const char *line = buf; line != NULL; line = next_line(line)) {
		if (strncmp(line, key, len) == 0 && line[len] == ' ') {
			const char *const end = strchr(line + len + 1u, '\n');
			if (end == NULL || end == line + len + 1u) {
				continue;
			}
			count++;
		}
	}
	return count;
}

T_DECLARE_CASE(test_metrics_unique_tunnel_label_for_repeated_peer_identity)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	/* Two tunnels sharing the same peer identity "peer-dup" — the
	 * situation that previously caused duplicate Prometheus label sets. */
	fx.srv.identities = table_new(&(struct table_opts){
		.hash = TABLE_OPTS_STR.hash,
		.eq = TABLE_OPTS_STR.eq,
		.flags = TABLE_FAST,
	});
	T_CHECK(fx.srv.identities != NULL);
	struct identity_listener *const sl = calloc(1, sizeof(*sl));
	T_CHECK(sl != NULL);
	sl->peer_identity = "peer-dup";
	struct tunnel *const t1 = make_established_tunnel(&fx, 0);
	T_CHECK(t1 != NULL);
	struct tunnel *const t2 = make_established_tunnel(&fx, 0);
	T_CHECK(t2 != NULL);
	sl->tunnels = (struct tunnel **)malloc(2 * sizeof(struct tunnel *));
	T_CHECK(sl->tunnels != NULL);
	sl->tunnels[0] = t1;
	set_fixture_pool(&fx, t1, sl);
	sl->tunnels[1] = t2;
	set_fixture_pool(&fx, t2, sl);
	sl->num_tunnels = 2;
	{
		void *slot = sl;
		fx.srv.identities =
			table_set(fx.srv.identities, sl->peer_identity, &slot);
		T_CHECK(slot == NULL);
	}

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_METRICS_GET);
	/* Teardown before asserting so a failing T_EXPECT can't skip it. */
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 200);
	/* Every identity/tunnel/direction sample must occur exactly once. */
	static const char *const keys[] = {
		"multiplexd_session_bytes_total{identity=\"peer-dup\",tunnel=\"1\",direction=\"rx\"}",
		"multiplexd_session_bytes_total{identity=\"peer-dup\",tunnel=\"2\",direction=\"rx\"}",
		"multiplexd_session_bytes_total{identity=\"peer-dup\",tunnel=\"1\",direction=\"tx\"}",
		"multiplexd_session_bytes_total{identity=\"peer-dup\",tunnel=\"2\",direction=\"tx\"}",
	};
	for (size_t i = 0; i < ARRAY_SIZE(keys); i++) {
		T_EXPECT_EQ(metric_sample_count(rctx.buf, keys[i]), (size_t)1);
	}
}

/* The fixture injects tracker timestamps without sleeping. The timestamp
 * recorded by the scrape supplies its exact elapsed interval; known byte
 * deltas stay in the B unit, whose displayed precision is one byte. */
T_DECLARE_SUBCASE(
	assert_throughput, const char *response, const char *label,
	const double recv_bytes, const double sent_bytes, const double elapsed)
{
	T_CHECK(elapsed > 0.0);
	char expected[128];
	(void)snprintf(
		expected, sizeof(expected), "\n%-20s: Rx %.0fB/s, Tx %.0fB/s\n",
		label, recv_bytes / elapsed, sent_bytes / elapsed);
	T_EXPECT(resp_contains(response, expected));
}

T_DECLARE_CASE(test_stats_post_tracks_rate_deltas)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	fx.srv.started = clock_monotonic_ns() - 5LL * 1000 * 1000 * 1000;
	fx.srv.counters.closed.traffic_byt_mux_recv = 2048;
	fx.srv.counters.closed.traffic_byt_mux_sent = 4096;
	fx.srv.counters.closed.traffic_byt_push_recv = 1000;
	fx.srv.counters.closed.traffic_byt_push_sent = 2000;

	struct resp_wait_ctx rctx1;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx1, REQ_STATS_POST);
	/* Capture the post-first-POST rate-tracker state before the counter
	 * mutation and second POST below overwrite it, so these values can be
	 * asserted after teardown rather than read from the freed fixture. */
	const bool rt1_is_set = fx.srv.rate_tracker.is_set;
	const uint_least64_t rt1_recv = fx.srv.rate_tracker.byt_mux_recv;
	const uint_least64_t rt1_sent = fx.srv.rate_tracker.byt_mux_sent;
	const double dt1 =
		(double)(fx.srv.rate_tracker.timestamp - fx.srv.started) / 1e9;

	fx.srv.counters.closed.traffic_byt_mux_recv = 3072;
	fx.srv.counters.closed.traffic_byt_mux_sent = 6144;
	fx.srv.counters.closed.traffic_byt_push_recv = 1200;
	fx.srv.counters.closed.traffic_byt_push_sent = 2600;
	fx.srv.rate_tracker.timestamp =
		clock_monotonic_ns() - 2LL * 1000 * 1000 * 1000;

	const int_least64_t start2 = fx.srv.rate_tracker.timestamp;
	struct resp_wait_ctx rctx2;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx2, REQ_STATS_POST);
	/* Capture the post-second-POST rate-tracker state before teardown. */
	const uint_least64_t rt2_recv = fx.srv.rate_tracker.byt_mux_recv;
	const uint_least64_t rt2_sent = fx.srv.rate_tracker.byt_mux_sent;
	const double dt2 =
		(double)(fx.srv.rate_tracker.timestamp - start2) / 1e9;

	/* No new traffic: a third interval must display zero rates rather than
	 * the cumulative totals left by the first two scrapes. */
	fx.srv.rate_tracker.timestamp =
		clock_monotonic_ns() - 3LL * 1000 * 1000 * 1000;
	struct resp_wait_ctx rctx3;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx3, REQ_STATS_POST);

	/* Teardown before asserting so a failing T_EXPECT can't skip it; the rctx
	 * buffers are stack buffers and every fx field read is captured above. */
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx1.buf), 200);
	T_CALL_SUBCASE(
		assert_throughput, rctx1.buf, "Mux Throughput", 2048.0, 4096.0,
		dt1);
	T_CALL_SUBCASE(
		assert_throughput, rctx1.buf, "Payload Throughput", 1000.0,
		2000.0, dt1);
	T_EXPECT(resp_contains(rctx1.buf, "Server Load"));
	T_EXPECT(rt1_is_set);
	T_EXPECT_EQ(rt1_recv, (uint_least64_t)2048);
	T_EXPECT_EQ(rt1_sent, (uint_least64_t)4096);
	T_EXPECT_EQ(parse_status(rctx2.buf), 200);
	T_CALL_SUBCASE(
		assert_throughput, rctx2.buf, "Mux Throughput", 1024.0, 2048.0,
		dt2);
	T_CALL_SUBCASE(
		assert_throughput, rctx2.buf, "Payload Throughput", 200.0,
		600.0, dt2);
	T_EXPECT(resp_contains(rctx2.buf, "Server Load"));
	T_EXPECT_EQ(rt2_recv, (uint_least64_t)3072);
	T_EXPECT_EQ(rt2_sent, (uint_least64_t)6144);
	T_EXPECT_EQ(parse_status(rctx3.buf), 200);
	T_EXPECT(resp_contains(
		rctx3.buf, "\nMux Throughput      : Rx 0/s, Tx 0/s\n"));
	T_EXPECT(resp_contains(
		rctx3.buf, "\nPayload Throughput  : Rx 0/s, Tx 0/s\n"));
}

/* The buffer gauges are per-tunnel state, so every sample must name the tunnel
 * it belongs to; the unlabeled name stays as the process-wide total. */
T_DECLARE_CASE(test_metrics_buffer_gauges_are_labeled)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	struct tunnel *const t = make_established_tunnel(&fx, 0);
	T_CHECK(t != NULL);
	T_CHECK(pool_tunnel(&fx, t, "peer-buf"));
	struct mux_session *const ss = tunnel_session(t);
	COUNTER_ADD(ss->cnt.buffers.send_buffered_frames, 5);
	COUNTER_ADD(ss->cnt.buffers.recv_buffered_bytes, 4096);
	COUNTER_ADD(ss->cnt.buffers.unacked_frames, 3);

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_METRICS_GET);
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 200);
	T_EXPECT(resp_contains(
		rctx.buf,
		"multiplexd_session_send_buffered_frames{identity=\"peer-buf\",tunnel=\"1\"} 5\n"));
	T_EXPECT(resp_contains(
		rctx.buf,
		"multiplexd_session_recv_buffered_bytes{identity=\"peer-buf\",tunnel=\"1\"} 4096\n"));
	T_EXPECT(resp_contains(
		rctx.buf,
		"multiplexd_session_unacked_frames{identity=\"peer-buf\",tunnel=\"1\"} 3\n"));
	/* The tunnel is the only one alive, so each total equals its sample. */
	T_EXPECT(resp_contains(
		rctx.buf, "\nmultiplexd_send_buffered_frames 5\n"));
	T_EXPECT(resp_contains(
		rctx.buf, "\nmultiplexd_recv_buffered_bytes 4096\n"));
	T_EXPECT(metric_sample_contains(
		rctx.buf, "multiplexd_unacked_frames 3"));
}

/* Stream lifecycle counters are per-tunnel data that used to be emitted only in
 * aggregate; num_stream_succeeded/failed were never emitted at all. */
T_DECLARE_CASE(test_metrics_stream_lifecycle_counters_are_labeled)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	struct tunnel *const t = make_established_tunnel(&fx, 0);
	T_CHECK(t != NULL);
	T_CHECK(pool_tunnel(&fx, t, "peer-life"));
	struct mux_session *const ss = tunnel_session(t);
	COUNTER_ADD(ss->cnt.stream.num_stream_opened, 23);
	COUNTER_ADD(ss->cnt.stream.num_stream_accepted, 29);
	COUNTER_ADD(ss->cnt.stream.num_stream_fastopen, 31);
	COUNTER_ADD(ss->cnt.stream.num_stream_succeeded, 37);
	COUNTER_ADD(ss->cnt.stream.num_stream_failed, 41);
	COUNTER_ADD(ss->cnt.stream.num_stream_established, 43);

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_METRICS_GET);
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 200);
	T_EXPECT(resp_contains(
		rctx.buf,
		"multiplexd_session_stream_open_total{identity=\"peer-life\",tunnel=\"1\"} 23\n"));
	T_EXPECT(resp_contains(
		rctx.buf,
		"multiplexd_session_stream_accept_total{identity=\"peer-life\",tunnel=\"1\"} 29\n"));
	T_EXPECT(resp_contains(
		rctx.buf,
		"multiplexd_session_stream_fastopen_total{identity=\"peer-life\",tunnel=\"1\"} 31\n"));
	T_EXPECT(resp_contains(
		rctx.buf,
		"multiplexd_session_stream_succeeded_total{identity=\"peer-life\",tunnel=\"1\"} 37\n"));
	T_EXPECT(resp_contains(
		rctx.buf,
		"multiplexd_session_stream_failed_total{identity=\"peer-life\",tunnel=\"1\"} 41\n"));
	/* The summary's sample count is per-tunnel too, and no unlabeled form of
	 * it survives.  Its value is the latency ring's observation count, which
	 * no stream here ever fed -- not the 43 established streams above, which
	 * include passive opens the ring never observes. */
	T_EXPECT(resp_contains(
		rctx.buf,
		"multiplexd_session_stream_establish_latency_seconds_count{identity=\"peer-life\",tunnel=\"1\"} 0\n"));
	T_EXPECT(!resp_contains(
		rctx.buf,
		"multiplexd_session_stream_establish_latency_seconds_count{identity=\"peer-life\",tunnel=\"1\"} 43\n"));
	T_EXPECT(!resp_contains(
		rctx.buf,
		"\nmultiplexd_session_stream_establish_latency_seconds_count 43\n"));
	/* The process-wide summary counts the same observations, so it must not
	 * follow num_stream_established either. */
	T_EXPECT(resp_contains(
		rctx.buf,
		"\nmultiplexd_stream_establish_latency_seconds_count 0\n"));
	T_EXPECT(!resp_contains(
		rctx.buf,
		"\nmultiplexd_stream_establish_latency_seconds_count 43\n"));
	/* The totals still carry the same values, succeeded/failed included. */
	T_EXPECT(resp_contains(
		rctx.buf, "\nmultiplexd_stream_succeeded_total 37\n"));
	T_EXPECT(resp_contains(
		rctx.buf, "\nmultiplexd_stream_failed_total 41\n"));
}

/* Closing the final sampled tunnel keeps its lifetime count, not its ring. */
T_DECLARE_CASE(test_stats_latency_after_last_sampled_tunnel_closes)
{
	static struct apifx fx;
	T_CHECK(apifx_setup(&fx) == 0);
	T_CLEANUP(apifx_cleanup, &fx);
	struct tunnel *const t = make_established_tunnel(&fx, 0);
	T_CHECK(t != NULL);
	fx.srv.mux_tunnel = t;
	struct mux_session *const ss = tunnel_session(t);
	ss->callbacks.on_event(
		ss->userdata, ss, MUX_EVENT_STREAM_ESTABLISHED,
		(union mux_event_data){ .stream_established.ns =
						INT64_C(1000000) });
	struct resp_wait_ctx before, after, metrics;
	T_CALL_SUBCASE(assert_exchange, &fx, &before, REQ_STATS_GET);
	void *owned = NULL;
	fx.srv.live_tunnels = table_del(fx.srv.live_tunnels, t, &owned);
	free(owned);
	fx.srv.mux_tunnel = NULL;
	struct tunnel_final_counters final;
	tunnel_close_final(t, &final);
	fx.srv.counters.closed.num_stream_establish_samples +=
		final.stream_establish_count;
	T_CALL_SUBCASE(assert_exchange, &fx, &after, REQ_STATS_GET);
	T_CALL_SUBCASE(assert_exchange, &fx, &metrics, REQ_METRICS_GET);
	apifx_teardown(&fx);
	T_EXPECT(resp_contains(before.buf, "Stream Latency      : P50="));
	T_EXPECT(resp_contains(
		after.buf, "Stream Latency      : (no current samples)\n"));
	T_EXPECT(resp_contains(
		metrics.buf,
		"\nmultiplexd_stream_establish_latency_seconds_count 1\n"));
}

/* Feed the tunnel's real event callback, leaving snapshot collection and HTTP
 * formatting on their production paths. Two distinct sample populations make
 * an identity/tunnel label mix-up observable. */
T_DECLARE_CASE(test_latency_exports_nonzero_observations)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	struct tunnel *const t1 = make_established_tunnel(&fx, 0);
	T_CHECK(t1 != NULL);
	T_CHECK(pool_tunnel(&fx, t1, "peer-fast"));
	struct tunnel *const t2 = make_established_tunnel(&fx, 0);
	T_CHECK(t2 != NULL);
	T_CHECK(pool_tunnel(&fx, t2, "peer-slow"));

	struct resp_wait_ctx empty_stats, empty_metrics, stats, metrics;
	T_CALL_SUBCASE(assert_exchange, &fx, &empty_stats, REQ_STATS_GET);
	T_CALL_SUBCASE(assert_exchange, &fx, &empty_metrics, REQ_METRICS_GET);
	struct mux_session *const ss1 = tunnel_session(t1);
	struct mux_session *const ss2 = tunnel_session(t2);
	/* Unsorted samples: 1..100ms and 301..500ms, respectively. */
	for (int i = 0; i < 100; i++) {
		ss1->callbacks.on_event(
			ss1->userdata, ss1, MUX_EVENT_STREAM_ESTABLISHED,
			(union mux_event_data){ .stream_established.ns =
							(100 - i) *
							INT64_C(1000000) });
	}
	for (int i = 0; i < 200; i++) {
		ss2->callbacks.on_event(
			ss2->userdata, ss2, MUX_EVENT_STREAM_ESTABLISHED,
			(union mux_event_data){ .stream_established.ns =
							(500 - i) *
							INT64_C(1000000) });
	}
	T_CALL_SUBCASE(assert_exchange, &fx, &stats, REQ_STATS_GET);
	T_CALL_SUBCASE(assert_exchange, &fx, &metrics, REQ_METRICS_GET);
	apifx_teardown(&fx);

	T_EXPECT_EQ(parse_status(empty_stats.buf), 200);
	T_EXPECT(resp_contains(
		empty_stats.buf, "Stream Latency      : (never)\n"));
	T_EXPECT_EQ(parse_status(empty_metrics.buf), 200);
	T_EXPECT(!resp_contains(
		empty_metrics.buf,
		"\nmultiplexd_stream_establish_latency_seconds{"));
	T_EXPECT(!resp_contains(
		empty_metrics.buf,
		"\nmultiplexd_session_stream_establish_latency_seconds{"));
	static const char *const empty_counts[] = {
		"\nmultiplexd_stream_establish_latency_seconds_count 0\n",
		"\nmultiplexd_session_stream_establish_latency_seconds_count{identity=\"peer-fast\",tunnel=\"1\"} 0\n",
		"\nmultiplexd_session_stream_establish_latency_seconds_count{identity=\"peer-slow\",tunnel=\"2\"} 0\n",
	};
	for (size_t i = 0; i < ARRAY_SIZE(empty_counts); i++) {
		T_EXPECT(resp_contains(empty_metrics.buf, empty_counts[i]));
	}

	T_EXPECT_EQ(parse_status(stats.buf), 200);
	T_EXPECT(resp_contains(
		stats.buf,
		"Stream Latency      : P50=351.0ms P90=471.0ms P99=498.0ms MAX=500.0ms\n"));
	T_EXPECT_EQ(parse_status(metrics.buf), 200);
	static const char *const samples[] = {
		"\nmultiplexd_stream_establish_latency_seconds{quantile=\"0.5\"} 0.351\n",
		"\nmultiplexd_stream_establish_latency_seconds{quantile=\"0.9\"} 0.471\n",
		"\nmultiplexd_stream_establish_latency_seconds{quantile=\"0.99\"} 0.498\n",
		"\nmultiplexd_stream_establish_latency_seconds_count 300\n",
		"\nmultiplexd_session_stream_establish_latency_seconds{identity=\"peer-fast\",tunnel=\"1\",quantile=\"0.5\"} 0.051\n",
		"\nmultiplexd_session_stream_establish_latency_seconds{identity=\"peer-fast\",tunnel=\"1\",quantile=\"0.9\"} 0.091\n",
		"\nmultiplexd_session_stream_establish_latency_seconds{identity=\"peer-fast\",tunnel=\"1\",quantile=\"0.99\"} 0.1\n",
		"\nmultiplexd_session_stream_establish_latency_seconds_count{identity=\"peer-fast\",tunnel=\"1\"} 100\n",
		"\nmultiplexd_session_stream_establish_latency_seconds{identity=\"peer-slow\",tunnel=\"2\",quantile=\"0.5\"} 0.401\n",
		"\nmultiplexd_session_stream_establish_latency_seconds{identity=\"peer-slow\",tunnel=\"2\",quantile=\"0.9\"} 0.481\n",
		"\nmultiplexd_session_stream_establish_latency_seconds{identity=\"peer-slow\",tunnel=\"2\",quantile=\"0.99\"} 0.499\n",
		"\nmultiplexd_session_stream_establish_latency_seconds_count{identity=\"peer-slow\",tunnel=\"2\"} 200\n",
	};
	for (size_t i = 0; i < ARRAY_SIZE(samples); i++) {
		T_EXPECT(resp_contains(metrics.buf, samples[i]));
	}
}

/* Only the dial path bumps num_reconnects, so a server-role tunnel's reconnect
 * series would be zero for its whole life; it must be left out entirely rather
 * than spend a series on a constant. */
T_DECLARE_CASE(test_metrics_reconnects_series_skips_accepted_tunnel)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	struct tunnel *const acc = make_accepted_tunnel(&fx);
	T_CHECK(acc != NULL);
	T_CHECK(pool_tunnel(&fx, acc, "peer-acc"));
	struct tunnel *const dial = make_established_tunnel(&fx, 0);
	T_CHECK(dial != NULL);
	T_CHECK(pool_tunnel(&fx, dial, "peer-dial"));

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_METRICS_GET);
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 200);
	/* The dialed tunnel keeps its series ... */
	T_EXPECT(resp_contains(
		rctx.buf,
		"multiplexd_session_reconnects_total{identity=\"peer-dial\""));
	/* ... and the accepted one has none, though it is otherwise labeled. */
	T_EXPECT(!resp_contains(
		rctx.buf,
		"multiplexd_session_reconnects_total{identity=\"peer-acc\""));
	T_EXPECT(resp_contains(
		rctx.buf, "multiplexd_session_streams{identity=\"peer-acc\""));
}

T_DECLARE_CASE(test_metrics_anonymous_labels_need_no_storage)
{
	struct server_stats *const stats =
		calloc(1, sizeof(*stats) + 3 * sizeof(stats->tunnels[0]));
	T_CHECK(stats != NULL);
	T_CLEANUP(free, stats);
	T_CLEANUP(reset_api_alloc, NULL);
	struct vbuffer *out = VBUF_NEW(16);
	T_CHECK(out != NULL);
	for (size_t count = 0; count <= 3; count += 3) {
		stats->num_tunnels = count;
		struct tunnel_labels labels;
		g_count_api_alloc = true;
		const bool built = tunnel_labels_build(&labels, stats);
		g_count_api_alloc = false;
		const size_t allocations =
			g_api_malloc_calls + g_api_realloc_calls;
		const bool empty = labels.buf == NULL && labels.offset == NULL;
		if (built) {
			out = append_tunnel_metrics(out, stats, &labels);
		}
		tunnel_labels_free(&labels);
		const size_t len = VBUF_LEN(out);
		if (!built || !empty || allocations != 0 || len != 0) {
			VBUF_FREE(out);
			T_FATALF(
				"anonymous labels: built=%d empty=%d allocations=%zu len=%zu",
				built, empty, allocations, len);
		}
	}
	VBUF_FREE(out);
}

/* A tunnel with no identity pool is anonymous: it gets no labeled series, but
 * its counters must still reach the process-wide totals. */
T_DECLARE_CASE(test_metrics_anonymous_tunnel_counted_in_totals_only)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	/* mux_tunnel is never in an identity pool, so tunnel_stats leaves its
	 * peer_identity NULL -- exactly the plain client-mode shape. */
	struct tunnel *const anon = make_established_tunnel(&fx, 0);
	T_CHECK(anon != NULL);
	fx.srv.mux_tunnel = anon;
	COUNTER_ADD(tunnel_session(anon)->cnt.stream.num_stream_opened, 6);

	struct tunnel *const named = make_established_tunnel(&fx, 0);
	T_CHECK(named != NULL);
	T_CHECK(pool_tunnel(&fx, named, "peer-named"));
	COUNTER_ADD(tunnel_session(named)->cnt.stream.num_stream_opened, 4);

	struct resp_wait_ctx rctx;
	g_stats_latency_scope = TUNNEL_LATENCY_NONE;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_METRICS_GET);
	apifx_teardown(&fx);
	T_EXPECT_EQ(g_stats_latency_scope, TUNNEL_LATENCY_IDENTIFIED);
	T_EXPECT_EQ(parse_status(rctx.buf), 200);
	/* Only the identified tunnel is labeled; the anonymous one has index 1. */
	T_EXPECT(resp_contains(
		rctx.buf,
		"multiplexd_session_stream_open_total{identity=\"peer-named\",tunnel=\"2\"} 4\n"));
	T_EXPECT(!resp_contains(
		rctx.buf,
		"multiplexd_session_stream_open_total{identity=\"\""));
	/* Index 1 belongs to the anonymous tunnel, so it must not appear in any
	 * label set -- neither the plain form nor the rx/tx one. */
	T_EXPECT(!resp_contains(rctx.buf, "tunnel=\"1\""));
	/* The total covers both. */
	T_EXPECT(metric_sample_contains(
		rctx.buf, "multiplexd_stream_open_total 10"));
}

/* Regression: an identity.mux_connect dial-out is wired into an identity pool
 * only once it establishes and its peer names a configured identity.  Until
 * then it lives solely in identity_tunnels[], and the aggregate must still find
 * it there -- otherwise a peer that never comes up (the case reconnects_total
 * exists to expose) contributes nothing at all. */
T_DECLARE_CASE(test_metrics_staged_identity_tunnel_counted_in_totals)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	struct tunnel *const staged = make_established_tunnel(&fx, 0);
	T_CHECK(staged != NULL);
	fx.srv.identity_tunnels =
		(struct tunnel **)calloc(1, sizeof(struct tunnel *));
	T_CHECK(fx.srv.identity_tunnels != NULL);
	fx.srv.identity_tunnels[0] = staged;
	fx.srv.num_identity_tunnels = 1;
	struct mux_session *const ss = tunnel_session(staged);
	COUNTER_ADD(ss->cnt.stream.num_stream_opened, 9);
	COUNTER_ADD(ss->cnt.errors.num_rst_sent, 3);

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_METRICS_GET);
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 200);
	T_EXPECT(metric_sample_contains(
		rctx.buf, "multiplexd_stream_open_total 9"));
	T_EXPECT(metric_sample_contains(
		rctx.buf, "multiplexd_rst_sent_total 3"));
	/* Unpooled, so it stays anonymous: totals only, no labeled series. */
	T_EXPECT(!resp_contains(rctx.buf, "tunnel=\"1\""));
}

/* Copy the metric name at the start of line into buf: everything up to the
 * label brace or the value separator.  Returns false if it does not fit. */
static bool parse_metric_name(
	char *restrict buf, const size_t buflen, const char *restrict line)
{
	size_t n = 0;
	while (line[n] != '\0' && line[n] != '\n' && line[n] != '{' &&
	       line[n] != ' ') {
		n++;
	}
	if (n == 0 || n >= buflen) {
		return false;
	}
	(void)memcpy(buf, line, n);
	buf[n] = '\0';
	return true;
}

/* Strip the summary/histogram sample suffixes, which share their family's TYPE
 * line rather than declaring one of their own. */
static void strip_sample_suffix(char *restrict name)
{
	static const char *const suffixes[] = { "_count", "_sum", "_bucket" };
	const size_t len = strlen(name);
	for (size_t i = 0; i < ARRAY_SIZE(suffixes); i++) {
		const size_t slen = strlen(suffixes[i]);
		if (len > slen && strcmp(name + len - slen, suffixes[i]) == 0) {
			name[len - slen] = '\0';
			return;
		}
	}
}

static size_t metric_metadata_count(
	const char *restrict body, const char *restrict prefix,
	const char *restrict name)
{
	const size_t len = strlen(prefix);
	size_t count = 0;
	for (const char *line = body; line != NULL; line = next_line(line)) {
		char found[96];
		if (strncmp(line, prefix, len) == 0 &&
		    parse_metric_name(found, sizeof(found), line + len) &&
		    strcmp(found, name) == 0) {
			count++;
		}
	}
	return count;
}

/* The API emits both HELP and TYPE for every family. Their name sets must
 * match exactly once, every sample needs that metadata, and every declared
 * family must have a sample. */
static bool metrics_metadata_valid(const char *restrict body)
{
	bool has_sample = false;
	for (const char *line = body; line != NULL; line = next_line(line)) {
		const bool metadata = strncmp(line, "# TYPE ", 7) == 0 ||
				      strncmp(line, "# HELP ", 7) == 0;
		if ((!metadata && line[0] == '#') || line[0] == '\n' ||
		    line[0] == '\0') {
			continue;
		}
		char name[96];
		if (!parse_metric_name(
			    name, sizeof(name), line + (metadata ? 7 : 0))) {
			return false;
		}
		if (!metadata) {
			strip_sample_suffix(name);
			has_sample = true;
		}
		if (metric_metadata_count(body, "# TYPE ", name) != 1 ||
		    metric_metadata_count(body, "# HELP ", name) != 1) {
			return false;
		}
		if (metadata) {
			bool found = false;
			for (const char *sample = body;
			     sample != NULL && !found;
			     sample = next_line(sample)) {
				char family[96];
				if (sample[0] == '#' ||
				    !parse_metric_name(
					    family, sizeof(family), sample)) {
					continue;
				}
				strip_sample_suffix(family);
				found = strcmp(name, family) == 0;
			}
			if (!found) {
				return false;
			}
		}
	}
	return has_sample;
}

T_DECLARE_CASE(test_metrics_validation_rejects_duplicates_and_missing_metadata)
{
	static const char valid[] =
		"# HELP sample A sample.\n# TYPE sample gauge\nsample{peer=\"a\"} 1\n";
	static const char *const invalid[] = {
		"# TYPE sample gauge\nsample 1\n",
		"# HELP sample A sample.\nsample 1\n",
		"# HELP sample A sample.\n# HELP sample Again.\n# TYPE sample gauge\nsample 1\n",
		"# HELP sample A sample.\n# TYPE sample gauge\n# TYPE sample gauge\nsample 1\n",
		"# HELP wrong A sample.\n# TYPE sample gauge\nsample 1\n",
		"# HELP sample A sample.\n# TYPE sample gauge\nother 1\n",
		"# HELP sample A sample.\n# TYPE sample gauge\n",
	};
	T_EXPECT(metrics_metadata_valid(valid));
	for (size_t i = 0; i < ARRAY_SIZE(invalid); i++) {
		T_EXPECT(!metrics_metadata_valid(invalid[i]));
	}
	T_EXPECT_EQ(
		metric_sample_count(valid, "sample{peer=\"a\"}"), (size_t)1);
	T_EXPECT_EQ(
		metric_sample_count(
			"sample{peer=\"a\"} 1\nsample{peer=\"a\"} 2\n",
			"sample{peer=\"a\"}"),
		(size_t)2);
	T_EXPECT_EQ(
		metric_sample_count(
			"prefix_sample{peer=\"a\"} 1\nsample{peer=\"ab\"} 1\n",
			"sample{peer=\"a\"}"),
		(size_t)0);
	T_EXPECT_EQ(
		metric_sample_count(
			"sample{peer=\"a\"} 1", "sample{peer=\"a\"}"),
		(size_t)0);
}

T_DECLARE_CASE(test_metrics_help_type_emitted_once_per_name)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	/* Two pooled tunnels plus an anonymous one, so every family that can be
	 * emitted is emitted, with more than one sample per name. */
	struct tunnel *const t1 = make_established_tunnel(&fx, 1);
	T_CHECK(t1 != NULL);
	T_CHECK(pool_tunnel(&fx, t1, "peer-a"));
	struct tunnel *const t2 = make_established_tunnel(&fx, 1);
	T_CHECK(t2 != NULL);
	T_CHECK(pool_tunnel(&fx, t2, "peer-b"));
	struct tunnel *const anon = make_established_tunnel(&fx, 1);
	T_CHECK(anon != NULL);
	fx.srv.mux_tunnel = anon;

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_METRICS_GET);
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 200);

	const char *const body = strstr(rctx.buf, "\r\n\r\n");
	T_CHECK(body != NULL);
	T_EXPECT(metrics_metadata_valid(body + 4));
}

T_DECLARE_CASE(test_metrics_reports_non_zero_mux_counters)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	/* Counters that closed tunnels left behind still show up in the totals. */
	fx.srv.counters.closed.num_reconnects = 7;
	fx.srv.counters.closed.traffic_byt_mux_recv = 1234;
	fx.srv.counters.closed.traffic_byt_mux_sent = 2345;

	/* The rest come from a live tunnel, poked through the session's own counter
	 * block so the production write path is what feeds the totals. */
	struct tunnel *const t = make_established_tunnel(&fx, 0);
	T_CHECK(t != NULL);
	T_CHECK(pool_tunnel(&fx, t, "peer-cnt"));
	struct mux_session *const ss = tunnel_session(t);
	COUNTER_ADD(ss->cnt.errors.num_rst_sent, 11);
	COUNTER_ADD(ss->cnt.errors.num_rst_recv, 17);
	COUNTER_ADD(ss->cnt.errors.num_stream_errors, 19);

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_METRICS_GET);
	/* Teardown before asserting so a failing T_EXPECT can't skip it (rctx.buf
	 * is a stack buffer, safe to read afterward). */
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 200);
	T_EXPECT(metric_sample_contains(
		rctx.buf, "multiplexd_reconnects_total 7"));
	T_EXPECT(metric_sample_contains(
		rctx.buf, "multiplexd_rst_sent_total 11"));
	T_EXPECT(metric_sample_contains(
		rctx.buf, "multiplexd_rst_recv_total 17"));
	T_EXPECT(metric_sample_contains(
		rctx.buf, "multiplexd_stream_errors_total 19"));
	/* The same values are attributed to the tunnel that produced them. */
	T_EXPECT(resp_contains(
		rctx.buf,
		"multiplexd_session_rst_total{identity=\"peer-cnt\",tunnel=\"1\",direction=\"rx\"} 17\n"));
	T_EXPECT(resp_contains(
		rctx.buf,
		"multiplexd_session_rst_total{identity=\"peer-cnt\",tunnel=\"1\",direction=\"tx\"} 11\n"));
	T_EXPECT(resp_contains(
		rctx.buf,
		"multiplexd_session_stream_errors_total{identity=\"peer-cnt\",tunnel=\"1\"} 19\n"));
}

T_DECLARE_CASE(test_not_found_keepalive_followed_by_success)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	struct resp_wait_ctx rctx1;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx1, REQ_NOTFOUND_GET);

	struct resp_wait_ctx rctx2;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx2, REQ_HEALTHY_GET);
	/* Teardown after the last exchange but before asserting so a failing
	 * T_EXPECT can't skip it (both rctx buffers are stack buffers, safe to
	 * read afterward). */
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx1.buf), 404);
	T_EXPECT(resp_contains(rctx1.buf, "Connection: keep-alive"));
	T_EXPECT_EQ(parse_status(rctx2.buf), 200);
	T_EXPECT(resp_contains(rctx2.buf, "Content-Length: 0"));
}

T_DECLARE_CASE(test_connection_close_on_non_keepalive_request)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_HEALTHY_HTTP10);

	struct eof_wait_ctx ectx = { .fd = fx.cli_fd };
	const bool got_eof = wait_until(
				     &fx, (double)API_RESP_TIMEOUT_MS / 1000.0,
				     eof_wait_predicate, &ectx) == 0;

	/* Teardown after the last fx use (the EOF wait) but before asserting so a
	 * failing T_EXPECT can't skip it; rctx.buf is a stack buffer and the EOF
	 * result is captured above, both safe to read afterward. */
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 200);
	T_EXPECT(resp_contains(rctx.buf, "Connection: close"));
	if (!got_eof) {
		T_LOG("expected EOF after HTTP/1.0 request not received");
		T_FAIL();
	}
}

/* Send request, which carries bytes past its own end, in a single write.
 * Pipelining is unsupported and the reset between keep-alive requests
 * discards buffered bytes, so the server must answer the first request with
 * Connection: close and then close rather than keep the connection alive and
 * silently drop what followed. */
T_DECLARE_SUBCASE(
	assert_trailing_bytes_close, const char *restrict request,
	const int status)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, request);

	struct eof_wait_ctx ectx = { .fd = fx.cli_fd };
	const bool got_eof = wait_until(
				     &fx, (double)API_RESP_TIMEOUT_MS / 1000.0,
				     eof_wait_predicate, &ectx) == 0;

	/* Teardown after the last fx use (the EOF wait) but before asserting so a
	 * failing T_EXPECT can't skip it; rctx.buf is a stack buffer and the EOF
	 * result is captured above, both safe to read afterward. */
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), status);
	T_EXPECT(resp_contains(rctx.buf, "Connection: close"));
	if (!got_eof) {
		T_LOG("expected EOF after a request followed by trailing bytes");
		T_FAIL();
	}
}

/* Two requests in one write: only the first is answered. */
T_DECLARE_CASE(test_pipelined_requests_close_connection)
{
	T_CALL_SUBCASE(
		assert_trailing_bytes_close, REQ_HEALTHY_GET REQ_HEALTHY_GET,
		200);
}

/* Bytes past a Content-Length-delimited body are trailing too: the body
 * itself must not be mistaken for the start of the next request, and what
 * follows it must be. */
T_DECLARE_CASE(test_body_followed_by_request_closes_connection)
{
	T_CALL_SUBCASE(
		assert_trailing_bytes_close,
		REQ_CONFIG_PUT_MALFORMED REQ_HEALTHY_GET, 400);
}

/* The converse of the case above: a body that ends exactly at the received
 * data leaves nothing trailing, so the connection stays alive and serves the
 * next request. */
T_DECLARE_CASE(test_body_without_trailing_bytes_keeps_alive)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	struct resp_wait_ctx rctx1;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx1, REQ_CONFIG_PUT_MALFORMED);

	struct resp_wait_ctx rctx2;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx2, REQ_HEALTHY_GET);
	/* Teardown after the last exchange but before asserting so a failing
	 * T_EXPECT can't skip it (both rctx buffers are stack buffers, safe to
	 * read afterward). */
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx1.buf), 400);
	T_EXPECT(resp_contains(rctx1.buf, "Connection: keep-alive"));
	T_EXPECT_EQ(parse_status(rctx2.buf), 200);
}

/* A Transfer-Encoding this server cannot decode must be rejected (501) and
 * the connection closed, not misparsed as a zero-length-body request
 * followed by the chunked body as the start of the next request. */
T_DECLARE_CASE(test_transfer_encoding_rejected)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(
		assert_exchange, &fx, &rctx, REQ_TRANSFER_ENCODING_CHUNKED);

	struct eof_wait_ctx ectx = { .fd = fx.cli_fd };
	const bool got_eof = wait_until(
				     &fx, (double)API_RESP_TIMEOUT_MS / 1000.0,
				     eof_wait_predicate, &ectx) == 0;

	/* Teardown after the last fx use (the EOF wait) but before asserting so a
	 * failing T_EXPECT can't skip it; rctx.buf is a stack buffer and the EOF
	 * result is captured above, both safe to read afterward. */
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 501);
	if (!got_eof) {
		T_LOG("expected EOF after rejected Transfer-Encoding request");
		T_FAIL();
	}
}

/* A second Content-Length header is a framing ambiguity, not "last one
 * wins": must be rejected (400) and the connection closed. */
T_DECLARE_CASE(test_duplicate_content_length_rejected)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(
		assert_exchange, &fx, &rctx, REQ_DUPLICATE_CONTENT_LENGTH);

	struct eof_wait_ctx ectx = { .fd = fx.cli_fd };
	const bool got_eof = wait_until(
				     &fx, (double)API_RESP_TIMEOUT_MS / 1000.0,
				     eof_wait_predicate, &ectx) == 0;

	/* Teardown after the last fx use (the EOF wait) but before asserting so a
	 * failing T_EXPECT can't skip it; rctx.buf is a stack buffer and the EOF
	 * result is captured above, both safe to read afterward. */
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 400);
	if (!got_eof) {
		T_LOG("expected EOF after rejected duplicate Content-Length");
		T_FAIL();
	}
}

/* A leading '+' is not part of RFC 7230's Content-Length = 1*DIGIT
 * grammar; strtoul() would otherwise accept it silently and proceed to a
 * real server_apply_config() reload (204), so this needs the same
 * properly constructed struct server as test_config_put_success rather
 * than the minimal apifx fixture. */
T_DECLARE_CASE(test_content_length_plus_sign_rejected)
{
	struct ev_loop *const loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(loop != NULL);

	struct config *const conf = conf_new_default();
	T_CHECK(conf != NULL);

	struct server *const srv = server_new(loop, conf);
	T_CHECK(srv != NULL);
	static struct real_api_owner owner;
	owner = (struct real_api_owner){ .loop = loop,
					 .srv = srv,
					 .cli_fd = -1 };
	T_CLEANUP(real_api_cleanup, &owner);

	int fds[2];
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
	owner.cli_fd = fds[1];
	T_CHECK(socket_set_nonblock(fds[0]) == 0);
	T_CHECK(socket_set_nonblock(fds[1]) == 0);
	api_serve(&srv->api_listener, loop, fds[0], NULL);

	struct apifx fx = { .loop = loop, .cli_fd = fds[1] };

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(
		assert_exchange, &fx, &rctx, REQ_CONTENT_LENGTH_PLUS_SIGN);
	T_EXPECT_EQ(parse_status(rctx.buf), 400);

	(void)close(fds[1]);
	owner.cli_fd = -1;
	server_stop(srv);
	/* server_apply_config() would swap srv->conf and free the original;
	 * server_free() does not touch conf, so free whichever is current. */
	struct config *const final_conf = srv->conf;
	server_free(srv);
	conf_free(final_conf);
	ev_loop_destroy(loop);
	owner.srv = NULL;
	owner.loop = NULL;
}

/* url_parse() legitimately returns true with .path == NULL for a
 * network-path-reference request-target ("//...") or one with no leading
 * slash at all ("x"). api_handle() must reject these with 400 instead of
 * dereferencing the NULL path; the connection (and the server) must survive
 * to serve a subsequent request. */
T_DECLARE_CASE(test_malformed_url_path_rejected)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	struct resp_wait_ctx rctx1;
	T_CALL_SUBCASE(
		assert_exchange, &fx, &rctx1, REQ_MALFORMED_URL_DOUBLE_SLASH);

	struct resp_wait_ctx rctx2;
	T_CALL_SUBCASE(
		assert_exchange, &fx, &rctx2, REQ_MALFORMED_URL_NO_SLASH);

	/* Prove the server process and connection are both still healthy. */
	struct resp_wait_ctx rctx3;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx3, REQ_HEALTHY_GET);
	/* Teardown after the last exchange but before asserting so a failing
	 * T_EXPECT can't skip it (all rctx buffers are stack buffers, safe to
	 * read afterward). */
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx1.buf), 400);
	T_EXPECT(resp_contains(rctx1.buf, "Connection: keep-alive"));
	T_EXPECT_EQ(parse_status(rctx2.buf), 400);
	T_EXPECT_EQ(parse_status(rctx3.buf), 200);
}

T_DECLARE_CASE(test_config_get_returns_json)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_CONFIG_GET);
	/* Teardown before asserting so a failing T_EXPECT can't skip it (rctx.buf
	 * is a stack buffer, safe to read afterward). */
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 200);
	T_EXPECT(resp_contains(rctx.buf, "application/json"));
	T_EXPECT(resp_contains(
		rctx.buf, "application/x-multiplexd-config; version=1"));
}

T_DECLARE_CASE(test_config_get_reuses_response_capacity)
{
	static struct apifx fx;
	T_CHECK(apifx_setup(&fx) == 0);
	T_CLEANUP(apifx_cleanup, &fx);
	T_CLEANUP(reset_api_alloc, NULL);
	static char claim[8193];
	memset(claim, 'x', sizeof(claim) - 1);
	claim[sizeof(claim) - 1] = '\0';
	struct api_ctx *const ctx = fx.srv.api_conns;
	const size_t initial_capacity = ctx->cbuf->cap;
	size_t grown_capacity = 0;
	for (size_t i = 0; i < 3; i++) {
		fx.conf.identity.claim = i == 1 ? claim : NULL;
		size_t len = 0;
		char *const expected = conf_dump(&fx.conf, &len, NULL);
		T_CHECK(expected != NULL);
		T_CLEANUP(free, expected);
		struct vbuffer *const previous = ctx->cbuf;
		reset_api_alloc(NULL);
		g_count_api_alloc = true;
		struct resp_wait_ctx response;
		const int result = do_exchange(&fx, &response, REQ_CONFIG_GET);
		g_count_api_alloc = false;
		T_CHECK(result == 0);
		T_EXPECT_EQ(parse_status(response.buf), 200);
		const char *const body = strstr(response.buf, "\r\n\r\n");
		T_CHECK(body != NULL);
		T_EXPECT_STREQ(body + 4, expected);
		T_EXPECT(ctx->cbuf->cap > len);
		if (i == 1) {
			T_EXPECT(ctx->cbuf->cap > initial_capacity);
			grown_capacity = ctx->cbuf->cap;
		} else {
			T_EXPECT(ctx->cbuf == previous);
			T_EXPECT_EQ(g_api_realloc_calls, (size_t)0);
		}
	}
	T_EXPECT_EQ(ctx->cbuf->cap, grown_capacity);
}

T_DECLARE_CASE(test_config_get_reserve_failure_recovers)
{
	static struct apifx fx;
	T_CHECK(apifx_setup(&fx) == 0);
	T_CLEANUP(apifx_cleanup, &fx);
	T_CLEANUP(reset_api_alloc, NULL);
	static char claim[8193];
	memset(claim, 'x', sizeof(claim) - 1);
	claim[sizeof(claim) - 1] = '\0';
	fx.conf.identity.claim = claim;
	struct api_ctx *const ctx = fx.srv.api_conns;
	const size_t capacity = ctx->cbuf->cap;
	g_fail_api_realloc = true;
	struct resp_wait_ctx failed;
	const int result = do_exchange(&fx, &failed, REQ_CONFIG_GET);
	g_fail_api_realloc = false;
	T_CHECK(result == 0);
	T_EXPECT_EQ(parse_status(failed.buf), 500);
	T_EXPECT(resp_contains(failed.buf, "Content-Length: 0\r\n"));
	T_EXPECT_EQ(ctx->cbuf->cap, capacity);
	T_EXPECT_EQ(ctx->cbuf->len, (size_t)0);
	struct resp_wait_ctx recovered;
	T_CALL_SUBCASE(assert_exchange, &fx, &recovered, REQ_CONFIG_GET);
	T_EXPECT_EQ(parse_status(recovered.buf), 200);
	T_EXPECT(resp_contains(recovered.buf, claim));
}

T_DECLARE_CASE(test_config_get_oversize_dump_recovers)
{
	static struct apifx fx;
	T_CHECK(apifx_setup(&fx) == 0);
	T_CLEANUP(apifx_cleanup, &fx);
	static char claim[CONF_MAXSIZE + 1];
	memset(claim, 'x', sizeof(claim) - 1);
	claim[sizeof(claim) - 1] = '\0';
	fx.conf.identity.claim = claim;
	struct resp_wait_ctx failed;
	T_CALL_SUBCASE(assert_exchange, &fx, &failed, REQ_CONFIG_GET);
	T_EXPECT_EQ(parse_status(failed.buf), 500);
	T_EXPECT(resp_contains(failed.buf, "Content-Length: 0\r\n"));
	fx.conf.identity.claim = NULL;
	struct resp_wait_ctx recovered;
	T_CALL_SUBCASE(assert_exchange, &fx, &recovered, REQ_CONFIG_GET);
	T_EXPECT_EQ(parse_status(recovered.buf), 200);
}

T_DECLARE_CASE(test_config_put_malformed_body)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_CONFIG_PUT_MALFORMED);
	/* Teardown before asserting so a failing T_EXPECT can't skip it (rctx.buf
	 * is a stack buffer, safe to read afterward). */
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 400);
}

/* handle_stats() rejects a query component it cannot unescape with 400; the
 * suite otherwise only sends the well-formed /stats?nobanner=1. */
T_DECLARE_CASE(test_stats_malformed_query_rejected)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_STATS_MALFORMED_QUERY);
	/* Teardown before asserting so a failing T_EXPECT can't skip it (rctx.buf
	 * is a stack buffer, safe to read afterward). */
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 400);
}

/* PUT /config with no Content-Length (and no Transfer-Encoding) reaches the 411
 * Length Required branch -- distinct from the chunked path, which 501s before
 * dispatch. */
T_DECLARE_CASE(test_config_put_no_content_length)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_CONFIG_PUT_NO_LENGTH);
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 411);
}

/* PUT /config with Content-Length: 0 reaches the empty-body 400 branch ("a
 * config body can never legitimately be empty"). */
T_DECLARE_CASE(test_config_put_empty_body_rejected)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_CONFIG_PUT_EMPTY_BODY);
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 400);
}

/* A body over the old 8192-byte HTTP_MAX_ENTITY cap must now reach config
 * validation (400: missing transport) instead of being rejected purely for
 * size (413), proving the PUT /config ceiling now tracks CONF_MAXSIZE. */
T_DECLARE_CASE(test_config_put_large_body_not_rejected_for_size)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	enum { FILLER_LEN = 20000 };
	char filler[FILLER_LEN + 1];
	memset(filler, 'a', FILLER_LEN);
	filler[FILLER_LEN] = '\0';

	/* tls.ciphersuites has no maxLength and, with no tls.cert/tls.key set,
	 * is never handed to a TLS library — an inert way to inflate the body
	 * well past the old cap without touching any other subsystem. */
	char body[FILLER_LEN + 64];
	const int body_len = snprintf(
		body, sizeof(body), "{\"tls\":{\"ciphersuites\":\"%s\"}}",
		filler);
	T_CHECK(body_len > 8192 && (size_t)body_len < sizeof(body));

	char req[FILLER_LEN + 128];
	const int req_len = snprintf(
		req, sizeof(req),
		"PUT /config HTTP/1.1\r\nHost: test\r\nContent-Length: %d\r\n\r\n%s",
		body_len, body);
	T_CHECK(req_len > 0 && (size_t)req_len < sizeof(req));

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, req);
	/* Teardown before asserting so a failing T_EXPECT can't skip it (rctx.buf
	 * is a stack buffer, safe to read afterward). */
	apifx_teardown(&fx);
	/* Not 413: a >8KiB body must not be rejected purely for size. 400
	 * because the config lacks a required transport. */
	T_EXPECT_EQ(parse_status(rctx.buf), 400);
}

/* Exercises the real server_apply_config() reload, so it needs a properly
 * constructed struct server rather than the minimal apifx fixture. */
T_DECLARE_CASE(test_config_put_success)
{
	struct ev_loop *const loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(loop != NULL);

	struct config *const conf = conf_new_default();
	T_CHECK(conf != NULL);

	struct server *const srv = server_new(loop, conf);
	T_CHECK(srv != NULL);
	static struct real_api_owner owner;
	owner = (struct real_api_owner){ .loop = loop,
					 .srv = srv,
					 .cli_fd = -1 };
	T_CLEANUP(real_api_cleanup, &owner);

	int fds[2];
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
	owner.cli_fd = fds[1];
	T_CHECK(socket_set_nonblock(fds[0]) == 0);
	T_CHECK(socket_set_nonblock(fds[1]) == 0);
	api_serve(&srv->api_listener, loop, fds[0], NULL);

	/* do_exchange/wait_until only touch fx.loop and fx.cli_fd; the rest of
	 * struct apifx is unused since this test builds its own server. */
	struct apifx fx = { .loop = loop, .cli_fd = fds[1] };

	static const char body[] = "{\"mux_connect\":\"127.0.0.1:1\"}";
	char req[256];
	const int req_len = snprintf(
		req, sizeof(req),
		"PUT /config HTTP/1.1\r\n"
		"Host: test\r\n"
		"Connection: close\r\n"
		"Content-Length: %zu\r\n"
		"\r\n"
		"%s",
		sizeof(body) - 1, body);
	T_CHECK(req_len > 0 && (size_t)req_len < sizeof(req));

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, req);
	T_EXPECT_EQ(parse_status(rctx.buf), 204);
	/* RFC 7230 3.3.2 forbids Content-Length on a 204; respond_status used to
	 * emit it unconditionally, and this is the only 204 the server produces. */
	T_EXPECT(strstr(rctx.buf, "Content-Length") == NULL);

	(void)close(fds[1]);
	owner.cli_fd = -1;
	server_stop(srv);
	/* server_apply_config() swapped srv->conf and freed the original;
	 * server_free() does not touch conf, so free whichever is current. */
	struct config *const final_conf = srv->conf;
	server_free(srv);
	conf_free(final_conf);
	ev_loop_destroy(loop);
	owner.srv = NULL;
	owner.loop = NULL;
}

/* PUT /config @p body (which sets mux_connect) to a server whose running
 * api_listen is @p running (NULL for none) and expect @p expected: 403 must
 * leave the running config whole, api_listen and mux_connect alike; 204 must
 * apply the body's mux_connect.  The server is never started, so the running
 * api_listen is not bound and no fixed port is taken. */
T_DECLARE_SUBCASE(
	assert_config_put_api_listen, const char *restrict running,
	const char *restrict body, const int expected)
{
	struct ev_loop *const loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(loop != NULL);

	struct config *const conf = conf_new_default();
	T_CHECK(conf != NULL);
	if (running != NULL) {
		conf->api_listen = strdup(running);
		T_CHECK(conf->api_listen != NULL);
	}

	struct server *const srv = server_new(loop, conf);
	T_CHECK(srv != NULL);
	static struct real_api_owner owner;
	owner = (struct real_api_owner){ .loop = loop,
					 .srv = srv,
					 .cli_fd = -1 };
	T_CLEANUP(real_api_cleanup, &owner);

	int fds[2];
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
	owner.cli_fd = fds[1];
	T_CHECK(socket_set_nonblock(fds[0]) == 0);
	T_CHECK(socket_set_nonblock(fds[1]) == 0);
	api_serve(&srv->api_listener, loop, fds[0], NULL);

	struct apifx fx = { .loop = loop, .cli_fd = fds[1] };

	char req[512];
	const int req_len = snprintf(
		req, sizeof(req),
		"PUT /config HTTP/1.1\r\n"
		"Host: test\r\n"
		"Connection: close\r\n"
		"Content-Length: %zu\r\n"
		"\r\n"
		"%s",
		strlen(body), body);
	T_CHECK(req_len > 0 && (size_t)req_len < sizeof(req));

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, req);

	(void)close(fds[1]);
	owner.cli_fd = -1;
	server_stop(srv);
	/* Read the outcome off whichever config is current before freeing it:
	 * a 204 swapped srv->conf and freed the original. */
	struct config *const final_conf = srv->conf;
	const bool api_listen_kept =
		(final_conf->api_listen == NULL) ?
			running == NULL :
			running != NULL &&
				strcmp(final_conf->api_listen, running) == 0;
	const bool mux_connect_applied = final_conf->mux_connect != NULL;
	server_free(srv);
	conf_free(final_conf);
	ev_loop_destroy(loop);
	owner.srv = NULL;
	owner.loop = NULL;

	const int status = parse_status(rctx.buf);
	if (status != expected) {
		T_LOGF("running api_listen %s, body %s: status %d, expected %d",
		       running != NULL ? running : "(none)", body, status,
		       expected);
		T_FAIL();
	}
	T_EXPECT(api_listen_kept);
	T_EXPECT_EQ(mux_connect_applied, expected == 204);
	if (expected == 403) {
		T_EXPECT(resp_contains(rctx.buf, "text/plain"));
		T_EXPECT(resp_contains(
			rctx.buf, "api_listen cannot be changed via the API"));
	}
}

/* PUT /config cannot move the API listener: a page reaching a loopback API
 * could otherwise re-expose it on a public address.  Any change to
 * api_listen -- a new value, even one naming the same address differently, or
 * the field added or removed -- is refused whole with 403, while a body that
 * keeps api_listen as it is still reloads. */
T_DECLARE_CASE(test_config_put_cannot_change_api_listen)
{
	T_CALL_SUBCASE(
		assert_config_put_api_listen, "127.0.0.1:9090",
		"{\"api_listen\":\"127.0.0.1:0\","
		"\"mux_connect\":\"127.0.0.1:1\"}",
		403);
	T_CALL_SUBCASE(
		assert_config_put_api_listen, "127.0.0.1:9090",
		"{\"api_listen\":\"localhost:9090\","
		"\"mux_connect\":\"127.0.0.1:1\"}",
		403);
	T_CALL_SUBCASE(
		assert_config_put_api_listen, "127.0.0.1:9090",
		"{\"mux_connect\":\"127.0.0.1:1\"}", 403);
	T_CALL_SUBCASE(
		assert_config_put_api_listen, NULL,
		"{\"api_listen\":\"127.0.0.1:0\","
		"\"mux_connect\":\"127.0.0.1:1\"}",
		403);
	T_CALL_SUBCASE(
		assert_config_put_api_listen, "127.0.0.1:9090",
		"{\"api_listen\":\"127.0.0.1:9090\","
		"\"mux_connect\":\"127.0.0.1:1\"}",
		204);
}

#if WITH_TLS
/* A malformed inline tls.psk key is a body that fails to parse, so PUT /config
 * must answer 400 -- not accept it and then fail the reload with a 500. */
T_DECLARE_CASE(test_config_put_bad_inline_psk_rejected)
{
	struct ev_loop *const loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(loop != NULL);

	struct config *const conf = conf_new_default();
	T_CHECK(conf != NULL);

	struct server *const srv = server_new(loop, conf);
	T_CHECK(srv != NULL);
	static struct real_api_owner owner;
	owner = (struct real_api_owner){ .loop = loop,
					 .srv = srv,
					 .cli_fd = -1 };
	T_CLEANUP(real_api_cleanup, &owner);

	int fds[2];
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
	owner.cli_fd = fds[1];
	T_CHECK(socket_set_nonblock(fds[0]) == 0);
	T_CHECK(socket_set_nonblock(fds[1]) == 0);
	api_serve(&srv->api_listener, loop, fds[0], NULL);

	struct apifx fx = { .loop = loop, .cli_fd = fds[1] };

	static const char body[] = "{\"mux_listen\":\"127.0.0.1:0\","
				   "\"tls\":{\"psk\":{\"peer\":\"0101\"}}}";
	char req[256];
	const int req_len = snprintf(
		req, sizeof(req),
		"PUT /config HTTP/1.1\r\n"
		"Host: test\r\n"
		"Connection: close\r\n"
		"Content-Length: %zu\r\n"
		"\r\n"
		"%s",
		sizeof(body) - 1, body);
	T_CHECK(req_len > 0 && (size_t)req_len < sizeof(req));

	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, req);

	(void)close(fds[1]);
	owner.cli_fd = -1;
	server_stop(srv);
	/* A rejected body leaves srv->conf as it was; free whichever is current
	 * all the same, as test_config_put_success does. */
	struct config *const final_conf = srv->conf;
	server_free(srv);
	conf_free(final_conf);
	ev_loop_destroy(loop);
	owner.srv = NULL;
	owner.loop = NULL;
	T_EXPECT_EQ(parse_status(rctx.buf), 400);
}
#endif /* WITH_TLS */

/* RFC 7231 6.5.5: a 405 MUST carry Allow listing the resource's supported
 * methods. respond_status emitted only Date/Connection/Content-Length, so no
 * 405 told the client what it could have used. */
T_DECLARE_CASE(test_method_not_allowed_carries_allow)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);
	struct resp_wait_ctx rctx;

	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_METRICS_DELETE);
	T_EXPECT_EQ(parse_status(rctx.buf), 405);
	T_EXPECT(strstr(rctx.buf, "Allow: GET\r\n") != NULL);

	apifx_teardown(&fx);
}

/* Fail inside the real exchange helper while both endpoints and the API
 * context are live, then check that a later case receives a fresh fixture. */
T_DECLARE_CASE(test_api_fixture_cleanup_after_failed_expectation)
{
	T_DECLARE_CTX(probe);
	probe.out = _t_->out;
	T_LOG("the following inner expectation failure is intentional");
	g_failed_api_fixture = NULL;
	g_fail_api_expectation = true;
	T_RUN_CASE(probe, test_method_not_allowed_carries_allow);
	g_fail_api_expectation = false;
	const bool released = g_failed_api_fixture != NULL &&
			      g_failed_api_fixture->loop == NULL &&
			      g_failed_api_fixture->srv.api_conns == NULL;
	errno = 0;
	const bool client_closed =
		fcntl(g_failed_api_client_fd, F_GETFD) == -1 && errno == EBADF;
	errno = 0;
	const bool server_closed =
		fcntl(g_failed_api_server_fd, F_GETFD) == -1 && errno == EBADF;
	T_RUN_CASE(probe, test_method_not_allowed_carries_allow);
	T_EXPECT(released);
	T_EXPECT(client_closed);
	T_EXPECT(server_closed);
	T_EXPECT_EQ(probe.failed, 1);
	T_EXPECT_EQ(probe.passed, 1);
}

/* /stats accepts GET and POST, so its Allow must name both -- the header is
 * per-resource, not a single constant. */
T_DECLARE_CASE(test_method_not_allowed_allow_is_per_resource)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);
	struct resp_wait_ctx rctx;

	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_STATS_DELETE);
	T_EXPECT_EQ(parse_status(rctx.buf), 405);
	T_EXPECT(strstr(rctx.buf, "Allow: GET, POST\r\n") != NULL);

	apifx_teardown(&fx);
}

/* /healthy was the only route dispatched without a method gate, so every
 * method ran the health check. HEAD was the damaging case: handle_healthy
 * answers through respond_body, so an unhealthy server returned a 503 with a
 * body -- forbidden by RFC 7231 4.3.2, and on a kept-alive connection those
 * bytes are parsed as the next response's status line. */
T_DECLARE_CASE(test_healthy_rejects_non_get)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);
	struct resp_wait_ctx rctx;

	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_HEALTHY_HEAD);
	T_EXPECT_EQ(parse_status(rctx.buf), 405);
	T_EXPECT(strstr(rctx.buf, "Allow: GET\r\n") != NULL);
	/* A 405 is bodiless, so nothing follows the header terminator. */
	const char *const body = strstr(rctx.buf, "\r\n\r\n");
	T_EXPECT(body != NULL && body[4] == '\0');

	apifx_teardown(&fx);
}

T_DECLARE_CASE(test_healthy_rejects_put)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);
	struct resp_wait_ctx rctx;

	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_HEALTHY_PUT);
	T_EXPECT_EQ(parse_status(rctx.buf), 405);

	apifx_teardown(&fx);
}

/* RFC 7231 5.1.1: an origin server receiving a 100-continue expectation must
 * answer with 100 or a final status before the body. The server used to ignore
 * the header entirely and just wait, so curl -- which sends Expect for bodies
 * over 1 KiB, i.e. any PEM-inlined config PUT -- ate its 1 s expect timeout on
 * every hot reload, and a client that strictly waits hung until the API
 * timeout with no response at all. Send the headers first, with the body
 * withheld, and require the interim response before providing it. */
T_DECLARE_CASE(test_expect_100_continue_gets_interim_response)
{
	struct ev_loop *const loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(loop != NULL);
	struct config *const conf = conf_new_default();
	T_CHECK(conf != NULL);
	struct server *const srv = server_new(loop, conf);
	T_CHECK(srv != NULL);
	static struct real_api_owner owner;
	owner = (struct real_api_owner){ .loop = loop,
					 .srv = srv,
					 .cli_fd = -1 };
	T_CLEANUP(real_api_cleanup, &owner);

	int fds[2];
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
	owner.cli_fd = fds[1];
	T_CHECK(socket_set_nonblock(fds[0]) == 0);
	T_CHECK(socket_set_nonblock(fds[1]) == 0);
	api_serve(&srv->api_listener, loop, fds[0], NULL);
	struct apifx fx = { .loop = loop, .cli_fd = fds[1] };

	static const char body[] = "{\"mux_connect\":\"127.0.0.1:1\"}";
	char headers[256];
	const int hdr_len = snprintf(
		headers, sizeof(headers),
		"PUT /config HTTP/1.1\r\n"
		"Host: test\r\n"
		"Connection: close\r\n"
		"Expect: 100-continue\r\n"
		"Content-Length: %zu\r\n"
		"\r\n",
		sizeof(body) - 1);
	T_CHECK(hdr_len > 0 && (size_t)hdr_len < sizeof(headers));

	/* Headers only: the server must answer before it has the body. */
	struct resp_wait_ctx rctx = { .fd = fx.cli_fd, .nread = 0 };
	int interim = -1, final = -1;
	if (do_send(&fx, fx.cli_fd, headers, (size_t)hdr_len) == 0 &&
	    wait_until(
		    &fx, (double)API_RESP_TIMEOUT_MS / 1000.0,
		    resp_wait_predicate, &rctx) == 0) {
		interim = parse_status(rctx.buf);
	}
	/* Provide the body the interim response invited and complete the
	 * exchange: leaving the request half-sent would strand the connection's
	 * api_ctx, and the final status confirms the interim did not disturb
	 * the normal response that follows it. */
	rctx = (struct resp_wait_ctx){ .fd = fx.cli_fd, .nread = 0 };
	if (do_send(&fx, fx.cli_fd, body, sizeof(body) - 1) == 0 &&
	    wait_until(
		    &fx, (double)API_RESP_TIMEOUT_MS / 1000.0,
		    resp_wait_predicate, &rctx) == 0) {
		final = parse_status(rctx.buf);
	}

	(void)close(fds[1]);
	owner.cli_fd = -1;
	server_stop(srv);
	struct config *const final_conf = srv->conf;
	server_free(srv);
	conf_free(final_conf);
	ev_loop_destroy(loop);
	owner.srv = NULL;
	owner.loop = NULL;

	T_EXPECT_EQ(interim, 100);
	T_EXPECT_EQ(final, 204);
}

/* A full peer receive queue must not lose an interim response.  Before the
 * retry path existed, send_continue() treated the initial EAGAIN as success,
 * cleared the expectation, and never armed EV_WRITE, so draining the queue
 * left a client waiting forever. */
T_DECLARE_CASE(test_expect_100_continue_retries_after_would_block)
{
	struct ev_loop *const loop = ev_loop_new(EVFLAG_AUTO);
	T_CHECK(loop != NULL);
	struct config *const conf = conf_new_default();
	T_CHECK(conf != NULL);
	struct server *const srv = server_new(loop, conf);
	T_CHECK(srv != NULL);
	static struct real_api_owner owner;
	owner = (struct real_api_owner){ .loop = loop,
					 .srv = srv,
					 .cli_fd = -1 };
	T_CLEANUP(real_api_cleanup, &owner);

	int fds[2];
	T_CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
	owner.cli_fd = fds[1];
	T_CHECK(socket_set_nonblock(fds[0]) == 0);
	T_CHECK(socket_set_nonblock(fds[1]) == 0);
	int rcvbuf = 1024;
	T_CHECK(setsockopt(
			fds[1], SOL_SOCKET, SO_RCVBUF, &rcvbuf,
			sizeof(rcvbuf)) == 0);

	/* Fill the server-to-client queue before handing the server fd to the API
	 * watcher.  The client end remains unread, so the first interim write must
	 * hit EAGAIN. */
	unsigned char filler[4096];
	memset(filler, 'x', sizeof(filler));
	size_t filled = 0;
	for (;;) {
		const ssize_t n =
			send(fds[0], filler, sizeof(filler), MSG_NOSIGNAL);
		if (n > 0) {
			filled += (size_t)n;
			continue;
		}
		if (n < 0 && errno == EINTR) {
			continue;
		}
		T_CHECK(n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
		break;
	}
	T_CHECK(filled > sizeof(filler));

	api_serve(&srv->api_listener, loop, fds[0], NULL);
	struct apifx fx = { .loop = loop, .cli_fd = fds[1] };
	static const char body[] = "{\"mux_connect\":\"127.0.0.1:1\"}";
	char headers[256];
	const int hdr_len = snprintf(
		headers, sizeof(headers),
		"PUT /config HTTP/1.1\r\n"
		"Host: test\r\n"
		"Connection: close\r\n"
		"Expect: 100-continue\r\n"
		"Content-Length: %zu\r\n"
		"\r\n",
		sizeof(body) - 1);
	T_CHECK(hdr_len > 0 && (size_t)hdr_len < sizeof(headers));
	T_CHECK(do_send(&fx, fds[1], headers, (size_t)hdr_len) == 0);

	/* Process the request once: this is where the server observes EAGAIN and
	 * transfers ownership of the retry to EV_WRITE. */
	ev_run(loop, EVRUN_ONCE);

	/* Free the queue space without running the loop.  The write watcher then
	 * gets its first chance during wait_until(). */
	unsigned char drained_buf[4096];
	size_t drained = 0;
	for (;;) {
		const ssize_t n =
			read(fds[1], drained_buf, sizeof(drained_buf));
		if (n > 0) {
			drained += (size_t)n;
			continue;
		}
		if (n < 0 && errno == EINTR) {
			continue;
		}
		T_CHECK(n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK));
		break;
	}

	struct resp_wait_ctx rctx = { .fd = fds[1] };
	const int interim_rc = wait_until(
		&fx, (double)API_RESP_TIMEOUT_MS / 1000.0, resp_wait_predicate,
		&rctx);
	const int interim = interim_rc == 0 ? parse_status(rctx.buf) : -1;

	const int body_rc = do_send(&fx, fds[1], body, sizeof(body) - 1);
	rctx = (struct resp_wait_ctx){ .fd = fds[1] };
	const int final_rc =
		body_rc == 0 ?
			wait_until(
				&fx, (double)API_RESP_TIMEOUT_MS / 1000.0,
				resp_wait_predicate, &rctx) :
			-1;
	const int final = final_rc == 0 ? parse_status(rctx.buf) : -1;

	(void)close(fds[1]);
	owner.cli_fd = -1;
	server_stop(srv);
	struct config *const final_conf = srv->conf;
	server_free(srv);
	conf_free(final_conf);
	ev_loop_destroy(loop);
	owner.srv = NULL;
	owner.loop = NULL;

	T_EXPECT_EQ(drained, filled);
	T_EXPECT_EQ(interim, 100);
	T_EXPECT_EQ(final, 204);
}

/* RFC 7231 6.5.14: an expectation the server cannot meet is refused with 417,
 * not ignored -- ignoring leaves a client waiting for an interim response that
 * will never come. */
T_DECLARE_CASE(test_unknown_expectation_rejected)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);
	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_EXPECT_UNKNOWN);
	T_EXPECT_EQ(parse_status(rctx.buf), 417);

	apifx_teardown(&fx);
}

/* Send @p request in one piece and expect exactly one final response with
 * status @p want, followed by the server closing the connection.  An interim
 * 100 displacing the final response reads as status 100, and without the
 * close the connection was left waiting for more of a rejected request. */
T_DECLARE_SUBCASE(
	assert_final_then_close, const char *restrict request, const int want)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);
	struct resp_wait_ctx rctx;
	const int rc = do_exchange(&fx, &rctx, request);
	struct eof_wait_ctx ectx = { .fd = fx.cli_fd };
	const bool got_eof =
		rc == 0 && wait_until(
				   &fx, (double)API_RESP_TIMEOUT_MS / 1000.0,
				   eof_wait_predicate, &ectx) == 0;
	/* Teardown before asserting so a failing T_EXPECT can't skip it;
	 * rctx.buf is a stack buffer, safe to read afterward. */
	apifx_teardown(&fx);
	T_EXPECT_EQ(rc, 0);
	T_EXPECT_EQ(parse_status(rctx.buf), want);
	if (!got_eof) {
		T_LOG("expected EOF after the final response");
		T_FAIL();
	}
}

/* No body is owed, so the handler's final response answers the expectation;
 * it used to be replaced by a lone 100 and the connection left hanging. */
T_DECLARE_CASE(test_expect_without_body_gets_final_response)
{
	T_CALL_SUBCASE(assert_final_then_close, REQ_EXPECT_NO_BODY, 200);
}

T_DECLARE_CASE(test_expect_with_empty_body_keeps_handler_rejection)
{
	T_CALL_SUBCASE(
		assert_final_then_close, REQ_EXPECT_CONFIG_EMPTY_BODY, 400);
}

T_DECLARE_CASE(test_expect_with_oversized_body_gets_413)
{
	T_CALL_SUBCASE(assert_final_then_close, REQ_EXPECT_OVERSIZED_BODY, 413);
}

T_DECLARE_CASE(test_expect_with_transfer_encoding_gets_501)
{
	T_CALL_SUBCASE(
		assert_final_then_close, REQ_EXPECT_TRANSFER_ENCODING, 501);
}

T_DECLARE_CASE(test_expect_with_duplicate_content_length_not_dispatched)
{
	T_CALL_SUBCASE(
		assert_final_then_close, REQ_EXPECT_DUPLICATE_CONTENT_LENGTH,
		400);
}

/* The headers are processed on their own, with the body withheld, which is
 * exactly when an HTTP/1.1 client is owed the interim; an HTTP/1.0 one must
 * get only the final response once the body arrives. */
T_DECLARE_CASE(test_expect_ignored_for_http10)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);
	static const char headers[] = REQ_EXPECT_HTTP10_HEADERS;
	struct resp_wait_ctx rctx = { .fd = fx.cli_fd, .nread = 0 };
	int status = -1;
	if (do_send(&fx, fx.cli_fd, headers, sizeof(headers) - 1) == 0) {
		/* The headers are already readable, so this runs recv_cb()
		 * on them alone. */
		ev_run(fx.loop, EVRUN_ONCE);
		if (do_send(&fx, fx.cli_fd, "ab", 2) == 0 &&
		    wait_until(
			    &fx, (double)API_RESP_TIMEOUT_MS / 1000.0,
			    resp_wait_predicate, &rctx) == 0) {
			status = parse_status(rctx.buf);
		}
	}
	apifx_teardown(&fx);
	T_EXPECT_EQ(status, 200);
}

/* Expect is ignored altogether for HTTP/1.0, so an unknown expectation is not
 * refused with 417 either. */
T_DECLARE_CASE(test_unknown_expectation_ignored_for_http10)
{
	T_CALL_SUBCASE(assert_final_then_close, REQ_EXPECT_UNKNOWN_HTTP10, 200);
}

/* Trailing garbage after HTTP/1.1 is not the HTTP-version grammar; recv_cb()
 * must reject it (400) instead of dispatching a normal 200 -- pre-fix it was
 * both served and, via the prefix match, treated as keep-alive. */
T_DECLARE_CASE(test_http_version_junk_suffix_rejected)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);
	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_VERSION_JUNK_SUFFIX);
	/* Teardown before asserting so a failing T_EXPECT can't skip it (rctx.buf
	 * is a stack buffer, safe to read afterward). */
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 400);
}

/* An empty version field is malformed syntax; reject with 400 rather than
 * dispatch (pre-fix served a 200). */
T_DECLARE_CASE(test_http_version_empty_rejected)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);
	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_VERSION_EMPTY);
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 400);
}

/* A well-formed but unsupported major version must be rejected with 505 (RFC
 * 9112 2.3), not processed as a normal request (pre-fix served a 200). */
T_DECLARE_CASE(test_http_version_unsupported_major_rejected)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);
	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, REQ_VERSION_HTTP2);
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 505);
}

/* A NUL before a head line's CRLF hides that CRLF from the strstr-based
 * parser; it must be rejected with 400 and the connection closed at once,
 * not left waiting for a CRLF it can never see until the buffer fills or the
 * idle timeout fires. */
T_DECLARE_SUBCASE(
	assert_nul_in_head_rejected, const char *restrict request,
	const size_t len)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);
	struct resp_wait_ctx rctx;
	const bool got_resp = do_exchange_len(&fx, &rctx, request, len) == 0;
	struct eof_wait_ctx ectx = { .fd = fx.cli_fd };
	const bool got_eof =
		got_resp && wait_until(
				    &fx, (double)API_RESP_TIMEOUT_MS / 1000.0,
				    eof_wait_predicate, &ectx) == 0;
	/* Teardown before asserting so a failing T_EXPECT can't skip it
	 * (rctx.buf is a stack buffer, safe to read afterward). */
	apifx_teardown(&fx);
	if (!got_resp) {
		T_LOG("no response to a request head carrying NUL");
		T_FAILNOW();
	}
	T_EXPECT_EQ(parse_status(rctx.buf), 400);
	if (!got_eof) {
		T_LOG("expected EOF after rejecting a head carrying NUL");
		T_FAIL();
	}
}

T_DECLARE_CASE(test_nul_in_header_value_rejected)
{
	T_CALL_SUBCASE(
		assert_nul_in_head_rejected, REQ_NUL_IN_HEADER_VALUE,
		sizeof(REQ_NUL_IN_HEADER_VALUE) - 1u);
}

T_DECLARE_CASE(test_nul_in_request_line_rejected)
{
	T_CALL_SUBCASE(
		assert_nul_in_head_rejected, REQ_NUL_IN_REQUEST_LINE,
		sizeof(REQ_NUL_IN_REQUEST_LINE) - 1u);
}

struct request_consumed_ctx {
	const struct server *srv;
	int fd;
};

static int request_consumed_predicate(void *ptr)
{
	const struct request_consumed_ctx *const ctx = ptr;
	if (ctx->srv->api_conns == NULL) {
		return -1;
	}
	char byte;
	const ssize_t n = recv(ctx->fd, &byte, 1, MSG_PEEK);
	if (n < 0) {
		if (errno == EAGAIN || errno == EWOULDBLOCK) {
			return 1;
		}
		return errno == EINTR ? 0 : -1;
	}
	return n == 0 ? -1 : 0;
}

#if WITH_TLS
static void reset_api_observer(void *unused)
{
	(void)unused;
	g_watched_api_ctx = NULL;
}

T_DECLARE_SUBCASE(assert_request_erased, const int exit_path)
{
	static struct apifx fx;
	T_CHECK(apifx_setup(&fx) == 0);
	T_CLEANUP(apifx_cleanup, &fx);
	T_CLEANUP(reset_api_observer, NULL);
	g_watched_api_ctx = fx.srv.api_conns;
	g_api_freed = false;
	g_api_erased = false;
	/* Invalid config and framing rejection exercise exits which never parse
	 * credentials, despite receiving them in the same read as the headers. */
	static const char partial[] =
		"PUT /config HTTP/1.1\r\nHost: localhost\r\n"
		"Content-Length: 128\r\n\r\n{\"tls\":{\"key\":\"private-marker";
	static const char rejected[] =
		"PUT /config HTTP/1.1\r\nHost: localhost\r\n"
		"Transfer-Encoding: chunked\r\n\r\nprivate-marker";
	static const char complete[] =
		"PUT /config HTTP/1.1\r\nHost: localhost\r\n"
		"Content-Length: 14\r\n\r\nprivate-marker";
	const char *request = exit_path == 3 ?
				      rejected :
				      (exit_path == 4 ? complete : partial);
	T_CHECK(do_send(&fx, fx.cli_fd, request, strlen(request)) == 0);
	struct request_consumed_ctx consumed = { .srv = &fx.srv,
						 .fd = fx.srv_fd };
	T_CHECK(wait_until(&fx, 2.0, request_consumed_predicate, &consumed) ==
		0);
	struct api_ctx *const ctx = fx.srv.api_conns;
	T_CHECK(ctx != NULL);
	if (exit_path <= 2) {
		T_EXPECT(strstr(ctx->next, "private-marker") != NULL);
		if (exit_path == 0) {
			T_CHECK(shutdown(fx.cli_fd, SHUT_WR) == 0);
			ev_invoke(fx.loop, &ctx->w_recv, EV_READ);
		} else if (exit_path == 1) {
			ev_invoke(fx.loop, &ctx->w_timeout, EV_TIMER);
		} else {
			api_server_stop(&fx.srv, fx.loop);
		}
	} else {
		/* Rejection closes; a complete invalid config resets keepalive. */
		const size_t received = ctx->rbuf.len;
		T_CHECK(received > 0);
		ev_invoke(fx.loop, &ctx->w_send, EV_WRITE);
		if (exit_path == 4) {
			T_EXPECT(fx.srv.api_conns == ctx);
			T_EXPECT_EQ(ctx->rbuf.len, 0);
			for (size_t i = 0; i < received; i++) {
				T_EXPECT_EQ(ctx->rbuf.data[i], 0);
			}
			api_server_stop(&fx.srv, fx.loop);
		}
	}
	T_EXPECT(g_api_freed);
	T_EXPECT(g_api_erased);
	T_EXPECT(fx.srv.api_conns == NULL);
	apifx_teardown(&fx);
}

T_DECLARE_CASE(test_config_request_storage_erased)
{
	for (int exit_path = 0; exit_path < 5; exit_path++) {
		T_CALL_SUBCASE(assert_request_erased, exit_path);
	}
}
#endif /* WITH_TLS */

T_DECLARE_SUBCASE(
	assert_fragmented_exchange, struct apifx *restrict fx,
	struct resp_wait_ctx *restrict rctx, const char *restrict request)
{
	const size_t len = strlen(request);
	struct request_consumed_ctx consumed = { .srv = &fx->srv,
						 .fd = fx->srv_fd };
	for (size_t i = 0; i < len; i++) {
		T_EXPECT_EQ(do_send(fx, fx->cli_fd, request + i, 1), 0);
		/* Only the API reads srv_fd: an empty queue proves that each
		 * byte was consumed before the next fragment is submitted. */
		T_EXPECT_EQ(
			wait_until(
				fx, (double)API_RESP_TIMEOUT_MS / 1000.0,
				request_consumed_predicate, &consumed),
			0);
	}
	T_CALL_SUBCASE(assert_exchange, fx, rctx, "");
}

T_DECLARE_CASE(test_fragmented_request_line_parsed_once)
{
	static struct apifx fx;
	T_EXPECT_EQ(apifx_setup(&fx), 0);
	T_CLEANUP(apifx_cleanup, &fx);
	char path[1025];
	memset(path, 'a', sizeof(path) - 1);
	path[sizeof(path) - 1] = '\0';
	char request[1200];
	(void)snprintf(
		request, sizeof(request),
		"\r\n\r\nGET /%s HTTP/1.1\r\nHost: localhost\r\n\r\n", path);
	memset(&g_http_work, 0, sizeof(g_http_work));
	/* Reuse the connection to exercise the scan cursor's reset too. Every
	 * CRLF is split across receives, including the leading empty lines. */
	for (size_t i = 0; i < 2; i++) {
		struct resp_wait_ctx rctx;
		T_CALL_SUBCASE(assert_fragmented_exchange, &fx, &rctx, request);
		T_EXPECT_EQ(parse_status(rctx.buf), 404);
	}
	apifx_teardown(&fx);
	T_EXPECT_EQ(g_http_work.request_calls, (size_t)2);
	T_EXPECT_EQ(
		g_http_work.request_bytes,
		2 * (strlen("GET / HTTP/1.1\r\n") + strlen(path)));
	T_EXPECT_EQ(g_http_work.header_calls, (size_t)4);
	T_EXPECT_EQ(
		g_http_work.header_bytes,
		2 * strlen("Host: localhost\r\n\r\n"));
}

T_DECLARE_CASE(test_fragmented_header_line_parsed_once)
{
	static struct apifx fx;
	T_EXPECT_EQ(apifx_setup(&fx), 0);
	T_CLEANUP(apifx_cleanup, &fx);
	char padding[1025];
	memset(padding, 'a', sizeof(padding) - 1);
	padding[sizeof(padding) - 1] = '\0';
	char request[1200];
	(void)snprintf(
		request, sizeof(request),
		"GET /healthy HTTP/1.1\r\nHost: localhost\r\nX-Padding: %s\r\n\r\n",
		padding);
	memset(&g_http_work, 0, sizeof(g_http_work));
	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_fragmented_exchange, &fx, &rctx, request);
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 200);
	T_EXPECT_EQ(g_http_work.header_calls, (size_t)3);
	T_EXPECT_EQ(g_http_work.request_calls, (size_t)1);
	T_EXPECT_EQ(
		g_http_work.header_bytes,
		strlen("Host: localhost\r\nX-Padding: \r\n\r\n") +
			strlen(padding));
}

/* The NUL arrives in a later read than the partial line it belongs to, so
 * the check must cover newly received bytes, not only the first read. */
T_DECLARE_CASE(test_nul_in_header_value_split_across_reads_rejected)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);
	static const char head[] = "GET /healthy HTTP/1.1\r\nHost: x";
	static const char tail[] = "\0y\r\n\r\n";
	if (do_send(&fx, fx.cli_fd, head, sizeof(head) - 1u) != 0) {
		apifx_teardown(&fx);
		T_FATAL("do_send failed");
	}
	/* Observe queued data first, then wait for its consumption.  Only the
	 * server reads this socket, so an empty receive queue proves the first
	 * recv_cb completed before the tail can be supplied. */
	char queued;
	const ssize_t npeek = recv(fx.srv_fd, &queued, 1, MSG_PEEK);
	struct request_consumed_ctx consumed = { .srv = &fx.srv,
						 .fd = fx.srv_fd };
	if (npeek != 1 || wait_until(
				  &fx, (double)API_RESP_TIMEOUT_MS / 1000.0,
				  request_consumed_predicate, &consumed) != 0) {
		apifx_teardown(&fx);
		T_FATAL("initial partial header was not consumed");
	}
	struct resp_wait_ctx rctx;
	const bool got_resp =
		do_exchange_len(&fx, &rctx, tail, sizeof(tail) - 1u) == 0;
	apifx_teardown(&fx);
	if (!got_resp) {
		T_LOG("no response to a head whose NUL arrived in a later read");
		T_FAILNOW();
	}
	T_EXPECT_EQ(parse_status(rctx.buf), 400);
}

T_DECLARE_CASE(test_nul_in_body_accepted)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);
	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(
		assert_exchange_len, &fx, &rctx, REQ_NUL_IN_BODY,
		sizeof(REQ_NUL_IN_BODY) - 1u);
	apifx_teardown(&fx);
	T_EXPECT_EQ(parse_status(rctx.buf), 200);
}

/* Send a request whose headers carry Expect: 100-continue but draw a
 * rejection, and expect that final status -- not an interim 100 Continue --
 * followed by the connection closing. */
T_DECLARE_SUBCASE(
	assert_rejected_under_expect, const char *restrict request,
	const int expected)
{
	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);
	struct resp_wait_ctx rctx;
	T_CALL_SUBCASE(assert_exchange, &fx, &rctx, request);
	struct eof_wait_ctx ectx = { .fd = fx.cli_fd };
	const bool got_eof = wait_until(
				     &fx, (double)API_RESP_TIMEOUT_MS / 1000.0,
				     eof_wait_predicate, &ectx) == 0;
	/* Teardown after the last fx use but before asserting so a failing
	 * check can't skip it (rctx.buf is a stack buffer, safe to read
	 * afterward). */
	apifx_teardown(&fx);
	const int status = parse_status(rctx.buf);
	if (status != expected) {
		T_LOGF("status %d, expected %d for:\n%s", status, expected,
		       request);
		T_FAIL();
	}
	if (!got_eof) {
		T_LOGF("expected EOF after the %d rejection", expected);
		T_FAIL();
	}
}

/* A request rejected while its 100 Continue is still owed gets the final
 * status in place of the interim one.  Sending the interim response instead
 * resumed reading, and the rejected request was dispatched once its body
 * arrived. */
T_DECLARE_CASE(test_rejection_under_expect_is_final)
{
	T_CALL_SUBCASE(
		assert_rejected_under_expect,
		"PUT /config HTTP/1.1\r\n"
		"Content-Length: 2\r\n"
		"Expect: 100-continue\r\n"
		"\r\n",
		400);
	T_CALL_SUBCASE(
		assert_rejected_under_expect,
		"PUT /config HTTP/1.1\r\n"
		"Host: test\r\n"
		"Expect: 100-continue\r\n"
		"Transfer-Encoding: chunked\r\n"
		"\r\n",
		501);
	T_CALL_SUBCASE(
		assert_rejected_under_expect,
		"PUT /config HTTP/1.1\r\n"
		"Host: test\r\n"
		"Expect: 100-continue\r\n"
		"Content-Length: 99999999\r\n"
		"\r\n",
		413);
}

/* Send a GET /healthy request with the given HTTP-version and raw Host field
 * lines (each "Host: ...\r\n", or "" for none) on a fresh fixture, and
 * expect the given status. */
T_DECLARE_SUBCASE(
	assert_host_status, const char *restrict version,
	const char *restrict host_lines, const int expected)
{
	char req[256];
	const int n = snprintf(
		req, sizeof(req), "GET /healthy %s\r\n%s\r\n", version,
		host_lines);
	T_CHECK(n > 0 && (size_t)n < sizeof(req));

	struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	struct resp_wait_ctx rctx;
	const int exchange_result = do_exchange(&fx, &rctx, req);
	/* Teardown before asserting so a failing check can't skip it (rctx.buf
	 * is a stack buffer, safe to read afterward). */
	apifx_teardown(&fx);
	T_EXPECT_EQ(exchange_result, 0);
	const int status = parse_status(rctx.buf);
	if (status != expected) {
		T_LOGF("%s with Host lines \"%s\": status %d, expected %d",
		       version, host_lines, status, expected);
		T_FAIL();
	}
}

/* RFC 9112 3.2: an HTTP/1.1 request lacking Host, or any request with more
 * than one Host field line, must get a 400 rather than be served. */
T_DECLARE_CASE(test_host_missing_or_duplicate_rejected)
{
	T_CALL_SUBCASE(assert_host_status, "HTTP/1.1", "", 400);
	T_CALL_SUBCASE(
		assert_host_status, "HTTP/1.1", "Host: a\r\nHost: b\r\n", 400);
	T_CALL_SUBCASE(
		assert_host_status, "HTTP/1.1", "Host: a\r\nhost: a\r\n", 400);
	T_CALL_SUBCASE(
		assert_host_status, "HTTP/1.0", "Host: a\r\nHost: b\r\n", 400);
	/* HTTP/1.0 predates Host, so its absence there is not an error. */
	T_CALL_SUBCASE(assert_host_status, "HTTP/1.0", "", 200);
	T_CALL_SUBCASE(assert_host_status, "HTTP/1.0", "Host: a\r\n", 200);
}

/* RFC 9112 3.2: a Host value that is not uri-host [ ":" port ] (RFC 9110
 * 7.2) must get a 400; every well-formed form, including an empty value,
 * must still be served. */
T_DECLARE_CASE(test_host_value_validated)
{
	static const char *const invalid[] = {
		"a b",	     "a/b",   "a@b",	"a:b:c", "a:8x",
		"%zz",	     "a%4",   "[::1",	"[zz]",	 "[::1]x",
		"[::1]:8x",  "[v.x]", "[vx.x]", "[v1.]", "[v1.x/]",
		"[1.2.3.4]", "::1",   "a\"b",	"a[b]",	 "[]",
	};
	static const char *const valid[] = {
		"",
		"localhost",
		"localhost:9090",
		"127.0.0.1",
		"127.0.0.1:9090",
		"127.0.0.1:",
		"[::1]",
		"[::1]:9090",
		"[::ffff:127.0.0.1]:80",
		"[v1.fe80::a+b]",
		"xn--bcher-kva.example",
		"a%41b",
		"a_b~c!$&'()*+,;=",
	};
	char lines[128];
	for (size_t i = 0; i < ARRAY_SIZE(invalid); i++) {
		(void)snprintf(
			lines, sizeof(lines), "Host: %s\r\n", invalid[i]);
		T_CALL_SUBCASE(assert_host_status, "HTTP/1.1", lines, 400);
	}
	for (size_t i = 0; i < ARRAY_SIZE(valid); i++) {
		(void)snprintf(lines, sizeof(lines), "Host: %s\r\n", valid[i]);
		T_CALL_SUBCASE(assert_host_status, "HTTP/1.1", lines, 200);
	}
}

/* When http_date() cannot produce a valid IMF-fixdate, both response
 * builders must omit the Date header entirely (RFC 7231 7.1.1.2) rather than
 * emit a syntactically empty "Date: \r\n".  /healthy exercises
 * respond_status_allow(); /metrics exercises respond_body(). */
T_DECLARE_CASE(test_date_header_omitted_when_clock_unavailable)
{
	/* The forced failure needs a time_t large enough that gmtime_r()
	 * overflows; where it cannot represent one (e.g. 32-bit time_t), the
	 * defect is unreachable and there is nothing to pin. */
	{
		const time_t poison = (time_t)INT64_MAX;
		struct tm probe;
		if (gmtime_r(&poison, &probe) != NULL) {
			T_SKIPNOW();
		}
	}

	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	g_forced_time = (time_t)INT64_MAX;
	g_force_time = true;
	struct resp_wait_ctx rctx_status;
	const int rc_status = do_exchange(&fx, &rctx_status, REQ_HEALTHY_GET);
	struct resp_wait_ctx rctx_body;
	const int rc_body = do_exchange(&fx, &rctx_body, REQ_METRICS_GET);
	g_force_time = false;

	/* Teardown before asserting so a failing T_EXPECT can't skip it (both
	 * rctx buffers and the return codes are captured above). */
	apifx_teardown(&fx);

	/* respond_status_allow(): a valid response with no Date header at all. */
	T_EXPECT_EQ(rc_status, 0);
	T_EXPECT_EQ(parse_status(rctx_status.buf), 200);
	T_EXPECT(!resp_contains(rctx_status.buf, "\r\nDate:"));

	/* respond_body(): same contract. */
	T_EXPECT_EQ(rc_body, 0);
	T_EXPECT_EQ(parse_status(rctx_body.buf), 200);
	T_EXPECT(!resp_contains(rctx_body.buf, "\r\nDate:"));
}

/* A clock gmtime_r() can still break down, but whose year falls outside
 * IMF-fixdate's 4DIGIT (RFC 9110 5.6.7), has no valid HTTP-date rendering:
 * the Date header must be omitted rather than carry a five-digit year. */
T_DECLARE_CASE(test_date_header_omitted_beyond_4digit_year)
{
	/* 10000-01-01T00:00:00Z, the first second past year 9999; only
	 * reachable where time_t and struct tm can represent it. */
	const int64_t first_second_of_10000 = INT64_C(253402300800);
	if ((int64_t)(time_t)first_second_of_10000 != first_second_of_10000) {
		T_SKIPNOW();
	}
	{
		const time_t probe_time = (time_t)first_second_of_10000;
		struct tm probe;
		if (gmtime_r(&probe_time, &probe) == NULL ||
		    probe.tm_year + 1900 != 10000) {
			T_SKIPNOW();
		}
	}

	static struct apifx fx;
	if (apifx_setup(&fx) != 0) {
		T_FATAL("apifx_setup failed");
	}
	T_CLEANUP(apifx_cleanup, &fx);

	g_forced_time = (time_t)first_second_of_10000;
	g_force_time = true;
	struct resp_wait_ctx rctx_status;
	const int rc_status = do_exchange(&fx, &rctx_status, REQ_HEALTHY_GET);
	struct resp_wait_ctx rctx_body;
	const int rc_body = do_exchange(&fx, &rctx_body, REQ_METRICS_GET);
	g_force_time = false;

	/* Teardown before asserting so a failing T_EXPECT can't skip it. */
	apifx_teardown(&fx);

	T_EXPECT_EQ(rc_status, 0);
	T_EXPECT_EQ(parse_status(rctx_status.buf), 200);
	T_EXPECT(!resp_contains(rctx_status.buf, "\r\nDate:"));

	T_EXPECT_EQ(rc_body, 0);
	T_EXPECT_EQ(parse_status(rctx_body.buf), 200);
	T_EXPECT(!resp_contains(rctx_body.buf, "\r\nDate:"));
}

/* main */

static const struct testing_suite suite[] = {
	T_CASE(test_healthy_get),
	T_CASE(test_stats_get_text),
	T_CASE(test_stats_buffered_data_uses_configured_frame_size),
	T_CASE(test_stats_get_nobanner),
	T_CASE(test_stats_post_text),
	T_CASE(test_metrics_get),
	T_CASE(test_metric_value_boundary_rejects_prefixes),
	T_CASE(test_not_found),
	T_CASE(test_method_not_allowed),
	T_CASE(test_request_too_large),
	T_CASE(test_keepalive),
	T_CASE(test_connection_close),
	T_CASE(test_connection_close_multi_token),
	T_CASE(test_connection_close_long_token_list),
	T_CASE(test_connection_close_repeated_header),
	T_CASE(test_status_parser_requires_three_digit_token),
	T_CASE(test_response_reader_requires_complete_framing),
	T_CASE(test_oversized_reader_requires_413_or_reset),
	T_CASE(test_date_validator_rejects_malformed_fields),
	T_CASE(test_stats_get_includes_identity_rows),
	T_CASE(test_healthy_offline),
	T_CASE(test_healthy_escapes_control_chars_in_identity),
	T_CASE(test_healthy_all_online),
	T_CASE(test_stats_identity_shows_window_when_rtt_known),
	T_CASE(test_server_stats_dedups_mux_tunnel_in_identity_pool),
	T_CASE(test_metrics_reports_identity_window_bytes),
	T_CASE(test_metrics_session_counter_type_matches_samples),
	T_CASE(test_metrics_floats_use_c_numeric_locale),
	T_CASE(test_metrics_escapes_special_chars_in_identity),
	T_CASE(test_metrics_unique_tunnel_label_for_repeated_peer_identity),
	T_CASE(test_stats_post_tracks_rate_deltas),
	T_CASE(test_metrics_buffer_gauges_are_labeled),
	T_CASE(test_metrics_stream_lifecycle_counters_are_labeled),
	T_CASE(test_latency_exports_nonzero_observations),
	T_CASE(test_stats_latency_after_last_sampled_tunnel_closes),
	T_CASE(test_metrics_reconnects_series_skips_accepted_tunnel),
	T_CASE(test_metrics_anonymous_labels_need_no_storage),
	T_CASE(test_metrics_anonymous_tunnel_counted_in_totals_only),
	T_CASE(test_metrics_staged_identity_tunnel_counted_in_totals),
	T_CASE(test_metrics_validation_rejects_duplicates_and_missing_metadata),
	T_CASE(test_metrics_help_type_emitted_once_per_name),
	T_CASE(test_metrics_reports_non_zero_mux_counters),
	T_CASE(test_not_found_keepalive_followed_by_success),
	T_CASE(test_connection_close_on_non_keepalive_request),
	T_CASE(test_pipelined_requests_close_connection),
	T_CASE(test_body_followed_by_request_closes_connection),
	T_CASE(test_body_without_trailing_bytes_keeps_alive),
	T_CASE(test_transfer_encoding_rejected),
	T_CASE(test_duplicate_content_length_rejected),
	T_CASE(test_content_length_plus_sign_rejected),
	T_CASE(test_malformed_url_path_rejected),
	T_CASE(test_config_get_returns_json),
	T_CASE(test_config_get_reuses_response_capacity),
	T_CASE(test_config_get_reserve_failure_recovers),
	T_CASE(test_config_get_oversize_dump_recovers),
	T_CASE(test_config_put_malformed_body),
	T_CASE(test_stats_malformed_query_rejected),
	T_CASE(test_config_put_no_content_length),
	T_CASE(test_config_put_empty_body_rejected),
	T_CASE(test_config_put_large_body_not_rejected_for_size),
	T_CASE(test_config_put_success),
	T_CASE(test_config_put_cannot_change_api_listen),
#if WITH_TLS
	T_CASE(test_config_request_storage_erased),
	T_CASE(test_config_put_bad_inline_psk_rejected),
#endif
	T_CASE(test_method_not_allowed_carries_allow),
	T_CASE(test_api_fixture_cleanup_after_failed_expectation),
	T_CASE(test_method_not_allowed_allow_is_per_resource),
	T_CASE(test_healthy_rejects_non_get),
	T_CASE(test_healthy_rejects_put),
	T_CASE(test_expect_100_continue_gets_interim_response),
	T_CASE(test_expect_100_continue_retries_after_would_block),
	T_CASE(test_unknown_expectation_rejected),
	T_CASE(test_expect_without_body_gets_final_response),
	T_CASE(test_expect_with_empty_body_keeps_handler_rejection),
	T_CASE(test_expect_with_oversized_body_gets_413),
	T_CASE(test_expect_with_transfer_encoding_gets_501),
	T_CASE(test_expect_with_duplicate_content_length_not_dispatched),
	T_CASE(test_expect_ignored_for_http10),
	T_CASE(test_unknown_expectation_ignored_for_http10),
	T_CASE(test_http_version_junk_suffix_rejected),
	T_CASE(test_http_version_empty_rejected),
	T_CASE(test_http_version_unsupported_major_rejected),
	T_CASE(test_fragmented_request_line_parsed_once),
	T_CASE(test_fragmented_header_line_parsed_once),
	T_CASE(test_nul_in_header_value_rejected),
	T_CASE(test_nul_in_request_line_rejected),
	T_CASE(test_nul_in_header_value_split_across_reads_rejected),
	T_CASE(test_nul_in_body_accepted),
	T_CASE(test_host_missing_or_duplicate_rejected),
	T_CASE(test_host_value_validated),
	T_CASE(test_rejection_under_expect_is_final),
	T_CASE(test_date_header_omitted_when_clock_unavailable),
	T_CASE(test_date_header_omitted_beyond_4digit_year),
	T_SUITE_END,
};

int main(int argc, char **argv)
{
	return testing_main(argc, argv, suite);
}
