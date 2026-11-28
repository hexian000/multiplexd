/* multiplexd (c) 2022-2026 He Xian <hexian000@outlook.com>
 * This code is licensed under MIT license (see LICENSE for details) */

/* tls_openssl_test.c - white-box tests for the OpenSSL backend's
 * certificate-strength floor, its PSK context setup and its server-side PSK
 * identity checks.  The floor helpers (tls_ec_curve_allowed,
 * tls_cert_digest_allowed, tls_verify_cert_strength_cb) are static and cannot
 * be reached through the public tls.h API: OpenSSL's own security level
 * refuses to *load* a sub-floor own certificate, so no black-box handshake ever
 * presents one to the verify callback -- the handshake cases in tls_test.c hit
 * that load refusal on this backend and only exercise the mbedTLS profile
 * floor.  Likewise the public API only ever offers a well-formed derived PSK
 * label, so no black-box handshake hands psk_find_session_cb a hostile
 * identity.  This TU compiles tls_openssl.c directly (its symbols are internal
 * to this file, so it must not link `shim`) to test them in isolation. */

/* WITH_TLS comes from the force-included config.h, as in tls_openssl.c. */
#if WITH_TLS

#include "tls.h"

#include <openssl/ssl.h>
#include <openssl/x509.h>

static X509 *injected_peer_cert;

static X509 *backend_peer_certificate(const SSL *ssl)
{
	if (injected_peer_cert == NULL) {
		return SSL_get1_peer_certificate(ssl);
	}
	if (X509_up_ref(injected_peer_cert) != 1) {
		return NULL;
	}
	return injected_peer_cert;
}

#define SSL_get1_peer_certificate(ssl) backend_peer_certificate(ssl)

/* Count only project-owned backend allocations, not TLS library internals. */
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

static size_t backend_allocations;
static bool backend_fail_next;

static void *backend_malloc(size_t size)
{
	backend_allocations++;
	if (backend_fail_next) {
		backend_fail_next = false;
		return NULL;
	}
	return malloc(size);
}

static void *backend_calloc(size_t count, size_t size)
{
	backend_allocations++;
	return calloc(count, size);
}

#define malloc(size) backend_malloc(size)
#define calloc(count, size) backend_calloc((count), (size))

/* Compile the backend into this TU to reach its static helpers. */
#include "tls_openssl.c"
#undef malloc
#undef calloc
#undef SSL_get1_peer_certificate

#include "utils/slog.h"
#include "utils/testing.h"

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/pem.h>
#include <openssl/prov_ssl.h>
#include <openssl/safestack.h>
#include <openssl/ssl.h>
#include <openssl/sslerr.h>
#include <openssl/types.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>

#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static void
retain_cleanup(struct testing_ctx *_t_, void (*cleanup)(void *), void *data)
{
	if (data != NULL) {
		T_CLEANUP(cleanup, data);
	}
}

/* An early release disarms the matching case cleanup. This also bounds the
 * cleanup stack in cases that acquire and release resources in a loop. */
static void
release_cleanup(struct testing_ctx *t, void (*cleanup)(void *), void *data)
{
	for (int i = t->cleanup_count; i > 0; i--) {
		if (t->cleanups[i - 1].fn == cleanup &&
		    t->cleanups[i - 1].data == data) {
			memmove(&t->cleanups[i - 1], &t->cleanups[i],
				(size_t)(t->cleanup_count - i) *
					sizeof(t->cleanups[0]));
			t->cleanup_count--;
			break;
		}
	}
	cleanup(data);
}

static void cleanup_key(void *data)
{
	EVP_PKEY_free(data);
}

static void cleanup_cert(void *data)
{
	X509_free(data);
}

static void cleanup_ctx(void *data)
{
	tls_ctx_free(data);
}

static void cleanup_conn(void *data)
{
	tls_conn_free(data);
}

static void cleanup_ssl(void *data)
{
	SSL_free(data);
}

/* Generate a key pair; a NULL result is a test-setup failure, not a case
 * failure, so abort via T_CHECK rather than returning it. */
static EVP_PKEY *gen_rsa(const unsigned int bits)
{
	EVP_PKEY *const key =
		EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)bits);
	T_CHECK(key != NULL);
	return key;
}

static EVP_PKEY *gen_ec(const char *const curve)
{
	EVP_PKEY *const key = EVP_PKEY_Q_keygen(NULL, NULL, "EC", curve);
	T_CHECK(key != NULL);
	return key;
}

/* Build a certificate over @p key signed with @p md.  When @p issuer_cn is NULL
 * the certificate is self-signed (subject == issuer, so it carries EXFLAG_SS
 * and models a trust anchor); otherwise @p issuer_cn becomes a distinct issuer
 * name, modeling a non-self-signed intermediate.  The strength callback under
 * test inspects only the digest algorithm and public key, never verifying the
 * signature, so a self-key signature on a mismatched issuer is sufficient.
 * Returns NULL on failure. */
static X509 *make_cert(
	EVP_PKEY *const key, const EVP_MD *const md,
	const char *const issuer_cn)
{
	X509 *const x = X509_new();
	if (x == NULL) {
		return NULL;
	}
	/* Build the subject name separately and set it rather than mutating the
	 * certificate's internal name in place: OpenSSL 4.0 made
	 * X509_get_subject_name() return a const pointer, so an in-place
	 * X509_NAME_add_entry_by_txt() on its result no longer compiles.  Both
	 * X509_set_subject_name() and X509_set_issuer_name() copy the name, so
	 * this one @c subject is freed once below and also serves as the
	 * self-signed issuer.  This mirrors the @c issuer path below. */
	X509_NAME *const subject = X509_NAME_new();
	bool ok = subject != NULL &&
		  X509_NAME_add_entry_by_txt(
			  subject, "CN", MBSTRING_ASC,
			  (const unsigned char *)"strength.test", -1, -1,
			  0) == 1 &&
		  X509_set_subject_name(x, subject) == 1 &&
		  X509_set_version(x, 2L) == 1 &&
		  ASN1_INTEGER_set(X509_get_serialNumber(x), 1L) == 1 &&
		  X509_gmtime_adj(X509_getm_notBefore(x), 0) != NULL &&
		  X509_gmtime_adj(X509_getm_notAfter(x), 3600) != NULL &&
		  X509_set_pubkey(x, key) == 1;
	if (ok && issuer_cn != NULL) {
		X509_NAME *const issuer = X509_NAME_new();
		ok = issuer != NULL &&
		     X509_NAME_add_entry_by_txt(
			     issuer, "CN", MBSTRING_ASC,
			     (const unsigned char *)issuer_cn, -1, -1,
			     0) == 1 &&
		     X509_set_issuer_name(x, issuer) == 1;
		X509_NAME_free(issuer);
	} else if (ok) {
		ok = X509_set_issuer_name(x, subject) == 1;
	}
	X509_NAME_free(subject);
	if (!ok || X509_sign(x, key, md) <= 0) {
		X509_free(x);
		return NULL;
	}
	return x;
}

static void cleanup_reload_ctx(void *data)
{
	tls_ctx_free(data);
}

static void cleanup_bio(void *data)
{
	(void)BIO_free(data);
}

T_DECLARE_CASE(test_reload_replaces_leaf_and_clears_chain)
{
	EVP_PKEY *const key = gen_ec("prime256v1");
	T_CLEANUP(cleanup_key, key);
	X509 *const leaf = make_cert(key, EVP_sha256(), "intermediate.test");
	T_CLEANUP(cleanup_cert, leaf);
	X509 *const intermediate = make_cert(key, EVP_sha256(), "root.test");
	T_CLEANUP(cleanup_cert, intermediate);
	X509 *const replacement = make_cert(key, EVP_sha256(), NULL);
	T_CLEANUP(cleanup_cert, replacement);
	T_CHECK(leaf != NULL && intermediate != NULL && replacement != NULL);
	BIO *const chain_pem = BIO_new(BIO_s_mem());
	T_CLEANUP(cleanup_bio, chain_pem);
	BIO *const replacement_pem = BIO_new(BIO_s_mem());
	T_CLEANUP(cleanup_bio, replacement_pem);
	T_CHECK(chain_pem != NULL && replacement_pem != NULL);
	T_CHECK(PEM_write_bio_X509(chain_pem, leaf) == 1);
	T_CHECK(PEM_write_bio_X509(chain_pem, intermediate) == 1);
	T_CHECK(BIO_write(chain_pem, "", 1) == 1);
	T_CHECK(PEM_write_bio_X509(replacement_pem, replacement) == 1);
	T_CHECK(BIO_write(replacement_pem, "", 1) == 1);
	char *chain_data = NULL;
	char *replacement_data = NULL;
	T_CHECK(BIO_get_mem_data(chain_pem, &chain_data) > 0);
	T_CHECK(BIO_get_mem_data(replacement_pem, &replacement_data) > 0);
	struct tls_context *const ctx = tls_ctx_new(TLS_server_method());
	T_CHECK(ctx != NULL);
	T_CLEANUP(cleanup_reload_ctx, ctx);
	SSL_CTX *const ssl_ctx = tls_ssl_ctx(ctx);
	T_CHECK(tls_load_cert(ctx, chain_data));
	STACK_OF(X509) *chain = NULL;
	T_CHECK(SSL_CTX_get0_chain_certs(ssl_ctx, (void *)&chain) == 1);
	T_CHECK(chain != NULL);
	T_EXPECT_EQ(sk_X509_num(chain), 1);
	T_EXPECT_EQ(X509_cmp(sk_X509_value(chain, 0), intermediate), 0);
	T_EXPECT_EQ(X509_cmp(SSL_CTX_get0_certificate(ssl_ctx), leaf), 0);

	T_CHECK(tls_load_cert(ctx, replacement_data));
	T_CHECK(SSL_CTX_get0_chain_certs(ssl_ctx, (void *)&chain) == 1);
	T_EXPECT(chain == NULL || sk_X509_num(chain) == 0);
	T_EXPECT_EQ(
		X509_cmp(SSL_CTX_get0_certificate(ssl_ctx), replacement), 0);
	T_CHECK(tls_load_cert(ctx, replacement_data));
	T_CHECK(SSL_CTX_get0_chain_certs(ssl_ctx, (void *)&chain) == 1);
	T_EXPECT(chain == NULL || sk_X509_num(chain) == 0);
}

/* Invoke the strength callback with @p preverify_ok on @p cert at @p depth,
 * with a minimal store context carrying only the current certificate and error
 * depth the callback reads.  Returns the callback result; on rejection the
 * error it set is reported through @p out_err. */
static int run_strength_cb(
	const int preverify_ok, X509 *const cert, const int depth,
	int *const out_err)
{
	X509_STORE *const store = X509_STORE_new();
	X509_STORE_CTX *const ctx = X509_STORE_CTX_new();
	T_CHECK(store != NULL && ctx != NULL);
	T_CHECK(X509_STORE_CTX_init(ctx, store, NULL, NULL) == 1);
	X509_STORE_CTX_set_current_cert(ctx, cert);
	X509_STORE_CTX_set_error_depth(ctx, depth);
	X509_STORE_CTX_set_error(ctx, X509_V_OK);
	const int rv = tls_verify_cert_strength_cb(preverify_ok, ctx);
	if (out_err != NULL) {
		*out_err = X509_STORE_CTX_get_error(ctx);
	}
	X509_STORE_CTX_free(ctx);
	X509_STORE_free(store);
	return rv;
}

/* The EC-curve allowlist mirrors mbedtls_x509_crt_profile_default: the NIST
 * P-256/384/521 and brainpool 256/384/512 curves are accepted, while weaker
 * curves (notably P-224, and P-192) are rejected.  The TLS-1.3-only handshake
 * cannot reach this check with a sub-floor curve, so it is only covered here. */
T_DECLARE_CASE(test_ec_curve_allowlist)
{
	static const struct {
		const char *curve;
		bool allowed;
	} cases[] = {
		{ "P-256", true },  { "P-384", true },
		{ "P-521", true },  { "brainpoolP256r1", true },
		{ "P-224", false }, { "P-192", false },
	};
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		EVP_PKEY *const key = gen_ec(cases[i].curve);
		retain_cleanup(_t_, cleanup_key, key);
		const bool got = tls_ec_curve_allowed(key);
		release_cleanup(_t_, cleanup_key, key);
		if (got != cases[i].allowed) {
			T_LOGF("curve %s: expected %d, got %d", cases[i].curve,
			       (int)cases[i].allowed, (int)got);
			T_FAIL();
		}
	}
}

/* The digest floor accepts SHA-256/384/512 and rejects everything below it,
 * notably SHA-1 and SHA-224.  SHA-224 matters because OpenSSL's default
 * security level accepts it, so only this floor keeps the two backends in step
 * (cf. the SHA-3 exclusion documented in tls_cert_digest_allowed). */
T_DECLARE_CASE(test_cert_digest_floor)
{
	EVP_PKEY *const key = gen_rsa(2048);
	retain_cleanup(_t_, cleanup_key, key);

	X509 *c;
	c = make_cert(key, EVP_sha256(), NULL);
	retain_cleanup(_t_, cleanup_cert, c);
	T_CHECK(c != NULL);
	T_EXPECT(tls_cert_digest_allowed(c));
	release_cleanup(_t_, cleanup_cert, c);

	c = make_cert(key, EVP_sha384(), NULL);
	retain_cleanup(_t_, cleanup_cert, c);
	T_CHECK(c != NULL);
	T_EXPECT(tls_cert_digest_allowed(c));
	release_cleanup(_t_, cleanup_cert, c);

	c = make_cert(key, EVP_sha512(), NULL);
	retain_cleanup(_t_, cleanup_cert, c);
	T_CHECK(c != NULL);
	T_EXPECT(tls_cert_digest_allowed(c));
	release_cleanup(_t_, cleanup_cert, c);

	c = make_cert(key, EVP_sha1(), NULL);
	retain_cleanup(_t_, cleanup_cert, c);
	T_CHECK(c != NULL);
	T_EXPECT(!tls_cert_digest_allowed(c));
	release_cleanup(_t_, cleanup_cert, c);

	c = make_cert(key, EVP_sha224(), NULL);
	retain_cleanup(_t_, cleanup_cert, c);
	T_CHECK(c != NULL);
	T_EXPECT(!tls_cert_digest_allowed(c));
	release_cleanup(_t_, cleanup_cert, c);

	release_cleanup(_t_, cleanup_key, key);
}

/* The integrated verify callback over a peer chain: it rejects a sub-floor RSA
 * key, a sub-floor signature digest, and a sub-floor EC curve; accepts material
 * at or above the floor; exempts a self-signed trust anchor's own digest at
 * depth > 0 while still enforcing it on a non-self-signed intermediate; and
 * passes a failed preverify straight through without upgrading it. */
T_DECLARE_CASE(test_verify_cert_strength_cb)
{
	EVP_PKEY *const rsa2048 = gen_rsa(2048);
	retain_cleanup(_t_, cleanup_key, rsa2048);
	EVP_PKEY *const rsa1024 = gen_rsa(1024);
	retain_cleanup(_t_, cleanup_key, rsa1024);
	EVP_PKEY *const ec256 = gen_ec("P-256");
	retain_cleanup(_t_, cleanup_key, ec256);
	EVP_PKEY *const ec224 = gen_ec("P-224");
	retain_cleanup(_t_, cleanup_key, ec224);

	/* want_err is checked only on a rejection (want_rv == 0); ERR_ANY skips
	 * it.  A self-signed cert (issuer_cn == NULL) at depth > 0 is a trust
	 * anchor, exempt from the digest floor; a distinct issuer_cn makes it a
	 * non-self-signed intermediate that is not exempt. */
	enum { ERR_ANY = -1 };
	const struct {
		const char *desc;
		EVP_PKEY *key;
		const EVP_MD *md;
		const char *issuer_cn;
		int preverify_ok;
		int depth;
		int want_rv;
		int want_err;
	} cases[] = {
		{ "strong RSA-2048/SHA-256 leaf", rsa2048, EVP_sha256(), NULL,
		  1, 0, 1, ERR_ANY },
		{ "RSA-1024 leaf", rsa1024, EVP_sha256(), NULL, 1, 0, 0,
		  X509_V_ERR_EE_KEY_TOO_SMALL },
		{ "SHA-1 leaf", rsa2048, EVP_sha1(), NULL, 1, 0, 0,
		  X509_V_ERR_CA_MD_TOO_WEAK },
		/* OpenSSL's own security level would accept SHA-224; only this
		 * floor catches it. */
		{ "SHA-224 leaf", rsa2048, EVP_sha224(), NULL, 1, 0, 0,
		  X509_V_ERR_CA_MD_TOO_WEAK },
		{ "self-signed SHA-1 anchor at depth 1", rsa2048, EVP_sha1(),
		  NULL, 1, 1, 1, ERR_ANY },
		{ "non-self-signed SHA-1 intermediate at depth 1", rsa2048,
		  EVP_sha1(), "issuer.test", 1, 1, 0,
		  X509_V_ERR_CA_MD_TOO_WEAK },
		{ "EC P-224 leaf", ec224, EVP_sha256(), NULL, 1, 0, 0,
		  X509_V_ERR_EE_KEY_TOO_SMALL },
		{ "EC P-256 leaf", ec256, EVP_sha256(), NULL, 1, 0, 1,
		  ERR_ANY },
		{ "failed preverify passes through", rsa2048, EVP_sha256(),
		  NULL, 0, 0, 0, ERR_ANY },
	};
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		X509 *const c = make_cert(
			cases[i].key, cases[i].md, cases[i].issuer_cn);
		retain_cleanup(_t_, cleanup_cert, c);
		T_CHECK(c != NULL);
		int err = X509_V_OK;
		const int rv = run_strength_cb(
			cases[i].preverify_ok, c, cases[i].depth, &err);
		release_cleanup(_t_, cleanup_cert, c);
		if (rv != cases[i].want_rv) {
			T_LOGF("%s: expected rv %d, got %d", cases[i].desc,
			       cases[i].want_rv, rv);
			T_FAIL();
			continue;
		}
		if (cases[i].want_rv == 0 && cases[i].want_err != ERR_ANY &&
		    err != cases[i].want_err) {
			T_LOGF("%s: expected err %d, got %d", cases[i].desc,
			       cases[i].want_err, err);
			T_FAIL();
		}
	}

	release_cleanup(_t_, cleanup_key, rsa2048);
	release_cleanup(_t_, cleanup_key, rsa1024);
	release_cleanup(_t_, cleanup_key, ec256);
	release_cleanup(_t_, cleanup_key, ec224);
}

/* Captures slog output so a case can assert on a diagnostic rather than only
 * on a return value. */
static char g_log_capture[1024];
static size_t g_log_capture_len;

static void
log_capture_writer(void *ud, const unsigned char *buf, const size_t len)
{
	(void)ud;
	if (g_log_capture_len + len + 1 > sizeof(g_log_capture)) {
		return;
	}
	memcpy(g_log_capture + g_log_capture_len, buf, len);
	g_log_capture_len += len;
	g_log_capture[g_log_capture_len] = '\0';
}

/* A PEM source that scans cleanly to EOF but carries no certificate -- a file
 * holding only a private key, say -- must say so. load_authcert_from_bio logs
 * the identical condition; without a message here the only trace is the
 * caller's generic "failed to load TLS certificate", hiding that the data
 * parsed fine and simply had no certificate in it. */
T_DECLARE_CASE(test_load_cert_without_certificate_logs)
{
	static const char pem[] = "# no certificate in here\n";
	BIO *const bio = BIO_new_mem_buf(pem, (int)(sizeof(pem) - 1));
	T_CHECK(bio != NULL);
	SSL_CTX *const ctx = SSL_CTX_new(TLS_client_method());
	T_CHECK(ctx != NULL);

	g_log_capture[0] = '\0';
	g_log_capture_len = 0;
	const int prev_level = slog_level_;
	slog_setlevel(LOG_LEVEL_ERROR);
	slog_setoutput(SLOG_OUTPUT_WRITER, log_capture_writer, NULL);
	const bool loaded = load_cert_from_bio(ctx, bio);
	slog_setoutput(SLOG_OUTPUT_DISCARD);
	slog_setlevel(prev_level);

	const bool logged =
		strstr(g_log_capture, "no certificates parsed") != NULL;

	SSL_CTX_free(ctx);
	BIO_free(bio);

	T_EXPECT(!loaded);
	T_EXPECT(logged);
}

static const unsigned char psk_key[TLS_PSK_MIN_LEN] = { 1 };

/* tls_psk_lookup_fn serving psk_key for any identity. */
static bool psk_lookup_any(
	void *ctx, const char *identity, unsigned char *key, size_t *key_len)
{
	(void)ctx;
	(void)identity;
	if (*key_len < sizeof(psk_key)) {
		return false;
	}
	memcpy(key, psk_key, sizeof(psk_key));
	*key_len = sizeof(psk_key);
	return true;
}

/* Install PSK credentials on a fresh context of @p method that the host
 * openssl.cnf is modelled as having set @p preset on, and return the options
 * left afterwards.  Aborts the case when the install itself fails. */
static uint64_t psk_opts_after_setup(
	const SSL_METHOD *const method, const bool is_server,
	const uint64_t preset)
{
	struct tls_context *const ctx = tls_ctx_new(method);
	T_CHECK(ctx != NULL);
	struct tls_ctx_impl *const c = tls_ctx_raw(ctx);
	(void)SSL_CTX_set_options(c->ssl_ctx, preset);
	const struct tls_config conf = {
		.psk_lookup = is_server ? psk_lookup_any : NULL,
		.psk = is_server ? NULL : psk_key,
		.psk_len = is_server ? 0 : sizeof(psk_key),
	};
	const bool ok = tls_ctx_set_psk(c, &conf, is_server);
	const uint64_t opts = SSL_CTX_get_options(c->ssl_ctx);
	tls_ctx_free(ctx);
	T_CHECK(ok);
	return opts;
}

/* A PSK context must negotiate psk_dhe_ke only.  SSL_CTX_new() applies the
 * host openssl.cnf [system_default] section, where AllowNoDHEKEX (and, from
 * OpenSSL 3.3, PreferNoDHEKEX) would let two peers settle on bare psk_ke and
 * lose forward secrecy; the PSK setup must clear both on either role. */
T_DECLARE_CASE(test_psk_clears_no_dhe_kex)
{
	uint64_t no_dhe = SSL_OP_ALLOW_NO_DHE_KEX;
#ifdef SSL_OP_PREFER_NO_DHE_KEX
	no_dhe |= SSL_OP_PREFER_NO_DHE_KEX;
#endif
	/* Clearing is targeted: an unrelated option set beside it survives. */
	const uint64_t other = SSL_OP_CIPHER_SERVER_PREFERENCE;
	const uint64_t srv =
		psk_opts_after_setup(TLS_server_method(), true, no_dhe | other);
	const uint64_t cli = psk_opts_after_setup(
		TLS_client_method(), false, no_dhe | other);
	T_EXPECT((srv & no_dhe) == 0);
	T_EXPECT((cli & no_dhe) == 0);
	T_EXPECT((srv & other) != 0);
	T_EXPECT((cli & other) != 0);
}

/* Records what psk_find_session_cb forwarded; always reports "unknown", so
 * no session is built. */
struct psk_lookup_spy {
	int calls;
	char label[TLS_PSK_LABEL_MAX + 1];
};

static bool psk_spy_lookup(
	void *ctx, const char *identity, unsigned char *key, size_t *key_len)
{
	struct psk_lookup_spy *const spy = ctx;
	spy->calls++;
	(void)snprintf(spy->label, sizeof(spy->label), "%s", identity);
	memset(key, 0, *key_len);
	*key_len = 0;
	return false;
}

/* Run the server's find-session callback on one offered identity; returns
 * whether it declined it cleanly (1, no session). */
static bool psk_find_declines(SSL *ssl, const char *identity, size_t len)
{
	SSL_SESSION *sess = NULL;
	const int ret = psk_find_session_cb(
		ssl, (const unsigned char *)identity, len, &sess);
	SSL_SESSION_free(sess);
	return ret == 1 && sess == NULL;
}

/* The identity is the attacker's, and arrives with no terminator.  One longer
 * than any derived label, or one holding a NUL -- which the C-string lookup
 * would read as a shorter label, possibly another peer's -- is declined before
 * the lookup runs.  The 32-octet case is the boundary that must still reach the
 * lookup, intact. */
T_DECLARE_CASE(test_psk_find_session_cb_rejects_hostile_identity)
{
	static const char k_max[] = "0123456789abcdef0123456789abcdef";
	static const char k_over[] = "0123456789abcdef0123456789abcdef0";
	static const char k_nul_last[] = "0123456789abcdef0123456789abcde\0";
	static_assert(sizeof(k_max) - 1 == TLS_PSK_LABEL_MAX, "boundary");
	struct psk_lookup_spy spy = { 0 };
	struct tls_context *const ctx = tls_ctx_server(&(struct tls_config){
		.psk_lookup = psk_spy_lookup, .psk_lookup_ctx = &spy });
	T_CHECK(ctx != NULL);
	T_CLEANUP(cleanup_ctx, ctx);
	SSL *const ssl = SSL_new(tls_ctx_raw(ctx)->ssl_ctx);
	T_CHECK(ssl != NULL);
	T_CLEANUP(cleanup_ssl, ssl);

	T_EXPECT(!psk_conn_set_label(ssl, "unowned"));
	const bool nul_mid_declined = psk_find_declines(ssl, "ab\0cd", 5);
	const bool nul_last_declined =
		psk_find_declines(ssl, k_nul_last, sizeof(k_nul_last) - 1);
	const bool over_declined =
		psk_find_declines(ssl, k_over, sizeof(k_over) - 1);
	const int hostile_calls = spy.calls;
	const bool max_declined =
		psk_find_declines(ssl, k_max, sizeof(k_max) - 1);

	release_cleanup(_t_, cleanup_ssl, ssl);
	release_cleanup(_t_, cleanup_ctx, ctx);

	T_EXPECT(nul_mid_declined);
	T_EXPECT(nul_last_declined);
	T_EXPECT(over_declined);
	T_EXPECT_EQ(hostile_calls, 0);
	T_EXPECT(max_declined);
	T_EXPECT_EQ(spy.calls, 1);
	T_EXPECT_STREQ(spy.label, k_max);
}

T_DECLARE_CASE(test_alpn_uses_one_backend_allocation)
{
	struct tls_context *const ctx = tls_ctx_new(TLS_server_method());
	T_CHECK(ctx != NULL);
	T_CLEANUP(cleanup_ctx, ctx);
	T_EXPECT(tls_ctx_set_alpn(tls_ctx_raw(ctx), true, NULL));
	T_EXPECT(tls_ctx_set_alpn(tls_ctx_raw(ctx), true, ""));
	T_EXPECT(tls_ctx_set_alpn(tls_ctx_raw(ctx), true, ",,"));
	T_EXPECT(!tls_ctx_raw(ctx)->alpn_cb_registered);
	char long_name[257];
	memset(long_name, 'a', sizeof(long_name) - 1);
	long_name[256] = '\0';
	T_EXPECT(!tls_ctx_set_alpn(tls_ctx_raw(ctx), false, long_name));
	long_name[255] = '\0';
	T_EXPECT(tls_ctx_set_alpn(tls_ctx_raw(ctx), false, long_name));
	backend_fail_next = true;
	T_EXPECT(!tls_ctx_set_alpn(tls_ctx_raw(ctx), true, "h2"));
	backend_allocations = 0;
	const bool ok = tls_ctx_set_alpn(
		tls_ctx_raw(ctx), true,
		"h2,\"quoted,protocol\",\"a\"\"b\",,last");
	const size_t allocations = backend_allocations;
	T_EXPECT(ok);
	T_EXPECT_EQ(allocations, (size_t)1);
	const struct alpn_wire *const wire =
		SSL_CTX_get_ex_data(tls_ssl_ctx(ctx), g_alpn_ex_idx);
	static const unsigned char expected[] = "\x02"
						"h2"
						"\x0f"
						"quoted,protocol"
						"\x03"
						"a\"b"
						"\x04"
						"last";
	T_EXPECT(wire != NULL);
	if (wire != NULL) {
		T_EXPECT_EQ(wire->len, sizeof(expected) - 1);
		T_EXPECT(
			memcmp(wire->buf, expected, sizeof(expected) - 1) == 0);
	}
	release_cleanup(_t_, cleanup_ctx, ctx);
}

T_DECLARE_CASE(test_alpn_offer_encoded_length_limit)
{
	/* 255 full-sized names plus a final 252-byte name encode to 65533
	 * bytes. One more name byte exceeds the extension data length. */
	char *const list = malloc(65535);
	T_CHECK(list != NULL);
	T_CLEANUP(free, list);
	for (size_t i = 0; i < 255; i++) {
		memset(list + i * 256, 'a', 255);
		list[i * 256 + 255] = ',';
	}
	memset(list + (size_t)255 * 256, 'b', 253);
	list[65532] = '\0';
	struct tls_config conf = {
		.psk = psk_key,
		.psk_len = sizeof(psk_key),
		.alpn = list,
	};
	struct tls_context *ctx = tls_ctx_client(&conf);
	T_CHECK(ctx != NULL);
	T_CLEANUP(cleanup_ctx, ctx);
	release_cleanup(_t_, cleanup_ctx, ctx);
	list[65532] = 'b';
	list[65533] = '\0';
	ctx = tls_ctx_client(&conf);
	T_CLEANUP(cleanup_ctx, ctx);
	T_EXPECT(ctx == NULL);
}

static void clear_injected_peer(void *data)
{
	(void)data;
	injected_peer_cert = NULL;
}

static void cleanup_octets(void *data)
{
	ASN1_OCTET_STRING_free(data);
}

static void cleanup_extension(void *data)
{
	X509_EXTENSION_free(data);
}

static void count_uri(void *ctx, const unsigned char *uri, size_t len)
{
	(void)uri;
	(void)len;
	(*(size_t *)ctx)++;
}

T_DECLARE_CASE(test_uri_san_decode_failure_is_not_absence)
{
	struct tls_context *const ctx = tls_ctx_new(TLS_client_method());
	T_CHECK(ctx != NULL);
	T_CLEANUP(cleanup_ctx, ctx);
	struct tls_connection *const conn = tls_client(ctx, -1);
	T_CHECK(conn != NULL);
	T_CLEANUP(cleanup_conn, conn);
	X509 *const cert = X509_new();
	T_CHECK(cert != NULL);
	T_CLEANUP(cleanup_cert, cert);
	injected_peer_cert = cert;
	T_CLEANUP(clear_injected_peer, NULL);
	char **names = NULL;
	size_t count = 99;
	size_t visited = 0;
	T_EXPECT(tls_peer_cert_uri_sans(conn, &names, &count));
	T_EXPECT(names == NULL);
	T_EXPECT_EQ(count, (size_t)0);
	T_EXPECT(tls_peer_cert_uri_sans_foreach(conn, count_uri, &visited));
	/* A present but invalid DER value makes the real decoder fail with
	 * criticality 0 or 1, as an allocation failure would. */
	ASN1_OCTET_STRING *const value = ASN1_OCTET_STRING_new();
	T_CHECK(value != NULL);
	T_CLEANUP(cleanup_octets, value);
	T_CHECK(ASN1_OCTET_STRING_set(value, (const unsigned char *)"x", 1) ==
		1);
	X509_EXTENSION *const ext = X509_EXTENSION_create_by_NID(
		NULL, NID_subject_alt_name, 0, value);
	T_CHECK(ext != NULL);
	T_CLEANUP(cleanup_extension, ext);
	T_CHECK(X509_add_ext(cert, ext, -1) == 1);
	T_EXPECT(!tls_peer_cert_uri_sans(conn, &names, &count));
	T_EXPECT(!tls_peer_cert_uri_sans_foreach(conn, count_uri, &visited));
	T_CHECK(X509_EXTENSION_set_critical(ext, 1) == 1);
	T_CHECK(X509_add_ext(cert, ext, -1) == 1);
	T_EXPECT(!tls_peer_cert_uri_sans(conn, &names, &count));
	T_EXPECT(!tls_peer_cert_uri_sans_foreach(conn, count_uri, &visited));
	T_EXPECT_EQ(visited, (size_t)0);
	ERR_clear_error();
}

T_DECLARE_CASE(test_cert_connection_has_no_psk_label_owner)
{
	struct tls_context *const ctx = tls_ctx_new(TLS_client_method());
	T_CHECK(ctx != NULL);
	T_CLEANUP(cleanup_ctx, ctx);
	struct tls_connection *const conn = tls_client(ctx, -1);
	T_CHECK(conn != NULL);
	T_CLEANUP(cleanup_conn, conn);
	T_EXPECT(SSL_get_ex_data(tls_conn_ssl(conn), g_psk_ssl_ex_idx) == NULL);
}

T_DECLARE_CASE(test_psk_label_reuses_connection_storage)
{
	struct psk_lookup_spy spy = { 0 };
	struct tls_context *const ctx = tls_ctx_server(&(struct tls_config){
		.psk_lookup = psk_spy_lookup, .psk_lookup_ctx = &spy });
	T_CHECK(ctx != NULL);
	T_CLEANUP(cleanup_ctx, ctx);
	struct tls_connection *const conn = tls_server(ctx, -1);
	T_CHECK(conn != NULL);
	T_CLEANUP(cleanup_conn, conn);
	struct tls_conn_impl *const c = tls_conn_raw(conn);
	T_EXPECT(SSL_get_ex_data(c->ssl, g_psk_ssl_ex_idx) == c);
	backend_allocations = 0;
	T_EXPECT(
		psk_conn_set_label(c->ssl, "0123456789abcdef0123456789abcdef"));
	T_EXPECT(SSL_get_ex_data(c->ssl, g_psk_ssl_ex_idx) == c);
	T_EXPECT(psk_conn_set_label(c->ssl, ""));
	T_EXPECT(SSL_get_ex_data(c->ssl, g_psk_ssl_ex_idx) == c);
	T_EXPECT(psk_conn_set_label(c->ssl, "second"));
	T_EXPECT(SSL_get_ex_data(c->ssl, g_psk_ssl_ex_idx) == c);
	T_EXPECT(!psk_conn_set_label(
		c->ssl, "0123456789abcdef0123456789abcdef0"));
	T_EXPECT(SSL_get_ex_data(c->ssl, g_psk_ssl_ex_idx) == c);
	T_EXPECT_EQ(backend_allocations, (size_t)0);
	char label[TLS_PSK_LABEL_MAX + 1];
	size_t len = sizeof(label);
	T_EXPECT(!tls_peer_psk_label(conn, label, &len));
	release_cleanup(_t_, cleanup_ctx, ctx);
	release_cleanup(_t_, cleanup_conn, conn);
}

struct retry_notifier {
	struct tls_connection *conn;
	int calls;
	bool fed;
};

static void feed_retry_notifier(void *data)
{
	struct retry_notifier *const notifier = data;
	const unsigned char partial_record = 0x16;
	notifier->calls++;
	notifier->fed = tls_input(notifier->conn, &partial_record, 1);
	ERR_raise(ERR_LIB_SSL, SSL_R_UNEXPECTED_MESSAGE);
	errno = EIO;
}

T_DECLARE_CASE(test_io_retry_survives_notifier_input)
{
	struct tls_context *const ctx = tls_ctx_client(&(struct tls_config){
		.psk = psk_key, .psk_len = sizeof(psk_key) });
	T_CHECK(ctx != NULL);
	T_CLEANUP(cleanup_ctx, ctx);
	for (int receive = 0; receive < 2; receive++) {
		struct tls_connection *const conn = tls_client(ctx, -1);
		T_CHECK(conn != NULL);
		T_CLEANUP(cleanup_conn, conn);
		struct retry_notifier notifier = { .conn = conn };
		tls_set_callback(
			conn, &(struct tls_callback){
				      .ctx = &notifier,
				      .on_send = feed_retry_notifier });
		unsigned char byte = 0;
		size_t len = 0;
		T_EXPECT_EQ(
			receive ? tls_recv(conn, &byte, &len) :
				  tls_send(conn, &byte, &len),
			TLS_ERROR_NONE);
		T_EXPECT_EQ(notifier.calls, 0);
		len = 1;
		const enum tls_error err = receive ?
						   tls_recv(conn, &byte, &len) :
						   tls_send(conn, &byte, &len);
		ERR_clear_error();
		T_EXPECT_EQ(err, TLS_ERROR_WANT_READ);
		T_EXPECT_EQ(len, (size_t)0);
		T_EXPECT_EQ(notifier.calls, 1);
		T_EXPECT(notifier.fed);
		release_cleanup(_t_, cleanup_conn, conn);
	}
}

T_DECLARE_CASE(test_context_role_settings)
{
	EVP_PKEY *const key = gen_ec("prime256v1");
	T_CLEANUP(cleanup_key, key);
	X509 *const cert = make_cert(key, EVP_sha256(), NULL);
	T_CLEANUP(cleanup_cert, cert);
	T_CHECK(cert != NULL);
	BIO *const cert_pem = BIO_new(BIO_s_mem());
	T_CLEANUP(cleanup_bio, cert_pem);
	BIO *const key_pem = BIO_new(BIO_s_mem());
	T_CLEANUP(cleanup_bio, key_pem);
	T_CHECK(cert_pem != NULL && key_pem != NULL);
	T_CHECK(PEM_write_bio_X509(cert_pem, cert) == 1);
	T_CHECK(PEM_write_bio_PrivateKey(
			key_pem, key, NULL, NULL, 0, NULL, NULL) == 1);
	T_CHECK(BIO_write(cert_pem, "", 1) == 1);
	T_CHECK(BIO_write(key_pem, "", 1) == 1);
	char *cert_data = NULL;
	char *key_data = NULL;
	T_CHECK(BIO_get_mem_data(cert_pem, &cert_data) > 0);
	T_CHECK(BIO_get_mem_data(key_pem, &key_data) > 0);
	for (int psk = 0; psk < 2; psk++) {
		for (int server = 0; server < 2; server++) {
			const struct tls_config conf = {
				.cert = psk ? NULL : cert_data,
				.key = psk ? NULL : key_data,
				.authcerts = psk ? NULL : &cert_data,
				.authcerts_count = psk ? 0 : 1,
				.psk_lookup =
					psk && server ? psk_lookup_any : NULL,
				.psk = psk && !server ? psk_key : NULL,
				.psk_len = psk && !server ? sizeof(psk_key) : 0,
				.alpn = "h2",
				.sni = "role.test",
				.readahead = true,
			};
			struct tls_context *const ctx =
				server ? tls_ctx_server(&conf) :
					 tls_ctx_client(&conf);
			T_CHECK(ctx != NULL);
			T_CLEANUP(cleanup_ctx, ctx);
			struct tls_ctx_impl *const c = tls_ctx_raw(ctx);
			T_EXPECT_EQ(
				SSL_CTX_get_min_proto_version(c->ssl_ctx),
				TLS1_3_VERSION);
			T_EXPECT_EQ(
				SSL_CTX_get_max_proto_version(c->ssl_ctx),
				TLS1_3_VERSION);
			T_EXPECT_EQ(SSL_CTX_get_read_ahead(c->ssl_ctx), 1);
			T_EXPECT_EQ(c->alpn_cb_registered, server != 0);
			if (server) {
				T_EXPECT(c->sni == NULL);
			} else {
				T_EXPECT(
					c->sni != NULL &&
					strcmp(c->sni, "role.test") == 0);
			}
			if (!psk) {
				T_EXPECT_EQ(
					SSL_CTX_get_verify_mode(c->ssl_ctx),
					SSL_VERIFY_PEER |
						(server ?
							 SSL_VERIFY_FAIL_IF_NO_PEER_CERT :
							 0));
				T_EXPECT(
					SSL_CTX_get_verify_callback(
						c->ssl_ctx) ==
					tls_verify_cert_strength_cb);
			} else if (!server) {
				T_EXPECT_EQ(
					SSL_CTX_get_verify_mode(c->ssl_ctx),
					SSL_VERIFY_PEER);
				T_EXPECT(
					SSL_CTX_get_verify_callback(
						c->ssl_ctx) ==
					tls_verify_reject_cert_cb);
			}
			release_cleanup(_t_, cleanup_ctx, ctx);
		}
	}
}

static const struct testing_suite suite[] = {
	T_CASE(test_io_retry_survives_notifier_input),
	T_CASE(test_context_role_settings),
	T_CASE(test_alpn_uses_one_backend_allocation),
	T_CASE(test_alpn_offer_encoded_length_limit),
	T_CASE(test_uri_san_decode_failure_is_not_absence),
	T_CASE(test_psk_label_reuses_connection_storage),
	T_CASE(test_cert_connection_has_no_psk_label_owner),
	T_CASE(test_ec_curve_allowlist),
	T_CASE(test_cert_digest_floor),
	T_CASE(test_verify_cert_strength_cb),
	T_CASE(test_load_cert_without_certificate_logs),
	T_CASE(test_reload_replaces_leaf_and_clears_chain),
	T_CASE(test_psk_clears_no_dhe_kex),
	T_CASE(test_psk_find_session_cb_rejects_hostile_identity),
	T_SUITE_END,
};

int main(int argc, char **argv)
{
	return testing_main(argc, argv, suite);
}

#else /* !WITH_TLS */

#include <stdlib.h>

int main(void)
{
	return EXIT_SUCCESS;
}

#endif /* WITH_TLS */
