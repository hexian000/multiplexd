/* csnippets (c) 2019-2026 He Xian <hexian000@outlook.com>
 * This code is licensed under MIT license (see LICENSE for details) */

#ifndef BINARY_BSWAP_H
#define BINARY_BSWAP_H

#include <stdint.h>

/* Swap two modifiable integer lvalues, including bit-fields. Both values
 * must be representable in uintmax_t and in both operands. Each expression
 * must designate the same object on every evaluation and have no side
 * effects. Overlapping operands must occupy exactly the same storage and have
 * compatible unqualified types. Swapping an object with itself is safe.
 *
 * The temporary uses the macro's name. Neither operand may rely on an outer
 * declaration of INTSWAP. The portable fallback requires the uintmax_t typedef
 * from <stdint.h> to be visible at the call. */
#ifndef INTSWAP
#if defined(__GNUC__) && !defined(BINARY_INTSWAP_NO_TYPEOF)
/* Unary plus yields a value whose type can be named even for a bit-field. */
#define INTSWAP(a, b)                                                          \
	do {                                                                   \
		__typeof__(+(a)) INTSWAP = (a);                                \
		(a) = (b);                                                     \
		(b) = INTSWAP;                                                 \
	} while (0)
#else /* !defined(__GNUC__) || defined(BINARY_INTSWAP_NO_TYPEOF) */
/* Every value admitted by the contract round-trips through uintmax_t. */
#define INTSWAP(a, b)                                                          \
	do {                                                                   \
		uintmax_t INTSWAP = (uintmax_t)(a);                            \
		(a) = (b);                                                     \
		(b) = INTSWAP;                                                 \
	} while (0)
#endif /* defined(__GNUC__) && !defined(BINARY_INTSWAP_NO_TYPEOF) */
#endif /* INTSWAP */

/* The fallback shift operands have unsigned int rank or higher. Masks keep
 * the reversed octets within the nominal width even on wider types. */

/* On a toolchain that provides __builtin_bswapN the scalar fallbacks below are
 * shadowed by the builtin and never compiled, so nothing exercises them. A test
 * build defines BINARY_BSWAP_NO_BUILTIN to suppress the builtin path and force
 * the fallbacks to compile, so they can be differential-tested against the
 * builtin; production never defines it, so shipped code is unchanged. */

#if defined(__has_builtin) && !defined(BINARY_BSWAP_NO_BUILTIN)
#if __has_builtin(__builtin_bswap64)
#define BSWAP64 __builtin_bswap64
#endif
#endif /* __has_builtin */
#ifndef BSWAP64
static inline uint_fast64_t bswap64(const uint_fast64_t value)
{
	const unsigned long long x = value & UINT64_C(0xffffffffffffffff);
	return ((x << 56u) | ((x & UINT64_C(0xff00)) << 40u) |
		((x & UINT64_C(0xff0000)) << 24u) |
		((x & UINT64_C(0xff000000)) << 8u) |
		((x >> 8u) & UINT64_C(0xff000000)) |
		((x >> 24u) & UINT64_C(0xff0000)) |
		((x >> 40u) & UINT64_C(0xff00)) | (x >> 56u)) &
	       UINT64_C(0xffffffffffffffff);
}

#define BSWAP64 bswap64
#endif /* BSWAP64 */
#if defined(__has_builtin) && !defined(BINARY_BSWAP_NO_BUILTIN)
#if __has_builtin(__builtin_bswap32)
#define BSWAP32 __builtin_bswap32
#endif
#endif /* __has_builtin */
#ifndef BSWAP32
static inline uint_fast32_t bswap32(const uint_fast32_t value)
{
	const unsigned long x = value & UINT32_C(0xffffffff);
	return ((x << 24u) | ((x & UINT32_C(0xff00)) << 8u) |
		((x >> 8u) & UINT32_C(0xff00)) | (x >> 24u)) &
	       UINT32_C(0xffffffff);
}

#define BSWAP32 bswap32
#endif /* BSWAP32 */
#if defined(__has_builtin) && !defined(BINARY_BSWAP_NO_BUILTIN)
#if __has_builtin(__builtin_bswap16)
#define BSWAP16 __builtin_bswap16
#endif
#endif /* __has_builtin */
#ifndef BSWAP16
static inline uint_fast16_t bswap16(const uint_fast16_t value)
{
	const unsigned int x = value;
	return (uint_fast16_t)(((x << 8u) | ((x >> 8u) & UINT16_C(0xff))) &
			       UINT16_C(0xffff));
}

#define BSWAP16 bswap16
#endif /* BSWAP16 */

#endif /* BINARY_BSWAP_H */
