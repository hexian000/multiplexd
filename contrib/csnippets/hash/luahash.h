/* csnippets (c) 2019-2026 He Xian <hexian000@outlook.com>
 * This code is licensed under MIT license (see LICENSE for details) */

#ifndef HASH_LUAHASH_H
#define HASH_LUAHASH_H

/**
 * @defgroup luahash
 * @brief A 32-bit port of Lua 5.4 and 5.5's string hash (`luaS_hash()`).
 * @details Not cryptographic.
 * @{
 */

#include <stddef.h>
#include <stdint.h>

/**
 * @brief Hash the low eight bits of each input slot, in reverse order.
 * @param seed Reference `seed` (Lua passes its per-state random seed); only
 * its low 32 bits are used.
 * @return The 32-bit hash.
 * @details The length contributes its low 32 bits. For octet inputs the result
 * matches Lua when its unsigned int has 32 value bits. Lua 5.3 samples long
 * strings and so differs from this.
 */
static inline uint_fast32_t
luahash(const void *restrict ptr, size_t len, const uint_fast32_t seed)
{
	const unsigned char *str = ptr;
	unsigned long h = (seed ^ len) & UINT32_C(0xffffffff);
	for (; len > 0; len--) {
		h ^= ((h << 5) + (h >> 2) + (str[len - 1] & 0xffu)) &
		     UINT32_C(0xffffffff);
	}
	return h;
}

/** @} */

#endif /* HASH_LUAHASH_H */
