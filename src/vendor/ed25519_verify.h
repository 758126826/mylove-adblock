/* ed25519_verify.h - Ed25519 signature verification only (no signing,
 * no private-key handling). Written for My Love; see LICENSE in this
 * directory (public-domain dedication). Verify-only, public inputs,
 * not constant-time: do not reuse for secret-dependent operations. */
#ifndef ED25519_VERIFY_H
#define ED25519_VERIFY_H
#include <stddef.h>
#include <stdint.h>
/* Returns 1 if sig[64] is a valid Ed25519 signature of msg[0..len)
 * under pub[32], else 0. */
int ed25519_verify(const uint8_t pub[32], const uint8_t *msg, size_t len,
                   const uint8_t sig[64]);
#endif
