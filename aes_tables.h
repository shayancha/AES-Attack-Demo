#pragma once
// Standard AES T-table constants (Te0..Te3, Sbox, Rcon) as used by
// OpenSSL's classic T-table AES-128 implementation. These are public
// constants, not secret material -- what's secret is the round key XORed
// in during encryption.
//
// Te0[x] = { 2*S[x], S[x], S[x], 3*S[x] }  (packed 32-bit word, GF(2^8) mult)
// Te1..Te3 are byte-rotations of Te0, matching OpenSSL's aes_core.c layout.
//
// Tables are NOT file-scope globals: aes128_build_tables() fills
// caller-supplied buffers, and aes128_encrypt_traced() takes explicit
// Te0..Te3 pointers. This lets the attack driver place the *only* copy of
// the tables in a shared mapping and hand the victim process pointers into
// that same mapping, so eviction sets the attacker builds against
// Te[j][...] are guaranteed to be addresses the victim actually
// dereferences (rather than a private per-process copy at a different
// virtual/physical address).

#include <stdint.h>

// Fill Sbox[256] and Te0..Te3[256] (each caller-allocated, 256 uint32_t
// except Sbox which is 256 uint8_t).
void aes128_build_tables(uint8_t Sbox[256], uint32_t Te0[256], uint32_t Te1[256],
                          uint32_t Te2[256], uint32_t Te3[256]);

// Expand a 16-byte key into 44 round-key words, using a previously built Sbox.
void aes128_key_expand(const uint8_t key[16], const uint8_t Sbox[256], uint32_t rk[44]);

// Encrypt one 16-byte block using externally supplied tables (may be a
// shared mapping) and expanded round key.
void aes128_encrypt_traced(const uint8_t in[16], uint8_t out[16], const uint32_t rk[44],
                            const uint8_t Sbox[256],
                            const uint32_t Te0[256], const uint32_t Te1[256],
                            const uint32_t Te2[256], const uint32_t Te3[256]);
