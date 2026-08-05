#pragma once
#include <stdint.h>

// Shared control block between attacker (R1) and victim (R2), mmap'd
// MAP_SHARED. Layout mirrors CacheControl's synchronization/
// synchronization_params pair, extended with a plaintext buffer so the
// attacker can drive a real AES encryption oracle instead of a synthetic
// single-address memread.
typedef struct {
  volatile uint64_t cmd;        // 0=idle, 1=encrypt-request, 2=quit
  volatile uint64_t done_ctr;   // incremented by victim after each encryption
  uint8_t  plaintext[16];       // attacker-chosen, written before cmd=1
  uint8_t  ciphertext[16];      // victim writes result here (unused by attack, kept for realism)
} victim_ctrl_t;

// Victim main loop. Sbox/Te0..Te3 must point into memory shared with the
// attacker process (so the attacker's eviction sets target real victim
// table addresses), and rk is the already-expanded round key (secret,
// private to the victim -- never written to shared memory).
void victim_main(victim_ctrl_t *ctrl, const uint32_t rk[44],
                  const uint8_t Sbox[256],
                  const uint32_t Te0[256], const uint32_t Te1[256],
                  const uint32_t Te2[256], const uint32_t Te3[256]);
