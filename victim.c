// Victim process (R2): a real AES-128 T-table encryption oracle.
// Pinned to VICTIM_CORE. Waits for the attacker to place a plaintext in
// shared memory and raise cmd=1, encrypts it with a fixed round key that
// is never exposed to shared memory, and increments done_ctr. This
// replaces the synthetic single-address `memread` victim used by
// CacheControl's helper_loop with a genuine encryption oracle, using
// Sbox/Te0..Te3 tables that live in memory shared with the attacker so the
// attacker's eviction sets target addresses the victim actually
// dereferences during AES_encrypt.

#include <stdint.h>
#include <string.h>
#include "attack_config.h"
#include "cache_utils.h"
#include "misc_utils.h"
#include "aes_tables.h"
#include "victim.h"

void victim_main(victim_ctrl_t *ctrl, const uint32_t rk[44],
                  const uint8_t Sbox[256],
                  const uint32_t Te0[256], const uint32_t Te1[256],
                  const uint32_t Te2[256], const uint32_t Te3[256]) {
  set_core(VICTIM_CORE, "Victim AES (R2)");

  #define FENCE asm volatile("mfence\n\tlfence\n\t")

  while (1) {
    if (ctrl->cmd == 2) break;
    if (ctrl->cmd == 1) {
      uint8_t pt[16], ct[16];
      memcpy(pt, (const void *)ctrl->plaintext, 16);
      aes128_encrypt_traced(pt, ct, rk, Sbox, Te0, Te1, Te2, Te3);
      memcpy((void *)ctrl->ciphertext, ct, 16);
      FENCE;
      ctrl->done_ctr++;
      ctrl->cmd = 0;
    }
  }
}
