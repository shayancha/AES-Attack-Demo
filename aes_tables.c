// Standard AES-128 T-table implementation (OpenSSL aes_core.c style).
// Tables are generated at load time from the AES S-box definition rather
// than pasted as literals, so there is no risk of a transcription error
// silently producing a non-standard (and therefore non-reproducible) cipher.

#include "aes_tables.h"

static uint8_t rotl8(uint8_t b, int n) { return (uint8_t)((b << n) | (b >> (8 - n))); }

static uint8_t gmul(uint8_t a, uint8_t b) {
  uint8_t p = 0;
  for (int i = 0; i < 8; i++) {
    if (b & 1) p ^= a;
    uint8_t hi = a & 0x80;
    a <<= 1;
    if (hi) a ^= 0x1B; // reduce mod x^8+x^4+x^3+x+1
    b >>= 1;
  }
  return p;
}

static void build_sbox(uint8_t Sbox[256]) {
  uint8_t inv[256];
  inv[0] = 0;
  for (int a = 1; a < 256; a++)
    for (int b = 1; b < 256; b++)
      if (gmul((uint8_t)a, (uint8_t)b) == 1) { inv[a] = (uint8_t)b; break; }

  for (int x = 0; x < 256; x++) {
    uint8_t b = inv[x];
    Sbox[x] = b ^ rotl8(b,1) ^ rotl8(b,2) ^ rotl8(b,3) ^ rotl8(b,4) ^ 0x63;
  }
}

void aes128_build_tables(uint8_t Sbox[256], uint32_t Te0[256], uint32_t Te1[256],
                          uint32_t Te2[256], uint32_t Te3[256]) {
  build_sbox(Sbox);
  for (int x = 0; x < 256; x++) {
    uint8_t s  = Sbox[x];
    uint8_t s2 = gmul(s, 2);
    uint8_t s3 = gmul(s, 3);
    uint32_t w = ((uint32_t)s2 << 24) | ((uint32_t)s << 16) | ((uint32_t)s << 8) | s3;
    Te0[x] = w;
    Te1[x] = (w >> 8)  | (w << 24);
    Te2[x] = (w >> 16) | (w << 16);
    Te3[x] = (w >> 24) | (w << 8);
  }
}

static uint32_t rotl32(uint32_t w, int n) { return (w << n) | (w >> (32 - n)); }
static uint32_t subword(uint32_t w, const uint8_t Sbox[256]) {
  return ((uint32_t)Sbox[(w>>24)&0xff] << 24) | ((uint32_t)Sbox[(w>>16)&0xff] << 16) |
         ((uint32_t)Sbox[(w>>8)&0xff]  << 8)  | ((uint32_t)Sbox[w&0xff]);
}

static const uint32_t Rcon[11] = {
  0x01000000, 0x02000000, 0x04000000, 0x08000000, 0x10000000,
  0x20000000, 0x40000000, 0x80000000, 0x1B000000, 0x36000000, 0x6C000000
};

void aes128_key_expand(const uint8_t key[16], const uint8_t Sbox[256], uint32_t rk[44]) {
  for (int i = 0; i < 4; i++)
    rk[i] = ((uint32_t)key[4*i]<<24)|((uint32_t)key[4*i+1]<<16)|((uint32_t)key[4*i+2]<<8)|key[4*i+3];
  for (int i = 4; i < 44; i++) {
    uint32_t t = rk[i-1];
    if (i % 4 == 0) t = subword(rotl32(t, 8), Sbox) ^ Rcon[i/4 - 1];
    rk[i] = rk[i-4] ^ t;
  }
}

void aes128_encrypt_traced(const uint8_t in[16], uint8_t out[16], const uint32_t rk[44],
                            const uint8_t Sbox[256],
                            const uint32_t Te0[256], const uint32_t Te1[256],
                            const uint32_t Te2[256], const uint32_t Te3[256]) {
  uint32_t s0 = (((uint32_t)in[0]<<24)|((uint32_t)in[1]<<16)|((uint32_t)in[2]<<8)|in[3])  ^ rk[0];
  uint32_t s1 = (((uint32_t)in[4]<<24)|((uint32_t)in[5]<<16)|((uint32_t)in[6]<<8)|in[7])  ^ rk[1];
  uint32_t s2 = (((uint32_t)in[8]<<24)|((uint32_t)in[9]<<16)|((uint32_t)in[10]<<8)|in[11]) ^ rk[2];
  uint32_t s3 = (((uint32_t)in[12]<<24)|((uint32_t)in[13]<<16)|((uint32_t)in[14]<<8)|in[15]) ^ rk[3];

  uint32_t t0,t1,t2,t3;
  for (int round = 1; round < 10; round++) {
    t0 = Te0[(s0>>24)&0xff] ^ Te1[(s1>>16)&0xff] ^ Te2[(s2>>8)&0xff] ^ Te3[s3&0xff] ^ rk[4*round];
    t1 = Te0[(s1>>24)&0xff] ^ Te1[(s2>>16)&0xff] ^ Te2[(s3>>8)&0xff] ^ Te3[s0&0xff] ^ rk[4*round+1];
    t2 = Te0[(s2>>24)&0xff] ^ Te1[(s3>>16)&0xff] ^ Te2[(s0>>8)&0xff] ^ Te3[s1&0xff] ^ rk[4*round+2];
    t3 = Te0[(s3>>24)&0xff] ^ Te1[(s0>>16)&0xff] ^ Te2[(s1>>8)&0xff] ^ Te3[s2&0xff] ^ rk[4*round+3];
    s0=t0; s1=t1; s2=t2; s3=t3;
  }

  // final round (no MixColumns): use Sbox directly
  uint8_t b0 = Sbox[(s0>>24)&0xff], b1 = Sbox[(s1>>16)&0xff], b2 = Sbox[(s2>>8)&0xff], b3 = Sbox[s3&0xff];
  t0 = ((uint32_t)b0<<24)|((uint32_t)b1<<16)|((uint32_t)b2<<8)|b3;
  b0 = Sbox[(s1>>24)&0xff]; b1 = Sbox[(s2>>16)&0xff]; b2 = Sbox[(s3>>8)&0xff]; b3 = Sbox[s0&0xff];
  t1 = ((uint32_t)b0<<24)|((uint32_t)b1<<16)|((uint32_t)b2<<8)|b3;
  b0 = Sbox[(s2>>24)&0xff]; b1 = Sbox[(s3>>16)&0xff]; b2 = Sbox[(s0>>8)&0xff]; b3 = Sbox[s1&0xff];
  t2 = ((uint32_t)b0<<24)|((uint32_t)b1<<16)|((uint32_t)b2<<8)|b3;
  b0 = Sbox[(s3>>24)&0xff]; b1 = Sbox[(s0>>16)&0xff]; b2 = Sbox[(s1>>8)&0xff]; b3 = Sbox[s2&0xff];
  t3 = ((uint32_t)b0<<24)|((uint32_t)b1<<16)|((uint32_t)b2<<8)|b3;

  s0 = t0 ^ rk[40]; s1 = t1 ^ rk[41]; s2 = t2 ^ rk[42]; s3 = t3 ^ rk[43];

  out[0]=s0>>24; out[1]=s0>>16; out[2]=s0>>8; out[3]=s0;
  out[4]=s1>>24; out[5]=s1>>16; out[6]=s1>>8; out[7]=s1;
  out[8]=s2>>24; out[9]=s2>>16; out[10]=s2>>8; out[11]=s2;
  out[12]=s3>>24; out[13]=s3>>16; out[14]=s3>>8; out[15]=s3;
}
