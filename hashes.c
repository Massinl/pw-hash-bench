/* hashes.c -- ver hashes.h para la descripcion.
 *
 * SHA-256 sigue el estandar FIPS 180-4. HMAC sigue el RFC 2104.
 * PBKDF2 sigue el RFC 8018 (PBKDF2-HMAC-SHA256).
 */
#include "hashes.h"
#include <string.h>

/* Rota a la derecha (operacion basica de SHA-256). */
#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

/* Las 64 constantes de ronda de SHA-256 (primeros 32 bits de las raices
 * cubicas de los primeros 64 numeros primos). */
static const uint32_t K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

typedef struct {
    uint32_t s[8];   /* estado (hash parcial)      */
    uint64_t len;    /* bytes totales procesados   */
    uint8_t  buf[64];/* bloque pendiente           */
    size_t   n;      /* bytes en 'buf'             */
} sha_ctx;

/* Procesa un bloque de 64 bytes. */
static void sha_compress(sha_ctx *c, const uint8_t *p) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[4*i] << 24) | ((uint32_t)p[4*i+1] << 16) |
               ((uint32_t)p[4*i+2] << 8) | (uint32_t)p[4*i+3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR(w[i-15], 7) ^ ROR(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = ROR(w[i-2], 17) ^ ROR(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=c->s[0], b=c->s[1], cc=c->s[2], d=c->s[3];
    uint32_t e=c->s[4], f=c->s[5], g=c->s[6], h=c->s[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1  = ROR(e,6) ^ ROR(e,11) ^ ROR(e,25);
        uint32_t ch  = (e & f) ^ (~e & g);
        uint32_t t1  = h + S1 + ch + K[i] + w[i];
        uint32_t S0  = ROR(a,2) ^ ROR(a,13) ^ ROR(a,22);
        uint32_t maj = (a & b) ^ (a & cc) ^ (b & cc);
        uint32_t t2  = S0 + maj;
        h=g; g=f; f=e; e=d+t1; d=cc; cc=b; b=a; a=t1+t2;
    }
    c->s[0]+=a; c->s[1]+=b; c->s[2]+=cc; c->s[3]+=d;
    c->s[4]+=e; c->s[5]+=f; c->s[6]+=g; c->s[7]+=h;
}

static void sha_init(sha_ctx *c) {
    c->s[0]=0x6a09e667; c->s[1]=0xbb67ae85; c->s[2]=0x3c6ef372; c->s[3]=0xa54ff53a;
    c->s[4]=0x510e527f; c->s[5]=0x9b05688c; c->s[6]=0x1f83d9ab; c->s[7]=0x5be0cd19;
    c->len = 0; c->n = 0;
}

static void sha_update(sha_ctx *c, const uint8_t *p, size_t len) {
    c->len += len;
    while (len) {
        size_t take = 64 - c->n;
        if (take > len) take = len;
        memcpy(c->buf + c->n, p, take);
        c->n += take; p += take; len -= take;
        if (c->n == 64) { sha_compress(c, c->buf); c->n = 0; }
    }
}

static void sha_final(sha_ctx *c, uint8_t out[32]) {
    uint64_t bits = c->len * 8;          /* longitud del mensaje en bits */
    uint8_t one = 0x80, zero = 0x00;
    sha_update(c, &one, 1);              /* bit '1' de padding           */
    while (c->n != 56) sha_update(c, &zero, 1); /* ceros hasta 56 mod 64 */
    uint8_t lb[8];
    for (int i = 0; i < 8; i++) lb[i] = (uint8_t)(bits >> (56 - 8*i));
    sha_update(c, lb, 8);                /* longitud en big-endian       */
    for (int i = 0; i < 8; i++) {
        out[4*i]   = (uint8_t)(c->s[i] >> 24);
        out[4*i+1] = (uint8_t)(c->s[i] >> 16);
        out[4*i+2] = (uint8_t)(c->s[i] >> 8);
        out[4*i+3] = (uint8_t)(c->s[i]);
    }
}

void sha256(const uint8_t *msg, size_t len, uint8_t out[32]) {
    sha_ctx c;
    sha_init(&c);
    sha_update(&c, msg, len);
    sha_final(&c, out);
}

void hmac_sha256(const uint8_t *key, size_t keylen,
                 const uint8_t *msg, size_t msglen, uint8_t out[32]) {
    uint8_t k[64];
    memset(k, 0, sizeof k);
    if (keylen > 64) sha256(key, keylen, k);   /* clave larga -> se hashea */
    else             memcpy(k, key, keylen);

    uint8_t ipad[64], opad[64];
    for (int i = 0; i < 64; i++) {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }
    uint8_t inner[32];
    sha_ctx c;
    sha_init(&c); sha_update(&c, ipad, 64); sha_update(&c, msg, msglen); sha_final(&c, inner);
    sha_init(&c); sha_update(&c, opad, 64); sha_update(&c, inner, 32);   sha_final(&c, out);
}

void pbkdf2_hmac_sha256(const uint8_t *pw, size_t pwlen,
                        const uint8_t *salt, size_t saltlen,
                        uint32_t iters, uint8_t *out, size_t outlen) {
    uint8_t U[32], T[32];
    uint8_t block[256];                 /* salt || INT_32_BE(i); salt corto */
    uint32_t nblk = (uint32_t)((outlen + 31) / 32);

    for (uint32_t b = 1; b <= nblk; b++) {
        memcpy(block, salt, saltlen);
        block[saltlen+0] = (uint8_t)(b >> 24);
        block[saltlen+1] = (uint8_t)(b >> 16);
        block[saltlen+2] = (uint8_t)(b >> 8);
        block[saltlen+3] = (uint8_t)(b);

        hmac_sha256(pw, pwlen, block, saltlen + 4, U);  /* U_1 */
        memcpy(T, U, 32);
        for (uint32_t it = 1; it < iters; it++) {       /* U_2 .. U_c */
            hmac_sha256(pw, pwlen, U, 32, U);
            for (int i = 0; i < 32; i++) T[i] ^= U[i];
        }
        size_t off = (size_t)(b - 1) * 32;
        size_t cpy = outlen - off;
        if (cpy > 32) cpy = 32;
        memcpy(out + off, T, cpy);
    }
}
