/* hashes.h -- SHA-256, HMAC-SHA256 y PBKDF2-HMAC-SHA256
 *
 * Implementacion en C puro, sin dependencias externas, para el proyecto
 * "Parallel Password-Hash Benchmarking in a Controlled Environment".
 *
 * Por que propia y no OpenSSL?
 *   - Compila identico en macOS y en Google Colab con una sola linea.
 *   - Aisla el efecto del paralelismo del de las optimizaciones internas de
 *     una libreria especifica (queremos caracterizar el ALGORITMO).
 *   - La correctitud se valida contra vectores de prueba oficiales
 *     (NIST para SHA-256, vectores conocidos de PBKDF2-HMAC-SHA256).
 */
#ifndef HASHES_H
#define HASHES_H

#include <stddef.h>
#include <stdint.h>

#define SHA256_DIGEST_LEN 32
#define SHA256_BLOCK_LEN  64

/* Hash "simple y rapido": una sola pasada de SHA-256. */
void sha256(const uint8_t *msg, size_t len, uint8_t out[SHA256_DIGEST_LEN]);

/* HMAC-SHA256 (bloque de construccion del KDF). */
void hmac_sha256(const uint8_t *key, size_t keylen,
                 const uint8_t *msg, size_t msglen,
                 uint8_t out[SHA256_DIGEST_LEN]);

/* KDF "costoso": PBKDF2-HMAC-SHA256.
 * El parametro 'iters' es el factor de costo: a mas iteraciones, mas caro
 * cada hash (esto es lo que un defensor sube para frenar a un atacante). */
void pbkdf2_hmac_sha256(const uint8_t *pw, size_t pwlen,
                        const uint8_t *salt, size_t saltlen,
                        uint32_t iters,
                        uint8_t *out, size_t outlen);

#endif /* HASHES_H */
