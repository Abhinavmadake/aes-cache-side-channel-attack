/*
 * Minimal self-contained header for the public-domain reference
 * rijndael-alg-fst.c (Rijmen / Bosselaers / Barreto, v3.0).
 *
 * The upstream file pulls its types and prototypes from BSD kernel headers
 * (<crypto/rijndael/rijndael.h>, rijndael_local.h). This replaces both with
 * just the symbols the .c actually references, so it builds standalone.
 */
#ifndef RIJNDAEL_ALG_FST_H
#define RIJNDAEL_ALG_FST_H

#include <stdint.h>

typedef uint8_t  u8;
typedef uint32_t u32;

/* Max rounds: AES-256 uses 14, so the round-key array is 4*(14+1) words. */
#define MAXNR 14

/* Last-round T-table, exposed for the Flush+Reload attacker (public constant). */
extern const u32 Te4[256];

int  rijndaelKeySetupEnc(u32 rk[/*4*(Nr+1)*/], const u8 cipherKey[], int keyBits);
int  rijndaelKeySetupDec(u32 rk[/*4*(Nr+1)*/], const u8 cipherKey[], int keyBits);
void rijndaelEncrypt(const u32 rk[/*4*(Nr+1)*/], int Nr, const u8 pt[16], u8 ct[16]);
void rijndaelDecrypt(const u32 rk[/*4*(Nr+1)*/], int Nr, const u8 ct[16], u8 pt[16]);

#endif /* RIJNDAEL_ALG_FST_H */
