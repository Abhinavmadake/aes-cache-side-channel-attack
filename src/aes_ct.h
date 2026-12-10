/* Constant-time software AES-128 (no data-dependent table lookups or
 * branches), used as the countermeasure victim. Same block result as the
 * T-table AES, but it never touches Te0..Te4, so Flush+Reload sees nothing. */
#ifndef AES_CT_H
#define AES_CT_H
#include <stdint.h>

void    ct_setkey(const uint8_t key[16]);
void    ct_encrypt(const uint8_t pt[16], uint8_t ct[16]);
uint8_t ct_sbox(uint8_t x);   /* exposed only so the KAT can check all 256 */

#endif
