# 🔐 AES Cache Side-Channel Attack Simulation

A cycle-accurate simulation of a **Flush+Reload** cache timing side-channel attack on AES encryption, built using the [gem5](https://www.gem5.org/) architectural simulator. The attack exploits T-table lookup patterns to recover a full **128-bit AES secret key** by observing cache hit/miss latency differentials.

---

## 📌 Overview

AES implementations that use **lookup tables (T-tables)** are vulnerable to cache-based side-channel attacks. When the CPU accesses a T-table entry during encryption, it leaves a footprint in the cache. An attacker who can flush the cache and measure reload times can determine *which* table entries were accessed — and from that, recover the secret key.

This project demonstrates the attack end-to-end:

1. **Flush** — Evict the entire T-table from the cache using `clflush`
2. **Victim Encrypt** — The victim encrypts a single byte, loading one T-table entry into cache
3. **Reload & Time** — Measure access times with `rdtscp` to identify which entry was cached (hit vs. miss)
4. **Recover Key Byte** — XOR the cached index with the known plaintext to recover the secret key byte
5. **Repeat** — Iterate across all 16 bytes to recover the full 128-bit key

```
┌─────────────────────────────────────────────────────────┐
│                    Attack Flow                          │
│                                                         │
│   Flush T-table ──▶ Victim Encrypts ──▶ Reload & Time  │
│                                              │          │
│                                       Cache Hit? ──▶ Yes│
│                                         │        Key = i│ ⊕ plaintext
│                                       Cache Miss?──▶ No │
│                                         (skip)          │
└─────────────────────────────────────────────────────────┘
```

---

## 🏗️ Architecture

The simulation runs on **gem5** in **Syscall Emulation (SE)** mode with the following microarchitectural configuration:

| Component | Configuration |
|---|---|
| **ISA** | X86 |
| **CPU Model** | TimingSimpleCPU @ 1 GHz |
| **L1 I-Cache** | 16 KiB, 2-way set associative |
| **L1 D-Cache** | 64 KiB, 2-way set associative |
| **L2 Cache** | 256 KiB, 8-way set associative |
| **Memory** | DDR3-1600 (8×8) |
| **Cache Line Size** | 64 bytes |
| **Mode** | Syscall Emulation (SE) |

---

## 📁 Project Structure

```
aes-cache-side-channel-attack/
├── src/
│   └── aes_attack.c           # Flush+Reload attack implementation
├── configs/
│   ├── two_level.py            # gem5 simulation config (CPU + 2-level cache)
│   └── caches.py               # L1/L2 cache class definitions
├── results/
│   ├── stats.txt               # gem5 simulation statistics
│   └── config.json             # Full gem5 configuration dump
└── README.md
```

---

## 🚀 Getting Started

### Prerequisites

- **gem5** simulator built for X86 ISA ([build instructions](https://www.gem5.org/documentation/general_docs/building))
- **GCC** with x86 intrinsics support

### 1. Build gem5 (if not already built)

```bash
cd /path/to/gem5
scons build/X86/gem5.opt -j$(nproc)
```

### 2. Compile the Attack Binary

```bash
gcc -O0 -static -o aes_attack src/aes_attack.c
```

> **Note:** `-O0` prevents the compiler from optimizing away the timing-sensitive memory accesses. `-static` is required for gem5 SE mode.

### 3. Run the Simulation

```bash
./build/X86/gem5.opt configs/two_level.py aes_attack --key 00112233445566778899AABBCCDDEEFF
```

### 4. Analyze Results

Simulation statistics are written to `m5out/stats.txt`. Key metrics to look at:

```bash
grep -E "dcache.demand(Hits|Misses|MissRate)" m5out/stats.txt
```

---

## 📊 Results

The attack successfully recovers all **16 bytes** of the 128-bit AES key:

```
====================================================
  AES CACHE SIDE-CHANNEL ATTACK (MULTI-ROUND)
====================================================
Byte #   | Plaintext    | Hit Index  | Time (cyc)   | Stolen Key
---------|--------------|------------|--------------|-----------
  #00    |     0x00     |    0x00    |     ...      |    0x00
  #01    |     0x11     |    0x22    |     ...      |    0x33
  ...
  #15    |     0xFF     |    0xEE    |     ...      |    0xFF

[STATUS] SUCCESS: Full 128-bit key recovered!
====================================================
```

### Key Simulation Metrics

| Metric | Value |
|---|---|
| Total Instructions | 991,528 |
| CPI | 4.55 |
| D-Cache Hit Rate | 98.67% |
| D-Cache Misses | 6,214 |
| Avg Miss Latency | ~103,220 ticks |
| Simulation Time | ~4.5 ms (simulated) |

The timing differential between cache **hits** (~few cycles) and **misses** (~103K ticks) is what makes the attack possible — the attacker can clearly distinguish which T-table entry was loaded by the victim.

---

## 🔬 How It Works (Technical Detail)

### T-Table Vulnerability

AES SubBytes + MixColumns is commonly optimized into a set of **lookup tables** (`Te0`, `Te1`, `Te2`, `Te3`), each with 256 entries. The table index depends on:

```
index = plaintext[i] ⊕ key[i]
```

Since the attacker controls `plaintext[i]` and can determine `index` via cache timing, they can compute:

```
key[i] = index ⊕ plaintext[i]
```

### Flush+Reload Technique

```c
// 1. FLUSH — evict T-table from cache
for (int i = 0; i < 256; i++)
    _mm_clflush(&Te0[i * CACHE_LINE_SIZE]);

// 2. VICTIM — encrypts, loading Te0[index] into cache
victim_encrypt_single_byte(plaintext[b], secret_key[b]);

// 3. RELOAD — time each entry; cache hit = victim accessed it
uint64_t t1 = __rdtscp(&junk);
volatile uint8_t temp = Te0[i * CACHE_LINE_SIZE];
uint64_t t2 = __rdtscp(&junk);

if ((t2 - t1) < threshold)  // Cache hit detected!
    recovered_key[b] = i ^ plaintext[b];
```

---

## 🛡️ Mitigations

This project demonstrates *why* the following defenses exist:

| Mitigation | How It Helps |
|---|---|
| **AES-NI** (hardware instructions) | Eliminates T-table lookups entirely |
| **Constant-time implementations** | No data-dependent memory accesses |
| **Cache partitioning** | Isolates victim and attacker cache lines |
| **ORAM / oblivious access** | Hides access patterns at the cost of performance |

---

## 📚 References

- Bernstein, D.J. (2005). *Cache-timing attacks on AES* — [Paper](https://cr.yp.to/antiforgery/cachetiming-20050414.pdf)
- Yarom, Y. & Falkner, K. (2014). *FLUSH+RELOAD: A High Resolution, Low Noise, L3 Cache Side-Channel Attack* — [Paper](https://eprint.iacr.org/2013/448.pdf)
- gem5 Simulator — [gem5.org](https://www.gem5.org/)

---

## 📄 License

This project is for **educational and research purposes only**. The attack code is a proof-of-concept to demonstrate microarchitectural vulnerabilities and should not be used for malicious purposes.
