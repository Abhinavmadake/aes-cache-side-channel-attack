# AES Cache Side-Channel Attack (Flush+Reload) on gem5

A Flush+Reload cache timing attack that recovers the full 128-bit key of a
table-based AES-128, run on the [gem5](https://www.gem5.org/) cycle-accurate
simulator in syscall-emulation mode. The victim is the public-domain reference
AES (`rijndael-alg-fst.c`) with its cipher code unchanged; only its include block
was replaced so it builds on its own, and `Te4` was made non-static and 64-byte
aligned so the attacker can address it. The attacker never reads the key: it
recovers it from cache reload timings and the ciphertext alone.

All numbers below are copied from real gem5 runs. The commands that produce
them are in [Build](#build) and [Run](#run).

---

## What this is, and what it is not

This is an honest teaching model, not a demonstration against production
software. Up front:

- The victim is a genuine T-table AES-128 (the FreeBSD/KAME public-domain
  `rijndael-alg-fst.c`), so the leak is the real one that table-based AES has.
  The attack passes the FIPS-197 known-answer test before it starts.
- Attacker and victim are the **same process** in gem5 SE mode. Flush+Reload
  needs the attacker and victim to share the table's memory; here they share it
  trivially because it is one binary. On real systems that sharing comes from a
  shared library page, which this does not model.
- gem5 SE mode has **no OS, no other processes, and no timing noise**. Reload
  latencies are clean and nearly deterministic (see the histogram). Real
  hardware needs far more samples and tolerates noise the simulator does not
  have.
- No AES-NI. The point of the attack is exactly the software T-table case; a
  constant-time or hardware AES is the fix, and the [countermeasure](#countermeasure)
  section shows the attack going to zero against a constant-time implementation.

---

## The attack

AES-128 implemented with T-tables does its last round as a lookup into a 256-entry
table (`Te4`, the S-box spread over 1 KiB) followed by an XOR with the round-10
key. For ciphertext byte `j`:

```
ct[j] = S[a[j]] ^ k10[j]          =>   a[j] = Sinv[ ct[j] ^ k10[j] ]
```

where `a[j]` is the last-round input byte and `S` is the public AES S-box. The
table index actually looked up is `a[j]`, which lands in `Te4` cache line
`a[j] >> 4` (16 four-byte entries per 64-byte line, so 16 lines for the 256 entries).

The attack, per encryption:

1. **Flush** the 16 cache lines of `Te4` with `clflush`.
2. Ask the victim to **encrypt** a random plaintext; it returns the ciphertext.
   The last round touches the lines of the 16 indices it looked up.
3. **Reload** each of the 16 lines and time it with `rdtscp`. Below the
   calibrated threshold = hit (the victim touched it); above = miss.
4. For a **miss** on line `L`, every round-10 key guess `g` for every byte `j`
   whose implied line `Sinv[ct[j] ^ g] >> 4 == L` is contradicted: the victim
   would have had to touch `L`, and it did not. Each contradiction is counted
   per `(byte, guess)`.

The true key byte is only ever contradicted by a misread, so it keeps the lowest
contradiction count. After enough encryptions the lowest-scoring guess for each
byte wins by a margin, giving the 16-byte round-10 key. The
[key schedule is then inverted](#from-round-10-key-to-master-key) back to the
master key. The real key is compared only at the very end, to score the result.

Counting contradictions (rather than hard one-strike exclusion) is what makes
this survive a few misread lines. See [Why counting](#why-counting-and-not-hard-exclusion).

---

## Build

Toolchain here is a static x86-64 Linux binary cross-compiled on an arm64 Mac
with `zig cc`. Any x86-64 C compiler that emits a static Linux binary works;
`-static` is required for gem5 SE mode. The results below come from `-O0` builds,
which keep the compiled code in source order. An `-O2` build also works on
TimingSimpleCPU (25/25 keys, 0 misreads), with lower cycle counts.

```bash
# default attacker: real T-table AES victim
zig cc -target x86_64-linux-musl -static -O0 -I src \
    -o aes_attack src/aes_attack.c src/rijndael-alg-fst.c
```

Build-time switches (all optional):

| Flag | Effect |
|---|---|
| `-DVALIDATE` | Turns on the misread meter (reads the true key only to *score* each reading, never to steer the attack). |
| `-DCONST_TIME` | Routes the victim to the constant-time AES in `src/aes_ct.c` (also add it to the compile line). |
| `-DNOSHUFFLE` | Probe the 16 lines in fixed 0..15 order instead of shuffling (prefetcher contrast). |
| `-DINJECT=n` | Noise demo: flip a measured hit to a miss with probability n/1000, and score the same readings with hard exclusion alongside the counter (see [Why counting](#why-counting-and-not-hard-exclusion)). |
| `-DNKEYS=n` | Number of random keys in the campaign (default 25). |
| `-DSEED=0x..` | PRNG seed (default `0xC0FFEE`), so runs are reproducible. |

```bash
# validation build
zig cc -target x86_64-linux-musl -static -O0 -DVALIDATE -I src \
    -o aes_attack_val src/aes_attack.c src/rijndael-alg-fst.c

# constant-time victim
zig cc -target x86_64-linux-musl -static -O0 -DCONST_TIME -I src \
    -o aes_attack_ct src/aes_attack.c src/aes_ct.c src/rijndael-alg-fst.c
```

---

## Run

The configs are self-contained and run straight from this repo (they do not
import gem5's `common` package).

```bash
# TimingSimpleCPU, two-level cache
~/gem5/build/X86/gem5.opt --outdir=m5out configs/two_level.py ./aes_attack

# out-of-order O3CPU, optional prefetcher
#   cpu=o3|timing   pf=none|stride|tagged   pfl2=0|1
~/gem5/build/X86/gem5.opt --outdir=m5out configs/o3_cache.py ./aes_attack cpu=o3 pf=stride
```

The binary takes no arguments. The key is generated inside the victim; there is
no `--key` flag.

---

## Calibration

No key and no encryption: flush all 16 lines, re-touch a known half so they
become hits, then run the **same** warmed and shuffled probe the attack uses.
Even lines are the hit samples, odd lines the miss samples, and the threshold is
the midpoint of the gap. Real output, TimingSimpleCPU:

```
[calibrate] in-probe path, 1600 hit / 1600 miss samples; cycles per reload
            hit : min 76  max 76  mean 76
            miss: min 169  max 455  mean 178
     76..94    | H1600  ########################################
               | M0
    152..170   | H0
               | M1190  ########################################
    171..189   | H0
               | M354   ########################################
     ...        (misses spread from 169 up to 455)
    437..455   | H0
               | M8     ########
[calibrate] clean gap: hit_max 76 < miss_min 169 -> threshold 122
```

A hit is 76 cycles every time; a miss is 169 cycles or more. The gap is clean,
so the threshold is set at 122. (The old hard-coded 400-cycle threshold was
wrong: most reloads come in under 400, so it could not tell hit from miss.)

---

## Results

### TimingSimpleCPU, 25 random keys

```
[summary] success rate: 25/25 (100.0%)
[summary] encryptions per key: min 35  median 40  mean 42.3  max 56
[summary] cache signal: 10905 hits in 16928 line probes (64%)
```

Full master key recovered for every key. The `VALIDATE` build confirms the
readings were perfect:

```
[validate] line probes: 16928  false-miss (touched read as miss): 0  false-hit: 0
[validate] touched max 76 cyc, untouched min 169 cyc, threshold 122
```

Zero misreads in 16,928 probes: touched lines never exceed 76 cycles, untouched
lines never drop below 169, and the threshold sits cleanly between.

### Out-of-order O3CPU with a stride prefetcher, 8 random keys

```
Running: cpu=o3 pf=stride pfl2=False binary=./aes_attack
[summary] success rate: 8/8 (100.0%)
[summary] encryptions per key: min 39  median 42  mean 42.8  max 56
[summary] cache signal: 3576 hits in 5488 line probes (65%)
[validate] line probes: 5488  false-miss (touched read as miss): 0  false-hit: 32
[validate] touched max 48 cyc, untouched min 46 cyc, threshold 93
```

Honest finding: the stride prefetcher did **not** break the attack, even with
in-order probing. Out-of-order execution and prefetch make the touched and
untouched latencies overlap (touched up to 48, untouched down to 46), but that
produces **false hits only** (32 of them), never a false miss. A false hit adds
a contradiction to a wrong guess; the counting scorer absorbs it. Because the
true key byte is never contradicted (false-miss = 0), it still wins. Shuffling
the probe order was not decisive here; the robustness comes from counting plus
zero false misses. All four combinations (shuffle/in-order x prefetcher
none/stride) recovered the full key.

### Countermeasure: constant-time AES

`src/aes_ct.c` is a software AES with an arithmetic S-box (GF(2^8) inverse via a
fixed addition chain, then the affine map) and `xtime`-based MixColumns: no
data-dependent table lookup or branch. It passes the FIPS-197 KAT and matches
the real S-box on all 256 inputs. Running the identical attack against it:

```
[kat] FIPS-197 encrypt:   PASS
[kat] ct S-box (256):     PASS
[kat] victim: CONSTANT-TIME AES (no T-table lookups)
[summary] success rate: 0/5 (0.0%)
[summary] cache signal: 0 hits in 12000 line probes (0%)
```

The victim never touches `Te4`, so Flush+Reload has nothing to read: 0 hits in
12,000 probes, 0 keys recovered. The attack only exists because of the table.

---

## Why counting, and not hard exclusion

The first version excluded a key guess the moment one implied line read as a
miss (zero tolerance). That is fatal if any single reading is wrong, and one
reading was systematically wrong:

The **first line probed each encryption** was charged a cold-path penalty on the
`rdtscp`/fence/load sequence (~124-231 cycles) and was misread as a miss. On the
encryptions where the victim actually touched that line, the true key byte was
excluded. Over a long run every one of the 16 bytes eventually got eliminated:
the attack hit its cap and printed the **same bogus key for every secret**. An
earlier short run had only "succeeded" because it converged before the bad
reading bit, which was luck, not a working attack.

Two fixes:

1. **Warm the timing path** on a non-`Te4` scratch byte (three throwaway timed
   loads) before probing, so the first real line is not charged the cold-path
   cost. After this, a touched first line reads 76 cycles like any other.
2. **Count contradictions** instead of excluding. The true key keeps the lowest
   count and wins by a margin; a handful of misreads no longer destroys it.

Counting costs encryptions (mean ~42 instead of ~20 for the fragile version),
which is the price of being robust.

### Showing it, not just claiming it

After the warm-path fix, this simulator produces **zero** false-misses in every
run above, so hard exclusion would in fact also recover every key here: the
counter's advantage is never exercised by gem5 alone. Real hardware is not that
clean. The `-DINJECT=n` build makes the point directly: it flips a measured hit
to a miss with probability `n/1000` (a false-miss, the error real timing has and
SE mode does not) and scores the *same* readings with both methods.

```bash
zig cc -target x86_64-linux-musl -static -O0 -DINJECT=20 -DNKEYS=12 -I src \
    -o aes_attack_inj src/aes_attack.c src/rijndael-alg-fst.c
~/gem5/build/X86/gem5.opt --outdir=m5out configs/two_level.py ./aes_attack_inj
```

| injected false-miss rate | counting | hard exclusion |
|---|---|---|
| 0 | 12/12 | 12/12 |
| 2% (`-DINJECT=20`) | **12/12** | **0/12** |
| 5% (`-DINJECT=50`) | **12/12** | **0/12** |

At zero noise both recover every key, so the comparison is not stacked. Add a
2% false-miss rate and exclusion collapses to 0/12 (one bad reading per key is
enough to cross the true byte out for good), while counting still recovers all
12. That is the whole reason for counting.

---

## From round-10 key to master key

`invert_key_schedule()` walks the AES-128 key schedule backwards from round 10
to the master key using only the public S-box and Rcon. It is self-checked at
startup by inverting the FIPS-197 key's true round-10 key back to
`000102...0f` (`[kat] schedule inversion: PASS`). The real master key is read
only in the final `memcmp` that scores each campaign key.

---

## Validation methodology

The `VALIDATE` build is how the "0 misreads" and false-hit numbers above are
produced. For each encryption it computes the set of lines the victim *actually*
touched, from the ciphertext and the true round-10 key, and compares it with
what the reload timings reported. It counts false-misses and false-hits and
tracks the touched-max / untouched-min latencies. The true key is used only for
this scoring; it never influences which key the attack outputs.

---

## Project structure

```
aes-cache-side-channel-attack/
├── src/
│   ├── aes_attack.c          # attacker: calibrate, probe, count, invert schedule
│   ├── rijndael-alg-fst.c    # victim: public-domain T-table AES-128 (Te4 exposed, 64B-aligned)
│   ├── rijndael-alg-fst.h    # minimal header for the above
│   ├── aes_ct.c              # constant-time AES (countermeasure victim)
│   └── aes_ct.h
├── configs/
│   ├── two_level.py          # TimingSimpleCPU + two-level cache (self-contained)
│   ├── o3_cache.py           # O3CPU / TimingSimpleCPU, prefetcher options (self-contained)
│   └── caches.py             # L1/L2 cache classes used by two_level.py
└── README.md
```

---

## Limitations

- Shared-memory assumption: attacker and victim are one process in SE mode, so
  they share the table directly. A cross-process attack would need a shared
  read-only mapping of the AES code.
- No noise: gem5 SE mode has no competing processes, interrupts, or scheduler.
  The clean 76-vs-169 split would be much narrower and noisier on real silicon.
- `rdtscp` in gem5 is an exact cycle counter. On real CPUs the measurement needs
  careful fencing and still has jitter.
- The last-round attack is implemented and is the result that matters. A
  first-round (Te0) attack is not implemented; it would recover only the top 4
  bits of each key byte, which is why the last round is the one worth doing.

---

## References

- Bernstein, D.J. (2005). *Cache-timing attacks on AES.* [PDF](https://cr.yp.to/antiforgery/cachetiming-20050414.pdf)
- Osvik, Shamir, Tromer (2006). *Cache Attacks and Countermeasures: the Case of AES.*
- Yarom, Y. & Falkner, K. (2014). *FLUSH+RELOAD: A High Resolution, Low Noise, L3 Cache Side-Channel Attack.* [PDF](https://eprint.iacr.org/2013/448.pdf)
- gem5 Simulator. [gem5.org](https://www.gem5.org/)

---

## License

The AES reference (`rijndael-alg-fst.c`) is public domain (FreeBSD/KAME). The
attack, configs, and constant-time AES are for education and research only.
