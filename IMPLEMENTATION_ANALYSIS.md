# Dilithium Implementation Analysis

**Status**: Complete technical implementation guide for Dilithium signature scheme as found in the reference and AVX2 implementations.

---

## Overview

Dilithium is a lattice-based signature scheme standardized as **NIST FIPS 204**. This codebase provides:
- **Reference implementation** (`ref/`): Clean, portable C with SHAKE-based symmetric primitives
- **AVX2 implementation** (`avx2/`): x86-64 optimized with vectorized arithmetic and assembly NTT

Both implement the same three parameter sets:
- **Dilithium2**: ~128-bit security (Mode 2)
- **Dilithium3**: ~192-bit security (Mode 3)  
- **Dilithium5**: ~256-bit security (Mode 5)

---

## Task 1: Implementation Deep Dive

### 1.1 Algebraic Foundation

**Ring**: $\mathbb{Z}_q[x]/(x^{256} + 1)$ where $q = 8380417 = 2^{23} - 2^{13} + 1$
- Working modulo a polynomial and a prime $q$
- Polynomials have **256 coefficients** (N=256 in [params.h](ref/params.h#L7))
- All arithmetic mod $q$, but managed with bounded representations

**Key Structures** ([poly.h](ref/poly.h#L6-L8), [polyvec.h](ref/polyvec.h#L8-L17)):
```c
typedef struct {
  int32_t coeffs[N];  // N = 256, each coefficient is int32_t
} poly;

typedef struct {
  poly vec[L];  // L = 4 or 5 (depends on mode)
} polyvecl;

typedef struct {
  poly vec[K];  // K = 4, 6, or 8 (depends on mode)
} polyveck;
```

**Why**: Polynomials are the computational unit. Matrix $A \in \mathbb{Z}_q^{K \times L}$ is expanded from a seed as $K \times L$ polynomials.

---

### 1.2 Key Generation Flow

**Location**: [sign.c](ref/sign.c#L22-L60)  
**Function**: `crypto_sign_keypair(uint8_t *pk, uint8_t *sk)`

**Algorithm**:

1. **Seed Expansion** (line 31-35):
   - Sample random 32-byte seed
   - Append mode info (K, L values)
   - Expand via SHAKE256 to get 3 seeds: `rho`, `rhoprime`, `key`
   ```c
   randombytes(seedbuf, SEEDBYTES);           // Random 32 bytes
   seedbuf[SEEDBYTES+0] = K;                   // Append mode
   seedbuf[SEEDBYTES+1] = L;
   shake256(seedbuf, 2*SEEDBYTES + CRHBYTES, seedbuf, SEEDBYTES+2);
   rho = seedbuf;                              // Seed for matrix A
   rhoprime = rho + SEEDBYTES;                 // Seed for s1, s2
   key = rhoprime + CRHBYTES;                  // Seed for randomized signing
   ```

2. **Matrix Expansion** (line 38):
   - Expand matrix $A \in \mathbb{Z}_q^{K \times L}$ from `rho`
   - **Function**: [polyvec.c](ref/polyvec.c#L18-L24) `polyvec_matrix_expand()`
   - Each $A[i][j]$ is sampled as a polynomial via rejection sampling from a SHAKE stream

3. **Secret Vector Sampling** (line 41-42):
   - Sample `s1` ∈ $R_\eta^L$ (L vectors, small coefficients, $|\cdot| \le \eta$)
   - Sample `s2` ∈ $R_\eta^K$ (K vectors, small error term)
   - **Functions**: `polyvecl_uniform_eta()`, `polyveck_uniform_eta()`
   - Uses SHAKE256 with rejection sampling to sample coefficients in $[-\eta, \eta]$
   - **Why rejection sampling**: Ensures uniform distribution over small range within modular ring

4. **Public Key Computation** (line 45-51):
   - Compute $t = A \cdot s_1 + s_2$ (matrix-vector multiply in NTT domain)
   ```c
   s1hat = s1;
   polyvecl_ntt(&s1hat);                      // NTT(s1)
   polyvec_matrix_pointwise_montgomery(&t1, mat, &s1hat);  // A * NTT(s1)
   polyveck_reduce(&t1);
   polyveck_invntt_tomont(&t1);               // INTT(A * NTT(s1)) = A*s1
   polyveck_add(&t1, &t1, &s2);               // A*s1 + s2
   ```
   
5. **Rounding & Packing** (line 54-55):
   - Decompose $t$ into high bits $t_1$ and low bits $t_0$: $t = 2^D \cdot t_1 + t_0$
   - Use `polyveck_power2round()` which splits using $D = 13$
   - Pack public key: `pk = rho || t1` (SEEDBYTES + K*POLYT1_PACKEDBYTES)

6. **Secret Key Storage** (line 58-59):
   - Compute $tr = H(pk)$ via SHAKE256 (hash of public key for verification)
   - Pack secret key:
   ```c
   sk = rho || tr || key || t0 || s1 || s2
   ```
   - **Sizes** [params.h](ref/params.h#L68-L73):
     - Dilithium2: sk = 2560 bytes, pk = 1312 bytes

---

### 1.3 Signing Flow

**Location**: [sign.c](ref/sign.c#L73-L227) & [sign.c](ref/sign.c#L229-L264)  
**Functions**: 
- `crypto_sign_signature_internal()` — Core signing logic
- `crypto_sign_signature()` — API with context string support

**Algorithm** (using `crypto_sign_signature_internal`):

1. **Message Hashing** (line 108-114):
   ```c
   shake256_init(&state);
   shake256_absorb(&state, tr, TRBYTES);      // Hash of pk
   shake256_absorb(&state, pre, prelen);      // Context prefix
   shake256_absorb(&state, m, mlen);          // Message
   shake256_finalize(&state);
   shake256_squeeze(mu, CRHBYTES, &state);    // mu = H(tr, ctx, msg)
   ```
   **Why**: Ensures message binding; changes mu for any message change.

2. **Randomization Seed** (line 116-121):
   - Derive `rhoprime = H(key, rnd, mu)` using:
     - `key`: Secret deterministic seed
     - `rnd`: Random 32 bytes (or zeros for deterministic mode)
     - `mu`: Message hash
   - This controls randomness for the signing attempt

3. **Rejection-Sampled Signature Loop** (line 123-197):
   - **Loop label** `rej:` at line 123 — rejections are common (expect ~1-5 attempts per signature)

   **Step A: Sample masking vector**:
   ```c
   polyvecl_uniform_gamma1(&y, rhoprime, nonce++);
   ```
   - Sample $y \in R_{\gamma_1}^L$ where $\gamma_1 = 2^{17}$ (or $2^{19}$ for modes 3,5)
   - Large masking vector to hide $s_1$ and $s_2$

   **Step B: Compute unmasked signature**:
   ```c
   z = y;
   polyvecl_ntt(&z);
   polyvec_matrix_pointwise_montgomery(&w1, mat, &z);
   polyveck_reduce(&w1);
   polyveck_invntt_tomont(&w1);
   ```
   - Compute $w = A \cdot y$ (matrix-vector multiply in NTT domain)

   **Step C: Decompose and hash**:
   ```c
   polyveck_caddq(&w1);
   polyveck_decompose(&w1, &w0, &w1);
   polyveck_pack_w1(sig, &w1);
   
   shake256_init(&state);
   shake256_absorb(&state, mu, CRHBYTES);
   shake256_absorb(&state, sig, K*POLYW1_PACKEDBYTES);
   shake256_finalize(&state);
   shake256_squeeze(sig, CTILDEBYTES, &state);
   poly_challenge(&cp, sig);
   ```
   - Decompose $w = 2^{\gamma_2} w_1 + w_0$ (splits into high/low)
   - $c = H(mu, w_1) \in \{0,1\}^{256}$ with exactly $\tau = 39..60$ ones
   - $c$ is a polynomial with Hamming weight $\tau$ (Fiat-Shamir challenge)

   **Step D: Compute z = y + c*s1 and check bounds**:
   ```c
   polyvecl_pointwise_poly_montgomery(&z, &cp, &s1);
   polyvecl_invntt_tomont(&z);
   polyvecl_add(&z, &z, &y);
   polyvecl_reduce(&z);
   if(polyvecl_chknorm(&z, GAMMA1 - BETA))
     goto rej;
   ```
   - $z = y + c \cdot s_1$
   - Check: $\|z\|_\infty < \gamma_1 - \beta$ (ensures no information leakage)
   - If violation: **reject and retry** with new $y$ (line 123)

   **Step E: Compute hints for correction**:
   ```c
   polyveck_pointwise_poly_montgomery(&h, &cp, &s2);
   polyveck_invntt_tomont(&h);
   polyveck_sub(&w0, &w0, &h);
   polyveck_reduce(&w0);
   if(polyveck_chknorm(&w0, GAMMA2 - BETA))
     goto rej;
   
   polyveck_pointwise_poly_montgomery(&h, &cp, &t0);
   polyveck_invntt_tomont(&h);
   polyveck_reduce(&h);
   if(polyveck_chknorm(&h, GAMMA2))
     goto rej;
   
   polyveck_add(&w0, &w0, &h);
   n = polyveck_make_hint(&h, &w0, &w1);
   if(n > OMEGA)
     goto rej;
   ```
   - Check bounds on $w_0$ adjustments
   - Compute hints `h` that help verify correct decomposition
   - Reject if too many hints needed (line 204)

4. **Pack Signature** (line 207):
   ```c
   pack_sig(sig, sig, &z, &h);
   ```
   - Output: `sig = c || z || h` 
   - Fixed size: CRYPTO_BYTES = 2420 bytes (Dilithium2)

**Rejection Sampling Rationale**:
- Dilithium uses **rejection sampling** to ensure signatures don't leak information about secrets
- Computing $z = y + c \cdot s_1$ requires checking that the result doesn't reveal the secret
- If bounds are violated, restart with fresh randomness
- This is **essential for security** — allows deterministic or randomized variants

**Deterministic vs. Randomized**:
- **Hedged mode** (default, `DILITHIUM_RANDOMIZED_SIGNING` in [config.h](ref/config.h)):
  - Sample random `rnd` before signing
  - Provides protection even if signing key is compromised
  
- **Deterministic mode** (undefine macro):
  - `rnd = 0`, signature is deterministic given message
  - Slightly faster, but less robust

---

### 1.4 Verification Flow

**Location**: [sign.c](ref/sign.c#L279-L375)  
**Functions**: 
- `crypto_sign_verify_internal()` — Core verification
- `crypto_sign_verify()` — API with context support

**Algorithm**:

1. **Preconditions** (line 302-307):
   - Check signature length is exactly CRYPTO_BYTES
   - Unpack signature to extract $c$, $z$, $h$
   - Verify $\|z\|_\infty < \gamma_1 - \beta$ (same bound check as during signing)

2. **Message Hashing** (line 310-318):
   ```c
   shake256(mu, TRBYTES, pk, CRYPTO_PUBLICKEYBYTES);  // tr = H(pk)
   shake256_init(&state);
   shake256_absorb(&state, mu, TRBYTES);
   shake256_absorb(&state, pre, prelen);
   shake256_absorb(&state, m, mlen);
   shake256_finalize(&state);
   shake256_squeeze(mu, CRHBYTES, &state);
   ```
   - Recompute $\mu = H(H(pk), ctx, msg)$ — must match what signer computed

3. **Signature Equation Verification** (line 321-336):
   ```c
   poly_challenge(&cp, c);
   polyvec_matrix_expand(mat, rho);
   
   polyvecl_ntt(&z);
   polyvec_matrix_pointwise_montgomery(&w1, mat, &z);
   
   poly_ntt(&cp);
   polyveck_shiftl(&t1);
   polyveck_ntt(&t1);
   polyveck_pointwise_poly_montgomery(&t1, &cp, &t1);
   
   polyveck_sub(&w1, &w1, &t1);
   polyveck_reduce(&w1);
   polyveck_invntt_tomont(&w1);
   ```
   - Compute: $w_1' = A \cdot z - c \cdot 2^D \cdot t_1 \pmod{q}$
   - This verifies the signature equation: $A \cdot z = w + c \cdot t$ (approximately)

4. **Hint-Based Reconstruction** (line 339-345):
   ```c
   polyveck_caddq(&w1);
   polyveck_use_hint(&w1, &w1, &h);
   polyveck_pack_w1(buf, &w1);
   ```
   - Use hints `h` to recover the original high bits $w_1$
   - Reconstruct what the high bits of $w$ should be

5. **Challenge Reconstruction** (line 347-352):
   ```c
   shake256_init(&state);
   shake256_absorb(&state, mu, CRHBYTES);
   shake256_absorb(&state, buf, K*POLYW1_PACKEDBYTES);
   shake256_finalize(&state);
   shake256_squeeze(c2, CTILDEBYTES, &state);
   ```
   - Recompute challenge: $c' = H(\mu, w_1)$

6. **Acceptance** (line 353-355):
   ```c
   for(i = 0; i < CTILDEBYTES; ++i)
     if(c[i] != c2[i])
       return -1;
   return 0;
   ```
   - Accept if $c = c'$, reject otherwise

**Why This Works**:
- If signature is valid, verifier's computed $w_1'$ matches the signer's $w_1$ (up to hint corrections)
- This allows recomputing the challenge $c'$
- If any bit of the signature is corrupted, $c' \neq c$ and verification fails
- The construction ensures **deterministic verification** (no randomness needed)

---

### 1.5 Core Algorithm: NTT (Number-Theoretic Transform)

**Location**: [ntt.h](ref/ntt.h), [ntt.c](ref/ntt.c), [ntt.S](avx2/ntt.S) (assembly)

**Purpose**: Efficient polynomial multiplication in the ring.

**Mathematics**:
- NTT is a DFT variant over $\mathbb{Z}_q$ using a primitive $256^{th}$ root of unity
- Converts coefficient form → evaluation form in $O(N \log N)$ time
- Point-wise multiplication in evaluation form → cyclic convolution in coefficient form
- INTT converts back

**Use in Sign**:
- Polynomial matrix $A$ is kept in NTT form
- Secret vectors $s_1, s_2$ transformed to NTT for fast multiplication
- Challenge polynomial $c$ in NTT form for pointwise products
- Example from signing (line 135-140):
  ```c
  polyvecl_ntt(&z);      // z_hat = NTT(z)
  polyvec_matrix_pointwise_montgomery(&w1, mat, &z);  // w1_hat = A_hat * z_hat
  polyveck_invntt_tomont(&w1);                         // w1 = INTT(w1_hat)
  ```

**Montgomery Arithmetic**: 
- Uses Montgomery multiplication to avoid expensive modular reduction
- Coefficients stored in Montgomery form: $\bar{a} = a \cdot 2^{32} \pmod{q}$
- Allows fast $\bar{a} \bar{b} \to \overline{a \cdot b}$ without division

---

### 1.6 Rejection Sampling Details

**Why**: Dilithium's security proof requires that signatures don't leak side-channel information about secrets.

**Location**: Multiple rejection points in [sign.c](ref/sign.c#L73-L227):

1. **Line 167-170** — $z$ bounds check:
   ```c
   if(polyvecl_chknorm(&z, GAMMA1 - BETA))
     goto rej;
   ```
   - $\|z\|_\infty < \gamma_1 - \beta$ ensures $z$ doesn't compress information about $s_1$
   
2. **Line 182-186** — $w_0$ correction bounds:
   ```c
   if(polyveck_chknorm(&w0, GAMMA2 - BETA))
     goto rej;
   ```
   - After subtracting $c \cdot s_2$, low bits must still be bounded

3. **Line 189-194** — Hint count limit:
   ```c
   n = polyveck_make_hint(&h, &w0, &w1);
   if(n > OMEGA)
     goto rej;
   ```
   - Too many hints indicate bad luck; retry

**Expected Rejection Rate**: ~1-5 attempts per signature (parameter-dependent).

---

## Task 2: Running & Testing Dilithium

### 2.1 Build Instructions

**Reference Implementation**:
```bash
cd /home/lucifer/projects/crypto/dilithium/ref
make clean
make              # Builds all test programs
make shared       # Builds shared libraries
make speed        # Builds cycle-counting benchmarks
```

**Output**:
- `test/test_dilithium2/3/5` — Functional correctness tests (10,000 sign-verify cycles)
- `test/test_vectors2/3/5` — NIST test vector verification
- `test/test_speed2/3/5` — Cycle counts (requires PMC setup for accuracy)

**AVX2 Optimized**:
```bash
cd /home/lucifer/projects/crypto/dilithium/avx2
make              # Requires -mavx2 compiler support
```

---

### 2.2 Test Execution & Output

**Functional Test** (Dilithium2 parameter set):

```bash
$ ./test/test_dilithium2
CRYPTO_PUBLICKEYBYTES = 1312
CRYPTO_SECRETKEYBYTES = 2560
CRYPTO_BYTES = 2420
[Exit code 0]
```

**What's tested**:
- 10,000 iterations of: keygen → sign → verify
- Random 59-byte messages with 14-byte context
- Deliberately corrupted signatures to ensure rejection
- Success if all 10,000 pass

**Output Format**:
- Exits with code 0 if all tests pass
- Prints key/signature byte sizes
- Exits with -1 if any verification fails or forgery succeeds

**Test Vector Program** (Deterministic):
```bash
$ ./test/test_vectors2
[Generates 48-byte seed]
[Prints matrix A, secret s1, masking y, etc.]
[Verifies against reference test vectors from NIST]
```

---

### 2.3 API Usage Example

**Header**: [ref/api.h](ref/api.h)

```c
#include "api.h"
#include "randombytes.h"
#include <stdio.h>

int main(void) {
  uint8_t pk[CRYPTO_PUBLICKEYBYTES];
  uint8_t sk[CRYPTO_SECRETKEYBYTES];
  uint8_t m[100];
  uint8_t sig[CRYPTO_BYTES];
  size_t siglen;
  uint8_t ctx[32];
  
  // 1. Generate keypair
  crypto_sign_keypair(pk, sk);
  
  // 2. Sign message with context
  randombytes(m, 100);
  crypto_sign_signature(sig, &siglen, m, 100, ctx, 32, sk);
  
  // 3. Verify signature
  if (crypto_sign_verify(sig, siglen, m, 100, ctx, 32, pk) == 0) {
    printf("Signature valid!\n");
  } else {
    printf("Signature invalid!\n");
  }
  
  return 0;
}
```

**API Functions** [api.h](ref/api.h):

| Function | Purpose | Context |
|----------|---------|---------|
| `crypto_sign_keypair(pk, sk)` | Generate keypair | Both modes |
| `crypto_sign_signature(sig, siglen, m, mlen, ctx, ctxlen, sk)` | Sign with context | Signature only |
| `crypto_sign_verify(sig, siglen, m, mlen, ctx, ctxlen, pk)` | Verify signature | Signature only |
| `crypto_sign(sm, smlen, m, mlen, ctx, ctxlen, sk)` | Sign (returns sig \|\| msg) | Combined |
| `crypto_sign_open(m, mlen, sm, smlen, ctx, ctxlen, pk)` | Verify and extract msg | Combined |

**Context String**:
- Optional, up to 255 bytes
- Separates signatures for different protocols/applications
- Essential for security when using same key across contexts
- Example: `"WireGuard_v1"` vs `"Signal_v3"`

---

### 2.4 Parameter Set Sizes

All three modes use the same **signature size formula**:
$$\text{CRYPTO\_BYTES} = \text{CTILDEBYTES} + L \cdot \text{POLYZ\_PACKEDBYTES} + \text{POLYVECH\_PACKEDBYTES}$$

**Dilithium2** (128-bit security):
```
Public Key:   1,312 bytes  = 32 (seed ρ) + 4×320 (t₁)
Secret Key:   2,560 bytes  = 32 + 64 + 32 + 4×416 + 4×96 + 4×96
Signature:    2,420 bytes  = 32 (c) + 4×576 (z) + 85 (hints h)
```

**Dilithium3** (192-bit security):
```
Public Key:   1,952 bytes  = 32 + 6×320
Secret Key:   4,032 bytes  = 32 + 64 + 32 + 6×416 + 5×128 + 6×128
Signature:    3,309 bytes  = 48 (c) + 5×640 (z) + 141 (hints h)
```

**Dilithium5** (256-bit security):
```
Public Key:   2,592 bytes  = 32 + 8×320
Secret Key:   4,896 bytes  = 32 + 64 + 32 + 8×416 + 7×128 + 8×128
Signature:    4,627 bytes  = 64 (c) + 7×640 (z) + 201 (hints h)
```

---

### 2.5 Runtime Characteristics

**Timing** (Rough estimates from reference implementation):
- **Key Generation**: ~100,000 cycles (Dilithium2)
- **Signing**: ~3,000,000 cycles (includes ~1-5 rejection attempts)
- **Verification**: ~1,000,000 cycles

**Memory**:
- Stack: ~30-40 KB (mostly polynomial workspace)
- Heap: None required (can be compiled for embedded systems)

**Deterministic vs. Hedged Modes** [config.h](ref/config.h):
- Hedged (randomized): Secure against key compromise, slight overhead
- Deterministic: No RNG needed, perfectly reproducible signatures

---

### 2.6 Reference vs. AVX2 Comparison

| Property | Reference | AVX2 |
|----------|-----------|------|
| **Speed** | Baseline (~1x) | ~3-4x faster |
| **Portability** | Universal | x86-64 only, needs -mavx2 |
| **Code readability** | High | Low (assembly) |
| **Code size** | ~5 KB | ~15 KB (includes .S files) |
| **NTT** | C loops | Vectorized 256-bit operations |
| **Polynomial multiply** | Montgomery reduction | Vectorized MMX |

**AVX2 Optimizations**:
- [f1600x4.S](avx2/f1600x4.S) — 4-way parallelized Keccak
- [ntt.S](avx2/ntt.S) — Vectorized NTT (4 polynomials at once)
- [pointwise.S](avx2/pointwise.S) — SIMD polynomial multiplication

---

## Summary: Code-to-Algorithm Mapping

| Algorithm Step | Source Location | Key Functions |
|---|---|---|
| **Keygen: Seed expansion** | [sign.c:31-35](ref/sign.c#L31-L35) | `shake256()` |
| **Keygen: Matrix expansion** | [polyvec.c:18-24](ref/polyvec.c#L18-L24) | `polyvec_matrix_expand()`, `poly_uniform()` |
| **Keygen: Secret sampling** | [sign.c:41-42](ref/sign.c#L41-L42) | `polyvecl_uniform_eta()`, rejection sampling |
| **Keygen: t = A·s₁ + s₂** | [sign.c:45-51](ref/sign.c#L45-L51) | `poly_ntt()`, `polyvec_matrix_pointwise_montgomery()` |
| **Keygen: Rounding** | [sign.c:54-55](ref/sign.c#L54-L55) | `polyveck_power2round()` |
| **Signing: Message hash** | [sign.c:108-114](ref/sign.c#L108-L114) | `shake256()` XOF |
| **Signing: w = A·y** | [sign.c:135-140](ref/sign.c#L135-L140) | NTT-based matrix multiply |
| **Signing: Challenge** | [sign.c:145-155](ref/sign.c#L145-L155) | `poly_challenge()`, Hamming weight $\tau$ |
| **Signing: Rejection checks** | [sign.c:167-204](ref/sign.c#L167-L204) | `chknorm()`, goto rej loops |
| **Verify: Sig equation** | [sign.c:321-336](ref/sign.c#L321-L336) | Matrix multiply, NTT inverse |
| **Verify: Challenge check** | [sign.c:347-355](ref/sign.c#L347-L355) | `poly_challenge()`, byte-by-byte compare |

---

**File Organization**:
- `sign.c/h` — Top-level keygen, sign, verify APIs
- `packing.c/h` — Binary serialization (coefficients → bytes)
- `poly.c/h` — Single polynomial operations (add, multiply, reduce)
- `polyvec.c/h` — Vector/matrix operations (collections of polynomials)
- `ntt.c/ntt.S` — Fast Fourier transform for polynomial multiply
- `reduce.c/h` — Modular arithmetic utilities
- `rounding.c/h` — Power-of-2 rounding (decompose, power2round)
- `symmetric-shake.c` — SHAKE256 XOF and hash interface
- `randombytes.c/h` — Random number generation interface
