# PQC Handshake Implementation Plan

## WireGuard-Go → ML-KEM-768 (Kyber) + Dilithium2

> **Target files:** `noise_protocol.go`, `pqc_types.go`, `pqc_helpers.go`  
> **Dependencies:** `github.com/cloudflare/circl/kem/kyber/kyber768`, `github.com/cloudflare/circl/sign/dilithium/mode2`  
> **Context for agent:** The existing Noise_IKpsk2 protocol (X25519 DH-based) is being fully replaced with a 2-message PQC handshake. Do NOT attempt to preserve DH logic. The new handshake uses ML-KEM-768 for key encapsulation. All types are already defined in `pqc_types.go`; all KDF helpers are in `pqc_helpers.go`.

---
## Assumptions:
- Use KEM static public keys to uniquely identify peers
- precomputedStaticStatic removal: Ensure all references to `precomputedStaticStatic` in `handshake.go` and peer setup are removed
- MAC1 continue to hash full Kyber pubkey bytes directly
- Dilithium signature authenticates initiator identity: responder MUST verify initiation signature using preconfigured peer Dilithium public key.

## Dilithium Integration

- `Device.staticIdentity` now carries both Kyber and Dilithium static keypairs.
- `PQCMessageInitiation` now includes `Signature DilithiumSignatureBytes`.
- Initiator signs transcript hash after timestamp encryption.
- Responder verifies the signature after timestamp decryption and peer lookup by `StaticPub`.
- Handshake transcript additionally mixes the signature bytes once created/verified so response authentication is bound to signature presence.
- `Peer.handshake.remoteStaticDilithiumPub` must be configured (via peer setup / UAPI `dilithium_public_key`) before accepting initiations.

### Initiation message size update

```
PQCMessageInitiationSize = 4 + 4 + KyberPublicKeySize + KyberPublicKeySize +
                           KyberCiphertextSize + (tai64n.TimestampSize + poly1305.TagSize) +
                           DilithiumSignatureSize + blake2s.Size128*2
```

### New helper functions (`pqc_helpers.go`)

- `GenerateDilithiumKeypair()`
- `DilithiumSign(privkey *DilithiumPrivateKeyBytes, msg []byte) (DilithiumSignatureBytes, error)`
- `DilithiumVerify(pubkey *DilithiumPublicKeyBytes, msg []byte, sig *DilithiumSignatureBytes) bool`

### Protocol checks

- `ConsumePQCInitiation` rejects message if:
  - peer has no configured `remoteStaticDilithiumPub`
  - `DilithiumVerify(...)` fails for transcript hash and `msg.Signature`

## Sender Index Trust Model

- `Sender` in `PQCMessageInitiation` is **not trusted for peer identity**.
- Responder must resolve peer identity using `StaticPub` only, then treat `Sender` as session routing metadata.
- `Sender` becomes trusted only after successful transcript/authentication checks for that peer.
- `Receiver` in `PQCMessageResponse` remains index-table based and is trusted only when it resolves to an existing handshake in `handshakeInitiationCreated` state.

## 0. Orientation: What exists vs what changes

### What EXISTS and must NOT be changed


| File                | What to keep                                                                                                                                                                                                             |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `pqc_types.go`      | All type definitions: `KyberPublicKeyBytes`, `KyberPrivateKeyBytes`, `PQSharedSecret`, and all their methods (`IsZero`, `Equals`, `FromHex`, `ToHex`)                                                                    |
| `pqc_helpers.go`    | `HMAC1`, `HMAC2`, `KDF1`, `KDF2`, `KDF3`, `isZero`, `setZero` — untouched                                                                                                                                                |
| `noise_protocol.go` | `handshakeState` enum + `String()`, `MessageCookieReply` struct + marshal/unmarshal, `MessageTransport` struct, `BeginSymmetricSession()`, `ReceivedWithKeypair()`, all constants (`WGLabelMAC1`, `WGLabelCookie`, etc.) |

### What is REPLACED


| Old (Noise IKpsk2)                                                                                                                                      | New (PQC)                                                                                                                                                                                                                             |
| ------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `MessageInitiation` with `NoisePublicKey Ephemeral`, `Static`, `Timestamp`                                                                              | `PQCMessageInitiation` with `StaticPub KyberPublicKeyBytes`, `EphemeralPub KyberPublicKeyBytes`, `Ciphertext1 [KyberCiphertextSize]byte`, `Timestamp`                                                                                  |
| `MessageResponse` with `NoisePublicKey Ephemeral`, `Empty`                                                                                              | `PQCMessageResponse` with `Ciphertext2 [KyberCiphertextSize]byte`                                                                                                                                                                     |
| `Handshake` struct fields: `localEphemeral NoisePrivateKey`, `remoteStatic NoisePublicKey`, `remoteEphemeral NoisePublicKey`, `precomputedStaticStatic` | New fields: `localEphemeralPub KyberPublicKeyBytes`, `localEphemeralPriv KyberPrivateKeyBytes`, `remoteStaticKyberPub KyberPublicKeyBytes`, `remoteEphemeralKyberPub KyberPublicKeyBytes`, `ss1 PQSharedSecret`, `ss2 PQSharedSecret` |
| `CreateMessageInitiation` (X25519 ECDH-based)                                                                                                           | `CreatePQCInitiation` (KEM-based)                                                                                                                                                                                                     |
| `ConsumeMessageInitiation`                                                                                                                              | `ConsumePQCInitiation`                                                                                                                                                                                                                |
| `CreateMessageResponse`                                                                                                                                 | `CreatePQCResponse`                                                                                                                                                                                                                   |
| `ConsumeMessageResponse`                                                                                                                                | `ConsumePQCResponse`                                                                                                                                                                                                                  |
| `mixKey` with DH shared secret                                                                                                                          | `mixKey` with KEM shared secret (same KDF1 underneath, compatible)                                                                                                                                                                    |


---

## 1. Message Size Constants

**File:** `noise_protocol.go`

Replace the old message size constants block. The new sizes are determined by fixed PQC field sizes:

```
PQCMessageInitiationSize = 4             // Type (uint32)
                         + 4             // Sender (uint32)
                         + KyberPublicKeySize    // 1184 — initiator static KEM pubkey (peer identity hint)
                         + KyberPublicKeySize    // 1184 — initiator ephemeral KEM pubkey
                         + KyberCiphertextSize   // 1088 — ct1: encapsulation to responder static
                         + tai64n.TimestampSize + poly1305.TagSize  // encrypted timestamp (same as before)
                         + blake2s.Size128        // MAC1
                         + blake2s.Size128        // MAC2
                         = 4 + 4 + 1184 + 1184 + 1088 + (12 + 16) + 16 + 16 = 5524

PQCMessageResponseSize  = 4             // Type (uint32)
                        + 4             // Sender (uint32)
                        + 4             // Receiver (uint32)
                        + KyberCiphertextSize    // 1088 — ct2: encapsulation to initiator ephemeral
                        + poly1305.TagSize       // 16 — encrypted empty (transcript auth)
                        + blake2s.Size128        // MAC1
                        + blake2s.Size128        // MAC2
                        = 4 + 4 + 4 + 1088 + 16 + 16 + 16 = 1148

```

Define these as named constants:

```go
const (
    PQCMessageInitiationSize = 4 + 4 + KyberPublicKeySize + KyberPublicKeySize + KyberCiphertextSize +
                               tai64n.TimestampSize + poly1305.TagSize +
                               blake2s.Size128*2

    PQCMessageResponseSize   = 4 + 4 + 4 + KyberCiphertextSize +
                               poly1305.TagSize +
                               blake2s.Size128*2
)

```

---

## 2. New Message Structs

**File:** `noise_protocol.go`

Replace `MessageInitiation` and `MessageResponse` with:

```go
type PQCMessageInitiation struct {
    Type        uint32
    Sender      uint32
    StaticPub    KyberPublicKeyBytes                          // initiator static KEM pubkey for peer lookup
    EphemeralPub KyberPublicKeyBytes                          // initiator's ephemeral KEM pubkey (1184 bytes)
    Ciphertext1  [KyberCiphertextSize]byte                    // KEM encapsulation to responder's static pubkey
    Timestamp    [tai64n.TimestampSize + poly1305.TagSize]byte // encrypted timestamp for replay protection
    MAC1         [blake2s.Size128]byte
    MAC2         [blake2s.Size128]byte
}

type PQCMessageResponse struct {
    Type        uint32
    Sender      uint32
    Receiver    uint32
    Ciphertext2  [KyberCiphertextSize]byte                    // KEM encapsulation to initiator's ephemeral pubkey
    Empty        [poly1305.TagSize]byte                       // AEAD-encrypted empty payload for transcript auth
    MAC1         [blake2s.Size128]byte
    MAC2         [blake2s.Size128]byte
}

```

### 2a. Marshal/Unmarshal for PQCMessageInitiation

Write `marshal(b []byte) error` and `unmarshal(b []byte) error` methods.  
Pattern: check `len(b) != PQCMessageInitiationSize`, then sequential `binary.LittleEndian` + `copy` calls in field order.  
Offset tracking: use a running `off` variable (avoids the fragile nested `len()` arithmetic in the old code).

```go
func (msg *PQCMessageInitiation) marshal(b []byte) error {
    if len(b) != PQCMessageInitiationSize {
        return errMessageLengthMismatch
    }
    off := 0
    binary.LittleEndian.PutUint32(b[off:], msg.Type);   off += 4
    binary.LittleEndian.PutUint32(b[off:], msg.Sender); off += 4
    copy(b[off:], msg.StaticPub[:]);                     off += KyberPublicKeySize
    copy(b[off:], msg.EphemeralPub[:]);                  off += KyberPublicKeySize
    copy(b[off:], msg.Ciphertext1[:]);                   off += KyberCiphertextSize
    copy(b[off:], msg.Timestamp[:]);                     off += len(msg.Timestamp)
    copy(b[off:], msg.MAC1[:]);                          off += blake2s.Size128
    copy(b[off:], msg.MAC2[:])
    return nil
}
// unmarshal: mirror pattern, reading into fields

```

Do the same for `PQCMessageResponse`.

---

## 3. Updated Handshake Struct

**File:** `noise_protocol.go`

Replace the `Handshake` struct. Keep: `state`, `mutex`, `hash`, `chainKey`, `presharedKey`, `localIndex`, `remoteIndex`, `lastTimestamp`, `lastInitiationConsumption`, `lastSentHandshake`.

Replace DH-specific fields with:

```go
type Handshake struct {
    state                     handshakeState
    mutex                     sync.RWMutex
    hash                      [blake2s.Size]byte
    chainKey                  [blake2s.Size]byte
    presharedKey              NoisePresharedKey

    // PQC KEM fields
    localEphemeralPub         KyberPublicKeyBytes      // initiator's ephemeral KEM pubkey
    localEphemeralPriv        KyberPrivateKeyBytes     // initiator's ephemeral KEM privkey
    remoteStaticKyberPub      KyberPublicKeyBytes      // peer's long-term KEM pubkey
    remoteEphemeralKyberPub   KyberPublicKeyBytes      // initiator's ephemeral pubkey (stored by responder)

    // Intermediate shared secrets (zeroed after session key derivation)
    ss1                       PQSharedSecret           // from ct1 decapsulation
    ss2                       PQSharedSecret           // from ct2 decapsulation

    localIndex                uint32
    remoteIndex               uint32
    lastTimestamp             tai64n.Timestamp
    lastInitiationConsumption time.Time
    lastSentHandshake         time.Time
}

```

### 3a. Updated `Clear()` method

```go
func (h *Handshake) Clear() {
    setZero(h.localEphemeralPriv[:])
    setZero(h.localEphemeralPub[:])
    setZero(h.remoteEphemeralKyberPub[:])
    setZero(h.ss1[:])
    setZero(h.ss2[:])
    setZero(h.chainKey[:])
    setZero(h.hash[:])
    h.localIndex = 0
    h.state = handshakeZeroed
}

```

---

## 4. Add KEM Helper Functions to `pqc_helpers.go`

These wrap the `circl` library to match the byte-array types defined in `pqc_types.go`.

```go
import (
    "github.com/cloudflare/circl/kem/kyber/kyber768"
)

// GenerateKyberKeypair generates a fresh ML-KEM-768 keypair.
// Returns (pubkey, privkey, error).
func GenerateKyberKeypair() (KyberPublicKeyBytes, KyberPrivateKeyBytes, error)

// KyberEncapsulate encapsulates to recipientPub.
// Returns (ciphertext, sharedSecret, error).
// ciphertext is KyberCiphertextSize bytes; sharedSecret is SharedSecretSize bytes.
func KyberEncapsulate(recipientPub *KyberPublicKeyBytes) ([KyberCiphertextSize]byte, PQSharedSecret, error)

// KyberDecapsulate decapsulates ciphertext using privkey.
// Returns (sharedSecret, error).
func KyberDecapsulate(privkey *KyberPrivateKeyBytes, ciphertext *[KyberCiphertextSize]byte) (PQSharedSecret, error)

// DeriveSessionKey derives the final session key from ss1 and ss2.
// SessionKey = KDF2(ss1 || ss2) using the existing chainKey as salt.
// Returns (sendKey, recvKey) as [chacha20poly1305.KeySize]byte.
func DeriveSessionKeys(chainKey *[blake2s.Size]byte, ss1, ss2 *PQSharedSecret) (send, recv [chacha20poly1305.KeySize]byte)

```

**Implementation notes for** `DeriveSessionKeys`**:**

```go
func DeriveSessionKeys(chainKey *[blake2s.Size]byte, ss1, ss2 *PQSharedSecret) (send, recv [chacha20poly1305.KeySize]byte) {
    // Concatenate shared secrets
    var combined [SharedSecretSize * 2]byte
    copy(combined[:SharedSecretSize], ss1[:])
    copy(combined[SharedSecretSize:], ss2[:])
    defer setZero(combined[:])
    // Use existing KDF2 (HKDF with blake2s) — chainKey is the salt
    KDF2(&send, &recv, chainKey[:], combined[:])
    return
}

```

**Implementation note for** `KyberEncapsulate` **using circl:**

```go
func KyberEncapsulate(recipientPub *KyberPublicKeyBytes) ([KyberCiphertextSize]byte, PQSharedSecret, error) {
    scheme := kyber768.Scheme()
    pub, err := scheme.UnmarshalBinaryPublicKey(recipientPub[:])
    if err != nil {
        return [KyberCiphertextSize]byte{}, PQSharedSecret{}, err
    }
    ctBytes, ssBytes, err := scheme.Encapsulate(pub)
    // copy into fixed-size arrays and return
}

```

---

## 5. `CreatePQCInitiation` (replaces `CreateMessageInitiation`)

**File:** `noise_protocol.go`

**Signature:**

```go
func (device *Device) CreatePQCInitiation(peer *Peer) (*PQCMessageInitiation, error)

```

**Step-by-step logic:**

```
1. Lock: device.staticIdentity.RLock(), handshake.mutex.Lock()

2. Reset handshake transcript:
   handshake.hash     = InitialHash
   handshake.chainKey = InitialChainKey

3. Generate ephemeral KEM keypair:
   handshake.localEphemeralPub, handshake.localEphemeralPriv = GenerateKyberKeypair()

4. Mix static+ephemeral pubkeys into transcript:
   handshake.mixHash(handshake.remoteStaticKyberPub[:])  // responder static key context
   handshake.mixHash(msg.StaticPub[:])                   // initiator static key identity hint
   handshake.mixHash(handshake.localEphemeralPub[:])
   handshake.mixKey(handshake.localEphemeralPub[:])

5. Encapsulate to responder's static KEM pubkey:
   ct1, ss1 = KyberEncapsulate(&handshake.remoteStaticKyberPub)
   handshake.ss1 = ss1

6. Mix ct1 and ss1 into chain:
   handshake.mixHash(ct1[:])
   handshake.mixKey(ss1[:])

7. Encrypt timestamp (replay protection — same pattern as original):
   var key [chacha20poly1305.KeySize]byte
   KDF2(&handshake.chainKey, &key, handshake.chainKey[:], nil)
   timestamp := tai64n.Now()
   aead, _ := chacha20poly1305.New(key[:])
   aead.Seal(msg.Timestamp[:0], ZeroNonce[:], timestamp[:], handshake.hash[:])
   handshake.mixHash(msg.Timestamp[:])

8. Assign sender index:
   msg.Sender = device.indexTable.NewIndexForHandshake(peer, handshake)
   handshake.localIndex = msg.Sender

9. Build and return msg:
    msg = PQCMessageInitiation{
        Type:         MessageInitiationType,
        Sender:       handshake.localIndex,
        StaticPub:    device.staticIdentity.kyberPub,
        EphemeralPub: handshake.localEphemeralPub,
        Ciphertext1:  ct1,
        Timestamp:    <encrypted timestamp>,
    }
    // MAC1/MAC2 added by the send path (cookieChecker) — same as original

10. handshake.state = handshakeInitiationCreated

```

---

## 6. `ConsumePQCInitiation` (replaces `ConsumeMessageInitiation`)

**File:** `noise_protocol.go`

**Signature:**

```go
func (device *Device) ConsumePQCInitiation(msg *PQCMessageInitiation) *Peer

```

**Step-by-step logic:**

```
1. Guard: msg.Type != MessageInitiationType → return nil

2. Lock: device.staticIdentity.RLock()

3. Recompute transcript locally:
   mixHash(&hash, &InitialHash, <our static kyber pubkey>)
   mixHash(&hash, &hash, msg.StaticPub[:])
   mixHash(&hash, &hash, msg.EphemeralPub[:])
   mixKey(&chainKey, &InitialChainKey, msg.EphemeralPub[:])

4. Decapsulate ct1 using our static KEM privkey:
   ss1 = KyberDecapsulate(&device.staticIdentity.kyberPriv, &msg.Ciphertext1)
   mixHash(&hash, &hash, msg.Ciphertext1[:])
   mixKey(&chainKey, &chainKey, ss1[:])

5. Decrypt and validate timestamp:
   var key [chacha20poly1305.KeySize]byte
   KDF2(&chainKey, &key, chainKey[:], nil)
   aead, _ := chacha20poly1305.New(key[:])
   timestamp, err = aead.Open(nil, ZeroNonce[:], msg.Timestamp[:], hash[:])
   if err → return nil
   mixHash(&hash, &hash, msg.Timestamp[:])

6. Lookup peer by static KEM pubkey:
   peer = device.LookupPeer(msg.StaticPub)
   if peer == nil → return nil

7. Replay and flood check (same as original):
   replay := !timestamp.After(handshake.lastTimestamp)
   flood  := time.Since(handshake.lastInitiationConsumption) <= HandshakeInitationRate
   if replay or flood → return nil

8. Update handshake state:
   handshake.mutex.Lock()
   handshake.hash                  = hash
   handshake.chainKey              = chainKey
   handshake.remoteIndex           = msg.Sender
   handshake.remoteEphemeralKyberPub = msg.EphemeralPub
   handshake.ss1                   = ss1
   handshake.lastTimestamp         = timestamp
   handshake.lastInitiationConsumption = time.Now()
   handshake.state                 = handshakeInitiationConsumed

9. Zero locals: setZero(ss1[:]), setZero(hash[:]), setZero(chainKey[:])

10. return peer

```

---

## 7. `CreatePQCResponse` (replaces `CreateMessageResponse`)

**File:** `noise_protocol.go`

**Signature:**

```go
func (device *Device) CreatePQCResponse(peer *Peer) (*PQCMessageResponse, error)

```

**Step-by-step logic:**

```
1. Guard: handshake.state != handshakeInitiationConsumed → error

2. Assign responder index (same as original):
   device.indexTable.Delete(handshake.localIndex)
   handshake.localIndex = device.indexTable.NewIndexForHandshake(peer, handshake)

3. Encapsulate to initiator's ephemeral KEM pubkey:
   ct2, ss2 = KyberEncapsulate(&handshake.remoteEphemeralKyberPub)
   handshake.ss2 = ss2

4. Mix ct2 and ss2 into chain:
   handshake.mixHash(ct2[:])
   handshake.mixKey(ss2[:])

5. Add preshared key (same KDF3 pattern as original):
   var tau [blake2s.Size]byte
   var key [chacha20poly1305.KeySize]byte
   KDF3(&handshake.chainKey, &tau, &key, handshake.chainKey[:], handshake.presharedKey[:])
   handshake.mixHash(tau[:])

6. Encrypt empty payload (transcript authentication):
   aead, _ := chacha20poly1305.New(key[:])
   aead.Seal(msg.Empty[:0], ZeroNonce[:], nil, handshake.hash[:])
   handshake.mixHash(msg.Empty[:])

7. Build msg:
   msg = PQCMessageResponse{
       Type:        MessageResponseType,
       Sender:      handshake.localIndex,
       Receiver:    handshake.remoteIndex,
       Ciphertext2: ct2,
       Empty:       msg.Empty,
   }

8. handshake.state = handshakeResponseCreated
9. Zero ss2: setZero(ss2[:])
10. return &msg

```

---

## 8. `ConsumePQCResponse` (replaces `ConsumeMessageResponse`)

**File:** `noise_protocol.go`

**Signature:**

```go
func (device *Device) ConsumePQCResponse(msg *PQCMessageResponse) *Peer

```

**Step-by-step logic:**

```
1. Guard: msg.Type != MessageResponseType → return nil

2. Lookup handshake by receiver index (same as original):
   lookup = device.indexTable.Lookup(msg.Receiver)
   handshake = lookup.handshake
   if handshake == nil → return nil

3. Inside ok := func() bool { ... }():
   a. Guard: handshake.state != handshakeInitiationCreated → false

   b. Decapsulate ct2 using our ephemeral KEM privkey:
      ss2 = KyberDecapsulate(&handshake.localEphemeralPriv, &msg.Ciphertext2)
      if err → false

   c. Mix ct2 and ss2 into chain:
      mixHash(&hash, &handshake.hash, msg.Ciphertext2[:])
      chainKey = handshake.chainKey
      mixKey(&chainKey, &chainKey, ss2[:])

   d. Add preshared key (same KDF3 as before):
      KDF3(&chainKey, &tau, &key, chainKey[:], handshake.presharedKey[:])
      mixHash(&hash, &hash, tau[:])

   e. Authenticate empty payload:
      aead, _ := chacha20poly1305.New(key[:])
      _, err = aead.Open(nil, ZeroNonce[:], msg.Empty[:], hash[:])
      if err → false
      mixHash(&hash, &hash, msg.Empty[:])

   f. Store ss2 on handshake:
      handshake.ss2 = ss2

   h. return true

4. if !ok → return nil

5. Update handshake state:
   handshake.mutex.Lock()
   handshake.hash      = hash
   handshake.chainKey  = chainKey
   handshake.remoteIndex = msg.Sender
   handshake.state     = handshakeResponseConsumed

6. Zero locals: setZero(ss2[:]), setZero(hash[:]), setZero(chainKey[:])
7. return lookup.peer

```

---

## 9. Update `BeginSymmetricSession`

**File:** `noise_protocol.go`

The existing `BeginSymmetricSession` derives session keys from `handshake.chainKey` using `KDF2(chainKey, nil)`. **This logic is preserved as-is** — the chainKey has been built up through PQC mixKey calls involving ss1 and ss2, so the final KDF2 still produces correct send/recv keys.

The only required change is zeroing the new PQC fields:

```go
// Add after existing setZero calls in BeginSymmetricSession:
setZero(handshake.localEphemeralPriv[:])
setZero(handshake.localEphemeralPub[:])
setZero(handshake.ss1[:])
setZero(handshake.ss2[:])

```

---

## 10. Static Identity Changes

**File:** `device.go` (or wherever `staticIdentity` is defined — do NOT edit `noise_protocol.go` for this)

The `staticIdentity` struct currently holds `privateKey NoisePrivateKey` and `publicKey NoisePublicKey`. Replace:

```go
type staticIdentity struct {
    sync.RWMutex
    kyberPriv    KyberPrivateKeyBytes     // NEW: ML-KEM-768 static private key
    kyberPub     KyberPublicKeyBytes      // NEW: ML-KEM-768 static public key
}

```

Add a `GenerateStaticPQCIdentity(device *Device) error` function that calls `GenerateKyberKeypair()` and populates the above fields.

---

## 11. Unit Tests — `pqc_helpers_test.go` (new file)


| Test name                         | What it tests                                                                                   |
| --------------------------------- | ----------------------------------------------------------------------------------------------- |
| `TestGenerateKyberKeypair`        | keypair is non-zero; pubkey size == `KyberPublicKeySize`; privkey size == `KyberPrivateKeySize` |
| `TestKyberEncapsulateDecapsulate` | `Encapsulate(pub)` → `ct`, `ss1`; `Decapsulate(priv, ct)` → `ss2`; assert `ss1 == ss2`          |
| `TestKyberEncapsulateWrongKey`    | Decapsulate with wrong privkey → shared secrets differ (KEM security)                           |
| `TestDeriveSessionKeys`           | Same (ss1, ss2, chainKey) → same (sendKey, recvKey); different ss2 → different keys             |
| `TestKDF1KDF2KDF3Deterministic`   | Same inputs → same outputs (regression)                                                         |
| `TestSetZero`                     | After `setZero`, all bytes are 0                                                                |
| `TestIsZero`                      | All-zero → true; one non-zero byte → false                                                      |


---

## 12. Unit Tests — `noise_protocol_pqc_test.go` (new file)


| Test name                                  | What it tests                                                                                                                                                                           |
| ------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `TestPQCMessageInitiationMarshalUnmarshal` | Round-trip: marshal → unmarshal → fields identical                                                                                                                                      |
| `TestPQCMessageResponseMarshalUnmarshal`   | Same for response                                                                                                                                                                       |
| `TestPQCMessageInitiationSizeMismatch`     | unmarshal with wrong-size buffer → `errMessageLengthMismatch`                                                                                                                           |
| `TestHandshakeClear`                       | After `Clear()`, all sensitive fields are zeroed; state == `handshakeZeroed`                                                                                                            |
| `TestCreateConsumePQCInitiation`           | Isolated: build a mock device pair, call `CreatePQCInitiation` on device A, call `ConsumePQCInitiation` on device B — assert state transitions and that B's `handshake.ss1` matches A's |
| `TestCreateConsumePQCResponse`             | After above, call `CreatePQCResponse` on B, `ConsumePQCResponse` on A — assert state transitions and ss2 match                                                                          |
| `TestHandshakeStateGuards`                 | Call `CreatePQCResponse` when state != `handshakeInitiationConsumed` → error; call `ConsumePQCResponse` wrong state → nil                                                               |
| `TestReplayProtection`                     | Same initiation message consumed twice → second returns nil                                                                                                                             |
| `TestFloodProtection`                      | Two initiations within `HandshakeInitationRate` → second rejected                                                                                                                       |


---

## 13. Integration Test — `handshake_integration_test.go` (new file)

**Test:** `TestFullPQCHandshake`

```
Setup:
  - Create deviceA (initiator) and deviceB (responder) with full PQC static identities
  - Register each as a peer on the other (exchange kyberPub)

Flow:
  1. msg1, err := deviceA.CreatePQCInitiation(peerB)
     assert err == nil
     assert deviceA.peerB.handshake.state == handshakeInitiationCreated

  2. peerFromB := deviceB.ConsumePQCInitiation(msg1)
     assert peerFromB != nil
     assert deviceB.peerA.handshake.state == handshakeInitiationConsumed

  3. msg2, err := deviceB.CreatePQCResponse(peerFromB)
     assert err == nil
     assert deviceB.peerA.handshake.state == handshakeResponseCreated

  4. peerFromA := deviceA.ConsumePQCResponse(msg2)
     assert peerFromA != nil
     assert deviceA.peerB.handshake.state == handshakeResponseConsumed

  5. err = peerB_onA.BeginSymmetricSession()
     err = peerA_onB.BeginSymmetricSession()
     assert both nil

Assertions:
  - deviceA.peerB.keypairs.current.send cipher == deviceB.peerA.keypairs.current.receive cipher
    (verify by encrypting a test plaintext on A's send cipher and decrypting on B's recv cipher)
  - Both handshakes are zeroed (state == handshakeZeroed, ss1/ss2 all-zero) after BeginSymmetricSession

```

**Test:** `TestFullPQCHandshakeWithPSK`  
Same as above but set `handshake.presharedKey` to a random 32-byte value on both sides before starting. Assert session keys still derive correctly.

**Test:** `TestHandshakeRejectionOnKEMFail`  
Run full flow but give responder wrong static Kyber pubkey — `ConsumePQCInitiation` will fail at decapsulation (wrong ss1 → AEAD auth fail on timestamp) → returns nil.

---

## 14. Implementation Order for Agent

Execute in this exact sequence to avoid broken build states:

```
1. pqc_helpers.go       — Add KyberEncapsulate, KyberDecapsulate, DeriveSessionKeys
2. pqc_types.go         — No changes needed (types already defined)
3. noise_protocol.go    — Add constants (Step 1)
4. noise_protocol.go    — Add PQCMessageInitiation + PQCMessageResponse structs + marshal/unmarshal (Steps 2, 2a)
5. noise_protocol.go    — Replace Handshake struct + update Clear() (Step 3, 3a)
6. noise_protocol.go    — Add CreatePQCInitiation (Step 5)
7. noise_protocol.go    — Add ConsumePQCInitiation (Step 6)
8. noise_protocol.go    — Add CreatePQCResponse (Step 7)
9. noise_protocol.go    — Add ConsumePQCResponse (Step 8)
10. noise_protocol.go   — Update BeginSymmetricSession (Step 9)
11. device.go           — Extend staticIdentity with PQC fields (Step 10)
12. pqc_helpers_test.go — All unit tests for helpers (Step 11)
13. noise_protocol_pqc_test.go — Unit tests for protocol (Step 12)
14. handshake_integration_test.go — Integration tests (Step 13)

```

After step 5, run `go build ./device/...` — the only expected errors are missing function references (`CreatePQCInitiation` etc.) which resolve in steps 6–10. Do not proceed to tests until the full build passes.

---

