package device

import (
    "crypto/subtle"
    "encoding/hex"
)

const (
    // ML-KEM-768
    KyberPublicKeySize   = 1184
    KyberPrivateKeySize  = 2400
    KyberCiphertextSize  = 1088

    // Dilithium Mode2
    DilithiumPublicKeySize   = 1312
    DilithiumPrivateKeySize  = 2528
    DilithiumSignatureSize   = 2420

    SharedSecretSize = 32
)

type (
    KyberPublicKeyBytes      [KyberPublicKeySize]byte
    KyberPrivateKeyBytes     [KyberPrivateKeySize]byte
    DilithiumPublicKeyBytes  [DilithiumPublicKeySize]byte
    DilithiumPrivateKeyBytes [DilithiumPrivateKeySize]byte
    DilithiumSignatureBytes  [DilithiumSignatureSize]byte
    PQSharedSecret           [SharedSecretSize]byte
)


func (key KyberPublicKeyBytes) IsZero() bool {
    var zero KyberPublicKeyBytes
    return key.Equals(zero)
}

func (key KyberPublicKeyBytes) Equals(tar KyberPublicKeyBytes) bool {
    return subtle.ConstantTimeCompare(key[:], tar[:]) == 1
}

func (key *KyberPublicKeyBytes) FromHex(src string) error {
    return loadExactHex(key[:], src)
}

func (key KyberPublicKeyBytes) ToHex() string {
    return hex.EncodeToString(key[:])
}


func (key KyberPrivateKeyBytes) IsZero() bool {
    var zero KyberPrivateKeyBytes
    return key.Equals(zero)
}

func (key KyberPrivateKeyBytes) Equals(tar KyberPrivateKeyBytes) bool {
    return subtle.ConstantTimeCompare(key[:], tar[:]) == 1
}

func (key *KyberPrivateKeyBytes) FromHex(src string) error {
    return loadExactHex(key[:], src)
}

func (key *KyberPrivateKeyBytes) FromMaybeZeroHex(src string) error {
    if err := loadExactHex(key[:], src); err != nil {
        return err
    }
    // no clamping needed for Kyber unlike Curve25519
    return nil
}

func (key KyberPrivateKeyBytes) ToHex() string {
    return hex.EncodeToString(key[:])
}

func (key DilithiumPublicKeyBytes) IsZero() bool {
    var zero DilithiumPublicKeyBytes
    return key.Equals(zero)
}

func (key DilithiumPublicKeyBytes) Equals(tar DilithiumPublicKeyBytes) bool {
    return subtle.ConstantTimeCompare(key[:], tar[:]) == 1
}

func (key *DilithiumPublicKeyBytes) FromHex(src string) error {
    return loadExactHex(key[:], src)
}

func (key DilithiumPublicKeyBytes) ToHex() string {
    return hex.EncodeToString(key[:])
}


func (key DilithiumPrivateKeyBytes) IsZero() bool {
    var zero DilithiumPrivateKeyBytes
    return key.Equals(zero)
}

func (key DilithiumPrivateKeyBytes) Equals(tar DilithiumPrivateKeyBytes) bool {
    return subtle.ConstantTimeCompare(key[:], tar[:]) == 1
}

func (key *DilithiumPrivateKeyBytes) FromHex(src string) error {
    return loadExactHex(key[:], src)
}

func (key *DilithiumPrivateKeyBytes) FromMaybeZeroHex(src string) error {
    if err := loadExactHex(key[:], src); err != nil {
        return err
    }
    return nil
}
func (key DilithiumPrivateKeyBytes) ToHex() string {
    return hex.EncodeToString(key[:])
}