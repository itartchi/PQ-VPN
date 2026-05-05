package device

import (
	"crypto/hmac"
	"crypto/subtle"
	"hash"

	"github.com/cloudflare/circl/kem/kyber/kyber768"
	"github.com/cloudflare/circl/sign/dilithium/mode2"
	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
)

/* KDF related functions.
 * HMAC-based Key Derivation Function (HKDF)
 * https://tools.ietf.org/html/rfc5869
 */

func HMAC1(sum *[blake2s.Size]byte, key, in0 []byte) {
	mac := hmac.New(func() hash.Hash {
		h, _ := blake2s.New256(nil)
		return h
	}, key)
	mac.Write(in0)
	mac.Sum(sum[:0])
}

func HMAC2(sum *[blake2s.Size]byte, key, in0, in1 []byte) {
	mac := hmac.New(func() hash.Hash {
		h, _ := blake2s.New256(nil)
		return h
	}, key)
	mac.Write(in0)
	mac.Write(in1)
	mac.Sum(sum[:0])
}

func KDF1(t0 *[blake2s.Size]byte, key, input []byte) {
	HMAC1(t0, key, input)
	HMAC1(t0, t0[:], []byte{0x1})
}

func KDF2(t0, t1 *[blake2s.Size]byte, key, input []byte) {
	var prk [blake2s.Size]byte
	HMAC1(&prk, key, input)
	HMAC1(t0, prk[:], []byte{0x1})
	HMAC2(t1, prk[:], t0[:], []byte{0x2})
	setZero(prk[:])
}

func KDF3(t0, t1, t2 *[blake2s.Size]byte, key, input []byte) {
	var prk [blake2s.Size]byte
	HMAC1(&prk, key, input)
	HMAC1(t0, prk[:], []byte{0x1})
	HMAC2(t1, prk[:], t0[:], []byte{0x2})
	HMAC2(t2, prk[:], t1[:], []byte{0x3})
	setZero(prk[:])
}

func isZero(val []byte) bool {
	acc := 1
	for _, b := range val {
		acc &= subtle.ConstantTimeByteEq(b, 0)
	}
	return acc == 1
}

/* This function is not used as pervasively as it should because this is mostly impossible in Go at the moment */
func setZero(arr []byte) {
	for i := range arr {
		arr[i] = 0
	}
}

func GenerateKyberKeypair() (KyberPublicKeyBytes, KyberPrivateKeyBytes, error) {
	var pubBytes KyberPublicKeyBytes
	var privBytes KyberPrivateKeyBytes

	scheme := kyber768.Scheme()
	pub, priv, err := scheme.GenerateKeyPair()
	if err != nil {
		return pubBytes, privBytes, err
	}
	pubRaw, err := pub.MarshalBinary()
	if err != nil {
		return pubBytes, privBytes, err
	}
	privRaw, err := priv.MarshalBinary()
	if err != nil {
		return pubBytes, privBytes, err
	}
	copy(pubBytes[:], pubRaw)
	copy(privBytes[:], privRaw)
	return pubBytes, privBytes, nil
}

// DeriveKyberPublicKey derives the correct ML-KEM-768 public key from an
// already-loaded private key. Unlike GenerateKyberKeypair, this does not
// produce a random keypair; it deterministically reconstructs the public key
// that belongs to sk.
func DeriveKyberPublicKey(sk *KyberPrivateKeyBytes) (KyberPublicKeyBytes, error) {
	var pubBytes KyberPublicKeyBytes
	scheme := kyber768.Scheme()
	priv, err := scheme.UnmarshalBinaryPrivateKey(sk[:])
	if err != nil {
		return pubBytes, err
	}
	pubRaw, err := priv.Public().MarshalBinary()
	if err != nil {
		return pubBytes, err
	}
	copy(pubBytes[:], pubRaw)
	return pubBytes, nil
}

func KyberEncapsulate(recipientPub *KyberPublicKeyBytes) ([KyberCiphertextSize]byte, PQSharedSecret, error) {
	var ct [KyberCiphertextSize]byte
	var ss PQSharedSecret

	scheme := kyber768.Scheme()
	pub, err := scheme.UnmarshalBinaryPublicKey(recipientPub[:])
	if err != nil {
		return ct, ss, err
	}
	ctRaw, ssRaw, err := scheme.Encapsulate(pub)
	if err != nil {
		return ct, ss, err
	}
	copy(ct[:], ctRaw)
	copy(ss[:], ssRaw)
	return ct, ss, nil
}

func KyberDecapsulate(privkey *KyberPrivateKeyBytes, ciphertext *[KyberCiphertextSize]byte) (PQSharedSecret, error) {
	var ss PQSharedSecret
	scheme := kyber768.Scheme()
	priv, err := scheme.UnmarshalBinaryPrivateKey(privkey[:])
	if err != nil {
		return ss, err
	}
	ssRaw, err := scheme.Decapsulate(priv, ciphertext[:])
	if err != nil {
		return ss, err
	}
	copy(ss[:], ssRaw)
	return ss, nil
}

func DeriveSessionKeys(chainKey *[blake2s.Size]byte, ss1, ss2 *PQSharedSecret) (send, recv [chacha20poly1305.KeySize]byte) {
	var combined [SharedSecretSize * 2]byte
	copy(combined[:SharedSecretSize], ss1[:])
	copy(combined[SharedSecretSize:], ss2[:])
	defer setZero(combined[:])
	KDF2(&send, &recv, chainKey[:], combined[:])
	return
}

func GenerateDilithiumKeypair() (DilithiumPublicKeyBytes, DilithiumPrivateKeyBytes, error) {
	var pubBytes DilithiumPublicKeyBytes
	var privBytes DilithiumPrivateKeyBytes

	pub, priv, err := mode2.GenerateKey(nil)
	if err != nil {
		return pubBytes, privBytes, err
	}
	copy(pubBytes[:], pub.Bytes())
	copy(privBytes[:], priv.Bytes())
	return pubBytes, privBytes, nil
}

// DeriveDilithiumPublicKey derives the correct Dilithium mode2 public key from
// an already-loaded private key. The public key is embedded inside the CIRCL
// PrivateKey struct, so this is a pure reconstruction with no randomness.
func DeriveDilithiumPublicKey(sk *DilithiumPrivateKeyBytes) (DilithiumPublicKeyBytes, error) {
	var pubBytes DilithiumPublicKeyBytes
	var priv mode2.PrivateKey
	if err := priv.UnmarshalBinary(sk[:]); err != nil {
		return pubBytes, err
	}
	pub := priv.Public().(*mode2.PublicKey)
	copy(pubBytes[:], pub.Bytes())
	return pubBytes, nil
}

func DilithiumSign(privkey *DilithiumPrivateKeyBytes, msg []byte) (DilithiumSignatureBytes, error) {
	var sig DilithiumSignatureBytes
	var priv mode2.PrivateKey
	if err := priv.UnmarshalBinary(privkey[:]); err != nil {
		return sig, err
	}
	mode2.SignTo(&priv, msg, sig[:])
	return sig, nil
}

func DilithiumVerify(pubkey *DilithiumPublicKeyBytes, msg []byte, sig *DilithiumSignatureBytes) bool {
	var pub mode2.PublicKey
	if err := pub.UnmarshalBinary(pubkey[:]); err != nil {
		return false
	}
	return mode2.Verify(&pub, msg, sig[:])
}
