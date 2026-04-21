package device

import (
	"testing"

	"golang.org/x/crypto/blake2s"
)

func TestGenerateKyberKeypair(t *testing.T) {
	pub, priv, err := GenerateKyberKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if isZero(pub[:]) || isZero(priv[:]) {
		t.Fatal("generated keypair should not be zero")
	}
}

func TestKyberEncapsulateDecapsulate(t *testing.T) {
	pub, priv, err := GenerateKyberKeypair()
	if err != nil {
		t.Fatal(err)
	}
	ct, ss1, err := KyberEncapsulate(&pub)
	if err != nil {
		t.Fatal(err)
	}
	ss2, err := KyberDecapsulate(&priv, &ct)
	if err != nil {
		t.Fatal(err)
	}
	if ss1 != ss2 {
		t.Fatal("shared secrets do not match")
	}
}

func TestDeriveSessionKeys(t *testing.T) {
	var ck [blake2s.Size]byte
	var ss1, ss2, ss2b PQSharedSecret
	for i := range ss1 {
		ss1[i] = byte(i + 1)
		ss2[i] = byte(i + 2)
		ss2b[i] = byte(i + 3)
	}
	aSend, aRecv := DeriveSessionKeys(&ck, &ss1, &ss2)
	bSend, bRecv := DeriveSessionKeys(&ck, &ss1, &ss2)
	cSend, cRecv := DeriveSessionKeys(&ck, &ss1, &ss2b)
	if aSend != bSend || aRecv != bRecv {
		t.Fatal("same input should derive same keys")
	}
	if aSend == cSend && aRecv == cRecv {
		t.Fatal("different secret should derive different keys")
	}
}

func TestDilithiumSignVerify(t *testing.T) {
	pub, priv, err := GenerateDilithiumKeypair()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("pqc-handshake-transcript")
	sig, err := DilithiumSign(&priv, msg)
	if err != nil {
		t.Fatal(err)
	}
	if !DilithiumVerify(&pub, msg, &sig) {
		t.Fatal("signature verification failed")
	}
	msg[0] ^= 0xff
	if DilithiumVerify(&pub, msg, &sig) {
		t.Fatal("verification should fail on tampered message")
	}
}
