package protocols

import (
	"testing"
)

func TestDilithiumSignVerify(t *testing.T) {

	identity, err := NewDilithiumIdentity()
	if err != nil {
		t.Fatalf("failed to create identity: %v", err)
	}

	message := []byte("post-quantum test message")

	sig, err := identity.Sign(message)
	if err != nil {
		t.Fatalf("signing failed: %v", err)
	}

	valid, err := VerifyDilithium(identity.PublicKey, message, sig)
	if err != nil {
		t.Fatalf("verification error: %v", err)
	}

	if !valid {
		t.Fatal("signature should be valid")
	}
}

func TestDilithiumTamperedMessage(t *testing.T) {

	identity, _ := NewDilithiumIdentity()

	message := []byte("original message")
	sig, _ := identity.Sign(message)

	tampered := []byte("tampered message")

	valid, _ := VerifyDilithium(identity.PublicKey, tampered, sig)

	if valid {
		t.Fatal("verification should fail for tampered message")
	}
}

func TestDilithiumWrongPublicKey(t *testing.T) {

	identity1, _ := NewDilithiumIdentity()
	identity2, _ := NewDilithiumIdentity()

	message := []byte("identity isolation test")

	sig, _ := identity1.Sign(message)

	valid, _ := VerifyDilithium(identity2.PublicKey, message, sig)

	if valid {
		t.Fatal("verification should fail with wrong public key")
	}
}
