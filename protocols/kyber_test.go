package protocols

import (
	"bytes"
	"testing"
)

func TestKyberSharedSecretMatch(t *testing.T) {
	initiator, err := NewKyberPeer()
	if err != nil {
		t.Fatalf("failed to create initiator: %v", err)
	}

	responder, err := NewKyberPeer()
	if err != nil {
		t.Fatalf("failed to create responder: %v", err)
	}

	ct, ssInitiator, err := initiator.Encapsulate(responder.PublicKey)
	if err != nil {
		t.Fatalf("encapsulation failed: %v", err)
	}

	ssResponder, err := responder.Decapsulate(ct)
	if err != nil {
		t.Fatalf("decapsulation failed: %v", err)
	}

	if !bytes.Equal(ssInitiator, ssResponder) {
		t.Fatal("shared secrets do not match")
	}
}

func TestKyberTamperedCiphertext(t *testing.T) {
	initiator, err := NewKyberPeer()
	if err != nil {
		t.Fatalf("failed to create initiator: %v", err)
	}

	responder, err := NewKyberPeer()
	if err != nil {
		t.Fatalf("failed to create responder: %v", err)
	}

	ct, ssOriginal, err := initiator.Encapsulate(responder.PublicKey)
	if err != nil {
		t.Fatalf("encapsulation failed: %v", err)
	}

	// Make a copy before tampering
	tampered := make([]byte, len(ct))
	copy(tampered, ct)

	// Tamper with ciphertext
	tampered[0] ^= 0xFF

	ssTampered, err := responder.Decapsulate(tampered)
	if err != nil {
		t.Fatalf("decapsulation returned unexpected error: %v", err)
	}

	// In CCA-secure Kyber, tampered ciphertext should produce a DIFFERENT secret
	if bytes.Equal(ssOriginal, ssTampered) {
		t.Fatal("tampered ciphertext should not produce the same shared secret")
	}
}

func TestKyberDifferentPeers(t *testing.T) {
	initiator, err := NewKyberPeer()
	if err != nil {
		t.Fatalf("failed to create initiator: %v", err)
	}

	responder1, err := NewKyberPeer()
	if err != nil {
		t.Fatalf("failed to create responder1: %v", err)
	}

	responder2, err := NewKyberPeer()
	if err != nil {
		t.Fatalf("failed to create responder2: %v", err)
	}

	ct, ssInitiator, err := initiator.Encapsulate(responder1.PublicKey)
	if err != nil {
		t.Fatalf("encapsulation failed: %v", err)
	}

	ssWrong, err := responder2.Decapsulate(ct)
	if err != nil {
		t.Fatalf("decapsulation failed: %v", err)
	}

	// Different private key must not derive same secret
	if bytes.Equal(ssInitiator, ssWrong) {
		t.Fatal("different peer should not derive same shared secret")
	}
}

