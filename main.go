package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"log"

	"pqvpn/protocols"
)

func main() {

	fmt.Println("========================================")
	fmt.Println("     PQC WireGuard-Style Simulation")
	fmt.Println("========================================")

	// ------------------------------------
	// 1️⃣ Create Peers
	// ------------------------------------

	fmt.Println("\n[1] Initializing Peers...")

	initiatorKyber, err := protocols.NewKyberPeer()
	if err != nil {
		log.Fatal(err)
	}

	responderKyber, err := protocols.NewKyberPeer()
	if err != nil {
		log.Fatal(err)
	}

	initiatorID, err := protocols.NewDilithiumIdentity()
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println("Peers initialized successfully.")

	// ------------------------------------
	// 2️⃣ Key Agreement (Kyber)
	// ------------------------------------

	fmt.Println("\n[2] Performing Kyber Key Exchange...")

	ciphertext, sharedSecretInitiator, err :=
		initiatorKyber.Encapsulate(responderKyber.PublicKey)
	if err != nil {
		log.Fatal(err)
	}

	sharedSecretResponder, err :=
		responderKyber.Decapsulate(ciphertext)
	if err != nil {
		log.Fatal(err)
	}

	match := bytes.Equal(sharedSecretInitiator, sharedSecretResponder)

	fmt.Println("Ciphertext Size:", len(ciphertext), "bytes")
	fmt.Println("Shared Secret (Initiator):",
		hex.EncodeToString(sharedSecretInitiator[:16]), "...")

	fmt.Println("Shared Secret Match:", match)

	if !match {
		log.Println("Shared secrets do NOT match")
	}

	// ------------------------------------
	// 3️⃣ Authentication (Dilithium)
	// ------------------------------------

	fmt.Println("\n[3] Authenticating with Dilithium...")

	signature, err := initiatorID.Sign(sharedSecretInitiator)
	if err != nil {
		log.Fatal(err)
	}

	valid, err := protocols.VerifyDilithium(
		initiatorID.PublicKey,
		sharedSecretResponder,
		signature,
	)
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println("Signature Valid:", valid)

	if !valid {
		log.Fatal("Signature verification failed")
	}

	// ------------------------------------
	// 4️⃣ Encrypted Message Demo
	// ------------------------------------

	fmt.Println("\n[4] Encrypted Communication Demo")

	message := "Hello from PQ-VPN 🔐"
	fmt.Println("Original Message:", message)

	encrypted := xor([]byte(message), sharedSecretInitiator)
	fmt.Println("Encrypted (hex):", hex.EncodeToString(encrypted))

	decrypted := xor(encrypted, sharedSecretResponder)
	fmt.Println("Decrypted Message:", string(decrypted))

	// ------------------------------------
	// 5️⃣ Size Observations
	// ------------------------------------

	fmt.Println("\n--- Size Observations ---")
	fmt.Println("Kyber Public Key:", len(responderKyber.PublicKey), "bytes")
	fmt.Println("Kyber Ciphertext:", len(ciphertext), "bytes")
	fmt.Println("Shared Secret:", len(sharedSecretInitiator), "bytes")
	fmt.Println("Dilithium Public Key:", len(initiatorID.PublicKey), "bytes")
	fmt.Println("Dilithium Signature:", len(signature), "bytes")

	fmt.Println("\n========================================")
	fmt.Println(" Handshake Complete. Secure Channel Up.")
	fmt.Println("========================================")
}

// XOR demo encryption (NOT production safe)
func xor(data, key []byte) []byte {
	result := make([]byte, len(data))
	for i := range data {
		result[i] = data[i] ^ key[i%len(key)]
	}
	return result
}
