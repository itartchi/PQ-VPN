package main

import (
	"fmt"
	"log"
	"pqvpn/wireguard-go/device"
)

func main() {
	kPub, kPriv, err := device.GenerateKyberKeypair()
	if err != nil {
		log.Fatalf("Failed to generate Kyber keypair: %v", err)
	}

	dPub, dPriv, err := device.GenerateDilithiumKeypair()
	if err != nil {
		log.Fatalf("Failed to generate Dilithium keypair: %v", err)
	}

	fmt.Printf("KYBER_PRIVATE=%s\n", kPriv.ToHex())
	fmt.Printf("KYBER_PUBLIC=%s\n", kPub.ToHex())
	fmt.Printf("DILITHIUM_PRIVATE=%s\n", dPriv.ToHex())
	fmt.Printf("DILITHIUM_PUBLIC=%s\n", dPub.ToHex())
}
