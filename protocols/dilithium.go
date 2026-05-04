package protocols

import (
	"crypto"
	"crypto/rand"
	"log"

	"github.com/cloudflare/circl/sign/dilithium/mode3"
)

type DilithiumIdentity struct {
	PublicKey  []byte
	PrivateKey []byte
}

func NewDilithiumIdentity() (*DilithiumIdentity, error) {
	pub, priv, err := mode3.GenerateKey(rand.Reader)
	if err != nil {
		log.Print("error while generating Dilithium key:", err)
		return nil, err
	}

	pubBytes, err := pub.MarshalBinary()
	if err != nil {
		log.Print("error while marshaling public key:", err)
		return nil, err
	}

	privBytes, err := priv.MarshalBinary()
	if err != nil {
		log.Print("error while marshaling private key:", err)
		return nil, err
	}

	return &DilithiumIdentity{
		PublicKey:  pubBytes,
		PrivateKey: privBytes,
	}, nil
}

// Sign signs a message using Dilithium mode3
func (id *DilithiumIdentity) Sign(message []byte) ([]byte, error) {
	priv := new(mode3.PrivateKey)

	if err := priv.UnmarshalBinary(id.PrivateKey); err != nil {
		log.Print("error while unmarshaling private key:", err)
		return nil, err
	}

	signature, err := priv.Sign(rand.Reader, message, crypto.Hash(0))
	if err != nil {
		log.Print("error while signing message:", err)
		return nil, err
	}

	return signature, nil
}

func VerifyDilithium(pubBytes, message, signature []byte) (bool, error) {
	pub := new(mode3.PublicKey)

	if err := pub.UnmarshalBinary(pubBytes); err != nil {
		log.Print("error while unmarshaling public key:", err)
		return false, err
	}

	valid := mode3.Verify(pub, message, signature)
	return valid, nil
}

