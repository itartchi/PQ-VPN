package protocols

import (
	"errors"
	"log"

	"github.com/cloudflare/circl/kem/kyber/kyber768"
)

type KyberPeer struct {
	PublicKey  []byte
	PrivateKey []byte
}

func NewKyberPeer() (*KyberPeer, error) {
	scheme := kyber768.Scheme()

	pub, priv, err := scheme.GenerateKeyPair()
	if err != nil {
		log.Print("error while generating key pair:", err)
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

	return &KyberPeer{
		PublicKey:  pubBytes,
		PrivateKey: privBytes,
	}, nil
}

func (p *KyberPeer) Encapsulate(peerPubBytes []byte) ([]byte, []byte, error) {
	scheme := kyber768.Scheme()

	peerPub, err := scheme.UnmarshalBinaryPublicKey(peerPubBytes)
	if err != nil {
		log.Print("error while unmarshaling public key:", err)
		return nil, nil, err
	}

	ct, ss, err := scheme.Encapsulate(peerPub)
	if err != nil {
		log.Print("error while encapsulating:", err)
		return nil, nil, err
	}

	return ct, ss, nil
}

func (p *KyberPeer) Decapsulate(ciphertext []byte) ([]byte, error) {
	scheme := kyber768.Scheme()

	priv, err := scheme.UnmarshalBinaryPrivateKey(p.PrivateKey)
	if err != nil {
		log.Print("error while unmarshaling private key:", err)
		return nil, err
	}

	if len(ciphertext) != scheme.CiphertextSize() {
		err := errors.New("invalid ciphertext size")
		log.Print(err)
		return nil, err
	}

	ss, err := scheme.Decapsulate(priv, ciphertext)
	if err != nil {
		log.Print("error during decapsulation:", err)
		return nil, err
	}

	return ss, nil
}

