/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/poly1305"

	"golang.zx2c4.com/wireguard/tai64n"
)

type handshakeState int

const (
	handshakeZeroed = handshakeState(iota)
	handshakeInitiationCreated
	handshakeInitiationConsumed
	handshakeResponseCreated
	handshakeResponseConsumed
)

func (hs handshakeState) String() string {
	switch hs {
	case handshakeZeroed:
		return "handshakeZeroed"
	case handshakeInitiationCreated:
		return "handshakeInitiationCreated"
	case handshakeInitiationConsumed:
		return "handshakeInitiationConsumed"
	case handshakeResponseCreated:
		return "handshakeResponseCreated"
	case handshakeResponseConsumed:
		return "handshakeResponseConsumed"
	default:
		return fmt.Sprintf("Handshake(UNKNOWN:%d)", int(hs))
	}
}

const (
	NoiseConstruction = "femtanyl"
	WGIdentifier      = "WireGuard v1 zx2c4 Jason@zx2c4.com"
	WGLabelMAC1       = "mac1----"
	WGLabelCookie     = "cookie--"
)

const (
	MessageInitiationType  = 1
	MessageResponseType    = 2
	MessageCookieReplyType = 3
	MessageTransportType   = 4
)

const (
	PQCMessageInitiationSize   = 4 + 4 + KyberPublicKeySize + KyberPublicKeySize + KyberCiphertextSize + tai64n.TimestampSize + poly1305.TagSize + DilithiumSignatureSize + blake2s.Size128*2
	PQCMessageResponseSize     = 4 + 4 + 4 + KyberCiphertextSize + poly1305.TagSize + blake2s.Size128*2
	MessageCookieReplySize     = 64                                            // size of cookie reply message
	MessageTransportHeaderSize = 16                                            // size of data preceding content in transport message
	MessageTransportSize       = MessageTransportHeaderSize + poly1305.TagSize // size of empty transport
	MessageKeepaliveSize       = MessageTransportSize                          // size of keepalive
	MessageHandshakeSize       = PQCMessageInitiationSize                      // size of largest handshake related message
)

const (
	MessageTransportOffsetReceiver = 4
	MessageTransportOffsetCounter  = 8
	MessageTransportOffsetContent  = 16
)

/* Type is an 8-bit field, followed by 3 nul bytes,
 * by marshalling the messages in little-endian byteorder
 * we can treat these as a 32-bit unsigned int (for now)
 *
 */

type PQCMessageInitiation struct {
	Type         uint32
	Sender       uint32
	StaticPub    KyberPublicKeyBytes
	EphemeralPub KyberPublicKeyBytes
	Ciphertext1  [KyberCiphertextSize]byte
	Timestamp    [tai64n.TimestampSize + poly1305.TagSize]byte
	Signature    DilithiumSignatureBytes
	MAC1         [blake2s.Size128]byte
	MAC2         [blake2s.Size128]byte
}

type PQCMessageResponse struct {
	Type        uint32
	Sender      uint32
	Receiver    uint32
	Ciphertext2 [KyberCiphertextSize]byte
	Empty       [poly1305.TagSize]byte
	MAC1        [blake2s.Size128]byte
	MAC2        [blake2s.Size128]byte
}

type MessageTransport struct {
	Type     uint32
	Receiver uint32
	Counter  uint64
	Content  []byte
}

type MessageCookieReply struct {
	Type     uint32
	Receiver uint32
	Nonce    [chacha20poly1305.NonceSizeX]byte
	Cookie   [blake2s.Size128 + poly1305.TagSize]byte
}

var errMessageLengthMismatch = errors.New("message length mismatch")

func (msg *PQCMessageInitiation) unmarshal(b []byte) error {
	if len(b) != PQCMessageInitiationSize {
		return errMessageLengthMismatch
	}
	off := 0
	msg.Type = binary.LittleEndian.Uint32(b[off:])
	off += 4
	msg.Sender = binary.LittleEndian.Uint32(b[off:])
	off += 4
	copy(msg.StaticPub[:], b[off:])
	off += KyberPublicKeySize
	copy(msg.EphemeralPub[:], b[off:])
	off += KyberPublicKeySize
	copy(msg.Ciphertext1[:], b[off:])
	off += KyberCiphertextSize
	copy(msg.Timestamp[:], b[off:])
	off += len(msg.Timestamp)
	copy(msg.Signature[:], b[off:])
	off += DilithiumSignatureSize
	copy(msg.MAC1[:], b[off:])
	off += blake2s.Size128
	copy(msg.MAC2[:], b[off:])
	return nil
}

func (msg *PQCMessageInitiation) marshal(b []byte) error {
	if len(b) != PQCMessageInitiationSize {
		return errMessageLengthMismatch
	}
	off := 0
	binary.LittleEndian.PutUint32(b[off:], msg.Type)
	off += 4
	binary.LittleEndian.PutUint32(b[off:], msg.Sender)
	off += 4
	copy(b[off:], msg.StaticPub[:])
	off += KyberPublicKeySize
	copy(b[off:], msg.EphemeralPub[:])
	off += KyberPublicKeySize
	copy(b[off:], msg.Ciphertext1[:])
	off += KyberCiphertextSize
	copy(b[off:], msg.Timestamp[:])
	off += len(msg.Timestamp)
	copy(b[off:], msg.Signature[:])
	off += DilithiumSignatureSize
	copy(b[off:], msg.MAC1[:])
	off += blake2s.Size128
	copy(b[off:], msg.MAC2[:])
	return nil
}

func (msg *PQCMessageResponse) unmarshal(b []byte) error {
	if len(b) != PQCMessageResponseSize {
		return errMessageLengthMismatch
	}
	off := 0
	msg.Type = binary.LittleEndian.Uint32(b[off:])
	off += 4
	msg.Sender = binary.LittleEndian.Uint32(b[off:])
	off += 4
	msg.Receiver = binary.LittleEndian.Uint32(b[off:])
	off += 4
	copy(msg.Ciphertext2[:], b[off:])
	off += KyberCiphertextSize
	copy(msg.Empty[:], b[off:])
	off += len(msg.Empty)
	copy(msg.MAC1[:], b[off:])
	off += blake2s.Size128
	copy(msg.MAC2[:], b[off:])
	return nil
}

func (msg *PQCMessageResponse) marshal(b []byte) error {
	if len(b) != PQCMessageResponseSize {
		return errMessageLengthMismatch
	}
	off := 0
	binary.LittleEndian.PutUint32(b[off:], msg.Type)
	off += 4
	binary.LittleEndian.PutUint32(b[off:], msg.Sender)
	off += 4
	binary.LittleEndian.PutUint32(b[off:], msg.Receiver)
	off += 4
	copy(b[off:], msg.Ciphertext2[:])
	off += KyberCiphertextSize
	copy(b[off:], msg.Empty[:])
	off += len(msg.Empty)
	copy(b[off:], msg.MAC1[:])
	off += blake2s.Size128
	copy(b[off:], msg.MAC2[:])
	return nil
}

func (msg *MessageCookieReply) unmarshal(b []byte) error {
	if len(b) != MessageCookieReplySize {
		return errMessageLengthMismatch
	}

	msg.Type = binary.LittleEndian.Uint32(b)
	msg.Receiver = binary.LittleEndian.Uint32(b[4:])
	copy(msg.Nonce[:], b[8:])
	copy(msg.Cookie[:], b[8+len(msg.Nonce):])

	return nil
}

func (msg *MessageCookieReply) marshal(b []byte) error {
	if len(b) != MessageCookieReplySize {
		return errMessageLengthMismatch
	}

	binary.LittleEndian.PutUint32(b, msg.Type)
	binary.LittleEndian.PutUint32(b[4:], msg.Receiver)
	copy(b[8:], msg.Nonce[:])
	copy(b[8+len(msg.Nonce):], msg.Cookie[:])

	return nil
}

type Handshake struct {
	state                     handshakeState
	mutex                     sync.RWMutex
	hash                      [blake2s.Size]byte
	chainKey                  [blake2s.Size]byte
	presharedKey              NoisePresharedKey
	localEphemeralPub         KyberPublicKeyBytes
	localEphemeralPriv        KyberPrivateKeyBytes
	remoteStaticKyberPub      KyberPublicKeyBytes
	remoteStaticDilithiumPub  DilithiumPublicKeyBytes
	remoteEphemeralKyberPub   KyberPublicKeyBytes
	ss1                       PQSharedSecret
	ss2                       PQSharedSecret
	localIndex                uint32
	remoteIndex               uint32
	lastTimestamp             tai64n.Timestamp
	lastInitiationConsumption time.Time
	lastSentHandshake         time.Time
}

var (
	InitialChainKey [blake2s.Size]byte
	InitialHash     [blake2s.Size]byte
	ZeroNonce       [chacha20poly1305.NonceSize]byte
)

func mixKey(dst, c *[blake2s.Size]byte, data []byte) {
	KDF1(dst, c[:], data)
}

func mixHash(dst, h *[blake2s.Size]byte, data []byte) {
	hash, _ := blake2s.New256(nil)
	hash.Write(h[:])
	hash.Write(data)
	hash.Sum(dst[:0])
	hash.Reset()
}

func (h *Handshake) Clear() {
	setZero(h.localEphemeralPriv[:])
	setZero(h.localEphemeralPub[:])
	setZero(h.remoteEphemeralKyberPub[:])
	setZero(h.remoteStaticDilithiumPub[:])
	setZero(h.ss1[:])
	setZero(h.ss2[:])
	setZero(h.chainKey[:])
	setZero(h.hash[:])
	h.localIndex = 0
	h.state = handshakeZeroed
}

func (h *Handshake) mixHash(data []byte) {
	mixHash(&h.hash, &h.hash, data)
}

func (h *Handshake) mixKey(data []byte) {
	mixKey(&h.chainKey, &h.chainKey, data)
}

/* Do basic precomputations
 */
func init() {
	InitialChainKey = blake2s.Sum256([]byte(NoiseConstruction))
	mixHash(&InitialHash, &InitialChainKey, []byte(WGIdentifier))
}

func (device *Device) CreatePQCInitiation(peer *Peer) (*PQCMessageInitiation, error) {
	device.staticIdentity.RLock()
	defer device.staticIdentity.RUnlock()

	handshake := &peer.handshake
	handshake.mutex.Lock()
	defer handshake.mutex.Unlock()

	handshake.hash = InitialHash
	handshake.chainKey = InitialChainKey
	var err error
	handshake.localEphemeralPub, handshake.localEphemeralPriv, err = GenerateKyberKeypair()
	if err != nil {
		return nil, err
	}
	handshake.mixHash(handshake.remoteStaticKyberPub[:])
	msg := PQCMessageInitiation{
		Type:         MessageInitiationType,
		StaticPub:    device.staticIdentity.kyberPub,
		EphemeralPub: handshake.localEphemeralPub,
	}
	handshake.mixHash(msg.StaticPub[:])
	handshake.mixHash(handshake.localEphemeralPub[:])
	handshake.mixKey(handshake.localEphemeralPub[:])
	ct1, ss1, err := KyberEncapsulate(&handshake.remoteStaticKyberPub)
	if err != nil {
		return nil, err
	}
	device.log.Verbosef("[PQC] ML-KEM-768 encapsulation complete — ciphertext size: %d bytes", len(ct1))
	handshake.ss1 = ss1
	handshake.mixHash(ct1[:])
	handshake.mixKey(ss1[:])
	msg.Ciphertext1 = ct1
	var key [chacha20poly1305.KeySize]byte
	KDF2(&handshake.chainKey, &key, handshake.chainKey[:], nil)
	aead, _ := chacha20poly1305.New(key[:])
	timestamp := tai64n.Now()
	aead.Seal(msg.Timestamp[:0], ZeroNonce[:], timestamp[:], handshake.hash[:])
	msg.Sender, err = device.indexTable.NewIndexForHandshake(peer, handshake)
	if err != nil {
		return nil, err
	}
	handshake.localIndex = msg.Sender
	handshake.mixHash(msg.Timestamp[:])
	msg.Signature, err = DilithiumSign(&device.staticIdentity.dilithiumPriv, handshake.hash[:])
	if err != nil {
		return nil, err
	}
	device.log.Verbosef("[PQC] Dilithium Mode2 signature generated — sig size: %d bytes", len(msg.Signature))
	handshake.mixHash(msg.Signature[:])
	handshake.state = handshakeInitiationCreated
	return &msg, nil
}

func (device *Device) ConsumePQCInitiation(msg *PQCMessageInitiation) *Peer {
	var (
		hash     [blake2s.Size]byte
		chainKey [blake2s.Size]byte
	)

	if msg.Type != MessageInitiationType {
		return nil
	}

	device.staticIdentity.RLock()
	defer device.staticIdentity.RUnlock()

	mixHash(&hash, &InitialHash, device.staticIdentity.kyberPub[:])
	mixHash(&hash, &hash, msg.StaticPub[:])
	mixHash(&hash, &hash, msg.EphemeralPub[:])
	mixKey(&chainKey, &InitialChainKey, msg.EphemeralPub[:])
	var key [chacha20poly1305.KeySize]byte
	ss1, err := KyberDecapsulate(&device.staticIdentity.kyberPriv, &msg.Ciphertext1)
	if err != nil {
		return nil
	}
	device.log.Verbosef("[PQC] ML-KEM-768 decapsulation complete — shared secret derived")
	mixHash(&hash, &hash, msg.Ciphertext1[:])
	mixKey(&chainKey, &chainKey, ss1[:])

	KDF2(&chainKey, &key, chainKey[:], nil)
	aead, _ := chacha20poly1305.New(key[:])
	var timestamp tai64n.Timestamp
	_, err = aead.Open(timestamp[:0], ZeroNonce[:], msg.Timestamp[:], hash[:])
	if err != nil {
		return nil
	}
	mixHash(&hash, &hash, msg.Timestamp[:])
	peer := device.LookupPeer(msg.StaticPub)
	if peer == nil || !peer.isRunning.Load() {
		return nil
	}

	handshake := &peer.handshake
	if handshake.remoteStaticDilithiumPub.IsZero() {
		return nil
	}
	if !DilithiumVerify(&handshake.remoteStaticDilithiumPub, hash[:], &msg.Signature) {
		return nil
	}
	device.log.Verbosef("[PQC] Dilithium Mode2 signature verified")
	mixHash(&hash, &hash, msg.Signature[:])

	handshake.mutex.RLock()

	// protect against replay & flood

	replay := !timestamp.After(handshake.lastTimestamp)
	flood := time.Since(handshake.lastInitiationConsumption) <= HandshakeInitationRate
	handshake.mutex.RUnlock()
	if replay {
		device.log.Verbosef("%v - ConsumePQCInitiation: handshake replay @ %v", peer, timestamp)
		return nil
	}
	if flood {
		device.log.Verbosef("%v - ConsumePQCInitiation: handshake flood", peer)
		return nil
	}

	// update handshake state

	handshake.mutex.Lock()

	handshake.hash = hash
	handshake.chainKey = chainKey
	handshake.remoteIndex = msg.Sender
	handshake.remoteEphemeralKyberPub = msg.EphemeralPub
	handshake.ss1 = ss1
	if timestamp.After(handshake.lastTimestamp) {
		handshake.lastTimestamp = timestamp
	}
	now := time.Now()
	if now.After(handshake.lastInitiationConsumption) {
		handshake.lastInitiationConsumption = now
	}
	handshake.state = handshakeInitiationConsumed

	handshake.mutex.Unlock()

	device.log.Verbosef("[PQC] Handshake received from peer: %s", hex.EncodeToString(msg.StaticPub[:4]))

	setZero(ss1[:])
	setZero(hash[:])
	setZero(chainKey[:])

	return peer
}

func (device *Device) CreatePQCResponse(peer *Peer) (*PQCMessageResponse, error) {
	handshake := &peer.handshake
	handshake.mutex.Lock()
	defer handshake.mutex.Unlock()

	if handshake.state != handshakeInitiationConsumed {
		return nil, errors.New("handshake initiation must be consumed first")
	}

	// assign index

	var err error
	device.indexTable.Delete(handshake.localIndex)
	handshake.localIndex, err = device.indexTable.NewIndexForHandshake(peer, handshake)
	if err != nil {
		return nil, err
	}

	var msg PQCMessageResponse
	msg.Type = MessageResponseType
	msg.Sender = handshake.localIndex
	msg.Receiver = handshake.remoteIndex

	ct2, ss2, err := KyberEncapsulate(&handshake.remoteEphemeralKyberPub)
	if err != nil {
		return nil, err
	}
	device.log.Verbosef("[PQC] ML-KEM-768 encapsulation complete (response) — ciphertext size: %d bytes", len(ct2))
	msg.Ciphertext2 = ct2
	handshake.ss2 = ss2
	handshake.mixHash(ct2[:])
	handshake.mixKey(ss2[:])

	// add preshared key

	var tau [blake2s.Size]byte
	var key [chacha20poly1305.KeySize]byte

	KDF3(
		&handshake.chainKey,
		&tau,
		&key,
		handshake.chainKey[:],
		handshake.presharedKey[:],
	)

	handshake.mixHash(tau[:])

	aead, _ := chacha20poly1305.New(key[:])
	aead.Seal(msg.Empty[:0], ZeroNonce[:], nil, handshake.hash[:])
	handshake.mixHash(msg.Empty[:])

	handshake.state = handshakeResponseCreated
	setZero(ss2[:])

	return &msg, nil
}

func (device *Device) ConsumePQCResponse(msg *PQCMessageResponse) *Peer {
	if msg.Type != MessageResponseType {
		return nil
	}

	// lookup handshake by receiver

	lookup := device.indexTable.Lookup(msg.Receiver)
	handshake := lookup.handshake
	if handshake == nil {
		return nil
	}

	var (
		hash     [blake2s.Size]byte
		chainKey [blake2s.Size]byte
	)

	ok := func() bool {
		// lock handshake state

		handshake.mutex.RLock()
		defer handshake.mutex.RUnlock()

		if handshake.state != handshakeInitiationCreated {
			return false
		}

		// lock private key for reading

		device.staticIdentity.RLock()
		defer device.staticIdentity.RUnlock()

		ss2, err := KyberDecapsulate(&handshake.localEphemeralPriv, &msg.Ciphertext2)
		if err != nil {
			return false
		}
		device.log.Verbosef("[PQC] ML-KEM-768 decapsulation complete (response received)")
		mixHash(&hash, &handshake.hash, msg.Ciphertext2[:])
		chainKey = handshake.chainKey
		mixKey(&chainKey, &chainKey, ss2[:])
		handshake.ss2 = ss2
		setZero(ss2[:])

		// add preshared key (psk)

		var tau [blake2s.Size]byte
		var key [chacha20poly1305.KeySize]byte
		KDF3(
			&chainKey,
			&tau,
			&key,
			chainKey[:],
			handshake.presharedKey[:],
		)
		mixHash(&hash, &hash, tau[:])

		// authenticate transcript

		aead, _ := chacha20poly1305.New(key[:])
		_, err = aead.Open(nil, ZeroNonce[:], msg.Empty[:], hash[:])
		if err != nil {
			return false
		}
		mixHash(&hash, &hash, msg.Empty[:])
		return true
	}()

	if !ok {
		return nil
	}

	// update handshake state

	handshake.mutex.Lock()

	handshake.hash = hash
	handshake.chainKey = chainKey
	handshake.remoteIndex = msg.Sender
	handshake.state = handshakeResponseConsumed

	handshake.mutex.Unlock()

	setZero(hash[:])
	setZero(chainKey[:])

	return lookup.peer
}

/* Derives a new keypair from the current handshake state
 *
 */
func (peer *Peer) BeginSymmetricSession() error {
	device := peer.device
	handshake := &peer.handshake
	handshake.mutex.Lock()
	defer handshake.mutex.Unlock()

	// derive keys

	var isInitiator bool
	var sendKey [chacha20poly1305.KeySize]byte
	var recvKey [chacha20poly1305.KeySize]byte

	if handshake.state == handshakeResponseConsumed {
		KDF2(
			&sendKey,
			&recvKey,
			handshake.chainKey[:],
			nil,
		)
		isInitiator = true
		device.log.Verbosef("[PQC] Session key derived via HKDF")
	} else if handshake.state == handshakeResponseCreated {
		KDF2(
			&recvKey,
			&sendKey,
			handshake.chainKey[:],
			nil,
		)
		isInitiator = false
		device.log.Verbosef("[PQC] Session key derived via HKDF")
	} else {
		return fmt.Errorf("invalid state for keypair derivation: %v", handshake.state)
	}

	// zero handshake

	setZero(handshake.chainKey[:])
	setZero(handshake.hash[:]) // Doesn't necessarily need to be zeroed. Could be used for something interesting down the line.
	setZero(handshake.localEphemeralPriv[:])
	setZero(handshake.localEphemeralPub[:])
	setZero(handshake.ss1[:])
	setZero(handshake.ss2[:])
	peer.handshake.state = handshakeZeroed

	// create AEAD instances

	keypair := new(Keypair)
	keypair.send, _ = chacha20poly1305.New(sendKey[:])
	keypair.receive, _ = chacha20poly1305.New(recvKey[:])

	setZero(sendKey[:])
	setZero(recvKey[:])

	keypair.created = time.Now()
	keypair.replayFilter.Reset()
	keypair.isInitiator = isInitiator
	keypair.localIndex = peer.handshake.localIndex
	keypair.remoteIndex = peer.handshake.remoteIndex

	// remap index

	device.indexTable.SwapIndexForKeypair(handshake.localIndex, keypair)
	handshake.localIndex = 0

	// rotate key pairs

	keypairs := &peer.keypairs
	keypairs.Lock()
	defer keypairs.Unlock()

	previous := keypairs.previous
	next := keypairs.next.Load()
	current := keypairs.current

	if isInitiator {
		if next != nil {
			keypairs.next.Store(nil)
			keypairs.previous = next
			device.DeleteKeypair(current)
		} else {
			keypairs.previous = current
		}
		device.DeleteKeypair(previous)
		keypairs.current = keypair
	} else {
		keypairs.next.Store(keypair)
		device.DeleteKeypair(next)
		keypairs.previous = nil
		device.DeleteKeypair(previous)
	}

	return nil
}

func (peer *Peer) ReceivedWithKeypair(receivedKeypair *Keypair) bool {
	keypairs := &peer.keypairs

	if keypairs.next.Load() != receivedKeypair {
		return false
	}
	keypairs.Lock()
	defer keypairs.Unlock()
	if keypairs.next.Load() != receivedKeypair {
		return false
	}
	old := keypairs.previous
	keypairs.previous = keypairs.current
	peer.device.DeleteKeypair(old)
	keypairs.current = keypairs.next.Load()
	keypairs.next.Store(nil)
	return true
}
