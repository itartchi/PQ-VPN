/* SPDX-License-Identifier: MIT
 *
 * Copyright (C) 2017-2025 WireGuard LLC. All Rights Reserved.
 */

package device

import (
	"bytes"
	"testing"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tun/tuntest"
)

func randDevice(t *testing.T) *Device {
	tun := tuntest.NewChannelTUN()
	logger := NewLogger(LogLevelError, "")
	device := NewDevice(tun.TUN(), conn.NewDefaultBind(), logger)
	assertNil(t, device.GenerateStaticPQCIdentity())
	return device
}

func assertNil(t *testing.T, err error) {
	if err != nil {
		t.Fatal(err)
	}
}

func assertEqual(t *testing.T, a, b []byte) {
	if !bytes.Equal(a, b) {
		t.Fatal(a, "!=", b)
	}
}

func TestPQCSessionHandshake(t *testing.T) {
	dev1 := randDevice(t)
	dev2 := randDevice(t)

	defer dev1.Close()
	defer dev2.Close()

	peer1, err := dev2.NewPeer(dev1.staticIdentity.kyberPub)
	if err != nil {
		t.Fatal(err)
	}
	peer2, err := dev1.NewPeer(dev2.staticIdentity.kyberPub)
	if err != nil {
		t.Fatal(err)
	}
	peer1.handshake.remoteStaticDilithiumPub = dev1.staticIdentity.dilithiumPub
	peer2.handshake.remoteStaticDilithiumPub = dev2.staticIdentity.dilithiumPub

	peer1.Start()
	peer2.Start()

	t.Log("exchange initiation message")

	msg1, err := dev1.CreatePQCInitiation(peer2)
	assertNil(t, err)

	peer := dev2.ConsumePQCInitiation(msg1)
	if peer == nil {
		t.Fatal("handshake failed at initiation message")
	}

	assertEqual(
		t,
		peer1.handshake.chainKey[:],
		peer2.handshake.chainKey[:],
	)

	assertEqual(
		t,
		peer1.handshake.hash[:],
		peer2.handshake.hash[:],
	)

	// response message

	t.Log("exchange response message")

	msg2, err := dev2.CreatePQCResponse(peer1)
	assertNil(t, err)

	peer = dev1.ConsumePQCResponse(msg2)
	if peer == nil {
		t.Fatal("handshake failed at response message")
	}

	assertEqual(
		t,
		peer1.handshake.chainKey[:],
		peer2.handshake.chainKey[:],
	)

	assertEqual(
		t,
		peer1.handshake.hash[:],
		peer2.handshake.hash[:],
	)

	// key pairs

	t.Log("deriving keys")

	err = peer1.BeginSymmetricSession()
	if err != nil {
		t.Fatal("failed to derive keypair for peer 1", err)
	}

	err = peer2.BeginSymmetricSession()
	if err != nil {
		t.Fatal("failed to derive keypair for peer 2", err)
	}

	key1 := peer1.keypairs.next.Load()
	key2 := peer2.keypairs.current

	// encrypting / decryption test

	t.Log("test key pairs")

	func() {
		testMsg := []byte("wireguard test message 1")
		var err error
		var out []byte
		var nonce [12]byte
		out = key1.send.Seal(out, nonce[:], testMsg, nil)
		out, err = key2.receive.Open(out[:0], nonce[:], out, nil)
		assertNil(t, err)
		assertEqual(t, out, testMsg)
	}()

	func() {
		testMsg := []byte("wireguard test message 2")
		var err error
		var out []byte
		var nonce [12]byte
		out = key2.send.Seal(out, nonce[:], testMsg, nil)
		out, err = key1.receive.Open(out[:0], nonce[:], out, nil)
		assertNil(t, err)
		assertEqual(t, out, testMsg)
	}()
}

func TestPQCInitiationRejectsInvalidDilithiumSignature(t *testing.T) {
	dev1 := randDevice(t)
	dev2 := randDevice(t)
	defer dev1.Close()
	defer dev2.Close()

	peer1, err := dev2.NewPeer(dev1.staticIdentity.kyberPub)
	assertNil(t, err)
	peer2, err := dev1.NewPeer(dev2.staticIdentity.kyberPub)
	assertNil(t, err)
	peer1.handshake.remoteStaticDilithiumPub = dev1.staticIdentity.dilithiumPub
	peer2.handshake.remoteStaticDilithiumPub = dev2.staticIdentity.dilithiumPub
	peer1.Start()
	peer2.Start()

	msg, err := dev1.CreatePQCInitiation(peer2)
	assertNil(t, err)
	msg.Signature[0] ^= 0x01
	peer := dev2.ConsumePQCInitiation(msg)
	if peer != nil {
		t.Fatal("expected initiation to fail on bad signature")
	}
}
