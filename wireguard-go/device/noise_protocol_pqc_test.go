package device

import "testing"

func TestPQCMessageInitiationMarshalUnmarshal(t *testing.T) {
	var msg PQCMessageInitiation
	msg.Type = MessageInitiationType
	msg.Sender = 7
	msg.EphemeralPub[0] = 1
	msg.Ciphertext1[0] = 2
	msg.Timestamp[0] = 3
	msg.Signature[0] = 8
	msg.MAC1[0] = 4
	msg.MAC2[0] = 5

	buf := make([]byte, PQCMessageInitiationSize)
	if err := msg.marshal(buf); err != nil {
		t.Fatal(err)
	}
	var out PQCMessageInitiation
	if err := out.unmarshal(buf); err != nil {
		t.Fatal(err)
	}
	if out.Sender != msg.Sender || out.EphemeralPub[0] != 1 || out.Ciphertext1[0] != 2 || out.Signature[0] != 8 || out.MAC2[0] != 5 {
		t.Fatal("initiation marshal roundtrip mismatch")
	}
}

func TestPQCMessageResponseMarshalUnmarshal(t *testing.T) {
	var msg PQCMessageResponse
	msg.Type = MessageResponseType
	msg.Sender = 9
	msg.Receiver = 10
	msg.Ciphertext2[0] = 6
	msg.Empty[0] = 7

	buf := make([]byte, PQCMessageResponseSize)
	if err := msg.marshal(buf); err != nil {
		t.Fatal(err)
	}
	var out PQCMessageResponse
	if err := out.unmarshal(buf); err != nil {
		t.Fatal(err)
	}
	if out.Sender != msg.Sender || out.Receiver != msg.Receiver || out.Ciphertext2[0] != 6 {
		t.Fatal("response marshal roundtrip mismatch")
	}
}

func TestHandshakeClearPQC(t *testing.T) {
	var h Handshake
	h.localEphemeralPriv[0] = 1
	h.localEphemeralPub[0] = 1
	h.remoteEphemeralKyberPub[0] = 1
	h.remoteStaticDilithiumPub[0] = 1
	h.ss1[0] = 1
	h.ss2[0] = 1
	h.state = handshakeResponseConsumed
	h.Clear()
	if h.state != handshakeZeroed || h.localEphemeralPriv[0] != 0 || h.remoteStaticDilithiumPub[0] != 0 || h.ss2[0] != 0 {
		t.Fatal("handshake clear did not zero PQC fields")
	}
}
