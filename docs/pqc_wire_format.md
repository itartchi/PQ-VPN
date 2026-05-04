# PQC Handshake Wire Format

This document describes the layout of the post-quantum hybrid handshake packets used in this implementation of WireGuard-Go.

## Handshake Messages

The handshake consists of two messages: an Initiation message from the client to the server, and a Response message from the server back to the client.

### Message 1: Initiation (Initiator -> Responder)

Total Size: **5944 bytes**

| Field | Offset | Size (Bytes) | Description |
|-------|--------|--------------|-------------|
| Type | 0 | 4 | Message type (1 for Initiation) |
| Sender | 4 | 4 | Sender's index (little-endian) |
| StaticPub | 8 | 1184 | ML-KEM-768 Static Public Key |
| EphemeralPub | 1192 | 1184 | ML-KEM-768 Ephemeral Public Key |
| Ciphertext1 | 2376 | 1088 | ML-KEM-768 Ciphertext (encapsulating SS1) |
| Timestamp | 3464 | 28 | Encrypted TAI64N timestamp + Poly1305 tag |
| Signature | 3492 | 2420 | Dilithium Mode2 Signature over the transcript |
| MAC1 | 5912 | 16 | Message authentication code 1 |
| MAC2 | 5928 | 16 | Message authentication code 2 |

### Message 2: Response (Responder -> Initiator)

Total Size: **1148 bytes**

| Field | Offset | Size (Bytes) | Description |
|-------|--------|--------------|-------------|
| Type | 0 | 4 | Message type (2 for Response) |
| Sender | 4 | 4 | Sender's index (little-endian) |
| Receiver | 8 | 4 | Receiver's index (little-endian) |
| Ciphertext2 | 12 | 1088 | ML-KEM-768 Ciphertext (encapsulating SS2) |
| Empty | 1100 | 16 | Encrypted empty buffer (Poly1305 tag) |
| MAC1 | 1116 | 16 | Message authentication code 1 |
| MAC2 | 1132 | 16 | Message authentication code 2 |

---

## Comparison with Standard WireGuard

The PQC hybrid scheme significantly increases the size of handshake messages due to the larger public keys and signatures required by post-quantum algorithms.

| Element | Standard (X25519) | PQC Hybrid (ML-KEM-768 + Dilithium2) |
|---------|-------------------|---------------------------------------|
| Ephemeral Public Key | 32 bytes | 1184 bytes |
| Ciphertext | N/A | 1088 bytes |
| Signature | N/A | 2420 bytes |
| **Initiation Message** | **148 bytes** | **5944 bytes** |
| **Response Message** | **92 bytes** | **1148 bytes** |

## Wireshark Filtering

To filter for these PQC handshake messages in Wireshark, use the following filter (assuming default UDP port 51820):

```
udp.port == 51820 && udp.length > 1000
```

Handshake messages can also be distinguished by the first 4 bytes:
- `01 00 00 00` for Initiation
- `02 00 00 00` for Response
