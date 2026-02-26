## Vision
- Upgrade wireguard-go to supprort Lattice Based Cryptography protocols like Kyber and Dilithium .
- Open Source Contribution	
## Target Audience
VPN users who use wireguard primarily

## Core Pillars
- Hybrid Key Exchange

    - Integrate CRYSTALS-Kyber alongside existing Curve25519 to establish session keys resistant to quantum attacks.
- Post-Quantum Authentication (Exploratory)

    - Investigate the feasibility of CRYSTALS-Dilithium for identity authentication and compare it with WireGuard’s existing static key model.
- Protocol Compatibility

    - Preserve WireGuard’s transport, routing, and TUN/TAP mechanisms, modifying only the cryptographic handshake layer.
## Constraints and current state
- Limited experience with Go (learning during development)
- Introductory-level cryptography knowledge
- Team-based, research-oriented academic project

## MVP 
- A *userspace VPN prototype*(dummy) based on wireguard-go supporting:
    - Hybrid post-quantum key exchange
    - Secure tunnel establishment
    - Encrypted packet transmission
- Demonstrated understanding of:
    - WireGuard’s Noise IK handshake
    - Key derivation and session establishment points
    - Where and how PQC primitives integrate

- Functional end-to-end tunnel on a local test network.
## Goals
- Deep understanding of VPN architecture and handshake protocols
- Practical experience integrating post-quantum cryptography
- Design and evaluation of a hybrid PQ-secure protocol

## TELOS
- TEch- Medium( new tech stack)
- Econ- high(exisitng open source )
- Legal - high
- Operational - med
- Scheduling - high
