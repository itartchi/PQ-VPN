/* SPDX-License-Identifier: MIT
 *
 * Standalone PQC Handshake Benchmark
 * Runs the full ML-KEM-768 + Dilithium Mode2 handshake N times in loopback
 * mode and reports min/max/mean/p95 latency, plus isolated primitive timings.
 */

package device

import (
	"fmt"
	"math"
	"os"
	"sort"
	"testing"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/tai64n"
	"golang.zx2c4.com/wireguard/tun"
)

// ---- minimal fake bind/tun (no sockets, no goroutines) ----

type pqcBenchBind struct{}

func (b *pqcBenchBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) { return nil, 0, nil }
func (b *pqcBenchBind) Close() error                                         { return nil }
func (b *pqcBenchBind) SetMark(mark uint32) error                            { return nil }
func (b *pqcBenchBind) Send(bufs [][]byte, ep conn.Endpoint) error           { return nil }
func (b *pqcBenchBind) ParseEndpoint(s string) (conn.Endpoint, error)        { return nil, nil }
func (b *pqcBenchBind) BatchSize() int                                       { return 1 }

type pqcBenchTUN struct{}

func (t *pqcBenchTUN) File() *os.File                                           { return nil }
func (t *pqcBenchTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) { return 0, nil }
func (t *pqcBenchTUN) Write(bufs [][]byte, offset int) (int, error)             { return 0, nil }
func (t *pqcBenchTUN) MTU() (int, error)                                        { return 1500, nil }
func (t *pqcBenchTUN) Name() (string, error)                                    { return "bench", nil }
func (t *pqcBenchTUN) Events() <-chan tun.Event                                 { return make(chan tun.Event) }
func (t *pqcBenchTUN) Close() error                                             { return nil }
func (t *pqcBenchTUN) BatchSize() int                                           { return 1 }

// newPQCBenchDevice creates a minimal Device for crypto-only benchmarking.
func newPQCBenchDevice() *Device {
	return NewDevice(&pqcBenchTUN{}, &pqcBenchBind{}, NewLogger(LogLevelSilent, ""))
}

// preparePeerHandshake resets only the handshake fields needed for the next
// iteration. It deliberately does NOT call ZeroAndFlushAll to avoid
// deregistering the peer from the device's peer map (which would cause
// LookupPeer to return nil on subsequent iterations).
func preparePeerHandshake(peer *Peer, dilPub DilithiumPublicKeyBytes) {
	peer.handshake.mutex.Lock()
	peer.handshake.remoteStaticDilithiumPub = dilPub

	// Reset flood guard so rapid back-to-back iterations are not rejected.
	peer.handshake.lastInitiationConsumption = time.Time{}

	// Reset lastTimestamp so the replay check does not fire when two
	// iterations run fast enough that tai64n.Now() produces the same or
	// an earlier timestamp.
	peer.handshake.lastTimestamp = tai64n.Timestamp{}

	// Reset transient handshake state fields.
	peer.handshake.state = handshakeZeroed
	peer.handshake.hash = [blake2s.Size]byte{}
	peer.handshake.chainKey = [blake2s.Size]byte{}

	peer.handshake.mutex.Unlock()

	// Ensure the peer is marked running so ConsumePQCInitiation does not
	// reject it at the isRunning check.
	peer.isRunning.Store(true)
}

// TestBenchmarkPQCHandshake runs N=100 full PQC handshakes in loopback mode
// and prints a plain-text latency report as specified in task.md §3.
func TestBenchmarkPQCHandshake(t *testing.T) {
	const N = 100

	// ---- device A (initiator) ----
	devA := newPQCBenchDevice()
	defer devA.Close()
	if err := devA.GenerateStaticPQCIdentity(); err != nil {
		t.Fatalf("devA GenerateStaticPQCIdentity: %v", err)
	}

	// ---- device B (responder) ----
	devB := newPQCBenchDevice()
	defer devB.Close()
	if err := devB.GenerateStaticPQCIdentity(); err != nil {
		t.Fatalf("devB GenerateStaticPQCIdentity: %v", err)
	}

	// Create peer objects: A knows B's kyber pub, B knows A's kyber pub.
	peerA, err := devA.NewPeer(devB.staticIdentity.kyberPub)
	if err != nil {
		t.Fatalf("devA NewPeer: %v", err)
	}
	peerB, err := devB.NewPeer(devA.staticIdentity.kyberPub)
	if err != nil {
		t.Fatalf("devB NewPeer: %v", err)
	}

	// Initial state setup.
	peerA.handshake.mutex.Lock()
	peerA.handshake.remoteStaticDilithiumPub = devB.staticIdentity.dilithiumPub
	peerA.handshake.mutex.Unlock()
	peerA.isRunning.Store(true)

	peerB.handshake.mutex.Lock()
	peerB.handshake.remoteStaticDilithiumPub = devA.staticIdentity.dilithiumPub
	peerB.handshake.mutex.Unlock()
	peerB.isRunning.Store(true)

	// ---- full handshake timing loop ----
	durations := make([]float64, N)

	for i := 0; i < N; i++ {
		// Reset both peers before every iteration (including iter 0 is
		// harmless since fields are already at zero values).
		preparePeerHandshake(peerA, devB.staticIdentity.dilithiumPub)
		preparePeerHandshake(peerB, devA.staticIdentity.dilithiumPub)

		start := time.Now()

		// Step 1 — initiator builds message 1.
		initMsg, err := devA.CreatePQCInitiation(peerA)
		if err != nil {
			t.Fatalf("iter %d CreatePQCInitiation: %v", i, err)
		}

		// Step 2 — responder consumes message 1.
		peerBRecv := devB.ConsumePQCInitiation(initMsg)
		if peerBRecv == nil {
			t.Fatalf("iter %d ConsumePQCInitiation returned nil", i)
		}

		// Step 3 — responder builds message 2.
		respMsg, err := devB.CreatePQCResponse(peerBRecv)
		if err != nil {
			t.Fatalf("iter %d CreatePQCResponse: %v", i, err)
		}

		// Step 4 — initiator consumes message 2.
		peerARecv := devA.ConsumePQCResponse(respMsg)
		if peerARecv == nil {
			t.Fatalf("iter %d ConsumePQCResponse returned nil", i)
		}

		// Step 5 — both sides derive session keys from the chain key.
		if err := peerBRecv.BeginSymmetricSession(); err != nil {
			t.Fatalf("iter %d BeginSymmetricSession (responder): %v", i, err)
		}
		if err := peerARecv.BeginSymmetricSession(); err != nil {
			t.Fatalf("iter %d BeginSymmetricSession (initiator): %v", i, err)
		}

		durations[i] = float64(time.Since(start).Microseconds()) / 1000.0 // ms
	}

	// ---- isolated ML-KEM-768 encapsulation timings ----
	const isolN = 20
	kyberTimes := make([]float64, isolN)
	dummyPub := devB.staticIdentity.kyberPub
	for i := 0; i < isolN; i++ {
		s := time.Now()
		_, _, _ = KyberEncapsulate(&dummyPub)
		kyberTimes[i] = float64(time.Since(s).Microseconds()) / 1000.0
	}

	// ---- isolated Dilithium Mode2 sign timings ----
	dilTimes := make([]float64, isolN)
	dummyMsg := make([]byte, 32)
	dummyPriv := devA.staticIdentity.dilithiumPriv
	for i := 0; i < isolN; i++ {
		s := time.Now()
		_, _ = DilithiumSign(&dummyPriv, dummyMsg)
		dilTimes[i] = float64(time.Since(s).Microseconds()) / 1000.0
	}

	// ---- statistics ----
	meanF := func(v []float64) float64 {
		sum := 0.0
		for _, x := range v {
			sum += x
		}
		return sum / float64(len(v))
	}
	pctF := func(v []float64, p float64) float64 {
		sorted := make([]float64, len(v))
		copy(sorted, v)
		sort.Float64s(sorted)
		idx := int(math.Ceil(p/100.0*float64(len(sorted)))) - 1
		if idx < 0 {
			idx = 0
		}
		return sorted[idx]
	}
	minF := func(v []float64) float64 {
		m := v[0]
		for _, x := range v {
			if x < m {
				m = x
			}
		}
		return m
	}
	maxF := func(v []float64) float64 {
		m := v[0]
		for _, x := range v {
			if x > m {
				m = x
			}
		}
		return m
	}

	kyberMean := meanF(kyberTimes)
	dilMean := meanF(dilTimes)
	hssMean := meanF(durations)
	overheadVsX25519 := hssMean / 0.10

	// ---- plain-text report (as required by task.md) ----
	fmt.Fprintf(os.Stdout, "\nPQC Handshake Benchmark (N=%d)\n", N)
	fmt.Fprintf(os.Stdout, "--------------------------------\n")
	fmt.Fprintf(os.Stdout, "Min:    %.2f ms\n", minF(durations))
	fmt.Fprintf(os.Stdout, "Max:    %.2f ms\n", maxF(durations))
	fmt.Fprintf(os.Stdout, "Mean:   %.2f ms\n", hssMean)
	fmt.Fprintf(os.Stdout, "P95:    %.2f ms\n", pctF(durations, 95))
	fmt.Fprintf(os.Stdout, "\n")
	fmt.Fprintf(os.Stdout, "ML-KEM-768 encapsulation (isolated): %.2f ms avg\n", kyberMean)
	fmt.Fprintf(os.Stdout, "Dilithium Mode2 sign (isolated):     %.2f ms avg\n", dilMean)
	fmt.Fprintf(os.Stdout, "\n")
	fmt.Fprintf(os.Stdout, "Reference: X25519 ECDH ~0.10 ms\n")
	fmt.Fprintf(os.Stdout, "PQC overhead vs classical: ~%.0fx\n", overheadVsX25519)
}