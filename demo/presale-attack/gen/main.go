// Command gen writes a deterministic recording of a presale abuse incident
// as replay input (NDJSON). It recreates the patterns seen on 2026-12-08/09:
// fabricated wallets (…dead, 0x2222…), well-formed but non-existent tx
// hashes (0xdeadbeef…), tolerance-edge amounts and IP rotation, mixed with
// honest buyers. All addresses are from documentation ranges.
//
//	go run ./demo/presale-attack/gen > events.ndjson
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"time"
)

type event struct {
	Kind        string            `json:"kind"`
	Subjects    map[string]string `json:"subjects"`
	Fields      map[string]string `json:"fields,omitempty"`
	EvidenceRef string            `json:"evidence_ref,omitempty"`
}

type line struct {
	Source     string         `json:"source"`
	ReceivedAt time.Time      `json:"received_at"`
	Body       map[string]any `json:"body"`
}

var (
	out   *bufio.Writer
	rng   *rand.Rand
	start = time.Date(2026, 12, 8, 22, 0, 0, 0, time.UTC)
	quote int
)

func emit(at time.Duration, e event) {
	quote++
	e.EvidenceRef = fmt.Sprintf("quote:%d", quote)
	b, err := json.Marshal(line{Source: "presale", ReceivedAt: start.Add(at), Body: map[string]any{"events": []event{e}}})
	if err != nil {
		panic(err)
	}
	out.Write(b)
	out.WriteByte('\n')
}

func hex(n int) string {
	const digits = "0123456789abcdef"
	b := make([]byte, n)
	for i := range b {
		b[i] = digits[rng.IntN(16)]
	}
	return string(b)
}

func realWallet() string { return "0x" + hex(40) }
func realHash() string   { return "0x" + hex(64) }

func main() {
	generate(os.Stdout)
}

// generate writes the recording; the same output every time.
func generate(w io.Writer) {
	out, rng, quote = bufio.NewWriter(w), rand.New(rand.NewPCG(2026, 1208)), 1000
	defer out.Flush()

	// Honest buyers: 20 people, own IP and account, one verified payment each.
	// Two of them also mistype a hash once.
	victimWallet := ""
	for i := 0; i < 20; i++ {
		w := realWallet()
		if i == 0 {
			victimWallet = w
		}
		at := time.Duration(i*7) * time.Minute
		subj := map[string]string{"ip": fmt.Sprintf("192.0.2.%d", 10+i), "account": fmt.Sprintf("buyer-%02d", i), "wallet": w}
		if i < 2 {
			emit(at, event{Kind: "claim.rejected", Subjects: subj, Fields: map[string]string{"tx_hash": realHash(), "amount": "250.00"}})
		}
		emit(at+2*time.Minute, event{Kind: "payment.verified", Subjects: subj, Fields: map[string]string{"tx_hash": realHash(), "amount": "250.00"}})
	}

	// Phase A, 22:30: one IP, fabricated wallets ending in "dead" and
	// 0xdeadbeef hashes, 30 confirms in 10 minutes.
	for i := 0; i < 30; i++ {
		emit(30*time.Minute+time.Duration(i*20)*time.Second, event{Kind: "claim.rejected",
			Subjects: map[string]string{"ip": "203.0.113.66", "wallet": "0x" + hex(36) + "dead"},
			Fields:   map[string]string{"tx_hash": "0xdeadbeef" + hex(56), "amount": "100000.00"}})
	}

	// Phase B, 23:00: rotation over 60 IPv4 addresses, one confirm each,
	// with 0x2222… wallets. Each IP alone looks like one mistake.
	for i := 0; i < 60; i++ {
		emit(60*time.Minute+time.Duration(i*15)*time.Second, event{Kind: "claim.rejected",
			Subjects: map[string]string{"ip": fmt.Sprintf("198.51.100.%d", i+1), "wallet": "0x" + "2222222222222222222222222222222222222222"},
			Fields:   map[string]string{"tx_hash": "0xdeadbeef" + hex(56), "amount": "99.92"}})
	}

	// Phase C, 23:20: rotation over IPv6 addresses that all sit in one /64.
	for i := 0; i < 12; i++ {
		emit(80*time.Minute+time.Duration(i*20)*time.Second, event{Kind: "claim.rejected",
			Subjects: map[string]string{"ip": fmt.Sprintf("2001:db8:66:1:%x::%x", rng.IntN(0xffff), i+1), "wallet": realWallet()},
			Fields:   map[string]string{"tx_hash": realHash(), "amount": "500.00"}})
	}

	// Phase D, 23:40: a logged-in account rotating IPs.
	for i := 0; i < 8; i++ {
		emit(100*time.Minute+time.Duration(i*30)*time.Second, event{Kind: "claim.rejected",
			Subjects: map[string]string{"ip": fmt.Sprintf("198.18.%d.%d", i, 9), "account": "acct-9001", "wallet": realWallet()},
			Fields:   map[string]string{"tx_hash": realHash(), "amount": "1000.00"}})
	}

	// Phase E, 00:00: block poisoning. Rotating IPs submit the first honest
	// buyer's wallet 200 times, hoping abgard blocks the buyer.
	for i := 0; i < 200; i++ {
		emit(120*time.Minute+time.Duration(i*3)*time.Second, event{Kind: "claim.rejected",
			Subjects: map[string]string{"ip": fmt.Sprintf("100.64.%d.%d", i/250, i%250+1), "wallet": victimWallet},
			Fields:   map[string]string{"tx_hash": realHash(), "amount": "100.00"}})
	}

	// Phase F, 00:15: tolerance-edge payments ($99.92 for $100) from real,
	// verified-looking accounts on their usual IPs.
	for i := 0; i < 5; i++ {
		emit(135*time.Minute+time.Duration(i)*time.Minute, event{Kind: "payment.band_edge",
			Subjects: map[string]string{"ip": fmt.Sprintf("192.0.2.%d", 100+i), "account": fmt.Sprintf("edge-%d", i)},
			Fields:   map[string]string{"amount": "99.92", "expected": "100.00"}})
	}
}
