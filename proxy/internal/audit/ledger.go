package audit

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// GenesisHash is the fixed prev_hash for sequence 1 in the EU AI Act Art. 12 audit chain.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Event represents a single tamper-evident audit entry (EU AI Act Art. 12/14).
type Event struct {
	Seq             uint64   `json:"seq"`
	TimestampUTC    string   `json:"timestamp_utc"`
	RequestID       string   `json:"request_id"`
	ActorRole       string   `json:"actor_role"`
	ToolName        string   `json:"tool_name"`
	OPADecision     string   `json:"opa_decision"`     // "allow" | "deny"
	ScannerFindings []string `json:"scanner_findings"` // e.g. ["DE_IBAN:base64"]
	ProbeScore      float64  `json:"probe_score"`      // Layer 2 probability [0..1]
	ProbeMode       string   `json:"probe_mode"`       // "shadow" | "fail_closed" | "disabled"
	Action          string   `json:"action"`           // "forwarded" | "blocked_policy" | "blocked_scanner" | "blocked_probe"
	PrevHash        string   `json:"prev_hash"`
	EntryHash       string   `json:"entry_hash"`
}

// ComputeHash calculates H_n = SHA256(prev_hash || canonical_payload_without_entry_hash).
func ComputeHash(e Event) (string, error) {
	clone := e
	clone.EntryHash = ""
	canonical, err := json.Marshal(clone)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte(e.PrevHash))
	h.Write(canonical)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Ledger manages an append-only fsync'd JSONL hash chain and an optional async DB mirror.
type Ledger struct {
	mu       sync.Mutex
	file     *os.File
	seq      uint64
	lastHash string
	mirrorCh chan Event
}

// OpenLedger opens (or creates) an append-only audit.jsonl ledger and recovers the chain tip.
func OpenLedger(path string, onMirror func(Event)) (*Ledger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}

	seq := uint64(0)
	lastHash := GenesisHash

	if existing, err := os.Open(path); err == nil {
		sc := bufio.NewScanner(existing)
		for sc.Scan() {
			var ev Event
			if err := json.Unmarshal(sc.Bytes(), &ev); err == nil {
				seq = ev.Seq
				lastHash = ev.EntryHash
			}
		}
		_ = existing.Close()
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}

	l := &Ledger{
		file:     f,
		seq:      seq,
		lastHash: lastHash,
		mirrorCh: make(chan Event, 256),
	}

	if onMirror != nil {
		go func() {
			for ev := range l.mirrorCh {
				onMirror(ev)
			}
		}()
	}

	return l, nil
}

// Append writes a hash-chained event to disk with fsync and enqueues async Postgres mirroring.
func (l *Ledger) Append(ev Event) (Event, error) {
	l.mu.Lock()
	defer l.mu.Unlock()

	l.seq++
	ev.Seq = l.seq
	if ev.TimestampUTC == "" {
		ev.TimestampUTC = time.Now().UTC().Format(time.RFC3339Nano)
	}
	ev.PrevHash = l.lastHash

	hash, err := ComputeHash(ev)
	if err != nil {
		return Event{}, err
	}
	ev.EntryHash = hash

	line, err := json.Marshal(ev)
	if err != nil {
		return Event{}, err
	}
	if _, err := l.file.Write(append(line, '\n')); err != nil {
		return Event{}, err
	}
	if err := l.file.Sync(); err != nil {
		return Event{}, err
	}

	l.lastHash = ev.EntryHash

	// Non-blocking enqueue to keep hot path under 5 ms
	select {
	case l.mirrorCh <- ev:
	default:
	}

	return ev, nil
}

// Close flushes and closes the underlying file and async mirror worker.
func (l *Ledger) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	close(l.mirrorCh)
	return l.file.Close()
}

// VerifyFile cryptographically verifies every link from GenesisHash to the tip of audit.jsonl.
func VerifyFile(path string) (uint64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	expectedPrev := GenesisHash
	var expectedSeq uint64 = 1
	var count uint64

	for sc.Scan() {
		var ev Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			return count, fmt.Errorf("seq %d: invalid json: %w", expectedSeq, err)
		}
		if ev.Seq != expectedSeq {
			return count, fmt.Errorf("sequence gap: got %d, want %d", ev.Seq, expectedSeq)
		}
		if ev.PrevHash != expectedPrev {
			return count, fmt.Errorf("chain broken at seq %d: prev_hash mismatch", ev.Seq)
		}
		wantHash, err := ComputeHash(ev)
		if err != nil {
			return count, err
		}
		if ev.EntryHash != wantHash {
			return count, fmt.Errorf("tampering detected at seq %d: entry_hash mismatch", ev.Seq)
		}
		expectedPrev = ev.EntryHash
		expectedSeq++
		count++
	}
	if err := sc.Err(); err != nil {
		return count, err
	}
	if count == 0 {
		return 0, errors.New("audit ledger is empty")
	}
	return count, nil
}
