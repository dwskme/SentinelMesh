package audit

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"sync"
)

// genesis is the prev-hash of the first entry.
const genesis = "0000000000000000000000000000000000000000000000000000000000000000"

// Entry is one audit line. Hash covers Prev and the decision fields.
type Entry struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
	Tool     string `json:"tool"`
	Host     string `json:"host"`
	Prev     string `json:"prev"`
	Hash     string `json:"hash"`
}

// Log appends hash-chained entries to a JSON-lines file.
type Log struct {
	mu   sync.Mutex
	f    *os.File
	last string
}

// Open opens (or creates) the audit file and resumes the chain from its last hash.
func Open(path string) (*Log, error) {
	last := genesis
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	if err == nil {
		sc := bufio.NewScanner(bytes.NewReader(data))
		for sc.Scan() {
			var e Entry
			if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
				return nil, err
			}
			last = e.Hash
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &Log{f: f, last: last}, nil
}

// Append writes one entry, chained to the previous hash, and fsyncs it.
func (l *Log) Append(decision, reason, tool, host string) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := Entry{Decision: decision, Reason: reason, Tool: tool, Host: host, Prev: l.last}
	e.Hash = computeHash(e)
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if _, err := l.f.Write(append(line, '\n')); err != nil {
		return err
	}
	if err := l.f.Sync(); err != nil {
		return err
	}
	l.last = e.Hash
	return nil
}

// Close closes the underlying file.
func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Close()
}

// Verify re-computes every hash and checks each link to the previous entry.
func Verify(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	prev := genesis
	sc := bufio.NewScanner(bytes.NewReader(data))
	line := 0
	for sc.Scan() {
		line++
		var e Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return fmt.Errorf("line %d: %w", line, err)
		}
		if e.Prev != prev {
			return fmt.Errorf("line %d: broken chain link", line)
		}
		if computeHash(e) != e.Hash {
			return fmt.Errorf("line %d: hash mismatch", line)
		}
		prev = e.Hash
	}
	return sc.Err()
}

// computeHash hashes the entry's content as canonical JSON, excluding Hash itself.
func computeHash(e Entry) string {
	e.Hash = ""
	payload, _ := json.Marshal(e)
	sum := sha256.Sum256(payload)
	return hex.EncodeToString(sum[:])
}
