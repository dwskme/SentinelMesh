package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/dwskme/sentinelmesh/proxy/internal/audit"
)

func main() {
	file := flag.String("file", "audit-data/audit.jsonl", "path to tamper-evident audit.jsonl ledger")
	flag.Parse()

	count, err := audit.VerifyFile(*file)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[FAIL] EU AI Act Art. 12 audit chain verification failed: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("[OK] Verified %d SHA-256 hash-chained audit events in %s (genesis-to-tip intact)\n", count, *file)
}
