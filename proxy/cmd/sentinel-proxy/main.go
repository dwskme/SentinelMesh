package main

import (
	"log"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/dwskme/sentinelmesh/proxy/internal/audit"
	"github.com/dwskme/sentinelmesh/proxy/internal/policy"
	"github.com/dwskme/sentinelmesh/proxy/internal/probeclient"
	"github.com/dwskme/sentinelmesh/proxy/internal/proxy"
)

func getenv(k, fallback string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return fallback
}

func main() {
	addr := getenv("SENTINEL_PROXY_ADDR", ":8080")
	upstream := getenv("SENTINEL_UPSTREAM_MCP_URL", "http://127.0.0.1:8090")
	auditPath := getenv("SENTINEL_AUDIT_LOG_PATH", "../audit-data/audit.jsonl")
	probeURL := getenv("SENTINEL_PROBE_URL", "http://127.0.0.1:8091/v1/score")
	probeMode := probeclient.Mode(getenv("SENTINEL_PROBE_MODE", "shadow"))
	timeoutMs, _ := strconv.Atoi(getenv("SENTINEL_PROBE_TIMEOUT_MS", "80"))
	threshold, _ := strconv.ParseFloat(getenv("SENTINEL_PROBE_THRESHOLD", "0.72"), 64)

	ledger, err := audit.OpenLedger(auditPath, nil)
	if err != nil {
		log.Fatalf("failed to open audit ledger: %v", err)
	}
	defer ledger.Close()

	eng := policy.NewLocalEngine()
	probe := probeclient.NewClient(probeURL, probeMode, time.Duration(timeoutMs)*time.Millisecond, threshold)

	h, err := proxy.NewHandler(upstream, eng, ledger, probe)
	if err != nil {
		log.Fatalf("failed to init proxy handler: %v", err)
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
	}
	log.Printf("SentinelMesh Layer 1 Go Proxy listening on %s -> upstream %s (probe_mode=%s)", addr, upstream, probeMode)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("server error: %v", err)
	}
}
