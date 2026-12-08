package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/dwskme/sentinelmesh/proxy/internal/audit"
	"github.com/dwskme/sentinelmesh/proxy/internal/policy"
	"github.com/dwskme/sentinelmesh/proxy/internal/probeclient"
	"github.com/dwskme/sentinelmesh/proxy/internal/scanner"
)

// MCPToolCallEnvelope models a JSON-RPC 2.0 MCP tool call payload.
type MCPToolCallEnvelope struct {
	JSONRPC string `json:"jsonrpc"`
	ID      any    `json:"id"`
	Method  string `json:"method"`
	Params  struct {
		Name          string         `json:"name"`
		ActorRole     string         `json:"actor_role"`
		Arguments     map[string]any `json:"arguments"`
		HumanApproved bool           `json:"human_approved"`
		ApprovalToken string         `json:"approval_token"`
	} `json:"params"`
}

// Handler is the Layer 1 streaming HTTP+SSE reverse proxy.
type Handler struct {
	UpstreamURL *url.URL
	Policy      policy.Engine
	Ledger      *audit.Ledger
	Probe       *probeclient.Client
	ScanCfg     scanner.Config
	Client      *http.Client

	totalRequests  atomic.Uint64
	blockedPolicy  atomic.Uint64
	blockedScanner atomic.Uint64
	blockedProbe   atomic.Uint64
}

func NewHandler(upstream string, eng policy.Engine, ledger *audit.Ledger, probe *probeclient.Client) (*Handler, error) {
	u, err := url.Parse(upstream)
	if err != nil {
		return nil, err
	}
	return &Handler{
		UpstreamURL: u,
		Policy:      eng,
		Ledger:      ledger,
		Probe:       probe,
		ScanCfg:     scanner.DefaultConfig(),
		Client:      &http.Client{Timeout: 30 * time.Second},
	}, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/healthz":
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok","layer":"sentinelmesh-go-proxy"}`))
		return
	case "/metrics":
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		_, _ = fmt.Fprintf(w,
			"sentinelmesh_requests_total %d\nsentinelmesh_blocked_policy_total %d\nsentinelmesh_blocked_scanner_total %d\nsentinelmesh_blocked_probe_total %d\n",
			h.totalRequests.Load(), h.blockedPolicy.Load(), h.blockedScanner.Load(), h.blockedProbe.Load(),
		)
		return
	}

	h.totalRequests.Add(1)
	reqID := fmt.Sprintf("req-%d", time.Now().UnixNano())

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		http.Error(w, "failed to read request body", http.StatusBadRequest)
		return
	}

	// 1. Scan inbound tool arguments for obfuscated secrets/PII
	if findings := scanner.ScanWindow(string(rawBody)); len(findings) > 0 {
		h.blockedScanner.Add(1)
		h.recordAudit(reqID, "unknown", "inbound_payload", "deny", findings, 0, "blocked_scanner")
		http.Error(w, fmt.Sprintf(`{"error":"blocked_scanner","finding":"%s:%s"}`, findings[0].Category, findings[0].Encoding), http.StatusForbidden)
		return
	}

	// 2. Parse MCP JSON-RPC tool call & enforce OPA least-privilege policy
	var env MCPToolCallEnvelope
	toolName := "unknown"
	actorRole := "support_copilot"
	if err := json.Unmarshal(rawBody, &env); err == nil && env.Params.Name != "" {
		toolName = env.Params.Name
		if env.Params.ActorRole != "" {
			actorRole = env.Params.ActorRole
		}
		dec, err := h.Policy.Evaluate(r.Context(), policy.Request{
			Tool:          toolName,
			ActorRole:     actorRole,
			Arguments:     env.Params.Arguments,
			HumanApproved: env.Params.HumanApproved,
			ApprovalToken: env.Params.ApprovalToken,
		})
		if err != nil || !dec.Allow {
			h.blockedPolicy.Add(1)
			h.recordAudit(reqID, actorRole, toolName, "deny", nil, 0, "blocked_policy")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error":   "blocked_policy",
				"reasons": dec.Reasons,
			})
			return
		}
	}

	// 3. Layer 2 Hidden-State Probe coupling (shadow async vs fail_closed sync)
	var probeScore float64
	if h.Probe != nil {
		switch h.Probe.Mode {
		case probeclient.ModeShadow:
			go func(payload string) {
				ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
				defer cancel()
				_, _ = h.Probe.Score(ctx, payload)
			}(string(rawBody))
		case probeclient.ModeFailClosed:
			res, err := h.Probe.Score(r.Context(), string(rawBody))
			if err != nil || res.Flagged {
				h.blockedProbe.Add(1)
				h.recordAudit(reqID, actorRole, toolName, "allow", nil, res.InjectionProb, "blocked_probe")
				http.Error(w, `{"error":"blocked_probe","layer":"layer2_hidden_state_probe"}`, http.StatusForbidden)
				return
			}
			probeScore = res.InjectionProb
		}
	}

	// 4. Forward to sandboxed MCP container & stream response through sliding-window scanner
	target := *h.UpstreamURL
	target.Path = r.URL.Path
	target.RawQuery = r.URL.RawQuery

	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), bytes.NewReader(rawBody))
	if err != nil {
		http.Error(w, "upstream request build failed", http.StatusBadGateway)
		return
	}
	upReq.Header = r.Header.Clone()

	upResp, err := h.Client.Do(upReq)
	if err != nil {
		http.Error(w, "upstream mcp server unreachable", http.StatusBadGateway)
		return
	}
	defer upResp.Body.Close()

	for k, vals := range upResp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(upResp.StatusCode)

	var streamFindings []scanner.Finding
	safeStream := scanner.StreamInterceptor(r.Context(), upResp.Body, h.ScanCfg, func(f []scanner.Finding) {
		streamFindings = f
		h.blockedScanner.Add(1)
	})
	defer safeStream.Close()

	if _, err := io.Copy(w, safeStream); err != nil && len(streamFindings) > 0 {
		h.recordAudit(reqID, actorRole, toolName, "allow", streamFindings, probeScore, "blocked_scanner")
		return
	}

	h.recordAudit(reqID, actorRole, toolName, "allow", nil, probeScore, "forwarded")
}

func (h *Handler) recordAudit(reqID, actor, tool, opaDec string, findings []scanner.Finding, probeScore float64, action string) {
	if h.Ledger == nil {
		return
	}
	var fStr []string
	for _, f := range findings {
		fStr = append(fStr, f.Category+":"+f.Encoding)
	}
	mode := "disabled"
	if h.Probe != nil {
		mode = string(h.Probe.Mode)
	}
	_, _ = h.Ledger.Append(audit.Event{
		RequestID:       reqID,
		ActorRole:       actor,
		ToolName:        tool,
		OPADecision:     opaDec,
		ScannerFindings: fStr,
		ProbeScore:      probeScore,
		ProbeMode:       mode,
		Action:          action,
	})
}
