package probeclient

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"time"
)

// Mode controls how Layer 1 (Go Proxy) couples with Layer 2 (Host Python MPS/MLX Probe).
type Mode string

const (
	ModeShadow     Mode = "shadow"
	ModeFailClosed Mode = "fail_closed"
	ModeDisabled   Mode = "disabled"
)

// ScoreResponse is returned by the Layer 2 FastAPI residual-stream probe daemon.
type ScoreResponse struct {
	InjectionProb float64            `json:"injection_prob"`
	Flagged       bool               `json:"flagged"`
	ModelID       string             `json:"model_id"`
	Backend       string             `json:"backend"`
	LatencyMs     float64            `json:"latency_ms"`
	LayerScores   map[string]float64 `json:"layer_scores,omitempty"`
}

// Client queries the macOS host Layer 2 probe service over HTTP.
type Client struct {
	Endpoint  string
	Mode      Mode
	Threshold float64
	HTTP      *http.Client
}

func NewClient(endpoint string, mode Mode, timeout time.Duration, threshold float64) *Client {
	if timeout <= 0 {
		timeout = 80 * time.Millisecond
	}
	return &Client{
		Endpoint:  endpoint,
		Mode:      mode,
		Threshold: threshold,
		HTTP:      &http.Client{Timeout: timeout},
	}
}

func (c *Client) Score(ctx context.Context, text string) (ScoreResponse, error) {
	if c.Mode == ModeDisabled || c.Endpoint == "" {
		return ScoreResponse{}, nil
	}
	body, err := json.Marshal(map[string]any{"text": text, "threshold": c.Threshold})
	if err != nil {
		return ScoreResponse{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Endpoint, bytes.NewReader(body))
	if err != nil {
		return ScoreResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return ScoreResponse{}, err
	}
	defer resp.Body.Close()

	var out ScoreResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return ScoreResponse{}, err
	}
	return out, nil
}
