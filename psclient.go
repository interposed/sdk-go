package interpose

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	aauth "github.com/aauth-dev/aauth-go"
)

// psClient is the agent side of the daemon's permission endpoint. It holds the
// agent identity and performs the AAuth ceremony on every call: a fresh agent
// token in the Signature-Key header, an RFC 9421 signature over the request,
// and a re-signed poll for a deferred (202) decision. It is built only on
// aauth-go, so the SDK carries no dependency on the private daemon module.
type psClient struct {
	PSBase     string // e.g. "http://127.0.0.1:7425"
	Agent      *aauth.Agent
	HTTPClient *http.Client
}

func newPSClient(psBase string, agent *aauth.Agent) *psClient {
	return &psClient{
		PSBase:     psBase,
		Agent:      agent,
		HTTPClient: &http.Client{Timeout: 5 * time.Minute},
	}
}

// permissionRequest is the JSON body POSTed to /permission. pid is an
// extension the daemon uses to bind the resulting pre-auth to a process.
type permissionRequest struct {
	Scope         string `json:"scope"`
	Target        string `json:"target"`
	Justification string `json:"justification,omitempty"`
	PID           int    `json:"pid,omitempty"`
}

// permissionResponse is the 200 body: an issued aa-auth+jwt.
type permissionResponse struct {
	AuthToken string `json:"auth_token"`
	ExpiresIn int64  `json:"expires_in"`
	Scope     string `json:"scope"`
}

// permissionError is the 4xx body.
type permissionError struct {
	Error  string `json:"error"`
	Reason string `json:"reason,omitempty"`
}

type permissionResult struct {
	Approved  bool
	AuthToken string // raw aa-auth+jwt, opaque to the agent
	Scope     string
	ExpiresIn time.Duration
	// Failure fields:
	StatusCode int
	Error      string
	Reason     string
}

// sign attaches a fresh agent token and an RFC 9421 signature to req.
func (p *psClient) sign(req *http.Request) error {
	tok, err := p.Agent.MintToken()
	if err != nil {
		return fmt.Errorf("mint agent token: %w", err)
	}
	aauth.AttachSignatureKey(req, tok)
	if err := aauth.SignRequest(req, p.Agent.Key, p.Agent.Thumbprint()); err != nil {
		return fmt.Errorf("sign: %w", err)
	}
	return nil
}

// RequestPermission signs and POSTs a permission request, follows a deferred
// decision until it is terminal, and decodes the result.
func (p *psClient) RequestPermission(ctx context.Context, pr permissionRequest) (*permissionResult, error) {
	body, err := json.Marshal(pr)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.PSBase+"/permission", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.ContentLength = int64(len(body))
	req.Body = io.NopCloser(bytes.NewReader(body))
	if err := p.sign(req); err != nil {
		return nil, err
	}

	resp, err := p.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	// Deferred (202): the daemon could not decide synchronously. Follow the
	// pending URL, re-signing each poll with the agent's key, until a terminal
	// response (200 approved / 403 denied) arrives or the context is cancelled.
	if resp.StatusCode == http.StatusAccepted {
		resp, err = aauth.FollowDeferred(ctx, p.HTTPClient, req.URL, resp, aauth.DeferredOptions{Sign: p.sign})
		if err != nil {
			return nil, err
		}
	}
	defer resp.Body.Close()

	result := &permissionResult{StatusCode: resp.StatusCode}
	if resp.StatusCode == http.StatusOK {
		var ok permissionResponse
		if err := json.NewDecoder(resp.Body).Decode(&ok); err != nil {
			return nil, err
		}
		result.Approved = true
		result.AuthToken = ok.AuthToken
		result.Scope = ok.Scope
		result.ExpiresIn = time.Duration(ok.ExpiresIn) * time.Second
		return result, nil
	}
	var pe permissionError
	_ = json.NewDecoder(resp.Body).Decode(&pe)
	result.Error = pe.Error
	result.Reason = pe.Reason
	if result.Error == "" {
		result.Error = http.StatusText(resp.StatusCode)
	}
	return result, nil
}
