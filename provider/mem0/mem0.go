// Package mem0 is a MemoryProvider adapter for the Mem0 platform API
// (https://mem0.ai). It is the first real provider behind the SDK's governance
// and rollback seam: reads and writes are governed by the daemon, and writes are
// made reversible here.
//
// Reversibility: Mem0 has no namespace branching, so this is a compensate-class
// provider, not a snapshot one. The adapter writes with infer=false, which tells
// Mem0 to store each message verbatim instead of running its extraction LLM. A
// verbatim write only adds rows, so its exact inverse is deleting the ids it
// created. With infer=true Mem0 may update or merge prior memories, which a
// delete cannot undo; the adapter pins infer=false so the recorded inverse is
// honest.
//
// Namespace: the SDK's namespace maps to a Mem0 user_id, the scope every memory
// is filed under.
package mem0

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	interpose "github.com/interposed/sdk-go"
)

const defaultBase = "https://api.mem0.ai"

// Provider is a Mem0 platform adapter. One per account key; safe for concurrent
// use across goroutines.
type Provider struct {
	apiKey string
	base   string
	http   *http.Client
}

// Option configures a Provider.
type Option func(*Provider)

// WithBaseURL overrides the API base (for a mock server or a proxy).
func WithBaseURL(u string) Option {
	return func(p *Provider) { p.base = strings.TrimRight(u, "/") }
}

// WithHTTPClient injects a custom http.Client.
func WithHTTPClient(h *http.Client) Option {
	return func(p *Provider) { p.http = h }
}

// New creates a Mem0 adapter for the given platform API key.
func New(apiKey string, opts ...Option) *Provider {
	p := &Provider{apiKey: apiKey, base: defaultBase, http: &http.Client{Timeout: 30 * time.Second}}
	for _, o := range opts {
		o(p)
	}
	return p
}

// Name is the provider id the ACS Target is built from ("mem0:<namespace>").
func (p *Provider) Name() string { return "mem0" }

// Class is compensate: a verbatim (infer=false) write is additive, so its
// inverse is deleting the ids it created.
func (p *Provider) Class() interpose.RollbackClass { return interpose.ClassCompensate }

// Read searches the namespace's memories for a query and returns the matches.
func (p *Provider) Read(ctx context.Context, namespace string, q interpose.Query) ([]interpose.Record, error) {
	if namespace == "" {
		return nil, fmt.Errorf("mem0: namespace (user_id) is required")
	}
	if q.Text == "" {
		return nil, fmt.Errorf("mem0: a non-empty query is required for search")
	}
	topK := q.TopK
	if topK <= 0 {
		topK = 10
	}
	// Scope ids go inside filters for search (top-level ids are rejected 400).
	body := map[string]any{
		"query":   q.Text,
		"filters": map[string]any{"user_id": namespace},
		"top_k":   topK,
	}
	var out struct {
		Results []struct {
			ID       string         `json:"id"`
			Memory   string         `json:"memory"`
			Metadata map[string]any `json:"metadata"`
		} `json:"results"`
	}
	if err := p.do(ctx, http.MethodPost, "/v3/memories/search/", body, &out); err != nil {
		return nil, err
	}
	recs := make([]interpose.Record, 0, len(out.Results))
	for _, r := range out.Results {
		recs = append(recs, interpose.Record{ID: r.ID, Data: []byte(r.Memory), Metadata: r.Metadata})
	}
	return recs, nil
}

// Write stores the records in the namespace verbatim and returns the ids created,
// which are the handle its rollback inverse deletes.
func (p *Provider) Write(ctx context.Context, namespace string, recs []interpose.Record) (interpose.WriteRef, error) {
	if namespace == "" {
		return interpose.WriteRef{}, fmt.Errorf("mem0: namespace (user_id) is required")
	}
	msgs := make([]map[string]string, 0, len(recs))
	for _, r := range recs {
		msgs = append(msgs, map[string]string{"role": "user", "content": string(r.Data)})
	}
	// Scope ids go top-level for add; infer=false stores verbatim and returns
	// the created ids synchronously (the default is async with only an event_id).
	body := map[string]any{
		"messages": msgs,
		"user_id":  namespace,
		"infer":    false,
	}
	var out struct {
		Results []struct {
			ID string `json:"id"`
		} `json:"results"`
	}
	if err := p.do(ctx, http.MethodPost, "/v3/memories/add/", body, &out); err != nil {
		return interpose.WriteRef{}, err
	}
	ids := make([]string, 0, len(out.Results))
	for _, r := range out.Results {
		if r.ID != "" {
			ids = append(ids, r.ID)
		}
	}
	return interpose.WriteRef{Namespace: namespace, IDs: ids}, nil
}

// Invert derives the inverse of a write: delete the ids it created. Encoded as
// "delete:<namespace>|<id>,<id>" so Compensate can replay it from the recorded
// string alone AND bind it to the namespace it was taken in, so a rollback step
// cannot retarget the deletes to a different namespace than the step declares.
func (p *Provider) Invert(ctx context.Context, ref interpose.WriteRef) (string, error) {
	if len(ref.IDs) == 0 {
		return "", nil
	}
	return "delete:" + ref.Namespace + "|" + strings.Join(ref.IDs, ","), nil
}

// Compensate runs a recorded inverse at rollback time. It is idempotent: a
// delete of an id Mem0 no longer has (404) is treated as already undone, so the
// same inverse can be applied more than once without error.
func (p *Provider) Compensate(ctx context.Context, namespace, inverse, idempotencyKey string) error {
	rest, ok := strings.CutPrefix(inverse, "delete:")
	if !ok {
		return fmt.Errorf("mem0: unrecognized inverse %q", inverse)
	}
	// Require the namespace-bound form "ns|ids" and refuse an inverse whose
	// namespace is not the step's own, so the delete cannot be retargeted to a
	// namespace other than the one the step declares.
	ns, idList, bound := strings.Cut(rest, "|")
	if !bound {
		return fmt.Errorf("mem0: inverse %q is not namespace-bound", inverse)
	}
	if ns != namespace {
		return fmt.Errorf("mem0: inverse namespace %q does not match step target %q", ns, namespace)
	}
	var ids []string
	for _, id := range strings.Split(idList, ",") {
		if t := strings.TrimSpace(id); t != "" {
			ids = append(ids, t)
		}
	}
	// A compensate step that would delete nothing is a step that did not undo
	// its write: treat it as a failure, not a silent success.
	if len(ids) == 0 {
		return fmt.Errorf("mem0: inverse %q names no ids to delete", inverse)
	}
	for _, id := range ids {
		if err := p.deleteMemory(ctx, id); err != nil {
			return err
		}
	}
	return nil
}

func (p *Provider) deleteMemory(ctx context.Context, id string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, p.base+"/v1/memories/"+url.PathEscape(id)+"/", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Token "+p.apiKey)
	req.Header.Set("Accept", "application/json")
	resp, err := p.http.Do(req)
	if err != nil {
		return fmt.Errorf("mem0: delete %s: %w", id, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil // already gone: deletion is idempotent
	}
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		return fmt.Errorf("mem0: delete %s: status %d: %s", id, resp.StatusCode, b)
	}
	return nil
}

// do sends a JSON request to the Mem0 API and decodes a JSON response into out.
func (p *Provider) do(ctx context.Context, method, path string, body, out any) error {
	b, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, p.base+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Token "+p.apiKey)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := p.http.Do(req)
	if err != nil {
		return fmt.Errorf("mem0: %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		return fmt.Errorf("mem0: %s %s: status %d: %s", method, path, resp.StatusCode, msg)
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// Ensure the adapter satisfies the SDK seams at compile time.
var (
	_ interpose.MemoryProvider = (*Provider)(nil)
	_ interpose.Compensator    = (*Provider)(nil)
)
