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
	"strconv"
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
	infer  bool
	http   *http.Client
}

// Option configures a Provider.
type Option func(*Provider)

// WithBaseURL overrides the API base (for a mock server or a proxy).
func WithBaseURL(u string) Option {
	return func(p *Provider) { p.base = strings.TrimRight(u, "/") }
}

// WithInfer turns on Mem0's own extraction. With it off (the default) a write is
// stored verbatim and returns the exact ids it created, so its rollback inverse is
// a precise delete. With it on, Mem0's LLM extracts and dedupes facts from the
// submitted turns; the write still returns the ids Mem0 created (which it deletes
// to reverse), but a call may add, update, or keep nothing, so the mapping from one
// save to one memory is no longer one-to-one.
func WithInfer(on bool) Option {
	return func(p *Provider) { p.infer = on }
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

// Class is compensate: a write is additive either way, so its inverse is deleting
// the ids it created (the add returns those ids whether or not infer is on).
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
	// Scope ids go top-level for add. With infer off the write is stored verbatim
	// and returns the created ids synchronously (the inferred path is async with
	// only an event_id); with infer on, Mem0's extractor decides what to keep.
	body := map[string]any{
		"messages": msgs,
		"user_id":  namespace,
		"infer":    p.infer,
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

// List returns one page of the namespace's memories (Mem0's paged get-all,
// filtered to the namespace's user_id). The cursor is the page number; Next is
// set while Mem0 reports a following page. created_at, when Mem0 returns it,
// is copied into the record's Metadata.
func (p *Provider) List(ctx context.Context, namespace string, limit int, cursor string) (interpose.ListPage, error) {
	if namespace == "" {
		return interpose.ListPage{}, fmt.Errorf("mem0: namespace (user_id) is required")
	}
	if limit <= 0 {
		limit = 50
	}
	page := 1
	if cursor != "" {
		n, err := strconv.Atoi(cursor)
		if err != nil || n < 1 {
			return interpose.ListPage{}, fmt.Errorf("mem0: bad list cursor %q", cursor)
		}
		page = n
	}
	body := map[string]any{"filters": map[string]any{"AND": []any{map[string]any{"user_id": namespace}}}}
	path := "/v2/memories/?page=" + strconv.Itoa(page) + "&page_size=" + strconv.Itoa(limit)
	var out struct {
		Next    *string `json:"next"`
		Results []struct {
			ID        string         `json:"id"`
			Memory    string         `json:"memory"`
			Metadata  map[string]any `json:"metadata"`
			CreatedAt string         `json:"created_at"`
		} `json:"results"`
	}
	if err := p.do(ctx, http.MethodPost, path, body, &out); err != nil {
		return interpose.ListPage{}, err
	}
	res := interpose.ListPage{Records: make([]interpose.Record, 0, len(out.Results))}
	for _, r := range out.Results {
		meta := map[string]any{}
		for k, v := range r.Metadata {
			meta[k] = v
		}
		if r.CreatedAt != "" {
			meta["created_at"] = r.CreatedAt
		}
		res.Records = append(res.Records, interpose.Record{ID: r.ID, Data: []byte(r.Memory), Metadata: meta})
	}
	if out.Next != nil && *out.Next != "" {
		res.Next = strconv.Itoa(page + 1)
	}
	return res, nil
}

// Delete removes memories by id, but only ones filed under namespace: Mem0
// deletes by id account-wide, so each id is read first and refused when its
// user_id is another namespace's. Nothing is deleted unless every id checks out.
// An id Mem0 no longer has is skipped.
func (p *Provider) Delete(ctx context.Context, namespace string, ids []string) error {
	if namespace == "" {
		return fmt.Errorf("mem0: namespace (user_id) is required")
	}
	var mine []string
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		owner, found, err := p.memoryOwner(ctx, id)
		if err != nil {
			return err
		}
		if !found {
			continue
		}
		if owner != namespace {
			return fmt.Errorf("mem0: memory %s is not in namespace %q", id, namespace)
		}
		mine = append(mine, id)
	}
	for _, id := range mine {
		if err := p.deleteMemory(ctx, id); err != nil {
			return err
		}
	}
	return nil
}

// memoryOwner reads one memory's user_id. found is false when Mem0 has no such id.
func (p *Provider) memoryOwner(ctx context.Context, id string) (owner string, found bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.base+"/v1/memories/"+url.PathEscape(id)+"/", nil)
	if err != nil {
		return "", false, err
	}
	req.Header.Set("Authorization", "Token "+p.apiKey)
	req.Header.Set("Accept", "application/json")
	resp, err := p.http.Do(req)
	if err != nil {
		return "", false, fmt.Errorf("mem0: get %s: %w", id, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return "", false, nil
	}
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		return "", false, fmt.Errorf("mem0: get %s: status %d: %s", id, resp.StatusCode, b)
	}
	var m struct {
		UserID string `json:"user_id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		return "", false, fmt.Errorf("mem0: get %s: %w", id, err)
	}
	return m.UserID, true, nil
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
	_ interpose.Lister         = (*Provider)(nil)
	_ interpose.Deleter        = (*Provider)(nil)
)
