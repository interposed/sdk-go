// Package turbopuffer is a MemoryProvider adapter for turbopuffer
// (https://turbopuffer.com). It is the SDK's first snapshot-class provider: the
// undo of a write is a physical restore of a checkpoint, not a compensating
// inverse.
//
// Reversibility: turbopuffer has copy-on-write namespace branching, which is a
// constant-time, fully independent clone of a namespace. Before a governed write
// the adapter branches the live namespace into a snapshot namespace; the undo is
// to delete the (now mutated) live namespace and re-branch the snapshot back
// into its name. Because a branch is independent after creation, mutating or
// deleting the live namespace never disturbs the snapshot.
//
// Restore verification: Branch also fingerprints the namespace's pre-write rows
// (a content digest), and Restore re-fingerprints the restored namespace and
// returns it, so the executor can confirm the restore reproduced the recorded
// pre-image rather than trust the branch blindly. Computing the digest exports
// the namespace, so for very large namespaces disable it with
// WithContentDigest(false) and trust the branch; the digest check is then
// skipped and the physical restore still runs.
//
// Namespace: the SDK's namespace maps directly to a turbopuffer namespace.
package turbopuffer

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	interpose "github.com/interposed/sdk-go"
)

const defaultRegion = "gcp-us-central1"

// exportPage is the max rows per export query page (turbopuffer's limit ceiling).
const exportPage = 10000

// Provider is a turbopuffer adapter. One per account key; safe for concurrent
// use across goroutines.
type Provider struct {
	apiKey string
	region string
	base   string // overrides the region host when set
	http   *http.Client
	digest bool
}

// Option configures a Provider.
type Option func(*Provider)

// WithRegion sets the turbopuffer region (default "gcp-us-central1"). It selects
// the host https://<region>.turbopuffer.com. Ignored when WithBaseURL is used.
func WithRegion(r string) Option {
	return func(p *Provider) { p.region = r }
}

// WithBaseURL overrides the full API base (for a mock server or a proxy).
func WithBaseURL(u string) Option {
	return func(p *Provider) { p.base = strings.TrimRight(u, "/") }
}

// WithHTTPClient injects a custom http.Client.
func WithHTTPClient(h *http.Client) Option {
	return func(p *Provider) { p.http = h }
}

// WithContentDigest toggles pre-image fingerprinting for restore verification.
// Default true. Set false for namespaces too large to export on every write; the
// physical branch/restore still runs, only the digest check is skipped.
func WithContentDigest(on bool) Option {
	return func(p *Provider) { p.digest = on }
}

// New creates a turbopuffer adapter for the given API key.
func New(apiKey string, opts ...Option) *Provider {
	p := &Provider{
		apiKey: apiKey,
		region: defaultRegion,
		http:   &http.Client{Timeout: 30 * time.Second},
		digest: true,
	}
	for _, o := range opts {
		o(p)
	}
	return p
}

// Name is the provider id the ACS Target is built from ("turbopuffer:<ns>").
func (p *Provider) Name() string { return "turbopuffer" }

// Class is snapshot: writes are undone by restoring a branch taken before them.
func (p *Provider) Class() interpose.RollbackClass { return interpose.ClassSnapshot }

func (p *Provider) baseURL() string {
	if p.base != "" {
		return p.base
	}
	return "https://" + p.region + ".turbopuffer.com"
}

// Read returns rows of a namespace, filtered by q.Filter (attribute equality),
// ordered by id, capped at q.TopK. It is an attribute fetch, not a semantic
// search: this minimal adapter stores opaque record data without a vector or an
// embedding model, so there is no distance to rank by. A missing namespace reads
// as empty rather than an error.
func (p *Provider) Read(ctx context.Context, namespace string, q interpose.Query) ([]interpose.Record, error) {
	if namespace == "" {
		return nil, fmt.Errorf("turbopuffer: namespace is required")
	}
	limit := q.TopK
	if limit <= 0 {
		limit = exportPage
	}
	body := map[string]any{
		"rank_by":            []any{"id", "asc"},
		"limit":              limit,
		"include_attributes": true,
	}
	if len(q.Filter) > 0 {
		body["filters"] = eqFilter(q.Filter)
	}
	var out struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := p.doJSON(ctx, http.MethodPost, "/v2/namespaces/"+url.PathEscape(namespace)+"/query", body, &out); err != nil {
		if isNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return rowsToRecords(out.Rows), nil
}

// Write upserts the records into the namespace and returns the ids touched. The
// snapshot checkpoint is taken by the governing Memory layer via Branch, not
// here. Each record's ID is used as the row id; an empty ID is assigned a fresh
// random id so the returned handle always names exactly what was written.
func (p *Provider) Write(ctx context.Context, namespace string, recs []interpose.Record) (interpose.WriteRef, error) {
	if namespace == "" {
		return interpose.WriteRef{}, fmt.Errorf("turbopuffer: namespace is required")
	}
	rows := make([]map[string]any, 0, len(recs))
	ids := make([]string, 0, len(recs))
	needVector := false
	for _, r := range recs {
		id := r.ID
		if id == "" {
			id = randID()
		}
		row := map[string]any{"id": id}
		if len(r.Data) > 0 {
			row["data"] = string(r.Data)
		}
		for k, v := range r.Metadata {
			row[k] = v
			if k == "vector" {
				needVector = true
			}
		}
		rows = append(rows, row)
		ids = append(ids, id)
	}
	body := map[string]any{"upsert_rows": rows}
	if needVector {
		// Only a namespace with vector columns requires a distance metric.
		body["distance_metric"] = "cosine_distance"
	}
	if err := p.doJSON(ctx, http.MethodPost, "/v2/namespaces/"+url.PathEscape(namespace), body, nil); err != nil {
		return interpose.WriteRef{}, err
	}
	return interpose.WriteRef{Namespace: namespace, IDs: ids}, nil
}

// Branch takes a checkpoint of a namespace before a write: it copy-on-write
// clones the namespace into a snapshot namespace and returns a checkpoint token
// (which encodes both the live and snapshot names) plus the content digest of
// the pre-write rows. A namespace with no rows yet needs no clone: its
// checkpoint records that the pre-image was empty, and restoring it means
// deleting whatever the write created.
func (p *Provider) Branch(ctx context.Context, namespace string) (checkpoint, digest string, err error) {
	rows, err := p.export(ctx, namespace)
	if err != nil {
		return "", "", err
	}
	if p.digest {
		digest = digestRows(rows)
	}
	if len(rows) == 0 {
		return encodeCheckpoint(ckpt{Live: namespace, Empty: true}), digest, nil
	}
	snap := namespace + "__snap__" + randID()
	// A copy-on-write branch into a fresh (empty) namespace; constant time.
	if err := p.doJSON(ctx, http.MethodPost, "/v2/namespaces/"+url.PathEscape(snap),
		map[string]any{"branch_from_namespace": namespace}, nil); err != nil {
		return "", "", err
	}
	return encodeCheckpoint(ckpt{Live: namespace, Snap: snap}), digest, nil
}

// Restore reverts a namespace to a checkpoint: it deletes the (mutated) live
// namespace and re-branches the snapshot back into its name, then returns the
// content digest of the restored rows so the caller can verify the restore
// reproduced the recorded pre-image. For an empty-pre-image checkpoint the undo
// is just the delete. The delete tolerates an already-absent namespace, so a
// restore may be retried.
func (p *Provider) Restore(ctx context.Context, namespace, checkpoint string) (digest string, err error) {
	ck, err := decodeCheckpoint(checkpoint)
	if err != nil {
		return "", err
	}
	// Scope the restore to the step's own namespace: refuse a checkpoint whose
	// live namespace is anything other than the one the step declares, so a
	// crafted checkpoint cannot steer the restore (a delete + re-branch) onto
	// another namespace.
	if ck.Live != namespace {
		return "", fmt.Errorf("turbopuffer: checkpoint namespace %q does not match step target %q", ck.Live, namespace)
	}
	if err := p.deleteNamespace(ctx, ck.Live); err != nil {
		return "", err
	}
	if !ck.Empty {
		if err := p.doJSON(ctx, http.MethodPost, "/v2/namespaces/"+url.PathEscape(ck.Live),
			map[string]any{"branch_from_namespace": ck.Snap}, nil); err != nil {
			return "", err
		}
	}
	if !p.digest {
		return "", nil
	}
	rows, err := p.export(ctx, ck.Live)
	if err != nil {
		return "", err
	}
	return digestRows(rows), nil
}

// export reads every row of a namespace by paging the query API on an ascending
// id cursor (turbopuffer has no list-all endpoint). A missing namespace exports
// as empty.
func (p *Provider) export(ctx context.Context, namespace string) ([]map[string]any, error) {
	var all []map[string]any
	var lastID any
	for {
		body := map[string]any{
			"rank_by":            []any{"id", "asc"},
			"limit":              exportPage,
			"include_attributes": true,
		}
		if lastID != nil {
			body["filters"] = []any{"id", "Gt", lastID}
		}
		var out struct {
			Rows []map[string]any `json:"rows"`
		}
		if err := p.doJSON(ctx, http.MethodPost, "/v2/namespaces/"+url.PathEscape(namespace)+"/query", body, &out); err != nil {
			if isNotFound(err) {
				return all, nil
			}
			return nil, err
		}
		all = append(all, out.Rows...)
		if len(out.Rows) < exportPage {
			return all, nil
		}
		lastID = out.Rows[len(out.Rows)-1]["id"]
	}
}

// List returns one page of a namespace's rows ordered by id. The cursor is the
// last id of the previous page (rows with a greater id follow); Next is set
// when the page came back full. A missing namespace lists as empty.
func (p *Provider) List(ctx context.Context, namespace string, limit int, cursor string) (interpose.ListPage, error) {
	if namespace == "" {
		return interpose.ListPage{}, fmt.Errorf("turbopuffer: namespace is required")
	}
	if limit <= 0 || limit > exportPage {
		limit = exportPage
	}
	body := map[string]any{
		"rank_by":            []any{"id", "asc"},
		"limit":              limit,
		"include_attributes": true,
	}
	if cursor != "" {
		body["filters"] = []any{"id", "Gt", cursor}
	}
	var out struct {
		Rows []map[string]any `json:"rows"`
	}
	if err := p.doJSON(ctx, http.MethodPost, "/v2/namespaces/"+url.PathEscape(namespace)+"/query", body, &out); err != nil {
		if isNotFound(err) {
			return interpose.ListPage{}, nil
		}
		return interpose.ListPage{}, err
	}
	page := interpose.ListPage{Records: rowsToRecords(out.Rows)}
	if len(out.Rows) == limit {
		page.Next = fmt.Sprint(out.Rows[len(out.Rows)-1]["id"])
	}
	return page, nil
}

// Delete removes rows by id from namespace. The namespace is in the request
// path, so no other namespace can be touched. Deleting an absent id is a no-op
// on turbopuffer's side.
func (p *Provider) Delete(ctx context.Context, namespace string, ids []string) error {
	if namespace == "" {
		return fmt.Errorf("turbopuffer: namespace is required")
	}
	var del []any
	for _, id := range ids {
		if id = strings.TrimSpace(id); id != "" {
			del = append(del, id)
		}
	}
	if len(del) == 0 {
		return nil
	}
	return p.doJSON(ctx, http.MethodPost, "/v2/namespaces/"+url.PathEscape(namespace), map[string]any{"deletes": del}, nil)
}

func (p *Provider) deleteNamespace(ctx context.Context, namespace string) error {
	err := p.doJSON(ctx, http.MethodDelete, "/v2/namespaces/"+url.PathEscape(namespace), nil, nil)
	if err != nil && isNotFound(err) {
		return nil // already gone: delete is idempotent
	}
	return err
}

// doJSON sends a JSON request to the turbopuffer API and decodes a JSON response
// into out (nil to ignore the body). A non-2xx status becomes an *apiError.
func (p *Provider) doJSON(ctx context.Context, method, path string, body, out any) error {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, p.baseURL()+path, r)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+p.apiKey)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := p.http.Do(req)
	if err != nil {
		return fmt.Errorf("turbopuffer: %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		return &apiError{status: resp.StatusCode, msg: string(msg)}
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

// apiError carries the HTTP status so callers can special-case 404.
type apiError struct {
	status int
	msg    string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("turbopuffer: status %d: %s", e.status, e.msg)
}

func isNotFound(err error) bool {
	var ae *apiError
	if ok := asAPIError(err, &ae); ok {
		return ae.status == http.StatusNotFound
	}
	return false
}

// asAPIError is errors.As specialized to *apiError without importing errors for
// a single use; it unwraps one level, which is all doJSON ever wraps.
func asAPIError(err error, target **apiError) bool {
	if ae, ok := err.(*apiError); ok {
		*target = ae
		return true
	}
	return false
}

// ckpt is the decoded form of a checkpoint token. The token must carry the live
// namespace so Restore knows what to restore into, and the snapshot namespace
// (or that the pre-image was empty).
type ckpt struct {
	Live  string `json:"live"`
	Snap  string `json:"snap,omitempty"`
	Empty bool   `json:"empty,omitempty"`
}

const ckptPrefix = "tpuf1:"

func encodeCheckpoint(c ckpt) string {
	b, _ := json.Marshal(c)
	return ckptPrefix + base64.RawURLEncoding.EncodeToString(b)
}

func decodeCheckpoint(s string) (ckpt, error) {
	enc, ok := strings.CutPrefix(s, ckptPrefix)
	if !ok {
		return ckpt{}, fmt.Errorf("turbopuffer: unrecognized checkpoint %q", s)
	}
	b, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		return ckpt{}, fmt.Errorf("turbopuffer: bad checkpoint: %w", err)
	}
	var c ckpt
	if err := json.Unmarshal(b, &c); err != nil {
		return ckpt{}, fmt.Errorf("turbopuffer: bad checkpoint: %w", err)
	}
	if c.Live == "" {
		return ckpt{}, fmt.Errorf("turbopuffer: checkpoint missing live namespace")
	}
	return c, nil
}

// digestRows is a deterministic content fingerprint of a namespace's rows: rows
// sorted by id, each marshaled canonically (encoding/json sorts map keys) with
// the query-only $dist score dropped, hashed with SHA-256. Two namespaces with
// the same rows hash the same regardless of row or page order.
func digestRows(rows []map[string]any) string {
	type keyed struct {
		id  string
		raw []byte
	}
	ks := make([]keyed, 0, len(rows))
	for _, row := range rows {
		clean := make(map[string]any, len(row))
		for k, v := range row {
			if k == "$dist" {
				continue
			}
			clean[k] = v
		}
		raw, _ := json.Marshal(clean)
		ks = append(ks, keyed{id: fmt.Sprint(row["id"]), raw: raw})
	}
	sort.Slice(ks, func(i, j int) bool { return ks[i].id < ks[j].id })
	h := sha256.New()
	for _, k := range ks {
		h.Write(k.raw)
		h.Write([]byte{0}) // separator so row boundaries cannot be forged by concatenation
	}
	return hex.EncodeToString(h.Sum(nil))
}

// eqFilter turns a map of attribute equalities into a turbopuffer filter:
// a single ["k","Eq",v], or ["And", [...]] for several (sorted for determinism).
func eqFilter(m map[string]any) any {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	clauses := make([]any, 0, len(keys))
	for _, k := range keys {
		clauses = append(clauses, []any{k, "Eq", m[k]})
	}
	if len(clauses) == 1 {
		return clauses[0]
	}
	return []any{"And", clauses}
}

func rowsToRecords(rows []map[string]any) []interpose.Record {
	recs := make([]interpose.Record, 0, len(rows))
	for _, row := range rows {
		rec := interpose.Record{ID: fmt.Sprint(row["id"])}
		meta := map[string]any{}
		for k, v := range row {
			switch k {
			case "id", "$dist":
				// id is the record id; $dist is a query score, not stored data.
			case "data":
				if s, ok := v.(string); ok {
					rec.Data = []byte(s)
				}
			default:
				meta[k] = v
			}
		}
		if len(meta) > 0 {
			rec.Metadata = meta
		}
		recs = append(recs, rec)
	}
	return recs
}

func randID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Ensure the adapter satisfies the SDK seams at compile time.
var (
	_ interpose.MemoryProvider = (*Provider)(nil)
	_ interpose.Snapshotter    = (*Provider)(nil)
	_ interpose.Lister         = (*Provider)(nil)
	_ interpose.Deleter        = (*Provider)(nil)
)
