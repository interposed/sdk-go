// Package local is a keyless, file-backed MemoryProvider: a zero-dependency
// reference backend so the governed-memory and rollback path works end to end
// before a user wires mem0, turbopuffer or their own cluster. Point real memory
// at a real provider; use this to exercise the governance and rollback plumbing
// with no account and no key.
//
// It is a compensate-class store: a write's inverse is the set of ids it wrote,
// and a rollback deletes them, so a reversed save leaves the namespace as it was.
// It is a reference/dev store, not an encrypted vault - records sit in a plain
// JSON file, readable by the file's owner. Real memory belongs in a real backend.
package local

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	interpose "github.com/interposed/sdk-go"
)

// Provider is a file-backed, compensate-class MemoryProvider.
type Provider struct {
	mu   sync.Mutex
	path string
}

// New returns a local provider storing records under dir/store.json, creating
// dir (0700) if needed.
func New(dir string) (*Provider, error) {
	if dir == "" {
		return nil, fmt.Errorf("local: store dir is required")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("local: create dir: %w", err)
	}
	return &Provider{path: filepath.Join(dir, "store.json")}, nil
}

// Name is the provider id used in the ACS target ("local:<namespace>").
func (p *Provider) Name() string { return "local" }

// Class declares logical undo: a write is reversed by a compensating delete.
func (p *Provider) Class() interpose.RollbackClass { return interpose.ClassCompensate }

type storedRec struct {
	Data     []byte         `json:"data"`
	Metadata map[string]any `json:"metadata,omitempty"`
}

// store is namespace -> id -> record.
type store map[string]map[string]storedRec

func (p *Provider) load() (store, error) {
	b, err := os.ReadFile(p.path)
	if os.IsNotExist(err) {
		return store{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("local: read store: %w", err)
	}
	m := store{}
	if len(b) == 0 {
		return m, nil
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("local: decode store: %w", err)
	}
	return m, nil
}

// save writes the store atomically (temp file + rename), so a crash never leaves
// a half-written store.
func (p *Provider) save(m store) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	dir := filepath.Dir(p.path)
	f, err := os.CreateTemp(dir, "store-*.tmp")
	if err != nil {
		return fmt.Errorf("local: write store: %w", err)
	}
	tmp := f.Name()
	defer os.Remove(tmp) // no-op after a successful rename
	if _, err := f.Write(b); err != nil {
		f.Close()
		return fmt.Errorf("local: write store: %w", err)
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, p.path)
}

// Read returns the records in a namespace. If q.Text is set, only records whose
// data contains it are returned (a substring match, the least-common shape a
// reference store can honestly offer).
func (p *Provider) Read(_ context.Context, namespace string, q interpose.Query) ([]interpose.Record, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	m, err := p.load()
	if err != nil {
		return nil, err
	}
	var out []interpose.Record
	for id, r := range m[namespace] {
		if q.Text != "" && !strings.Contains(string(r.Data), q.Text) {
			continue
		}
		out = append(out, interpose.Record{ID: id, Data: r.Data, Metadata: r.Metadata})
	}
	return out, nil
}

// Write upserts records into a namespace and returns the undo handle (the ids
// written). A record with no id is rejected: the inverse needs an id to delete.
func (p *Provider) Write(_ context.Context, namespace string, recs []interpose.Record) (interpose.WriteRef, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	m, err := p.load()
	if err != nil {
		return interpose.WriteRef{}, err
	}
	if m[namespace] == nil {
		m[namespace] = map[string]storedRec{}
	}
	ids := make([]string, 0, len(recs))
	for _, r := range recs {
		if r.ID == "" {
			return interpose.WriteRef{}, fmt.Errorf("local: record needs an id (the inverse deletes by id)")
		}
		m[namespace][r.ID] = storedRec{Data: r.Data, Metadata: r.Metadata}
		ids = append(ids, r.ID)
	}
	if err := p.save(m); err != nil {
		return interpose.WriteRef{}, err
	}
	return interpose.WriteRef{Namespace: namespace, IDs: ids}, nil
}

// Invert derives the compensation for a write: the namespace and the ids it
// wrote, which Compensate later deletes.
func (p *Provider) Invert(_ context.Context, ref interpose.WriteRef) (string, error) {
	return ref.Namespace + "|" + strings.Join(ref.IDs, ","), nil
}

// Compensate reverses a write by deleting the ids in its inverse. It refuses an
// inverse that names a different namespace than the step, so a rollback cannot be
// steered to delete from a namespace other than the one the step declares. It is
// idempotent: deleting an already-absent id is a no-op.
func (p *Provider) Compensate(_ context.Context, namespace, inverse, _ string) error {
	invNS, idCSV, ok := strings.Cut(inverse, "|")
	if !ok {
		return fmt.Errorf("local: malformed inverse %q", inverse)
	}
	if invNS != namespace {
		return fmt.Errorf("local: inverse namespace %q does not match step namespace %q", invNS, namespace)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	m, err := p.load()
	if err != nil {
		return err
	}
	if m[namespace] == nil {
		return nil
	}
	for _, id := range strings.Split(idCSV, ",") {
		if id != "" {
			delete(m[namespace], id)
		}
	}
	return p.save(m)
}

var (
	_ interpose.MemoryProvider = (*Provider)(nil)
	_ interpose.Compensator    = (*Provider)(nil)
)
