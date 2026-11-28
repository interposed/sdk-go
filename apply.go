package interpose

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"

	aauth "github.com/aauth-dev/aauth-go"
	"github.com/interposed/sdk-go/vault"
)

// PlanStep is one reversal step as the daemon hands it to the executor: the
// class selects the provider operation, and checkpoint / inverse / digest are
// what that operation needs.
type PlanStep struct {
	NodeID           string `json:"node_id"`
	Class            string `json:"class"`
	IdempotencyKey   string `json:"idempotency_key"`
	Target           string `json:"target"`
	Checkpoint       string `json:"checkpoint"`
	CheckpointDigest string `json:"checkpoint_digest"`
	Inverse          string `json:"inverse"`
}

// FailedStep is a step the executor could not complete: a stuck compensation or
// an unverified restore. It stops the rollback and is reported for the inbox.
type FailedStep struct {
	NodeID string `json:"node_id"`
	Reason string `json:"reason"`
}

// RollbackReport is the outcome of applying a session's plan.
type RollbackReport struct {
	Session   string
	Applied   []string          // node ids undone, in the order they were undone
	Actions   map[string]string // node id -> the reversal the executor actually ran (accountability)
	Failed    []FailedStep      // the step that halted the rollback, if any
	BlockedBy string            // the pivot id the plan stopped at, if any
}

// providerResolver maps a step's Target to the provider that can undo it. The
// executor uses one resolver for the whole plan so a single-provider rollback
// and a registry-dispatched, multi-provider rollback share the same apply loop.
type providerResolver func(ctx context.Context, target string) (MemoryProvider, error)

// Rollback reverses a session against a single known provider: it fetches the
// reviewed plan from the daemon, applies each step against the provider (the
// only party that holds the memory backend), and reports the outcome back for
// the daemon to record. The provider must implement Snapshotter and/or
// Compensator for the classes its plan contains. Execution lives here, not in
// the daemon, because this is where the provider credentials are.
//
// Use RollbackWith when a plan can span several providers, or when the
// credential should be leased from a vault rather than baked into p.
func (c *Client) Rollback(ctx context.Context, session string, p MemoryProvider) (RollbackReport, error) {
	return c.rollback(ctx, session, func(context.Context, string) (MemoryProvider, error) {
		return p, nil
	})
}

// RollbackWith reverses a session by dispatching each step to the provider named
// in its Target, built from the registry with its credential leased from the
// vault for the length of the apply and returned afterward. This is the seam the
// standing executor runs on: providers are pluggable (the registry) and agents
// are isolated from keys (the vault leases to the executor, never to the agent).
//
// Leases are acquired lazily, once per provider id in the plan, and all returned
// when the rollback finishes, whatever its outcome.
func (c *Client) RollbackWith(ctx context.Context, session string, reg *Registry, br vault.Broker) (RollbackReport, error) {
	if reg == nil || br == nil {
		return RollbackReport{}, fmt.Errorf("%w: RollbackWith needs a registry and a vault broker", ErrInvalidRequest)
	}
	resolve, done := newRegistryResolver(reg, br)
	defer done(ctx)
	return c.rollback(ctx, session, resolve)
}

// newRegistryResolver builds the resolver the registry-dispatched executor runs
// on, plus a done func that returns every lease it took. A provider is built
// once per id (cached), its credential leased from the vault the first time it
// is needed and returned when done is called. Extracted so the exact dispatch
// and lease lifecycle can be tested without a daemon.
func newRegistryResolver(reg *Registry, br vault.Broker) (resolve providerResolver, done func(ctx context.Context)) {
	built := map[string]MemoryProvider{}
	var leases []vault.Secret

	resolve = func(ctx context.Context, target string) (MemoryProvider, error) {
		id := ProviderName(target)
		if p, ok := built[id]; ok {
			return p, nil
		}
		entry, ok := reg.lookup(id)
		if !ok {
			return nil, errNoProvider(target)
		}
		var secret string
		if entry.secretRef != "" {
			s, err := br.Lease(ctx, entry.secretRef)
			if err != nil {
				return nil, fmt.Errorf("lease credential for %q: %w", id, err)
			}
			leases = append(leases, s)
			secret = s.Value
		}
		p, err := entry.factory(secret)
		if err != nil {
			return nil, fmt.Errorf("build provider %q: %w", id, err)
		}
		built[id] = p
		return p, nil
	}
	done = func(ctx context.Context) {
		for _, s := range leases {
			_ = br.Return(ctx, s)
		}
	}
	return resolve, done
}

// rollback is the shared body: fetch the plan, apply it through the resolver,
// and report the outcome back for the daemon to record.
func (c *Client) rollback(ctx context.Context, session string, resolve providerResolver) (RollbackReport, error) {
	plan, err := c.fetchPlan(ctx, session)
	if err != nil {
		return RollbackReport{}, err
	}
	rep := applySteps(ctx, plan.Steps, resolve)
	rep.Session = session
	if plan.BlockedBy != nil {
		rep.BlockedBy = plan.BlockedBy.ID
	}
	// Best-effort accountability: a failed report never fails the rollback that
	// already ran, but the daemon should hear what happened.
	_ = c.reportResult(ctx, rep)
	return rep, nil
}

// applySteps runs a plan, resolving each step to its provider and stopping at
// the first step it cannot complete (the saga halt: a stuck compensation, an
// unverified restore, or an unresolvable provider is surfaced, not skipped). It
// is pure over the resolver, so ordering and stop-on-failure behavior can be
// tested without a daemon or a vault.
// actionLabel describes, truthfully, the reversal the executor is about to run
// for a step - built from the very fields it hands the provider (the checkpoint
// sha, the target pid), so it is the real command, not a guess. It is reported
// back for the accountability log and shown to the operator after the fact; it
// is produced here, in the one place that actually knows what was done.
func actionLabel(s PlanStep) string {
	switch ProviderName(s.Target) {
	case "git":
		sha := s.Checkpoint
		if len(sha) > 12 {
			sha = sha[:12]
		}
		return "git reset --hard " + sha
	case "process":
		return "SIGTERM→SIGKILL " + s.Target
	}
	switch RollbackClass(s.Class) {
	case ClassSnapshot:
		return "restored to checkpoint"
	case ClassCompensate:
		return "compensated record"
	default:
		return "reversed"
	}
}

func applySteps(ctx context.Context, steps []PlanStep, resolve providerResolver) RollbackReport {
	rep := RollbackReport{Actions: map[string]string{}}

	for _, s := range steps {
		p, err := resolve(ctx, s.Target)
		if err != nil {
			rep.Failed = append(rep.Failed, FailedStep{s.NodeID, "resolve provider: " + err.Error()})
			return rep
		}
		snap, _ := p.(Snapshotter)
		comp, _ := p.(Compensator)
		ns := TargetNamespace(s.Target)

		switch RollbackClass(s.Class) {
		case ClassSnapshot:
			if snap == nil {
				rep.Failed = append(rep.Failed, FailedStep{s.NodeID, "provider has no Snapshotter"})
				return rep
			}
			got, err := snap.Restore(ctx, ns, s.Checkpoint)
			if err != nil {
				rep.Failed = append(rep.Failed, FailedStep{s.NodeID, "restore: " + err.Error()})
				return rep
			}
			if s.CheckpointDigest != "" && got != s.CheckpointDigest {
				rep.Failed = append(rep.Failed, FailedStep{s.NodeID,
					fmt.Sprintf("restore unverified: checkpoint should reproduce %s, got %s", s.CheckpointDigest, got)})
				return rep
			}
			rep.Applied = append(rep.Applied, s.NodeID)
			rep.Actions[s.NodeID] = actionLabel(s)

		case ClassCompensate:
			if comp == nil {
				rep.Failed = append(rep.Failed, FailedStep{s.NodeID, "provider has no Compensator"})
				return rep
			}
			if err := comp.Compensate(ctx, ns, s.Inverse, s.IdempotencyKey); err != nil {
				rep.Failed = append(rep.Failed, FailedStep{s.NodeID, "compensate: " + err.Error()})
				return rep
			}
			rep.Applied = append(rep.Applied, s.NodeID)
			rep.Actions[s.NodeID] = actionLabel(s)

		default:
			// Fail closed on an unrecognized reversal class rather than continue:
			// the daemon excludes pivots from a plan, so an unknown class here is
			// a malformed plan, and silently skipping it would report the session
			// reversed when a step was not applied.
			rep.Failed = append(rep.Failed, FailedStep{s.NodeID, "unknown reversal class: " + s.Class})
			return rep
		}
	}
	return rep
}

// RunPendingRollbacks executes one pass of the standing executor: it asks the
// daemon which sessions an operator has requested a rollback for, and reverses
// each one through the registry + vault. It is the loop the executor binary runs
// on a ticker, factored out so one pass is testable against a mock daemon.
//
// A failure to list the pending sessions halts the pass (nothing to do safely).
// A failure on one session is captured in that session's report and never stops
// the others: one unreachable provider must not block every other rollback.
func (c *Client) RunPendingRollbacks(ctx context.Context, reg *Registry, br vault.Broker) ([]RollbackReport, error) {
	sessions, err := c.PendingRollbacks(ctx)
	if err != nil {
		return nil, err
	}
	reports := make([]RollbackReport, 0, len(sessions))
	for _, s := range sessions {
		rep, err := c.RollbackWith(ctx, s, reg, br)
		if err != nil {
			reports = append(reports, RollbackReport{
				Session: s,
				Failed:  []FailedStep{{NodeID: s, Reason: err.Error()}},
			})
			continue
		}
		reports = append(reports, rep)
	}
	return reports, nil
}

// PendingRollbacks returns the sessions an operator has asked to be rolled back.
// An executor polls this and calls Rollback for each session whose provider it
// holds. The operator triggers; the executor, which has the provider
// credentials, carries it out.
func (c *Client) PendingRollbacks(ctx context.Context) ([]string, error) {
	resp, err := c.signedGet(ctx, c.aac.PSBase+"/rollback/requested")
	if err != nil {
		return nil, fmt.Errorf("%w: pending rollbacks: %v", ErrDaemonUnreachable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("pending rollbacks: daemon returned %d", resp.StatusCode)
	}
	var out struct {
		Sessions []string `json:"sessions"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("%w: decode pending: %v", ErrDaemonUnreachable, err)
	}
	return out.Sessions, nil
}

type planResponse struct {
	Session   string     `json:"session"`
	Steps     []PlanStep `json:"steps"`
	BlockedBy *struct {
		ID string `json:"id"`
	} `json:"blocked_by"`
}

func (c *Client) fetchPlan(ctx context.Context, session string) (planResponse, error) {
	u := c.aac.PSBase + "/rollback/plan?session=" + url.QueryEscape(session)
	resp, err := c.signedGet(ctx, u)
	if err != nil {
		return planResponse{}, fmt.Errorf("%w: fetch plan: %v", ErrDaemonUnreachable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
		return planResponse{}, fmt.Errorf("fetch plan: daemon returned %d: %s", resp.StatusCode, msg)
	}
	var plan planResponse
	if err := json.NewDecoder(resp.Body).Decode(&plan); err != nil {
		return planResponse{}, fmt.Errorf("%w: decode plan: %v", ErrDaemonUnreachable, err)
	}
	return plan, nil
}

func (c *Client) reportResult(ctx context.Context, rep RollbackReport) error {
	body, err := json.Marshal(map[string]any{
		"session":    rep.Session,
		"applied":    rep.Applied,
		"actions":    rep.Actions,
		"failed":     rep.Failed,
		"blocked_by": rep.BlockedBy,
	})
	if err != nil {
		return err
	}
	resp, err := c.signedPost(ctx, c.aac.PSBase+"/rollback/result", body)
	if err != nil {
		return fmt.Errorf("%w: report result: %v", ErrDaemonUnreachable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("report result: daemon returned %d", resp.StatusCode)
	}
	return nil
}

// signedGet sends a GET signed with the agent's key and possession header, the
// read-side counterpart of signedPost.
func (c *Client) signedGet(ctx context.Context, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	tok, err := c.aac.Agent.MintToken()
	if err != nil {
		return nil, fmt.Errorf("mint agent token: %w", err)
	}
	aauth.AttachSignatureKey(req, tok)
	if err := aauth.SignRequest(req, c.aac.Agent.Key, c.aac.Agent.Thumbprint()); err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	return c.aac.HTTPClient.Do(req)
}
