package interpose

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"

	aauth "github.com/aauth-dev/aauth-go"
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
	Applied   []string     // node ids undone, in the order they were undone
	Failed    []FailedStep // the step that halted the rollback, if any
	BlockedBy string       // the pivot id the plan stopped at, if any
}

// Rollback reverses a session: it fetches the reviewed plan from the daemon,
// applies each step against the provider (the only party that holds the memory
// backend), and reports the outcome back for the daemon to record. The provider
// must implement Snapshotter and/or Compensator for the classes its plan
// contains. Execution lives here, not in the daemon, because this is where the
// provider credentials are.
func (c *Client) Rollback(ctx context.Context, session string, p MemoryProvider) (RollbackReport, error) {
	plan, err := c.fetchPlan(ctx, session)
	if err != nil {
		return RollbackReport{}, err
	}
	rep := applySteps(ctx, plan.Steps, p)
	rep.Session = session
	if plan.BlockedBy != nil {
		rep.BlockedBy = plan.BlockedBy.ID
	}
	// Best-effort accountability: a failed report never fails the rollback that
	// already ran, but the daemon should hear what happened.
	_ = c.reportResult(ctx, rep)
	return rep, nil
}

// applySteps runs a plan against the provider, stopping at the first step it
// cannot complete (the saga halt: a stuck compensation or an unverified restore
// is surfaced, not skipped). It is pure over the provider, so the ordering and
// the stop-on-failure behavior can be tested without a daemon.
func applySteps(ctx context.Context, steps []PlanStep, p MemoryProvider) RollbackReport {
	var rep RollbackReport
	snap, _ := p.(Snapshotter)
	comp, _ := p.(Compensator)

	for _, s := range steps {
		switch RollbackClass(s.Class) {
		case ClassSnapshot:
			if snap == nil {
				rep.Failed = append(rep.Failed, FailedStep{s.NodeID, "provider has no Snapshotter"})
				return rep
			}
			got, err := snap.Restore(ctx, s.Checkpoint)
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

		case ClassCompensate:
			if comp == nil {
				rep.Failed = append(rep.Failed, FailedStep{s.NodeID, "provider has no Compensator"})
				return rep
			}
			if err := comp.Compensate(ctx, s.Inverse, s.IdempotencyKey); err != nil {
				rep.Failed = append(rep.Failed, FailedStep{s.NodeID, "compensate: " + err.Error()})
				return rep
			}
			rep.Applied = append(rep.Applied, s.NodeID)

		default:
			// A pivot never appears in a plan (the daemon excludes it); ignore
			// anything unexpected rather than guess at how to undo it.
		}
	}
	return rep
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
		"session": rep.Session,
		"applied": rep.Applied,
		"failed":  rep.Failed,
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
