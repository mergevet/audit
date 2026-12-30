// Package approval implements a persisted human approval queue built on
// store.Store and model.Approval. Approvals live in the task state's
// Approvals map and all mutations are serialized with the store's advisory
// lock so multiple workers/CLIs can race safely.
package approval

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/mergevet/audit/engine/internal/model"
	"github.com/mergevet/audit/engine/internal/store"
)

// Approval statuses.
const (
	StatusPending  = "pending"
	StatusApproved = "approved"
	StatusRejected = "rejected"
)

var (
	// ErrNotFound is returned when an approval ID is unknown for the task.
	ErrNotFound = errors.New("approval: not found")
	// ErrAlreadyDecided is returned when deciding a non-pending approval.
	ErrAlreadyDecided = errors.New("approval: already decided")
	// ErrRejected is returned by Wait when a human rejected the request.
	ErrRejected = errors.New("approval: rejected")
)

func lockKey(taskID string) string { return "approval:" + taskID }

func cloneMap(in map[string]any) map[string]any {
	if in == nil {
		return nil
	}
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// Request creates a pending approval in the task state and returns it.
func Request(s *store.Store, taskID, kind, title, desc string, payload map[string]any) (*model.Approval, error) {
	if s == nil {
		return nil, errors.New("approval: nil store")
	}
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return nil, errors.New("approval: task id is required")
	}
	kind = strings.TrimSpace(kind)
	if kind == "" {
		return nil, errors.New("approval: kind is required")
	}
	title = strings.TrimSpace(title)
	if title == "" {
		title = kind
	}
	now := time.Now().UTC()
	approval := &model.Approval{
		ID:          store.NewID("apr"),
		TaskID:      taskID,
		Kind:        kind,
		Title:       title,
		Description: desc,
		Status:      StatusPending,
		Payload:     cloneMap(payload),
		CreatedAt:   now,
	}
	err := s.WithLock(lockKey(taskID), func() error {
		state, err := s.LoadTaskState(taskID)
		if err != nil {
			return err
		}
		if state.Approvals == nil {
			state.Approvals = map[string]*model.Approval{}
		}
		state.Approvals[approval.ID] = approval
		return s.SaveTaskState(state)
	})
	if err != nil {
		return nil, err
	}
	_ = s.AppendEvent(taskID, map[string]any{
		"event":         "approval_requested",
		"approval_id":   approval.ID,
		"approval_kind": approval.Kind,
		"title":         approval.Title,
	})
	return approval, nil
}

// Get returns one approval by ID.
func Get(s *store.Store, taskID, id string) (*model.Approval, error) {
	if s == nil {
		return nil, errors.New("approval: nil store")
	}
	state, err := s.LoadTaskState(taskID)
	if err != nil {
		return nil, err
	}
	approval, ok := state.Approvals[id]
	if !ok || approval == nil {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, id)
	}
	return approval, nil
}

// List returns task approvals, optionally filtered by status (pending,
// approved, rejected; empty or "all" returns everything), ordered by creation
// time then ID.
func List(s *store.Store, taskID, status string) ([]*model.Approval, error) {
	if s == nil {
		return nil, errors.New("approval: nil store")
	}
	state, err := s.LoadTaskState(taskID)
	if err != nil {
		return nil, err
	}
	filter := strings.ToLower(strings.TrimSpace(status))
	if filter == "all" {
		filter = ""
	}
	out := make([]*model.Approval, 0, len(state.Approvals))
	for _, approval := range state.Approvals {
		if approval == nil {
			continue
		}
		if filter != "" && strings.ToLower(approval.Status) != filter {
			continue
		}
		out = append(out, approval)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

// Decide records a human decision for a pending approval. It returns
// ErrNotFound for an unknown ID and ErrAlreadyDecided when the approval is no
// longer pending.
func Decide(s *store.Store, taskID, id string, approved bool, by, reason string) (*model.Approval, error) {
	if s == nil {
		return nil, errors.New("approval: nil store")
	}
	taskID = strings.TrimSpace(taskID)
	id = strings.TrimSpace(id)
	if taskID == "" || id == "" {
		return nil, errors.New("approval: task id and approval id are required")
	}
	var decided *model.Approval
	err := s.WithLock(lockKey(taskID), func() error {
		state, err := s.LoadTaskState(taskID)
		if err != nil {
			return err
		}
		approval, ok := state.Approvals[id]
		if !ok || approval == nil {
			return fmt.Errorf("%w: %s", ErrNotFound, id)
		}
		if approval.Status != StatusPending {
			return fmt.Errorf("%w: %s is %s", ErrAlreadyDecided, id, approval.Status)
		}
		now := time.Now().UTC()
		if approved {
			approval.Status = StatusApproved
		} else {
			approval.Status = StatusRejected
		}
		approval.DecidedBy = strings.TrimSpace(by)
		approval.Reason = reason
		approval.DecidedAt = &now
		if err := s.SaveTaskState(state); err != nil {
			return err
		}
		decided = approval
		return nil
	})
	if err != nil {
		return nil, err
	}
	_ = s.AppendEvent(taskID, map[string]any{
		"event":       "approval_decided",
		"approval_id": decided.ID,
		"status":      decided.Status,
		"decided_by":  decided.DecidedBy,
		"reason":      decided.Reason,
	})
	return decided, nil
}

// Wait blocks until the approval is decided, the context is cancelled, or the
// store cannot be read. It returns the approval and nil when approved, the
// approval and ErrRejected when rejected, and ctx.Err() on cancellation.
func Wait(ctx context.Context, s *store.Store, taskID, id string, poll time.Duration) (*model.Approval, error) {
	if s == nil {
		return nil, errors.New("approval: nil store")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if poll <= 0 {
		poll = time.Second
	}
	for {
		approval, err := Get(s, taskID, id)
		if err != nil {
			return nil, err
		}
		switch approval.Status {
		case StatusApproved:
			return approval, nil
		case StatusRejected:
			return approval, ErrRejected
		}
		timer := time.NewTimer(poll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return approval, ctx.Err()
		case <-timer.C:
		}
	}
}
