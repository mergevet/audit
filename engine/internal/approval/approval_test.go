package approval_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/mergevet/audit/engine/internal/approval"
	"github.com/mergevet/audit/engine/internal/store"
)

func TestRequestListAndGet(t *testing.T) {
	s := store.New(t.TempDir())

	a1, err := approval.Request(s, "task-1", "egress", "Send report", "confirm egress", map[string]any{"url": "https://api.acme.test"})
	if err != nil {
		t.Fatal(err)
	}
	if a1.ID == "" || a1.Status != approval.StatusPending || a1.TaskID != "task-1" || a1.CreatedAt.IsZero() {
		t.Fatalf("unexpected approval: %+v", a1)
	}
	if a1.Payload["url"] != "https://api.acme.test" {
		t.Fatalf("payload lost: %+v", a1.Payload)
	}

	a2, err := approval.Request(s, "task-1", "write", "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if a2.Title != "write" {
		t.Fatalf("empty title should default to kind: %q", a2.Title)
	}

	got, err := approval.Get(s, "task-1", a1.ID)
	if err != nil || got.ID != a1.ID {
		t.Fatalf("get failed: %+v err=%v", got, err)
	}
	if _, err := approval.Get(s, "task-1", "missing"); !errors.Is(err, approval.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	list, err := approval.List(s, "task-1", "")
	if err != nil || len(list) != 2 {
		t.Fatalf("list all failed: %d err=%v", len(list), err)
	}
	if list[0].ID != a1.ID || list[1].ID != a2.ID {
		t.Fatalf("list not ordered by creation: %+v", list)
	}
	pending, err := approval.List(s, "task-1", approval.StatusPending)
	if err != nil || len(pending) != 2 {
		t.Fatalf("pending filter failed: %d err=%v", len(pending), err)
	}
	approved, err := approval.List(s, "task-1", "approved")
	if err != nil || len(approved) != 0 {
		t.Fatalf("approved filter should be empty: %d err=%v", len(approved), err)
	}
	if _, err := approval.Request(s, "task-1", "", "x", "", nil); err == nil {
		t.Fatal("expected error for empty kind")
	}
	if _, err := approval.Request(s, "", "egress", "x", "", nil); err == nil {
		t.Fatal("expected error for empty task id")
	}
}

func TestDecide(t *testing.T) {
	s := store.New(t.TempDir())
	a, err := approval.Request(s, "task-2", "egress", "Send", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	decided, err := approval.Decide(s, "task-2", a.ID, true, "alice", "ok")
	if err != nil {
		t.Fatal(err)
	}
	if decided.Status != approval.StatusApproved || decided.DecidedBy != "alice" || decided.Reason != "ok" || decided.DecidedAt == nil {
		t.Fatalf("unexpected decision: %+v", decided)
	}
	// persisted
	got, err := approval.Get(s, "task-2", a.ID)
	if err != nil || got.Status != approval.StatusApproved || got.DecidedBy != "alice" {
		t.Fatalf("decision not persisted: %+v err=%v", got, err)
	}
	// second decision errors
	if _, err := approval.Decide(s, "task-2", a.ID, false, "bob", "no"); !errors.Is(err, approval.ErrAlreadyDecided) {
		t.Fatalf("expected ErrAlreadyDecided, got %v", err)
	}
	// unknown id
	if _, err := approval.Decide(s, "task-2", "missing", true, "bob", ""); !errors.Is(err, approval.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	// rejection
	b, err := approval.Request(s, "task-2", "egress", "Send 2", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	rejected, err := approval.Decide(s, "task-2", b.ID, false, "bob", "not today")
	if err != nil || rejected.Status != approval.StatusRejected {
		t.Fatalf("unexpected rejection: %+v err=%v", rejected, err)
	}
	rejectedList, _ := approval.List(s, "task-2", approval.StatusRejected)
	if len(rejectedList) != 1 || rejectedList[0].ID != b.ID {
		t.Fatalf("rejected filter failed: %+v", rejectedList)
	}
}

func TestConcurrentRequestDecide(t *testing.T) {
	s := store.New(t.TempDir())
	const n = 8
	var wg sync.WaitGroup
	ids := make(chan string, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a, err := approval.Request(s, "task-race", "egress", "Send", "", map[string]any{"i": 1})
			if err != nil {
				t.Errorf("request: %v", err)
				return
			}
			ids <- a.ID
		}()
	}
	wg.Wait()
	close(ids)
	var all []string
	for id := range ids {
		all = append(all, id)
	}
	list, err := approval.List(s, "task-race", "")
	if err != nil || len(list) != n {
		t.Fatalf("expected %d approvals, got %d (err=%v)", n, len(list), err)
	}

	// Concurrent decisions: exactly one wins.
	winners := 0
	var mu sync.Mutex
	for _, id := range all {
		wg.Add(1)
		go func(id string) {
			defer wg.Done()
			if _, err := approval.Decide(s, "task-race", id, true, "alice", ""); err == nil {
				mu.Lock()
				winners++
				mu.Unlock()
			} else if !errors.Is(err, approval.ErrAlreadyDecided) {
				t.Errorf("decide: %v", err)
			}
		}(id)
	}
	wg.Wait()
	if winners != n {
		t.Fatalf("expected %d winners, got %d", n, winners)
	}
}

func TestWaitApprovedRejectedAndCancel(t *testing.T) {
	s := store.New(t.TempDir())

	// approved asynchronously
	a, err := approval.Request(s, "task-wait", "egress", "Send", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(30 * time.Millisecond)
		_, _ = approval.Decide(s, "task-wait", a.ID, true, "alice", "")
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	got, err := approval.Wait(ctx, s, "task-wait", a.ID, 5*time.Millisecond)
	if err != nil || got.Status != approval.StatusApproved {
		t.Fatalf("wait approved failed: %+v err=%v", got, err)
	}

	// rejected
	b, err := approval.Request(s, "task-wait", "egress", "Send 2", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(20 * time.Millisecond)
		_, _ = approval.Decide(s, "task-wait", b.ID, false, "bob", "no")
	}()
	got, err = approval.Wait(ctx, s, "task-wait", b.ID, 5*time.Millisecond)
	if !errors.Is(err, approval.ErrRejected) || got == nil || got.Status != approval.StatusRejected {
		t.Fatalf("wait rejected failed: %+v err=%v", got, err)
	}

	// cancellation
	c, err := approval.Request(s, "task-wait", "egress", "Send 3", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	cctx, ccancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer ccancel()
	if _, err := approval.Wait(cctx, s, "task-wait", c.ID, 5*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline exceeded, got %v", err)
	}

	// unknown id
	if _, err := approval.Wait(context.Background(), s, "task-wait", "missing", time.Millisecond); !errors.Is(err, approval.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}
