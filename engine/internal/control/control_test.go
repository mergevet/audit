package control_test

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/mergevet/audit/engine/internal/control"
	"github.com/mergevet/audit/engine/internal/model"
	"github.com/mergevet/audit/engine/internal/store"
)

func TestReadMissingAndWrite(t *testing.T) {
	s := store.New(t.TempDir())
	c, err := control.Read(s, "task-1")
	if err != nil || c.Paused || c.Panicked || c.Drained || c.Reason != "" {
		t.Fatalf("missing file should be zero control: %+v err=%v", c, err)
	}

	// file lives under TaskDir(task-1)/control.json
	wantPath := s.TaskDir("task-1") + "/control.json"
	if got := control.Path(s, "task-1"); got != wantPath {
		t.Fatalf("path = %q, want %q", got, wantPath)
	}

	if err := control.Write(s, "task-1", model.Control{Paused: true, Reason: "manual"}); err != nil {
		t.Fatal(err)
	}
	c, err = control.Read(s, "task-1")
	if err != nil || !c.Paused || c.Reason != "manual" || c.UpdatedAt.IsZero() {
		t.Fatalf("write/read failed: %+v err=%v", c, err)
	}
	if err := control.Write(s, "", model.Control{}); err == nil {
		t.Fatal("expected error for empty task id")
	}
}

func TestPauseResumeDrainReset(t *testing.T) {
	s := store.New(t.TempDir())

	if err := control.Pause(s, "task-2", "operator break"); err != nil {
		t.Fatal(err)
	}
	c, err := control.Read(s, "task-2")
	if err != nil || !c.Paused || c.Panicked || c.Drained || c.Reason != "operator break" || c.UpdatedAt.IsZero() {
		t.Fatalf("unexpected paused control: %+v err=%v", c, err)
	}
	if !control.IsPaused(s, "task-2") || control.IsStopped(s, "task-2") {
		t.Fatal("paused should be paused but not stopped")
	}

	// file is valid JSON at the expected location
	data, err := os.ReadFile(control.Path(s, "task-2"))
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("control file is not valid json: %v", err)
	}
	if raw["paused"] != true || raw["reason"] != "operator break" {
		t.Fatalf("unexpected control json: %v", raw)
	}

	if err := control.Resume(s, "task-2"); err != nil {
		t.Fatal(err)
	}
	c, err = control.Read(s, "task-2")
	if err != nil || c.Paused || c.Reason != "" {
		t.Fatalf("resume failed: %+v err=%v", c, err)
	}

	if err := control.Drain(s, "task-2", "wrapping up"); err != nil {
		t.Fatal(err)
	}
	c, _ = control.Read(s, "task-2")
	if !c.Drained || c.Reason != "wrapping up" || !control.IsStopped(s, "task-2") {
		t.Fatalf("drain failed: %+v", c)
	}

	if err := control.Reset(s, "task-2"); err != nil {
		t.Fatal(err)
	}
	c, err = control.Read(s, "task-2")
	if err != nil || c.Drained || c.Reason != "" || control.IsStopped(s, "task-2") {
		t.Fatalf("reset failed: %+v err=%v", c, err)
	}
	if _, err := os.Stat(control.Path(s, "task-2")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("reset should remove control file, stat err=%v", err)
	}
	// reset is idempotent
	if err := control.Reset(s, "task-2"); err != nil {
		t.Fatal(err)
	}
}

func TestPanicAndGlobalPanic(t *testing.T) {
	s := store.New(t.TempDir())

	if err := control.Panic(s, "task-3", "rogue request", true); err != nil {
		t.Fatal(err)
	}
	c, err := control.Read(s, "task-3")
	if err != nil || !c.Panicked || !c.KillSandboxes || c.Reason != "rogue request" {
		t.Fatalf("panic failed: %+v err=%v", c, err)
	}
	if !control.IsStopped(s, "task-3") {
		t.Fatal("panicked task should be stopped")
	}
	if control.IsStopped(s, "other-task") {
		t.Fatal("panic should be per-task")
	}

	// Resume does not clear panic.
	if err := control.Resume(s, "task-3"); err != nil {
		t.Fatal(err)
	}
	c, _ = control.Read(s, "task-3")
	if !c.Panicked || c.Reason != "rogue request" {
		t.Fatalf("resume should preserve panic: %+v", c)
	}

	// Global panic marker.
	if control.IsGlobalPanic(s) {
		t.Fatal("global panic should start false")
	}
	if err := control.PanicAll(s, "kill switch"); err != nil {
		t.Fatal(err)
	}
	if !control.IsGlobalPanic(s) || !control.IsStopped(s, "other-task") {
		t.Fatal("global panic should stop all tasks")
	}
	gc, err := control.ReadGlobalPanic(s)
	if err != nil || !gc.Panicked || gc.Reason != "kill switch" {
		t.Fatalf("global marker unreadable: %+v err=%v", gc, err)
	}
	if _, err := os.Stat(control.GlobalPath(s)); err != nil {
		t.Fatalf("global marker file missing: %v", err)
	}
	if err := control.ClearGlobalPanic(s); err != nil {
		t.Fatal(err)
	}
	if control.IsGlobalPanic(s) || control.IsStopped(s, "other-task") {
		t.Fatal("clearing global panic should unstop tasks")
	}
	// idempotent clear
	if err := control.ClearGlobalPanic(s); err != nil {
		t.Fatal(err)
	}
}

func TestConcurrentControlUpdates(t *testing.T) {
	s := store.New(t.TempDir())
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := control.Pause(s, "task-race", "p"); err != nil {
			t.Errorf("pause: %v", err)
		}
	}()
	go func() {
		defer wg.Done()
		if err := control.Drain(s, "task-race", "d"); err != nil {
			t.Errorf("drain: %v", err)
		}
	}()
	wg.Wait()
	c, err := control.Read(s, "task-race")
	if err != nil {
		t.Fatal(err)
	}
	if !c.Paused || !c.Drained {
		t.Fatalf("concurrent updates lost a flag: %+v", c)
	}
}

func TestWaitWhilePaused(t *testing.T) {
	s := store.New(t.TempDir())

	// not paused -> immediate nil
	if err := control.WaitWhilePaused(context.Background(), s, "task-w", time.Millisecond); err != nil {
		t.Fatalf("not paused should return nil: %v", err)
	}

	// paused then resumed
	if err := control.Pause(s, "task-w", "hold"); err != nil {
		t.Fatal(err)
	}
	go func() {
		time.Sleep(30 * time.Millisecond)
		_ = control.Resume(s, "task-w")
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := control.WaitWhilePaused(ctx, s, "task-w", 5*time.Millisecond); err != nil {
		t.Fatalf("wait after resume failed: %v", err)
	}

	// cancellation while still paused
	if err := control.Pause(s, "task-w", "hold again"); err != nil {
		t.Fatal(err)
	}
	cctx, ccancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer ccancel()
	if err := control.WaitWhilePaused(cctx, s, "task-w", 5*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected deadline exceeded, got %v", err)
	}

	// panic while paused ends the wait
	go func() {
		time.Sleep(20 * time.Millisecond)
		_ = control.Panic(s, "task-w", "boom", false)
	}()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel2()
	if err := control.WaitWhilePaused(ctx2, s, "task-w", 5*time.Millisecond); err != nil {
		t.Fatalf("wait after panic failed: %v", err)
	}

	// global panic while paused ends the wait
	_ = control.Reset(s, "task-w")
	_ = control.Pause(s, "task-w", "hold")
	go func() {
		time.Sleep(20 * time.Millisecond)
		_ = control.PanicAll(s, "global")
	}()
	ctx3, cancel3 := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel3()
	if err := control.WaitWhilePaused(ctx3, s, "task-w", 5*time.Millisecond); err != nil {
		t.Fatalf("wait after global panic failed: %v", err)
	}
}
