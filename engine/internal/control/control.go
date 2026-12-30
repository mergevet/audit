// Package control implements per-task pause/panic/drain flags stored in a
// control file under store.TaskDir(taskID)/control.json, plus a global
// state/panic.json stop marker that applies to every task.
//
// Writes are atomic (temp file + rename) and mutations are serialized with the
// store's advisory lock so operators can flip flags from another process while
// workers poll them.
package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mergevet/audit/engine/internal/model"
	"github.com/mergevet/audit/engine/internal/store"
)

const (
	// ControlFileName is the per-task control file name inside the task dir.
	ControlFileName = "control.json"
	// GlobalPanicFileName is the global stop marker under the store root.
	GlobalPanicFileName = "panic.json"
)

var errNilStore = errors.New("control: nil store")

// Path returns the per-task control file path.
func Path(s *store.Store, taskID string) string {
	return filepath.Join(s.TaskDir(taskID), ControlFileName)
}

// GlobalPath returns the global panic marker path (state/panic.json).
func GlobalPath(s *store.Store) string {
	return filepath.Join(s.Root, GlobalPanicFileName)
}

func readControl(path string) (model.Control, error) {
	var c model.Control
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return c, nil
	}
	if err := json.Unmarshal(data, &c); err != nil {
		return model.Control{}, fmt.Errorf("control: parse %s: %w", path, err)
	}
	return c, nil
}

func atomicWriteFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".control-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

func writeControl(path string, c model.Control) error {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return atomicWriteFile(path, data)
}

// Read loads the task control file. A missing or empty file yields a zero
// Control and nil error.
func Read(s *store.Store, taskID string) (model.Control, error) {
	if s == nil {
		return model.Control{}, errNilStore
	}
	return readControl(Path(s, taskID))
}

// Write atomically replaces the task control file.
func Write(s *store.Store, taskID string, c model.Control) error {
	if s == nil {
		return errNilStore
	}
	if strings.TrimSpace(taskID) == "" {
		return errors.New("control: task id is required")
	}
	c.UpdatedAt = time.Now().UTC()
	return writeControl(Path(s, taskID), c)
}

func lockKey(taskID string) string { return "control:" + taskID }

func update(s *store.Store, taskID string, fn func(*model.Control)) error {
	if s == nil {
		return errNilStore
	}
	if strings.TrimSpace(taskID) == "" {
		return errors.New("control: task id is required")
	}
	return s.WithLock(lockKey(taskID), func() error {
		c, err := Read(s, taskID)
		if err != nil {
			return err
		}
		fn(&c)
		return Write(s, taskID, c)
	})
}

// Panic flags the task as panicked (stopping workers) and records the reason.
// killSandboxes requests that sandboxes be torn down.
func Panic(s *store.Store, taskID, reason string, killSandboxes bool) error {
	return update(s, taskID, func(c *model.Control) {
		c.Panicked = true
		if strings.TrimSpace(reason) != "" {
			c.Reason = reason
		}
		if killSandboxes {
			c.KillSandboxes = true
		}
	})
}

// Pause asks workers to pause after their current step.
func Pause(s *store.Store, taskID, reason string) error {
	return update(s, taskID, func(c *model.Control) {
		c.Paused = true
		if strings.TrimSpace(reason) != "" {
			c.Reason = reason
		}
	})
}

// Resume clears the pause flag. Panic and drain flags are left untouched.
func Resume(s *store.Store, taskID string) error {
	return update(s, taskID, func(c *model.Control) {
		c.Paused = false
		if !c.Panicked && !c.Drained {
			c.Reason = ""
		}
	})
}

// Drain asks workers to stop claiming new intents and finish gracefully.
func Drain(s *store.Store, taskID, reason string) error {
	return update(s, taskID, func(c *model.Control) {
		c.Drained = true
		if strings.TrimSpace(reason) != "" {
			c.Reason = reason
		}
	})
}

// Reset removes the task control file (clearing pause/panic/drain).
func Reset(s *store.Store, taskID string) error {
	if s == nil {
		return errNilStore
	}
	if strings.TrimSpace(taskID) == "" {
		return errors.New("control: task id is required")
	}
	return s.WithLock(lockKey(taskID), func() error {
		err := os.Remove(Path(s, taskID))
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	})
}

// IsPaused reports whether the task control file has Paused set.
func IsPaused(s *store.Store, taskID string) bool {
	c, err := Read(s, taskID)
	return err == nil && c.Paused
}

// IsStopped reports whether work should stop for the task: the task is
// panicked or drained, or the global panic marker is active. A paused task is
// not considered stopped (use IsPaused / WaitWhilePaused).
func IsStopped(s *store.Store, taskID string) bool {
	if s == nil {
		return false
	}
	if c, err := Read(s, taskID); err == nil && (c.Panicked || c.Drained) {
		return true
	}
	return IsGlobalPanic(s)
}

// ReadGlobalPanic reads the global panic marker (state/panic.json). A missing
// file yields a zero Control and nil error.
func ReadGlobalPanic(s *store.Store) (model.Control, error) {
	if s == nil {
		return model.Control{}, errNilStore
	}
	return readControl(GlobalPath(s))
}

const globalLockKey = "control:global"

// PanicAll writes the global panic marker, stopping every task.
func PanicAll(s *store.Store, reason string) error {
	if s == nil {
		return errNilStore
	}
	return s.WithLock(globalLockKey, func() error {
		c, err := ReadGlobalPanic(s)
		if err != nil {
			return err
		}
		c.Panicked = true
		if strings.TrimSpace(reason) != "" {
			c.Reason = reason
		}
		c.UpdatedAt = time.Now().UTC()
		return writeControl(GlobalPath(s), c)
	})
}

// ClearGlobalPanic removes the global panic marker.
func ClearGlobalPanic(s *store.Store) error {
	if s == nil {
		return errNilStore
	}
	return s.WithLock(globalLockKey, func() error {
		err := os.Remove(GlobalPath(s))
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	})
}

// IsGlobalPanic reports whether the global panic marker is active.
func IsGlobalPanic(s *store.Store) bool {
	if s == nil {
		return false
	}
	c, err := ReadGlobalPanic(s)
	return err == nil && c.Panicked
}

// WaitWhilePaused blocks while the task is paused, polling every poll interval
// (default 250ms). It returns nil once the task is no longer paused, or when a
// panic/drain (task or global) is detected. Context cancellation returns
// ctx.Err().
func WaitWhilePaused(ctx context.Context, s *store.Store, taskID string, poll time.Duration) error {
	if s == nil {
		return errNilStore
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if poll <= 0 {
		poll = 250 * time.Millisecond
	}
	for {
		c, err := Read(s, taskID)
		if err != nil {
			return err
		}
		if !c.Paused || c.Panicked || c.Drained || IsGlobalPanic(s) {
			return nil
		}
		timer := time.NewTimer(poll)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}
