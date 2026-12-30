// Package surfaces contains deterministic pentest surface planners and
// analyzers for web APIs, networks, mobile applications and agent/MCP servers.
//
// Every surface implements Surface: Name reports the surface identifier and
// Plan turns an Input into planner-ready PlanItems. Plan methods never perform
// network I/O; analysis helpers (OpenAPI/WSDL/APK/IPA parsing, port scanning,
// TLS/header checks and the MCP client) are exposed separately so workers and
// the planner can test them in isolation.
package surfaces

import (
	"context"
	"fmt"
	"os/exec"
	"sort"
	"strings"
)

// PlanItem is one unit of work a planner can convert into a model.Intent.
type PlanItem struct {
	Title         string         `json:"title"`
	WorkerType    string         `json:"worker_type"`
	Objective     string         `json:"objective"`
	ProofCriteria string         `json:"proof_criteria"`
	Inputs        map[string]any `json:"inputs,omitempty"`
}

// Playbook is a deterministic testing descriptor that surfaces expose as plan
// items or documentation for workers.
type Playbook struct {
	Name          string   `json:"name"`
	Category      string   `json:"category"`
	WorkerType    string   `json:"worker_type"`
	Objective     string   `json:"objective"`
	ProofCriteria string   `json:"proof_criteria"`
	Steps         []string `json:"steps,omitempty"`
}

// PlanItem converts a playbook descriptor into a PlanItem, copying base into
// the item inputs and adding the playbook name/category.
func (p Playbook) PlanItem(base map[string]any) PlanItem {
	inputs := cloneMap(base)
	if inputs == nil {
		inputs = map[string]any{}
	}
	inputs["playbook"] = p.Name
	inputs["category"] = p.Category
	if len(p.Steps) > 0 {
		inputs["steps"] = append([]string(nil), p.Steps...)
	}
	return PlanItem{
		Title:         p.Name,
		WorkerType:    p.WorkerType,
		Objective:     p.Objective,
		ProofCriteria: p.ProofCriteria,
		Inputs:        inputs,
	}
}

// Input is the shared surface plan input. Surface-specific knobs belong in
// Params so the interface stays stable across surfaces.
type Input struct {
	Program   string            `json:"program,omitempty"`
	Target    string            `json:"target,omitempty"`
	URLs      []string          `json:"urls,omitempty"`
	Hosts     []string          `json:"hosts,omitempty"`
	Paths     []string          `json:"paths,omitempty"`
	Files     []string          `json:"files,omitempty"`
	RepoDir   string            `json:"repo_dir,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	Scope     []string          `json:"scope,omitempty"`
	AllowHost func(string) bool `json:"-"`
	Params    map[string]any    `json:"params,omitempty"`
}

// Param returns a surface-specific parameter.
func (in Input) Param(key string) (any, bool) {
	if in.Params == nil {
		return nil, false
	}
	v, ok := in.Params[key]
	return v, ok
}

// StringParam returns a string parameter (or the first element of a string
// slice), trimmed.
func (in Input) StringParam(key string) string {
	v, ok := in.Param(key)
	if !ok {
		return ""
	}
	switch typed := v.(type) {
	case string:
		return strings.TrimSpace(typed)
	case []string:
		if len(typed) > 0 {
			return strings.TrimSpace(typed[0])
		}
	case []any:
		if len(typed) > 0 {
			if s, ok := typed[0].(string); ok {
				return strings.TrimSpace(s)
			}
		}
	case fmt.Stringer:
		return strings.TrimSpace(typed.String())
	}
	return ""
}

// BoolParam returns a boolean parameter.
func (in Input) BoolParam(key string) bool {
	v, ok := in.Param(key)
	if !ok {
		return false
	}
	switch typed := v.(type) {
	case bool:
		return typed
	case string:
		switch strings.ToLower(strings.TrimSpace(typed)) {
		case "1", "true", "yes", "on":
			return true
		}
	}
	return false
}

// IntParam returns an integer parameter or def.
func (in Input) IntParam(key string, def int) int {
	v, ok := in.Param(key)
	if !ok {
		return def
	}
	switch typed := v.(type) {
	case int:
		return typed
	case int64:
		return int(typed)
	case float64:
		return int(typed)
	case string:
		var n int
		if _, err := fmt.Sscanf(strings.TrimSpace(typed), "%d", &n); err == nil {
			return n
		}
	}
	return def
}

// Surface is implemented by every pentest surface planner.
type Surface interface {
	Name() string
	Plan(ctx context.Context, input Input) ([]PlanItem, error)
}

// All returns the built-in surfaces in deterministic order.
func All() []Surface {
	return []Surface{
		NewWebAPI(),
		NewNetwork(),
		NewMobile(),
		NewAgentMCP(),
	}
}

// Get resolves a surface by name.
func Get(name string) (Surface, bool) {
	for _, s := range All() {
		if s.Name() == name {
			return s, true
		}
	}
	return nil, false
}

// Names returns the built-in surface names.
func Names() []string {
	out := make([]string, 0, 4)
	for _, s := range All() {
		out = append(out, s.Name())
	}
	return out
}

// Capability reports whether an external tool is available on PATH.
type Capability struct {
	Name      string `json:"name"`
	Available bool   `json:"available"`
	Path      string `json:"path,omitempty"`
}

// DetectCapability uses exec.LookPath only (never a shell) to check for an
// executable on PATH.
func DetectCapability(name string) Capability {
	name = strings.TrimSpace(name)
	capability := Capability{Name: name}
	if name == "" {
		return capability
	}
	if path, err := exec.LookPath(name); err == nil {
		capability.Available = true
		capability.Path = path
	}
	return capability
}

// DetectCapabilities checks several executables in order.
func DetectCapabilities(names ...string) []Capability {
	out := make([]Capability, 0, len(names))
	for _, name := range names {
		out = append(out, DetectCapability(name))
	}
	return out
}

// CapabilityMap indexes DetectCapabilities output by name.
func CapabilityMap(names ...string) map[string]Capability {
	out := make(map[string]Capability, len(names))
	for _, capability := range DetectCapabilities(names...) {
		out[capability.Name] = capability
	}
	return out
}

func newItem(title, workerType, objective, proof string, inputs map[string]any) PlanItem {
	if inputs == nil {
		inputs = map[string]any{}
	}
	return PlanItem{
		Title:         title,
		WorkerType:    workerType,
		Objective:     objective,
		ProofCriteria: proof,
		Inputs:        inputs,
	}
}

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

func cloneHeaders(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func uniqueSorted(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	sort.Strings(out)
	return out
}

func uniqueIntsSorted(values []int) []int {
	if len(values) == 0 {
		return nil
	}
	seen := map[int]bool{}
	out := make([]int, 0, len(values))
	for _, value := range values {
		if value <= 0 || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	sort.Ints(out)
	return out
}

func ctxErr(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	return ctx.Err()
}
