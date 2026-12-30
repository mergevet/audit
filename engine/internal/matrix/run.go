package matrix

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/mergevet/audit/engine/internal/roles"
)

const defaultMaxBodyBytes int64 = 1 << 20

var defaultHTTPClient = &http.Client{Timeout: 20 * time.Second}

type probeResult struct {
	cell     Cell
	evidence Evidence
	body     string
}

type runner struct {
	cfg          Config
	client       HTTPDoer
	maxBody      int64
	expectations expectationSet
	cache        map[string]*roles.Session
	result       Result
}

// Run executes the access matrix for every role and target in cfg and returns
// the observed cells, evidence entries and findings.
func Run(ctx context.Context, cfg Config) (Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := validateConfig(cfg); err != nil {
		return Result{}, err
	}
	maxBody := cfg.MaxBodyBytes
	if maxBody <= 0 {
		maxBody = defaultMaxBodyBytes
	}
	client := cfg.Client
	if client == nil {
		client = defaultHTTPClient
	}
	r := &runner{
		cfg:          cfg,
		client:       client,
		maxBody:      maxBody,
		expectations: newExpectationSet(cfg.Expectations),
		cache:        map[string]*roles.Session{},
	}
	targets := normalizeTargets(cfg.Targets)
	for _, target := range targets {
		for _, role := range cfg.Roles {
			if err := ctx.Err(); err != nil {
				finalize(&r.result, cfg)
				return r.result, err
			}
			if err := r.probeRole(ctx, target, role); err != nil {
				finalize(&r.result, cfg)
				return r.result, err
			}
		}
	}
	finalize(&r.result, cfg)
	return r.result, nil
}

func validateConfig(cfg Config) error {
	for i, target := range cfg.Targets {
		if strings.TrimSpace(target.URL) == "" {
			return fmt.Errorf("target %d (%q): url is required", i, target.ID)
		}
	}
	for i, exp := range cfg.Expectations {
		if strings.TrimSpace(exp.Role) == "" {
			return fmt.Errorf("expectation %d: role is required", i)
		}
		switch strings.ToLower(strings.TrimSpace(exp.Access)) {
		case "", AccessAllow, AccessDeny, AccessAny:
		default:
			return fmt.Errorf("expectation %d: invalid access %q (want allow, deny or any)", i, exp.Access)
		}
	}
	return nil
}

func normalizeTargets(in []Target) []Target {
	out := make([]Target, len(in))
	copy(out, in)
	for i := range out {
		out[i].ID = strings.TrimSpace(out[i].ID)
		if out[i].ID == "" {
			out[i].ID = fmt.Sprintf("target-%d", i+1)
		}
		out[i].Method = strings.ToUpper(strings.TrimSpace(out[i].Method))
		if out[i].Method == "" {
			out[i].Method = http.MethodGet
		}
	}
	return out
}

func (r *runner) probeRole(ctx context.Context, target Target, role roles.Role) error {
	roleLabel := role.Label()
	roleType := string(role.EffectiveType())
	if r.cfg.Scope != nil && !r.cfg.Scope(target, role) {
		cell := Cell{
			Role:     roleLabel,
			RoleType: roleType,
			Target:   target.ID,
			Owner:    target.Owner,
			URL:      target.URL,
			Method:   target.Method,
			Skipped:  true,
			Verdict:  "out_of_scope",
		}
		r.result.Cells = append(r.result.Cells, cell)
		emit(r.cfg.Callback, Event{Type: "skip", Role: roleLabel, RoleType: roleType, Target: target.ID, Cell: &cell})
		return nil
	}
	if target.requiresMFA() {
		if mfa, ok := lookupMFASessions(r.cfg.MFASessions, role); ok && (mfa.Before != nil || mfa.After != nil) {
			return r.runMFA(ctx, target, role, mfa)
		}
	}
	session, err := r.session(ctx, role)
	if err != nil {
		return err
	}
	probe := r.execute(ctx, target, role, session, "")
	r.record(target, role, probe)
	return nil
}

func (r *runner) runMFA(ctx context.Context, target Target, role roles.Role, mfa MFASessions) error {
	var before, after *probeResult
	if mfa.Before != nil {
		p := r.execute(ctx, target, role, mfa.Before, "before_mfa")
		before = &p
	}
	if mfa.After != nil {
		p := r.execute(ctx, target, role, mfa.After, "after_mfa")
		after = &p
	}
	if before != nil {
		r.result.Evidence = append(r.result.Evidence, before.evidence)
	}
	if after != nil {
		r.result.Evidence = append(r.result.Evidence, after.evidence)
	}

	if before != nil {
		cell := before.cell
		access := cell.Allowed && markerOK(target.Marker, before.body)
		exp := resolvedExpectation{found: true, access: AccessDeny, source: "mfa"}
		match := !access
		cell.Expected = AccessDeny
		cell.ExpectSource = "mfa"
		cell.Match = boolPtr(match)
		cell.Verdict = "ok"
		if access {
			cell.Verdict = KindMFABypass
		}
		r.result.Cells = append(r.result.Cells, cell)
		emit(r.cfg.Callback, Event{
			Type: "request", Role: cell.Role, RoleType: cell.RoleType, Target: cell.Target, Phase: cell.Phase, Cell: &cell,
		})
		if access {
			ids := []string{before.evidence.ID}
			if after != nil {
				ids = append(ids, after.evidence.ID)
			}
			finding := buildFinding(KindMFABypass, target, role, cell, exp, ids)
			r.result.findings = append(r.result.findings, finding)
			emit(r.cfg.Callback, Event{
				Type: "finding", Role: cell.Role, RoleType: cell.RoleType, Target: cell.Target, Phase: cell.Phase, Finding: &finding,
			})
		}
	}
	if after != nil {
		cell := after.cell
		access := cell.Allowed && markerOK(target.Marker, after.body)
		exp := resolvedExpectation{found: true, access: AccessAllow, source: "mfa"}
		cell.Expected = AccessAllow
		cell.ExpectSource = "mfa"
		cell.Match = boolPtr(access)
		cell.Verdict = "ok"
		if !access {
			cell.Verdict = KindMFAStepUpFailed
		}
		r.result.Cells = append(r.result.Cells, cell)
		emit(r.cfg.Callback, Event{
			Type: "request", Role: cell.Role, RoleType: cell.RoleType, Target: cell.Target, Phase: cell.Phase, Cell: &cell,
		})
		if !access {
			finding := buildFinding(KindMFAStepUpFailed, target, role, cell, exp, []string{after.evidence.ID})
			r.result.findings = append(r.result.findings, finding)
			emit(r.cfg.Callback, Event{
				Type: "finding", Role: cell.Role, RoleType: cell.RoleType, Target: cell.Target, Phase: cell.Phase, Finding: &finding,
			})
		}
	}
	return nil
}

func (r *runner) record(target Target, role roles.Role, probe probeResult) {
	cell := probe.cell
	exp := r.expectations.resolve(target, role)
	verdict, match := evaluateCell(target, role, cell, probe.body, exp)
	cell.Expected = exp.access
	cell.ExpectSource = exp.source
	cell.Match = boolPtr(match)
	cell.Verdict = verdict
	r.result.Cells = append(r.result.Cells, cell)
	r.result.Evidence = append(r.result.Evidence, probe.evidence)
	emit(r.cfg.Callback, Event{
		Type: "request", Role: cell.Role, RoleType: cell.RoleType, Target: cell.Target, Phase: cell.Phase, Cell: &cell,
	})
	if verdict == "ok" {
		return
	}
	finding := buildFinding(verdict, target, role, cell, exp, []string{probe.evidence.ID})
	r.result.findings = append(r.result.findings, finding)
	emit(r.cfg.Callback, Event{
		Type: "finding", Role: cell.Role, RoleType: cell.RoleType, Target: cell.Target, Phase: cell.Phase, Finding: &finding,
	})
}

func (r *runner) session(ctx context.Context, role roles.Role) (*roles.Session, error) {
	key := string(role.EffectiveType()) + "|" + role.Label()
	if cached, ok := r.cache[key]; ok {
		return cached, nil
	}
	if configured, ok := lookupSession(r.cfg.Sessions, role); ok {
		r.cache[key] = configured
		return configured, nil
	}
	session, err := roles.Login(ctx, role, r.client)
	if err != nil {
		return nil, err
	}
	r.cache[key] = session
	return session, nil
}

func (r *runner) execute(ctx context.Context, target Target, role roles.Role, session *roles.Session, phase string) probeResult {
	cell := Cell{
		Role:     role.Label(),
		RoleType: string(role.EffectiveType()),
		Target:   target.ID,
		Owner:    target.Owner,
		Phase:    phase,
		Method:   target.Method,
	}
	evidence := Evidence{
		Kind:      "http_exchange",
		Role:      role.Label(),
		Target:    target.ID,
		Phase:     phase,
		CreatedAt: time.Now().UTC(),
	}
	fail := func(endpoint string, err error) probeResult {
		cell.URL = endpoint
		cell.Error = err.Error()
		evidence.ID = newID("ev")
		evidence.CreatedAt = time.Now().UTC()
		evidence.Request = RequestRecord{Method: cell.Method, URL: endpoint}
		cell.EvidenceID = evidence.ID
		return probeResult{cell: cell, evidence: evidence}
	}

	endpoint, err := resolveURL(r.cfg.BaseURL, target.URL)
	if err != nil {
		return fail(target.URL, err)
	}
	cell.URL = endpoint
	bodyBytes, contentType, err := encodeBody(target.Body)
	if err != nil {
		return fail(endpoint, fmt.Errorf("encode body: %w", err))
	}
	var reader io.Reader
	if len(bodyBytes) > 0 {
		reader = bytes.NewReader(bodyBytes)
	}
	req, err := http.NewRequestWithContext(ctx, target.Method, endpoint, reader)
	if err != nil {
		return fail(endpoint, fmt.Errorf("build request: %w", err))
	}
	for name, value := range target.Headers {
		req.Header.Set(name, value)
	}
	if contentType != "" && req.Header.Get("Content-Type") == "" {
		req.Header.Set("Content-Type", contentType)
	}
	if session != nil {
		for name, values := range session.Header() {
			if len(values) == 0 {
				continue
			}
			if strings.EqualFold(name, "Cookie") {
				cookie := values[0]
				if existing := req.Header.Get("Cookie"); existing != "" && cookie != "" {
					req.Header.Set("Cookie", existing+"; "+cookie)
				} else if cookie != "" {
					req.Header.Set("Cookie", cookie)
				}
				continue
			}
			if req.Header.Get(name) == "" {
				req.Header.Set(name, values[0])
			}
		}
	}
	evidence.Request = RequestRecord{
		Method:  req.Method,
		URL:     req.URL.String(),
		Headers: roles.RedactHeaders(flattenHeaders(req.Header)),
		Body:    truncateString(string(bodyBytes), int64(r.maxBody)),
	}

	started := time.Now()
	resp, err := r.client.Do(req)
	cell.DurationMS = time.Since(started).Milliseconds()
	if err != nil {
		evidence.ID = newID("ev")
		evidence.CreatedAt = time.Now().UTC()
		cell.Error = err.Error()
		cell.EvidenceID = evidence.ID
		return probeResult{cell: cell, evidence: evidence}
	}
	defer resp.Body.Close()

	data, readErr := io.ReadAll(io.LimitReader(resp.Body, r.maxBody+1))
	truncated := int64(len(data)) > r.maxBody
	if truncated {
		data = data[:r.maxBody]
	}
	body := string(data)
	cell.Status = resp.StatusCode
	cell.Allowed = resp.StatusCode >= 200 && resp.StatusCode < 300
	cell.MarkerHit = markerOK(target.Marker, body)
	cell.BodyBytes = len(data)
	if readErr != nil {
		cell.Error = fmt.Sprintf("read response: %v", readErr)
	}
	evidence.Response = ResponseRecord{
		Status:    resp.StatusCode,
		Headers:   roles.RedactHeaders(flattenHeaders(resp.Header)),
		Body:      body,
		BodyBytes: len(data),
		Truncated: truncated,
	}
	evidence.ID = newID("ev")
	evidence.CreatedAt = time.Now().UTC()
	cell.EvidenceID = evidence.ID
	return probeResult{cell: cell, evidence: evidence, body: body}
}

func resolveURL(base, ref string) (string, error) {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return "", errors.New("target url is empty")
	}
	u, err := url.Parse(ref)
	if err != nil {
		return "", fmt.Errorf("parse target url: %w", err)
	}
	if !u.IsAbs() {
		base = strings.TrimSpace(base)
		if base == "" {
			return "", fmt.Errorf("target url %q is relative and base_url is empty", ref)
		}
		b, err := url.Parse(base)
		if err != nil || b.Scheme == "" || b.Host == "" {
			return "", fmt.Errorf("invalid base_url %q", base)
		}
		u = b.ResolveReference(u)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("target url must use http or https: %s", u.String())
	}
	if u.Host == "" {
		return "", fmt.Errorf("target url has no host: %s", u.String())
	}
	return u.String(), nil
}

func encodeBody(body any) ([]byte, string, error) {
	if body == nil {
		return nil, "", nil
	}
	switch value := body.(type) {
	case string:
		return []byte(value), "", nil
	case []byte:
		return value, "", nil
	case json.RawMessage:
		return []byte(value), "application/json", nil
	default:
		data, err := json.Marshal(value)
		if err != nil {
			return nil, "", err
		}
		return data, "application/json", nil
	}
}

func flattenHeaders(header http.Header) map[string]string {
	if len(header) == 0 {
		return nil
	}
	out := make(map[string]string, len(header))
	for name, values := range header {
		out[name] = strings.Join(values, ", ")
	}
	return out
}

func truncateString(value string, limit int64) string {
	if limit <= 0 || int64(len(value)) <= limit {
		return value
	}
	return value[:limit]
}

func markerOK(marker, body string) bool {
	return marker == "" || strings.Contains(body, marker)
}

func lookupSession(sessions map[string]*roles.Session, role roles.Role) (*roles.Session, bool) {
	if len(sessions) == 0 {
		return nil, false
	}
	for _, key := range []string{role.ID, string(role.EffectiveType()), role.Name} {
		if key == "" {
			continue
		}
		if session, ok := sessions[key]; ok {
			return session, true
		}
	}
	keys := make([]string, 0, len(sessions))
	for key := range sessions {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if role.Matches(key) {
			return sessions[key], true
		}
	}
	return nil, false
}

func lookupMFASessions(sessions map[string]MFASessions, role roles.Role) (MFASessions, bool) {
	if len(sessions) == 0 {
		return MFASessions{}, false
	}
	for _, key := range []string{role.ID, string(role.EffectiveType()), role.Name} {
		if key == "" {
			continue
		}
		if mfa, ok := sessions[key]; ok {
			return mfa, true
		}
	}
	keys := make([]string, 0, len(sessions))
	for key := range sessions {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if role.Matches(key) {
			return sessions[key], true
		}
	}
	return MFASessions{}, false
}

func buildFinding(kind string, target Target, role roles.Role, cell Cell, exp resolvedExpectation, evidenceIDs []string) Finding {
	title, description, severity, category, cwe := findingDetails(kind, target, role, cell, exp)
	evidenceID := ""
	if len(evidenceIDs) > 0 {
		evidenceID = evidenceIDs[0]
	}
	ids := make([]string, len(evidenceIDs))
	copy(ids, evidenceIDs)
	if len(ids) == 0 {
		ids = nil
	}
	return Finding{
		ID:          newID("fnd"),
		Kind:        kind,
		Title:       title,
		Description: description,
		Severity:    severity,
		Category:    category,
		CWE:         cwe,
		Role:        cell.Role,
		RoleType:    cell.RoleType,
		Target:      target.ID,
		Owner:       target.Owner,
		URL:         cell.URL,
		Method:      cell.Method,
		Phase:       cell.Phase,
		Status:      cell.Status,
		Expected:    exp.access,
		EvidenceID:  evidenceID,
		EvidenceIDs: ids,
		CreatedAt:   time.Now().UTC(),
	}
}

func finalize(result *Result, cfg Config) {
	summary := Summary{
		Roles:   len(cfg.Roles),
		Targets: len(cfg.Targets),
	}
	byKind := map[string]int{}
	for _, cell := range result.Cells {
		summary.Cells++
		if cell.Skipped {
			summary.Skipped++
			continue
		}
		summary.Requests++
		if cell.Error != "" {
			summary.Errors++
		}
	}
	summary.Findings = len(result.findings)
	for _, finding := range result.findings {
		byKind[finding.Kind]++
	}
	if len(byKind) > 0 {
		summary.ByKind = byKind
	}
	result.Summary = summary
}

func emit(callback EventCallback, event Event) {
	if callback != nil {
		callback(event)
	}
}

func boolPtr(value bool) *bool { return &value }

func newID(prefix string) string {
	buf := make([]byte, 6)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%s-%d", prefix, time.Now().UnixNano())
	}
	id := hex.EncodeToString(buf)
	if prefix == "" {
		return id
	}
	return prefix + "-" + id
}
