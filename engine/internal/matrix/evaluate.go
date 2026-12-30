package matrix

import (
	"fmt"
	"strings"

	"github.com/mergevet/audit/engine/internal/roles"
)

type resolvedExpectation struct {
	found  bool
	access string
	status int
	marker string
	source string
}

type expectationSet struct {
	list []Expectation
}

func newExpectationSet(list []Expectation) expectationSet {
	out := make([]Expectation, len(list))
	copy(out, list)
	return expectationSet{list: out}
}

func (s expectationSet) find(role roles.Role, targetID string) (Expectation, bool) {
	var best Expectation
	found := false
	bestSpecific := false
	for _, exp := range s.list {
		if strings.TrimSpace(exp.Role) == "" || !role.Matches(exp.Role) {
			continue
		}
		specific := exp.Target != "" && exp.Target != "*" && strings.EqualFold(exp.Target, targetID)
		wildcard := exp.Target == "" || exp.Target == "*"
		if !specific && !wildcard {
			continue
		}
		if !found || (specific && !bestSpecific) {
			best = exp
			found = true
			bestSpecific = specific
		}
	}
	return best, found
}

func (s expectationSet) resolve(target Target, role roles.Role) resolvedExpectation {
	exp, ok := s.find(role, target.ID)
	if !ok {
		return inferExpectation(target, role)
	}
	access := strings.ToLower(strings.TrimSpace(exp.Access))
	if access == "" {
		switch {
		case exp.Status >= 200 && exp.Status < 300:
			access = AccessAllow
		case exp.Status != 0:
			access = AccessDeny
		case exp.Marker != "":
			access = AccessAllow
		default:
			access = AccessAny
		}
	}
	return resolvedExpectation{
		found:  true,
		access: access,
		status: exp.Status,
		marker: exp.Marker,
		source: "explicit",
	}
}

func inferExpectation(target Target, role roles.Role) resolvedExpectation {
	exp := resolvedExpectation{source: "inferred"}
	switch {
	case target.Owner != "":
		if role.Matches(target.Owner) || role.IsAdmin() {
			exp.access = AccessAllow
		} else {
			exp.access = AccessDeny
		}
	case target.RequiredRole != "":
		if role.Matches(target.RequiredRole) || role.IsAdmin() {
			exp.access = AccessAllow
		} else {
			exp.access = AccessDeny
		}
	case target.AdminOnly:
		if role.IsAdmin() {
			exp.access = AccessAllow
		} else {
			exp.access = AccessDeny
		}
	case target.Protected || target.requiresMFA():
		if role.IsAnonymous() {
			exp.access = AccessDeny
		} else {
			exp.access = AccessAllow
		}
	default:
		exp.access = AccessAllow
	}
	return exp
}

func classifyViolation(target Target, role roles.Role, exp resolvedExpectation) string {
	if target.Owner != "" && !role.Matches(target.Owner) && !role.IsAdmin() {
		return KindBOLA
	}
	if strings.EqualFold(strings.TrimSpace(target.Kind), "bola") {
		return KindBOLA
	}
	if target.RequiredRole != "" || target.AdminOnly || target.Protected || target.requiresMFA() ||
		strings.EqualFold(strings.TrimSpace(target.Kind), "bfla") || role.IsAnonymous() {
		return KindBFLA
	}
	if exp.source == "explicit" {
		return KindUnexpectedAllow
	}
	return KindBFLA
}

func evaluateCell(target Target, role roles.Role, cell Cell, body string, exp resolvedExpectation) (verdict string, match bool) {
	if cell.Error != "" {
		return KindRequestError, false
	}
	if exp.status != 0 && cell.Status != exp.status {
		return KindUnexpectedCode, false
	}
	contains := func(marker string) bool {
		return marker == "" || strings.Contains(body, marker)
	}
	switch exp.access {
	case AccessAllow:
		if !cell.Allowed {
			return KindUnexpectedDeny, false
		}
		if target.Marker != "" && !contains(target.Marker) {
			return KindMissingMarker, false
		}
		if exp.marker != "" && !contains(exp.marker) {
			return KindMissingMarker, false
		}
		return "ok", true
	case AccessDeny:
		if cell.Allowed && contains(target.Marker) && contains(exp.marker) {
			return classifyViolation(target, role, exp), false
		}
		return "ok", true
	case AccessAny:
		if exp.marker != "" && !contains(exp.marker) {
			return KindMissingMarker, false
		}
		return "ok", true
	default:
		return "ok", true
	}
}

func targetLabel(target Target) string {
	if name := strings.TrimSpace(target.Name); name != "" {
		return fmt.Sprintf("%s (%s)", target.ID, name)
	}
	return target.ID
}

func findingDetails(kind string, target Target, role roles.Role, cell Cell, exp resolvedExpectation) (title, description, severity, category, cwe string) {
	roleName := role.Label()
	targetName := targetLabel(target)
	where := fmt.Sprintf("%s %s", cell.Method, cell.URL)
	switch kind {
	case KindBOLA:
		owner := target.Owner
		if owner == "" {
			owner = "another role"
		}
		title = fmt.Sprintf("BOLA: %s accessed %s owned by %s", roleName, targetName, owner)
		description = fmt.Sprintf("Role %q (type %s) sent %s and received HTTP %d from %s, which is expected to be restricted to owner %q. The response body confirms the resource (marker matched).",
			roleName, role.EffectiveType(), where, cell.Status, targetName, owner)
		severity, category, cwe = "high", "access-control", "CWE-639"
	case KindBFLA:
		title = fmt.Sprintf("BFLA: %s can invoke %s", roleName, targetName)
		policy := "an authenticated role"
		if target.RequiredRole != "" {
			policy = fmt.Sprintf("role %q", target.RequiredRole)
		} else if target.AdminOnly {
			policy = "an admin role"
		} else if target.Protected || target.requiresMFA() {
			policy = "an authenticated role"
		}
		description = fmt.Sprintf("Role %q (type %s) sent %s and received HTTP %d from %s with the expected body marker, but the target is restricted to %s.",
			roleName, role.EffectiveType(), where, cell.Status, targetName, policy)
		severity, category, cwe = "high", "access-control", "CWE-285"
	case KindMFABypass:
		title = fmt.Sprintf("MFA step-up bypass: %s reached %s before the challenge", roleName, targetName)
		description = fmt.Sprintf("Role %q reached %s with HTTP %d using the session captured before the MFA challenge; the pre-challenge session must be denied for an MFA-protected target.",
			roleName, targetName, cell.Status)
		severity, category, cwe = "high", "authentication", "CWE-287"
	case KindMFAStepUpFailed:
		title = fmt.Sprintf("MFA step-up failed: %s denied after the challenge", roleName)
		description = fmt.Sprintf("Role %q sent %s and received HTTP %d from %s even after completing the MFA challenge; a 2xx response with the resource marker was expected.",
			roleName, where, cell.Status, targetName)
		severity, category, cwe = "medium", "authentication", "CWE-287"
	case KindUnexpectedAllow:
		title = fmt.Sprintf("Unexpected access: %s allowed on %s", roleName, targetName)
		description = fmt.Sprintf("Role %q (type %s) sent %s and received HTTP %d from %s, but the expected-access matrix requires a denial.",
			roleName, role.EffectiveType(), where, cell.Status, targetName)
		severity, category, cwe = "high", "access-control", "CWE-285"
	case KindUnexpectedDeny:
		title = fmt.Sprintf("Unexpected denial: %s denied on %s", roleName, targetName)
		description = fmt.Sprintf("Role %q (type %s) sent %s and received HTTP %d from %s, but the expected-access matrix allows access.",
			roleName, role.EffectiveType(), where, cell.Status, targetName)
		severity, category = "medium", "access-control"
	case KindUnexpectedCode:
		title = fmt.Sprintf("Unexpected status for %s on %s: got %d", roleName, targetName, cell.Status)
		description = fmt.Sprintf("Role %q sent %s and received HTTP %d from %s, but HTTP %d was expected.",
			roleName, where, cell.Status, targetName, exp.status)
		severity, category = "medium", "access-control"
	case KindMissingMarker:
		title = fmt.Sprintf("Missing response marker for %s on %s", roleName, targetName)
		description = fmt.Sprintf("Role %q received HTTP %d from %s, but the response body did not contain the configured marker, so access could not be confirmed.",
			roleName, cell.Status, targetName)
		severity, category = "low", "access-control"
	case KindRequestError:
		title = fmt.Sprintf("Request failed for %s on %s", roleName, targetName)
		description = fmt.Sprintf("Role %q request %s failed: %s", roleName, where, cell.Error)
		severity, category = "low", "availability"
	default:
		title = fmt.Sprintf("Access-control issue for %s on %s", roleName, targetName)
		description = fmt.Sprintf("Role %q observed HTTP %d from %s.", roleName, cell.Status, targetName)
		severity, category = "medium", "access-control"
	}
	return title, description, severity, category, cwe
}
