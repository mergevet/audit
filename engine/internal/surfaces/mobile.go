package surfaces

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode"
)

// SecretFinding is a redacted secret match from a mobile artifact.
type SecretFinding struct {
	Type     string `json:"type"`
	Location string `json:"location,omitempty"`
	Redacted string `json:"redacted,omitempty"`
}

// APKReport is the static analysis result for an APK.
type APKReport struct {
	Path          string          `json:"path"`
	Package       string          `json:"package,omitempty"`
	VersionName   string          `json:"version_name,omitempty"`
	VersionCode   string          `json:"version_code,omitempty"`
	Permissions   []string        `json:"permissions,omitempty"`
	Endpoints     []string        `json:"endpoints,omitempty"`
	Hosts         []string        `json:"hosts,omitempty"`
	Secrets       []SecretFinding `json:"secrets,omitempty"`
	Files         []string        `json:"files,omitempty"`
	FileCount     int             `json:"file_count"`
	ManifestFound bool            `json:"manifest_found"`
}

// IPAReport is the static analysis result for an IPA.
type IPAReport struct {
	Path           string          `json:"path"`
	BundleID       string          `json:"bundle_id,omitempty"`
	Name           string          `json:"name,omitempty"`
	Version        string          `json:"version,omitempty"`
	Build          string          `json:"build,omitempty"`
	MinOSVersion   string          `json:"min_os_version,omitempty"`
	URLSchemes     []string        `json:"url_schemes,omitempty"`
	Endpoints      []string        `json:"endpoints,omitempty"`
	Hosts          []string        `json:"hosts,omitempty"`
	Secrets        []SecretFinding `json:"secrets,omitempty"`
	Files          []string        `json:"files,omitempty"`
	FileCount      int             `json:"file_count"`
	InfoPlistFound bool            `json:"info_plist_found"`
}

var (
	permissionRe    = regexp.MustCompile(`(?:[A-Za-z][A-Za-z0-9_]*\.)+permission\.[A-Za-z0-9_]+`)
	packageAttrRe   = regexp.MustCompile(`package\s*=\s*"([^"]+)"`)
	versionNameRe   = regexp.MustCompile(`android:versionName\s*=\s*"([^"]+)"`)
	versionCodeRe   = regexp.MustCompile(`android:versionCode\s*=\s*"([^"]+)"`)
	dottedNameRe    = regexp.MustCompile(`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`)
	urlRe           = regexp.MustCompile(`https?://[^\s"'<>\\\x60)}\]]+`)
	androidPathRe   = regexp.MustCompile(`["'\x60](/[A-Za-z0-9._~%{}:?@+=&/-]{2,})["'\x60]`)
	plistStringRe   = regexp.MustCompile(`<string>\s*([^<]+?)\s*</string>`)
	plistURLSchemes = regexp.MustCompile(`(?s)<key>\s*CFBundleURLSchemes\s*</key>\s*<array>(.*?)</array>`)
	apiKeyAssignRe  = regexp.MustCompile(`(?i)\b(api[_-]?key|secret|token|password|passwd|access[_-]?key|private[_-]?key)["']?\s*[:=]\s*["']([^"']{4,})["']`)
	awsKeyRe        = regexp.MustCompile(`AKIA[0-9A-Z]{16}`)
	googleKeyRe     = regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`)
	githubTokenRe   = regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}`)
	slackTokenRe    = regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`)
	privateKeyRe    = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)
	plistXMLValueRe = func(key string) *regexp.Regexp {
		return regexp.MustCompile(`(?s)<key>\s*` + regexp.QuoteMeta(key) + `\s*</key>\s*<string>\s*([^<]*?)\s*</string>`)
	}
)

// mobileArchiveLimits bounds static archive scanning.
type mobileArchiveLimits struct {
	MaxEntries    int
	MaxFileBytes  int64
	MaxTotalBytes int64
	MaxStringScan int
}

func defaultMobileLimits() mobileArchiveLimits {
	return mobileArchiveLimits{
		MaxEntries:    10000,
		MaxFileBytes:  4 << 20,
		MaxTotalBytes: 64 << 20,
		MaxStringScan: 64 << 20,
	}
}

func openZip(path string) (*zip.ReadCloser, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("mobile: empty path")
	}
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, fmt.Errorf("mobile: open %s: %w", path, err)
	}
	return zr, nil
}

func readZipEntry(entry *zip.File, maxBytes int64) ([]byte, error) {
	rc, err := entry.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	limited := io.LimitReader(rc, maxBytes+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		data = data[:maxBytes]
	}
	return data, nil
}

// AnalyzeAPK performs static analysis of a local APK using archive/zip only.
// It falls back to printable-string extraction for binary AndroidManifest.xml.
func AnalyzeAPK(path string) (*APKReport, error) {
	zr, err := openZip(path)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	limits := defaultMobileLimits()
	report := &APKReport{Path: path}
	files := make([]string, 0, len(zr.File))
	var manifest []byte
	var total int64
	scanner := newMobileScanner()

	for i, entry := range zr.File {
		if i >= limits.MaxEntries {
			break
		}
		if entry.FileInfo().IsDir() {
			continue
		}
		name := filepath.ToSlash(entry.Name)
		files = append(files, name)
		size := int64(entry.UncompressedSize64)
		if strings.EqualFold(name, "AndroidManifest.xml") {
			data, err := readZipEntry(entry, limits.MaxFileBytes)
			if err != nil {
				return nil, err
			}
			manifest = data
			report.ManifestFound = true
		}
		if size > limits.MaxFileBytes || total >= limits.MaxTotalBytes {
			continue
		}
		data, err := readZipEntry(entry, limits.MaxFileBytes)
		if err != nil {
			continue
		}
		total += int64(len(data))
		scanner.scan(name, data)
	}
	report.FileCount = len(files)
	sort.Strings(files)
	report.Files = files
	scanner.fill(report)
	if manifest != nil {
		text := manifestText(manifest)
		report.Permissions = uniqueSorted(permissionRe.FindAllString(text, -1))
		if m := packageAttrRe.FindStringSubmatch(text); len(m) == 2 {
			report.Package = m[1]
		} else {
			report.Package = guessPackage(strings.Fields(text))
		}
		if m := versionNameRe.FindStringSubmatch(text); len(m) == 2 {
			report.VersionName = m[1]
		}
		if m := versionCodeRe.FindStringSubmatch(text); len(m) == 2 {
			report.VersionCode = m[1]
		}
	}
	return report, nil
}

func manifestText(data []byte) string {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '<' {
		return string(data)
	}
	// Binary AndroidManifest.xml: extract printable ASCII/UTF-16 runs.
	return strings.Join(extractPrintableStrings(data, 4), "\n")
}

func guessPackage(stringsList []string) string {
	for _, value := range stringsList {
		if !dottedNameRe.MatchString(value) {
			continue
		}
		if strings.Contains(value, "permission") || strings.HasPrefix(value, "android.") {
			continue
		}
		return value
	}
	return ""
}

// AnalyzeIPA performs static analysis of a local IPA using archive/zip only.
// Info.plist values are extracted from XML or binary plist printable strings.
func AnalyzeIPA(path string) (*IPAReport, error) {
	zr, err := openZip(path)
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	limits := defaultMobileLimits()
	report := &IPAReport{Path: path}
	files := make([]string, 0, len(zr.File))
	var plistData []byte
	scanner := newMobileScanner()
	var total int64

	// Deterministic entry ordering by name.
	entries := make([]*zip.File, 0, len(zr.File))
	for _, entry := range zr.File {
		if !entry.FileInfo().IsDir() {
			entries = append(entries, entry)
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name < entries[j].Name })
	for i, entry := range entries {
		if i >= limits.MaxEntries {
			break
		}
		name := filepath.ToSlash(entry.Name)
		files = append(files, name)
		if plistData == nil && strings.HasSuffix(name, "/Info.plist") && strings.HasPrefix(name, "Payload/") {
			data, err := readZipEntry(entry, limits.MaxFileBytes)
			if err != nil {
				return nil, err
			}
			plistData = data
		}
		size := int64(entry.UncompressedSize64)
		if size > limits.MaxFileBytes || total >= limits.MaxTotalBytes {
			continue
		}
		data, err := readZipEntry(entry, limits.MaxFileBytes)
		if err != nil {
			continue
		}
		total += int64(len(data))
		scanner.scan(name, data)
	}
	report.FileCount = len(files)
	sort.Strings(files)
	report.Files = files
	scanner.fillIPA(report)
	if plistData != nil {
		report.InfoPlistFound = true
		parseInfoPlist(plistData, report)
	}
	return report, nil
}

func parseInfoPlist(data []byte, report *IPAReport) {
	trimmed := bytes.TrimSpace(data)
	isXML := len(trimmed) > 0 && (bytes.HasPrefix(trimmed, []byte("<")) || bytes.Contains(data, []byte("<plist")))
	if isXML {
		text := string(data)
		value := func(key string) string {
			if m := plistXMLValueRe(key).FindStringSubmatch(text); len(m) == 2 {
				return strings.TrimSpace(m[1])
			}
			return ""
		}
		report.BundleID = value("CFBundleIdentifier")
		report.Name = value("CFBundleName")
		if report.Name == "" {
			report.Name = value("CFBundleDisplayName")
		}
		report.Version = value("CFBundleShortVersionString")
		report.Build = value("CFBundleVersion")
		report.MinOSVersion = value("MinimumOSVersion")
		if m := plistURLSchemes.FindStringSubmatch(text); len(m) == 2 {
			for _, s := range plistStringRe.FindAllStringSubmatch(m[1], -1) {
				if len(s) == 2 && strings.TrimSpace(s[1]) != "" {
					report.URLSchemes = append(report.URLSchemes, strings.TrimSpace(s[1]))
				}
			}
		}
	} else {
		stringsList := extractPrintableStrings(data, 3)
		lookup := func(key string) string {
			for i, value := range stringsList {
				if value != key {
					continue
				}
				for j := i + 1; j < len(stringsList) && j <= i+4; j++ {
					candidate := strings.TrimSpace(stringsList[j])
					if candidate == "" || candidate == key || strings.HasPrefix(candidate, "$") {
						continue
					}
					if len(candidate) > 200 {
						continue
					}
					return candidate
				}
			}
			return ""
		}
		report.BundleID = lookup("CFBundleIdentifier")
		report.Name = lookup("CFBundleName")
		if report.Name == "" {
			report.Name = lookup("CFBundleDisplayName")
		}
		report.Version = lookup("CFBundleShortVersionString")
		report.Build = lookup("CFBundleVersion")
		report.MinOSVersion = lookup("MinimumOSVersion")
	}
	report.BundleID = strings.TrimSpace(report.BundleID)
	report.Name = strings.TrimSpace(report.Name)
	report.Version = strings.TrimSpace(report.Version)
	report.Build = strings.TrimSpace(report.Build)
	report.MinOSVersion = strings.TrimSpace(report.MinOSVersion)
	report.URLSchemes = uniqueSorted(report.URLSchemes)
}

// -----------------------------------------------------------------------------
// Shared archive scanner
// -----------------------------------------------------------------------------

type mobileScanner struct {
	endpoints   map[string]bool
	hosts       map[string]bool
	secrets     []SecretFinding
	secretSet   map[string]bool
	permissions map[string]bool
}

func newMobileScanner() *mobileScanner {
	return &mobileScanner{
		endpoints:   map[string]bool{},
		hosts:       map[string]bool{},
		secretSet:   map[string]bool{},
		permissions: map[string]bool{},
	}
}

func (s *mobileScanner) scan(location string, data []byte) {
	text := string(data)
	if len(data) > 0 && !looksText(data) {
		text = strings.Join(extractPrintableStrings(data, 4), "\n")
	}
	for _, raw := range urlRe.FindAllString(text, -1) {
		raw = strings.TrimRight(raw, ".,;:")
		if strings.Contains(raw, "${") || strings.Contains(raw, "%") {
			// Still keep concrete URLs; skip template placeholders.
			if strings.Contains(raw, "${") {
				continue
			}
		}
		s.endpoints[raw] = true
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			s.hosts[strings.ToLower(u.Hostname())] = true
		}
	}
	for _, match := range androidPathRe.FindAllStringSubmatch(text, -1) {
		path := strings.TrimSpace(match[1])
		if len(path) < 3 || staticAssetRe.MatchString(path) || strings.HasPrefix(path, "//") {
			continue
		}
		if !s.endpoints[path] {
			s.endpoints[path] = true
		}
	}
	for _, match := range permissionRe.FindAllString(text, -1) {
		s.permissions[match] = true
	}
	s.addSecret("aws_access_key", location, awsKeyRe.FindAllString(text, -1))
	s.addSecret("google_api_key", location, googleKeyRe.FindAllString(text, -1))
	s.addSecret("github_token", location, githubTokenRe.FindAllString(text, -1))
	s.addSecret("slack_token", location, slackTokenRe.FindAllString(text, -1))
	s.addSecret("private_key", location, privateKeyRe.FindAllString(text, -1))
	for _, match := range apiKeyAssignRe.FindAllStringSubmatch(text, -1) {
		if len(match) >= 3 {
			s.addSecret("api_key_assignment", location, []string{match[2]})
		}
	}
}

func (s *mobileScanner) addSecret(kind, location string, values []string) {
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		key := kind + "|" + location + "|" + value
		if s.secretSet[key] {
			continue
		}
		s.secretSet[key] = true
		s.secrets = append(s.secrets, SecretFinding{Type: kind, Location: location, Redacted: redactSecret(value)})
	}
}

func (s *mobileScanner) fill(report *APKReport) {
	report.Endpoints = sortedKeys(s.endpoints)
	report.Hosts = sortedKeys(s.hosts)
	report.Secrets = append([]SecretFinding(nil), s.secrets...)
	if len(s.permissions) > 0 {
		report.Permissions = uniqueSorted(append(report.Permissions, mapKeys(s.permissions)...))
	}
}

func (s *mobileScanner) fillIPA(report *IPAReport) {
	report.Endpoints = sortedKeys(s.endpoints)
	report.Hosts = sortedKeys(s.hosts)
	report.Secrets = append([]SecretFinding(nil), s.secrets...)
}

func sortedKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func mapKeys(m map[string]bool) []string { return sortedKeys(m) }

func looksText(data []byte) bool {
	limit := len(data)
	if limit > 1024 {
		limit = 1024
	}
	for _, b := range data[:limit] {
		if b == 0 {
			return false
		}
	}
	return true
}

func redactSecret(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if strings.HasPrefix(value, "-----BEGIN") {
		return "-----BEGIN PRIVATE KEY-----"
	}
	runes := []rune(value)
	if len(runes) <= 4 {
		return "***"
	}
	return string(runes[:2]) + "***"
}

// extractPrintableStrings returns printable ASCII and UTF-16LE/BE strings of
// at least minLen characters, preserving order.
func extractPrintableStrings(data []byte, minLen int) []string {
	if minLen < 1 {
		minLen = 1
	}
	var out []string
	// ASCII.
	start := -1
	for i := 0; i <= len(data); i++ {
		printable := i < len(data) && data[i] >= 0x20 && data[i] <= 0x7e
		if printable && start < 0 {
			start = i
		} else if !printable && start >= 0 {
			if i-start >= minLen {
				out = append(out, string(data[start:i]))
			}
			start = -1
		}
	}
	// UTF-16LE.
	for offset := 0; offset < 2; offset++ {
		var buf []rune
		flush := func() {
			if len(buf) >= minLen {
				out = append(out, string(buf))
			}
			buf = buf[:0]
		}
		for i := offset; i+1 < len(data); i += 2 {
			r := rune(data[i]) | rune(data[i+1])<<8
			if r >= 0x20 && r <= 0x7e {
				buf = append(buf, r)
			} else {
				flush()
			}
		}
		flush()
	}
	// UTF-16BE.
	for offset := 0; offset < 2; offset++ {
		var buf []rune
		flush := func() {
			if len(buf) >= minLen {
				out = append(out, string(buf))
			}
			buf = buf[:0]
		}
		for i := offset; i+1 < len(data); i += 2 {
			r := rune(data[i])<<8 | rune(data[i+1])
			if unicode.IsPrint(r) && r >= 0x20 && r <= 0x7e {
				buf = append(buf, r)
			} else {
				flush()
			}
		}
		flush()
	}
	return out
}

// -----------------------------------------------------------------------------
// Dynamic capability detection and plan
// -----------------------------------------------------------------------------

// MobileCapabilities reports device automation tools available on PATH.
type MobileCapabilities struct {
	ADB    bool              `json:"adb"`
	Simctl bool              `json:"simctl"`
	Paths  map[string]string `json:"paths,omitempty"`
}

// DetectMobileCapabilities detects adb and simctl via exec.LookPath.
func DetectMobileCapabilities() MobileCapabilities {
	caps := MobileCapabilities{Paths: map[string]string{}}
	for _, name := range []string{"adb", "simctl"} {
		capability := DetectCapability(name)
		if capability.Available {
			caps.Paths[name] = capability.Path
			switch name {
			case "adb":
				caps.ADB = true
			case "simctl":
				caps.Simctl = true
			}
		}
	}
	if len(caps.Paths) == 0 {
		caps.Paths = nil
	}
	return caps
}

// MobilePlaybooks returns descriptors for static, dynamic, auth, role, proxy
// and retest mobile work.
func MobilePlaybooks() []Playbook {
	return []Playbook{
		{
			Name: "static", Category: "static", WorkerType: "mobile",
			Objective:     "Statically inspect the mobile artifact: manifest/plist, permissions, exported components, endpoints, embedded secrets and third-party SDKs.",
			ProofCriteria: "Produce a report listing permissions, endpoints, hosts, secrets (redacted) and exported/attacker-reachable components with file/entry locations.",
			Steps:         []string{"Extract manifest/Info.plist metadata.", "Enumerate permissions and URL schemes.", "Extract endpoints, hosts and embedded secrets.", "Identify exported components and deep-link entrypoints."},
		},
		{
			Name: "dynamic", Category: "dynamic", WorkerType: "mobile",
			Objective:     "Run the app on an emulator/device, exercise core flows and observe storage, logs, network and IPC behavior.",
			ProofCriteria: "Record device/emulator evidence (logs, storage files, intents/URL schemes, screenshots) showing the observed behavior and reproduction steps.",
			Steps:         []string{"Install and launch the build on a clean device.", "Exercise authentication and core flows.", "Inspect local storage, logs and clipboard.", "Test deep links and exported components."},
		},
		{
			Name: "auth", Category: "authentication", WorkerType: "mobile",
			Objective:     "Test mobile authentication, token storage, biometric gates and session/logout behavior.",
			ProofCriteria: "Show a concrete flow where credentials/tokens are exposed, reused after logout, bypassed (biometric/root/pinning) or accepted from a tampered client.",
			Steps:         []string{"Capture login and token refresh traffic.", "Inspect keychain/keystore/shared preferences.", "Test logout, backgrounding and token replay.", "Attempt client-side control bypasses."},
		},
		{
			Name: "role", Category: "authorization", WorkerType: "mobile",
			Objective:     "Compare role and tenant behavior of mobile API calls and local role-gated screens.",
			ProofCriteria: "Show a lower-privileged account retrieving or mutating higher-privileged/other-tenant data with request and response evidence.",
			Steps:         []string{"Capture API calls for each role.", "Replay calls with swapped identifiers/tokens.", "Attempt hidden screen deep links.", "Compare responses and state."},
		},
		{
			Name: "proxy", Category: "interception", WorkerType: "mobile",
			Objective:     "Intercept mobile traffic through a proxy and evaluate TLS pinning, certificate validation and cleartext transport.",
			ProofCriteria: "Capture decrypted HTTP traffic (or prove pinning blocks interception) with proxy/certificate setup details and relevant request/response pairs.",
			Steps:         []string{"Configure device proxy and CA certificate.", "Capture startup and core flows.", "Check cleartext exceptions and pinning behavior.", "Test proxy bypass and certificate validation."},
		},
		{
			Name: "retest", Category: "retest", WorkerType: "mobile",
			Objective:     "Reproduce a reported mobile finding on the same build/device conditions and verify the fix.",
			ProofCriteria: "Same reproduction steps on the fixed and vulnerable builds with before/after evidence and environment details (app version, OS, device).",
			Steps:         []string{"Record exact app/OS/device versions.", "Replay original steps and capture evidence.", "Compare against fixed build.", "Report regression or residual bypasses."},
		},
	}
}

// Mobile plans static and dynamic mobile testing.
type Mobile struct{}

// NewMobile returns the mobile surface.
func NewMobile() *Mobile { return &Mobile{} }

// Name implements Surface.
func (*Mobile) Name() string { return "mobile" }

// Plan builds deterministic mobile plan items for local artifacts.
func (m *Mobile) Plan(ctx context.Context, input Input) ([]PlanItem, error) {
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	artifacts := collectMobileArtifacts(input)
	caps := DetectMobileCapabilities()
	platform := strings.TrimSpace(input.StringParam("platform"))
	if platform == "" {
		platform = inferPlatform(artifacts)
	}
	capInputs := map[string]any{
		"adb":    caps.ADB,
		"simctl": caps.Simctl,
		"paths":  caps.Paths,
	}
	items := make([]PlanItem, 0)
	playbooks := MobilePlaybooks()
	if len(artifacts) > 0 {
		staticPlaybook := playbooks[0]
		for _, artifact := range artifacts {
			plat := platformForArtifact(artifact, platform)
			inputs := map[string]any{
				"surface":      "mobile",
				"artifact":     artifact,
				"path":         artifact,
				"platform":     plat,
				"playbook":     "static",
				"category":     "static",
				"capabilities": capInputs,
				"steps":        append([]string(nil), staticPlaybook.Steps...),
			}
			items = append(items, newItem(
				"Static analysis: "+filepath.Base(artifact),
				"mobile",
				staticPlaybook.Objective,
				staticPlaybook.ProofCriteria,
				inputs,
			))
		}
		for _, playbook := range playbooks[1:] {
			inputs := map[string]any{
				"surface":      "mobile",
				"artifacts":    artifacts,
				"platform":     platform,
				"capabilities": capInputs,
			}
			item := playbook.PlanItem(inputs)
			items = append(items, item)
		}
		return items, nil
	}
	// No artifact supplied: still expose all descriptors with capability info.
	for _, playbook := range playbooks {
		inputs := map[string]any{
			"surface":      "mobile",
			"artifacts":    artifacts,
			"platform":     platform,
			"capabilities": capInputs,
		}
		items = append(items, playbook.PlanItem(inputs))
	}
	if err := ctxErr(ctx); err != nil {
		return nil, err
	}
	return items, nil
}

func collectMobileArtifacts(input Input) []string {
	var values []string
	all := append(append([]string{}, input.Paths...), input.Files...)
	all = append(all, input.paramFiles()...)
	for _, path := range all {
		path = strings.TrimSpace(path)
		if path == "" {
			continue
		}
		values = append(values, path)
	}
	if t := strings.TrimSpace(input.Target); t != "" {
		lower := strings.ToLower(t)
		if strings.HasSuffix(lower, ".apk") || strings.HasSuffix(lower, ".ipa") {
			values = append(values, t)
		}
	}
	return uniqueSorted(values)
}

// paramFiles returns artifact paths passed via Params["files"].
func (in Input) paramFiles() []string {
	v, ok := in.Param("files")
	if !ok {
		return nil
	}
	switch typed := v.(type) {
	case []string:
		return typed
	case []any:
		out := make([]string, 0, len(typed))
		for _, entry := range typed {
			if s, ok := entry.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case string:
		if strings.TrimSpace(typed) != "" {
			return []string{typed}
		}
	}
	return nil
}

func inferPlatform(artifacts []string) string {
	hasAPK, hasIPA := false, false
	for _, artifact := range artifacts {
		switch strings.ToLower(filepath.Ext(artifact)) {
		case ".apk":
			hasAPK = true
		case ".ipa":
			hasIPA = true
		}
	}
	switch {
	case hasAPK && hasIPA:
		return "both"
	case hasAPK:
		return "android"
	case hasIPA:
		return "ios"
	}
	return ""
}

func platformForArtifact(artifact, fallback string) string {
	switch strings.ToLower(filepath.Ext(artifact)) {
	case ".apk":
		return "android"
	case ".ipa":
		return "ios"
	}
	return fallback
}

var _ = sort.Strings
