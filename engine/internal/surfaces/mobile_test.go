package surfaces

import (
	"archive/zip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeZip(t *testing.T, path string, entries map[string][]byte) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for name, data := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestAnalyzeAPK(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.apk")
	manifest := `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.app" android:versionCode="42" android:versionName="1.2.3">
  <uses-permission android:name="android.permission.INTERNET"/>
  <uses-permission android:name="android.permission.CAMERA"/>
</manifest>`
	writeZip(t, path, map[string][]byte{
		"AndroidManifest.xml":    []byte(manifest),
		"classes.dex":            []byte("fetch('https://api.example.test/v1/login') AKIAABCDEFGHIJKLMNOP"),
		"res/values/strings.xml": []byte(`<resources><string name="api">https://cdn.example.test/app</string></resources>`),
		"assets/config.json":     []byte(`{"api_key":"supersecretvalue","path":"/api/users"}`),
	})
	report, err := AnalyzeAPK(path)
	if err != nil {
		t.Fatalf("AnalyzeAPK: %v", err)
	}
	if !report.ManifestFound || report.Package != "com.example.app" || report.VersionName != "1.2.3" || report.VersionCode != "42" {
		t.Fatalf("manifest metadata: %+v", report)
	}
	if len(report.Permissions) != 2 {
		t.Fatalf("permissions: %+v", report.Permissions)
	}
	if report.FileCount != 4 || len(report.Files) != 4 {
		t.Fatalf("files: count=%d files=%+v", report.FileCount, report.Files)
	}
	if !containsAll(report.Endpoints, "https://api.example.test/v1/login", "https://cdn.example.test/app", "/api/users") {
		t.Fatalf("endpoints: %+v", report.Endpoints)
	}
	if !containsAll(report.Hosts, "api.example.test", "cdn.example.test") {
		t.Fatalf("hosts: %+v", report.Hosts)
	}
	var awsSecret, assignSecret bool
	for _, secret := range report.Secrets {
		if secret.Type == "aws_access_key" {
			awsSecret = true
		}
		if secret.Type == "api_key_assignment" {
			assignSecret = true
		}
		if strings.Contains(secret.Redacted, "supersecretvalue") {
			t.Fatalf("secret value not redacted: %+v", secret)
		}
	}
	if !awsSecret || !assignSecret {
		t.Fatalf("secrets: %+v", report.Secrets)
	}
}

func TestAnalyzeAPKBinaryManifestFallback(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "binary.apk")
	// Not starting with '<' so the binary printable-string fallback is used.
	manifest := []byte("\x03\x00\x08\x00com.example.bin\x00\x00android.permission.ACCESS_FINE_LOCATION\x00\x00")
	writeZip(t, path, map[string][]byte{
		"AndroidManifest.xml":     manifest,
		"lib/arm64-v8a/libapp.so": []byte("https://binary.example.test/api\x00secret=abcdef123456"),
	})
	report, err := AnalyzeAPK(path)
	if err != nil {
		t.Fatalf("AnalyzeAPK: %v", err)
	}
	if !report.ManifestFound || len(report.Permissions) == 0 || report.Permissions[0] != "android.permission.ACCESS_FINE_LOCATION" {
		t.Fatalf("binary manifest permissions: %+v package=%q", report.Permissions, report.Package)
	}
	if report.Package != "com.example.bin" {
		t.Fatalf("package guess: %q", report.Package)
	}
	if !containsAll(report.Endpoints, "https://binary.example.test/api") {
		t.Fatalf("endpoints: %+v", report.Endpoints)
	}
}

func TestAnalyzeIPA(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "app.ipa")
	plist := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>com.example.iosapp</string>
  <key>CFBundleName</key><string>ExampleApp</string>
  <key>CFBundleShortVersionString</key><string>3.1.0</string>
  <key>CFBundleVersion</key><string>310</string>
  <key>MinimumOSVersion</key><string>15.0</string>
  <key>CFBundleURLSchemes</key><array><string>exampleapp</string><string>example-auth</string></array>
</dict></plist>`
	writeZip(t, path, map[string][]byte{
		"Payload/Example.app/Info.plist":  []byte(plist),
		"Payload/Example.app/Example":     []byte("https://ios.example.test/api/login\x00ghp_ABCDEFGHIJKLMNOPQRSTUVWX12"),
		"Payload/Example.app/config.json": []byte(`{"endpoint":"https://ios.example.test/api", "api_key":"topsecret123"}`),
	})
	report, err := AnalyzeIPA(path)
	if err != nil {
		t.Fatalf("AnalyzeIPA: %v", err)
	}
	if !report.InfoPlistFound || report.BundleID != "com.example.iosapp" || report.Name != "ExampleApp" || report.Version != "3.1.0" || report.Build != "310" || report.MinOSVersion != "15.0" {
		t.Fatalf("plist metadata: %+v", report)
	}
	if len(report.URLSchemes) != 2 {
		t.Fatalf("url schemes: %+v", report.URLSchemes)
	}
	if report.FileCount != 3 || len(report.Files) != 3 {
		t.Fatalf("files: %+v", report.Files)
	}
	if !containsAll(report.Endpoints, "https://ios.example.test/api/login", "https://ios.example.test/api") {
		t.Fatalf("endpoints: %+v", report.Endpoints)
	}
	if len(report.Secrets) == 0 {
		t.Fatalf("expected secrets: %+v", report.Secrets)
	}
}

func TestMobilePlanAndCapabilities(t *testing.T) {
	binDir := t.TempDir()
	writeFakeExecutable(t, filepath.Join(binDir, "adb"))
	writeFakeExecutable(t, filepath.Join(binDir, "simctl"))
	t.Setenv("PATH", binDir)

	caps := DetectMobileCapabilities()
	if !caps.ADB || !caps.Simctl || caps.Paths["adb"] == "" || caps.Paths["simctl"] == "" {
		t.Fatalf("capabilities: %+v", caps)
	}
	items, err := NewMobile().Plan(context.Background(), Input{
		Paths: []string{"/tmp/example.apk", "/tmp/example.ipa"},
	})
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	seen := map[string]bool{}
	for _, item := range items {
		if item.Title == "" || item.WorkerType != "mobile" || item.Objective == "" || item.ProofCriteria == "" || item.Inputs == nil {
			t.Fatalf("incomplete plan item: %+v", item)
		}
		if playbook, ok := item.Inputs["playbook"].(string); ok {
			seen[playbook] = true
		}
	}
	for _, want := range []string{"static", "dynamic", "auth", "role", "proxy", "retest"} {
		if !seen[want] {
			t.Fatalf("missing mobile playbook %q: %+v", want, seen)
		}
	}
	// No artifacts still yields descriptors.
	generic, err := NewMobile().Plan(context.Background(), Input{})
	if err != nil || len(generic) < 6 {
		t.Fatalf("generic mobile plan: len=%d err=%v", len(generic), err)
	}
}
