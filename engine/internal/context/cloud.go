package context

import (
	"encoding/json"
	"path/filepath"
	"strings"
)

// detectCloudConfigPath detects AWS/GCP/Azure configuration file names without
// reading secret values.
func detectCloudConfigPath(lowerRel, lowerBase string) (provider, kind string, ok bool) {
	switch {
	case lowerBase == "credentials" && (strings.Contains(lowerRel, ".aws/") || strings.HasPrefix(lowerRel, ".aws/") || strings.HasPrefix(lowerRel, "aws/")):
		return "aws", "credentials", true
	case lowerBase == "config" && (strings.Contains(lowerRel, ".aws/") || strings.HasPrefix(lowerRel, "aws/") || strings.Contains(lowerRel, "/.aws/")):
		return "aws", "config", true
	case lowerBase == ".aws/config" || strings.HasSuffix(lowerRel, "/.aws/config") ||
		lowerBase == "aws_config" || lowerBase == "aws-config" || lowerBase == "aws_config.json" || lowerBase == "aws-config.json":
		return "aws", "config", true
	case lowerBase == "application_default_credentials.json" || lowerBase == "adc.json":
		return "gcp", "credentials", true
	case lowerBase == "gcloud-config.json" || lowerBase == "gcp-config.json" || lowerBase == "gcp.json" ||
		lowerBase == "gcloud/config" || strings.HasSuffix(lowerRel, "/gcloud/config"):
		return "gcp", "config", true
	case lowerBase == "azure.json" || lowerBase == "azure-config.json" || lowerBase == "azure_config.json" ||
		lowerBase == ".azure/config" || strings.HasSuffix(lowerRel, "/.azure/config") ||
		lowerBase == "azure/config" || strings.HasSuffix(lowerRel, "/azure/config"):
		return "azure", "config", true
	}
	return "", "", false
}

// parseEnvFile parses KEY=VALUE files, recording secret references (redacted),
// cloud env references and facts.
func (c *collector) parseEnvFile(rel, text string) {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for i, raw := range lines {
		lineNo := i + 1
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		line = strings.TrimSpace(line)
		idx := strings.Index(line, "=")
		if idx <= 0 {
			continue
		}
		key := strings.TrimSpace(strings.Trim(line[:idx], `"'`))
		value := strings.TrimSpace(line[idx+1:])
		value = strings.Trim(value, `"'`)
		value = stripInlineComment(value)
		if key == "" {
			continue
		}
		if isSecretName(key) {
			ref := SecretRef{Kind: "env", Name: key, Source: "env_file", Path: rel, Line: lineNo, Redacted: value != ""}
			if value != "" {
				ref.Value = redactValue(value)
			}
			c.addSecret(ref)
		}
		if provider, ok := cloudEnvProvider(key); ok {
			c.addCloud(CloudResource{
				Provider: provider, Kind: "env", Name: key, Path: rel,
				Value: redactedEnvValue(key, value),
				Data:  map[string]any{"env_file": rel, "line": lineNo},
			})
		}
		c.addFact("env", key, redactedEnvValue(key, value), rel, lineNo, "", map[string]any{"source": "env_file"})
	}
}

func (c *collector) parseCloudConfig(rel, provider, kind, text string) {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return
	}
	if strings.HasPrefix(trimmed, "{") {
		c.parseCloudJSON(rel, provider, kind, trimmed)
		return
	}
	// INI-style (AWS config/credentials, azure config).
	sections := parseINISections(text)
	if len(sections) == 0 {
		return
	}
	for _, section := range sections {
		name := section.name
		if name == "" {
			name = "default"
		}
		data := map[string]any{"section": name, "file_kind": kind}
		for _, entry := range section.entries {
			keyLower := strings.ToLower(entry.key)
			if isSecretName(entry.key) || strings.Contains(keyLower, "access_key") || strings.Contains(keyLower, "secret") || strings.Contains(keyLower, "password") {
				c.addSecret(SecretRef{
					Kind: "cloud_config", Name: entry.key, Source: provider + "_" + kind,
					Path: rel, Line: entry.line, Value: redactValue(entry.value), Redacted: entry.value != "",
				})
				data[keyLower] = "***"
				continue
			}
			data[keyLower] = entry.value
		}
		cloudName := name
		if provider == "aws" && kind == "config" {
			cloudName = "profile:" + name
		}
		c.addCloud(CloudResource{
			Provider: provider, Kind: kind, Name: cloudName, Path: rel, Data: data,
		})
		for _, entry := range section.entries {
			if isSecretName(entry.key) {
				continue
			}
			if entry.value != "" {
				c.addFact("cloud_config", provider+"."+strings.ToLower(entry.key), entry.value, rel, entry.line, "", map[string]any{"section": name})
			}
		}
	}
}

func (c *collector) parseCloudJSON(rel, provider, kind, text string) {
	var doc map[string]any
	if err := json.Unmarshal([]byte(text), &doc); err != nil {
		return
	}
	if provider == "" {
		if _, ok := doc["project_id"]; ok {
			provider = "gcp"
		} else if _, ok := doc["subscriptionId"]; ok {
			provider = "azure"
		}
	}
	data := map[string]any{"file_kind": kind}
	for key, value := range doc {
		str, ok := value.(string)
		if !ok {
			continue
		}
		lower := strings.ToLower(key)
		if isSecretName(key) || strings.Contains(lower, "secret") || strings.Contains(lower, "token") {
			c.addSecret(SecretRef{Kind: "cloud_config", Name: key, Source: provider + "_" + kind, Path: rel, Value: redactValue(str), Redacted: str != ""})
			data[lower] = "***"
			continue
		}
		data[lower] = str
		c.addFact("cloud_config", provider+"."+lower, str, rel, 0, "", map[string]any{"kind": kind})
	}
	name := strings.TrimSuffix(filepath.Base(rel), filepath.Ext(rel))
	if name == "" {
		name = "config"
	}
	c.addCloud(CloudResource{Provider: provider, Kind: kind, Name: name, Path: rel, Data: data})
}

type iniEntry struct {
	key   string
	value string
	line  int
}

type iniSection struct {
	name    string
	entries []iniEntry
}

func parseINISections(text string) []iniSection {
	var sections []iniSection
	current := -1
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			sections = append(sections, iniSection{name: strings.TrimSpace(line[1 : len(line)-1])})
			current = len(sections) - 1
			continue
		}
		if current < 0 {
			sections = append(sections, iniSection{name: "default"})
			current = len(sections) - 1
		}
		if idx := strings.Index(line, "="); idx > 0 {
			key := strings.TrimSpace(line[:idx])
			value := strings.TrimSpace(line[idx+1:])
			sections[current].entries = append(sections[current].entries, iniEntry{key: key, value: value, line: i + 1})
		}
	}
	return sections
}
