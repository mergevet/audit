package context

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

func detectIaCKind(rel, lowerBase string, data []byte) string {
	ext := strings.ToLower(filepathExt(lowerBase))
	switch {
	case strings.HasPrefix(lowerBase, "dockerfile") || strings.HasSuffix(lowerBase, ".dockerfile"):
		return "dockerfile"
	case (strings.HasPrefix(lowerBase, "docker-compose") || strings.HasPrefix(lowerBase, "compose")) && (ext == ".yml" || ext == ".yaml"):
		return "docker-compose"
	case ext == ".tf" || ext == ".tfvars":
		return "terraform"
	case ext == ".yml" || ext == ".yaml":
		text := string(data)
		if strings.Contains(text, "apiVersion:") && (strings.Contains(text, "kind:") || strings.Contains(text, "\nkind :")) {
			return "kubernetes"
		}
	}
	return ""
}

func filepathExt(name string) string {
	idx := strings.LastIndex(name, ".")
	if idx < 0 {
		return ""
	}
	return name[idx:]
}

func (c *collector) parseDockerfile(rel, text string) {
	analysis := IaCAnalysis{Path: rel, Kind: "dockerfile"}
	lines := joinContinuationLines(text)
	for i, raw := range lines {
		lineNo := i + 1
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		instruction := strings.ToUpper(fields[0])
		rest := strings.TrimSpace(line[len(fields[0]):])
		switch instruction {
		case "FROM":
			image := ""
			for _, field := range fields[1:] {
				if strings.HasPrefix(field, "--") || strings.EqualFold(field, "AS") {
					continue
				}
				if strings.EqualFold(field, "as") {
					break
				}
				image = field
				break
			}
			if image != "" && !strings.EqualFold(image, "scratch") {
				analysis.Images = append(analysis.Images, image)
				c.addFact("iac_image", image, image, rel, lineNo, "", map[string]any{"iac": "dockerfile"})
			}
		case "EXPOSE":
			for _, field := range fields[1:] {
				for _, port := range parsePortTokens(field) {
					analysis.Ports = append(analysis.Ports, port)
					c.addPort(port)
				}
			}
		case "ENV":
			key, value, ok := splitEnvAssignment(rest, fields[1:])
			if ok {
				analysis.EnvRefs = append(analysis.EnvRefs, key)
				if isSecretName(key) {
					ref := SecretRef{Kind: "dockerfile_env", Name: key, Source: "dockerfile", Path: rel, Line: lineNo, Redacted: value != ""}
					if value != "" {
						ref.Value = redactValue(value)
					}
					c.addSecret(ref)
				}
			}
		case "ARG":
			key, value, ok := splitEnvAssignment(rest, fields[1:])
			if ok {
				if isSecretName(key) {
					ref := SecretRef{Kind: "dockerfile_arg", Name: key, Source: "dockerfile", Path: rel, Line: lineNo, Redacted: value != ""}
					if value != "" {
						ref.Value = redactValue(value)
					}
					c.addSecret(ref)
				}
			}
		}
	}
	c.addIaC(analysis, rel)
}

func joinContinuationLines(text string) []string {
	rawLines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	var out []string
	var current strings.Builder
	for _, line := range rawLines {
		trimmedRight := strings.TrimRight(line, " \t")
		if strings.HasSuffix(trimmedRight, "\\") {
			current.WriteString(strings.TrimSuffix(trimmedRight, "\\"))
			current.WriteByte(' ')
			continue
		}
		current.WriteString(line)
		out = append(out, current.String())
		current.Reset()
	}
	if current.Len() > 0 {
		out = append(out, current.String())
	}
	return out
}

func splitEnvAssignment(rest string, fields []string) (string, string, bool) {
	rest = strings.TrimSpace(rest)
	if rest == "" {
		return "", "", false
	}
	if strings.Contains(rest, "=") {
		first := fields[0]
		if idx := strings.Index(first, "="); idx > 0 {
			key := first[:idx]
			value := first[idx+1:]
			return strings.Trim(key, `"'`), strings.Trim(value, `"'`), true
		}
	}
	if strings.Contains(rest, " ") {
		parts := strings.SplitN(rest, " ", 2)
		return strings.Trim(parts[0], `"'`), strings.TrimSpace(parts[1]), true
	}
	return strings.Trim(rest, `"'`), "", true
}

func parsePortTokens(token string) []int {
	token = strings.TrimSpace(strings.Trim(token, `"'`))
	token = strings.Split(token, "/")[0]
	token = strings.TrimPrefix(token, "0x")
	if token == "" {
		return nil
	}
	if strings.Contains(token, "-") {
		parts := strings.SplitN(token, "-", 2)
		start, err1 := strconv.Atoi(parts[0])
		end, err2 := strconv.Atoi(parts[1])
		if err1 != nil || err2 != nil || start <= 0 || end > 65535 || start > end {
			return nil
		}
		var out []int
		for p := start; p <= end && len(out) < 64; p++ {
			out = append(out, p)
		}
		return out
	}
	port, err := strconv.Atoi(token)
	if err != nil || port <= 0 || port > 65535 {
		return nil
	}
	return []int{port}
}

func (c *collector) addIaC(analysis IaCAnalysis, rel string) {
	analysis.Images = sortedUniqueStrings(analysis.Images)
	analysis.Services = sortedUniqueStrings(analysis.Services)
	analysis.Hosts = sortedUniqueStrings(analysis.Hosts)
	analysis.Resources = sortedUniqueStrings(analysis.Resources)
	analysis.Providers = sortedUniqueStrings(analysis.Providers)
	analysis.EnvRefs = sortedUniqueStrings(analysis.EnvRefs)
	analysis.Ports = sortedUniqueInts(analysis.Ports)
	c.out.IaC = append(c.out.IaC, analysis)
	c.addFact("iac", analysis.Kind, strings.Join(analysis.Resources, ","), rel, 0, "", map[string]any{
		"kind": analysis.Kind, "images": analysis.Images, "services": analysis.Services,
		"ports": analysis.Ports, "hosts": analysis.Hosts, "providers": analysis.Providers,
	})
	for _, image := range analysis.Images {
		c.addFact("iac_image", image, image, rel, 0, "", map[string]any{"iac": analysis.Kind})
	}
	for _, service := range analysis.Services {
		c.addFact("iac_service", service, service, rel, 0, "", map[string]any{"iac": analysis.Kind})
	}
	for _, port := range analysis.Ports {
		c.addPort(port)
	}
	for _, host := range analysis.Hosts {
		c.addHost(host)
	}
}

func sortedUniqueInts(values []int) []int {
	if len(values) == 0 {
		return nil
	}
	seen := map[int]bool{}
	out := make([]int, 0, len(values))
	for _, v := range values {
		if v <= 0 || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Ints(out)
	return out
}

// parseCompose is a lightweight indentation-aware parser for common
// docker-compose files.
func (c *collector) parseCompose(rel, text string) {
	analysis := IaCAnalysis{Path: rel, Kind: "docker-compose"}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	inServices := false
	serviceIndent := -1
	currentService := ""
	var section string
	sectionIndent := -1

	for i, raw := range lines {
		lineNo := i + 1
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " \t"))
		key, value, isKV := splitYAMLKV(trimmed)
		if indent == 0 {
			inServices = key == "services"
			serviceIndent = -1
			currentService = ""
			section = ""
			sectionIndent = -1
			continue
		}
		if !inServices {
			continue
		}
		if serviceIndent < 0 && isKV && !strings.HasPrefix(trimmed, "-") {
			serviceIndent = indent
		}
		if indent == serviceIndent && isKV && !strings.HasPrefix(trimmed, "-") {
			currentService = key
			analysis.Services = append(analysis.Services, currentService)
			section = ""
			sectionIndent = -1
			continue
		}
		if currentService == "" || indent < serviceIndent {
			continue
		}
		if indent == serviceIndent+2 || (indent > serviceIndent && isKV && sectionIndent < 0 && !strings.HasPrefix(trimmed, "-")) {
			if section == "" && isKV && (key == "image" || key == "ports" || key == "environment" || key == "hostname") {
				section = key
				sectionIndent = indent
			}
		}
		if isKV && section == "" && indent > serviceIndent && key == "image" {
			section = "image"
			sectionIndent = indent
		}
		if isKV && indent <= serviceIndent+2 {
			switch key {
			case "image":
				if value != "" {
					analysis.Images = append(analysis.Images, unquote(value))
					c.addFact("iac_image", unquote(value), unquote(value), rel, lineNo, "", map[string]any{"service": currentService})
				}
				section = "image"
				sectionIndent = indent
				continue
			case "ports":
				section = "ports"
				sectionIndent = indent
				for _, port := range parseComposePortValue(value) {
					analysis.Ports = append(analysis.Ports, port)
					c.addPort(port)
				}
				continue
			case "environment":
				section = "environment"
				sectionIndent = indent
				c.parseComposeEnvInline(&analysis, value, rel, lineNo)
				continue
			case "hostname":
				if value != "" {
					analysis.Hosts = append(analysis.Hosts, unquote(value))
					c.addHost(unquote(value))
				}
				continue
			}
		}
		if section == "ports" && indent > sectionIndent {
			item := trimmed
			if strings.HasPrefix(item, "-") {
				item = strings.TrimSpace(item[1:])
			}
			for _, port := range parseComposePortValue(item) {
				analysis.Ports = append(analysis.Ports, port)
				c.addPort(port)
			}
			continue
		}
		if section == "environment" && indent > sectionIndent {
			if strings.HasPrefix(trimmed, "-") {
				entry := strings.TrimSpace(trimmed[1:])
				key, value, ok := splitEnvEntry(entry)
				if ok {
					c.recordComposeEnv(&analysis, key, value, rel, lineNo)
				}
			} else if isKV {
				c.recordComposeEnv(&analysis, key, value, rel, lineNo)
			}
		}
	}
	c.addIaC(analysis, rel)
}

func splitYAMLKV(line string) (string, string, bool) {
	idx := strings.Index(line, ":")
	if idx < 0 {
		return "", "", false
	}
	key := strings.TrimSpace(strings.Trim(line[:idx], `"'`))
	value := strings.TrimSpace(line[idx+1:])
	value = stripInlineComment(value)
	return key, value, key != ""
}

func stripInlineComment(value string) string {
	inSingle, inDouble := false, false
	for i := 0; i < len(value); i++ {
		switch value[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble && (i == 0 || value[i-1] == ' ') {
				return strings.TrimSpace(value[:i])
			}
		}
	}
	return strings.TrimSpace(value)
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

func parseComposePortValue(value string) []int {
	value = strings.TrimSpace(stripInlineComment(value))
	if value == "" {
		return nil
	}
	if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		var out []int
		for _, item := range strings.Split(value[1:len(value)-1], ",") {
			out = append(out, parseComposePortValue(item)...)
		}
		return out
	}
	value = strings.Trim(value, `"'`)
	value = strings.Split(value, "/")[0]
	var out []int
	parts := strings.Split(value, ":")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		// Host IP segment.
		if strings.Contains(part, ".") || strings.Contains(part, "[") {
			continue
		}
		out = append(out, parsePortTokens(part)...)
	}
	return out
}

func (c *collector) parseComposeEnvInline(analysis *IaCAnalysis, value, rel string, lineNo int) {
	value = strings.TrimSpace(value)
	if value == "" {
		return
	}
	if strings.HasPrefix(value, "[") && strings.HasSuffix(value, "]") {
		for _, item := range strings.Split(value[1:len(value)-1], ",") {
			key, val, ok := splitEnvEntry(strings.TrimSpace(item))
			if ok {
				c.recordComposeEnv(analysis, key, val, rel, lineNo)
			}
		}
		return
	}
	if strings.Contains(value, "=") {
		key, val, ok := splitEnvEntry(value)
		if ok {
			c.recordComposeEnv(analysis, key, val, rel, lineNo)
		}
	}
}

func splitEnvEntry(entry string) (string, string, bool) {
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return "", "", false
	}
	if idx := strings.Index(entry, "="); idx >= 0 {
		return strings.TrimSpace(strings.Trim(entry[:idx], `"'`)), strings.TrimSpace(strings.Trim(entry[idx+1:], `"'`)), true
	}
	if idx := strings.Index(entry, ":"); idx >= 0 {
		key := strings.TrimSpace(strings.Trim(entry[:idx], `"'`))
		value := strings.TrimSpace(entry[idx+1:])
		if key != "" && !strings.ContainsAny(key, " /") {
			return key, value, true
		}
	}
	return strings.Trim(entry, `"'`), "", entry != ""
}

func (c *collector) recordComposeEnv(analysis *IaCAnalysis, key, value, rel string, lineNo int) {
	key = strings.TrimSpace(key)
	if key == "" {
		return
	}
	analysis.EnvRefs = append(analysis.EnvRefs, key)
	if isSecretName(key) {
		ref := SecretRef{Kind: "compose_env", Name: key, Source: "docker-compose", Path: rel, Line: lineNo, Redacted: value != ""}
		if value != "" {
			ref.Value = redactValue(value)
		}
		c.addSecret(ref)
	} else if value != "" && strings.HasPrefix(value, "${") {
		analysis.EnvRefs = append(analysis.EnvRefs, strings.Trim(value, "${}"))
	}
	c.addFact("env", key, redactedEnvValue(key, value), rel, lineNo, "", map[string]any{"source": "docker-compose"})
}

func redactedEnvValue(key, value string) string {
	if value == "" {
		return ""
	}
	if isSecretName(key) {
		return "***"
	}
	return value
}

// parseKubernetes extracts resource kinds/names, images, ports, ingress hosts
// and secret references from k8s YAML using line-based heuristics.
func (c *collector) parseKubernetes(rel, text string) {
	analysis := IaCAnalysis{Path: rel, Kind: "kubernetes"}
	docs := splitYAMLDocs(text)
	for _, doc := range docs {
		lines := strings.Split(doc, "\n")
		docKind := ""
		metaName := ""
		inMetadata := false
		for _, raw := range lines {
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			indent := len(raw) - len(strings.TrimLeft(raw, " \t"))
			entry := trimmed
			if strings.HasPrefix(entry, "- ") {
				entry = strings.TrimSpace(entry[1:])
			}
			key, value, isKV := splitYAMLKV(entry)
			if !isKV {
				continue
			}
			value = unquote(stripInlineComment(value))
			if indent == 0 {
				inMetadata = key == "metadata"
				if key == "kind" {
					docKind = value
				}
				continue
			}
			if inMetadata && indent > 0 && key == "name" && metaName == "" {
				metaName = value
			}
			switch key {
			case "image":
				if value != "" {
					image := strings.TrimSpace(strings.Trim(value, `"'`))
					if image != "" {
						analysis.Images = append(analysis.Images, image)
						c.addFact("iac_image", image, image, rel, 0, "", map[string]any{"iac": "kubernetes"})
					}
				}
			case "containerPort", "nodePort", "targetPort":
				for _, port := range parsePortTokens(value) {
					analysis.Ports = append(analysis.Ports, port)
					c.addPort(port)
				}
			case "port":
				if strings.EqualFold(docKind, "Service") {
					for _, port := range parsePortTokens(value) {
						analysis.Ports = append(analysis.Ports, port)
						c.addPort(port)
					}
				}
			case "host":
				host := strings.TrimSpace(value)
				if host != "" && !strings.ContainsAny(host, "$*{} ") && (strings.Contains(host, ".") || host == "localhost") {
					analysis.Hosts = append(analysis.Hosts, host)
					c.addHost(host)
				}
			case "secretName":
				if value != "" {
					c.addSecret(SecretRef{Kind: "k8s_secret", Name: value, Source: "kubernetes", Path: rel})
				}
			case "secretKeyRef":
				c.addSecret(SecretRef{Kind: "k8s_secret_ref", Name: metaName + ":" + docKind, Source: "kubernetes", Path: rel})
			}
		}
		if docKind != "" {
			resource := docKind
			if metaName != "" {
				resource = docKind + "/" + metaName
			}
			analysis.Resources = append(analysis.Resources, resource)
			if metaName != "" && strings.EqualFold(docKind, "Service") {
				analysis.Services = append(analysis.Services, metaName)
			}
			if strings.EqualFold(docKind, "Secret") && metaName != "" {
				c.addSecret(SecretRef{Kind: "k8s_secret", Name: metaName, Source: "kubernetes", Path: rel})
			}
		}
	}
	c.addIaC(analysis, rel)
}

func splitYAMLDocs(text string) []string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	lines := strings.Split(text, "\n")
	var docs []string
	var current []string
	for _, line := range lines {
		if strings.TrimSpace(line) == "---" {
			if len(current) > 0 {
				docs = append(docs, strings.Join(current, "\n"))
				current = nil
			}
			continue
		}
		current = append(current, line)
	}
	if len(current) > 0 {
		docs = append(docs, strings.Join(current, "\n"))
	}
	return docs
}

var (
	tfProviderRe = regexp.MustCompile(`(?m)^\s*provider\s+"([^"]+)"`)
	tfResourceRe = regexp.MustCompile(`(?m)^\s*(resource|data)\s+"([^"]+)"\s+"([^"]+)"`)
	tfVariableRe = regexp.MustCompile(`(?m)^\s*variable\s+"([^"]+)"`)
	tfRegionRe   = regexp.MustCompile(`(?m)^\s*(region|location|zone|project)\s*=\s*"([^"]+)"`)
	tfPortRe     = regexp.MustCompile(`(?m)^\s*(?:port|from_port|to_port)\s*=\s*([0-9]+)`)
	tfDefaultRe  = regexp.MustCompile(`(?m)^\s*default\s*=\s*"([^"]*)"`)
)

func (c *collector) parseTerraform(rel, text string) {
	analysis := IaCAnalysis{Path: rel, Kind: "terraform"}
	for _, match := range tfProviderRe.FindAllStringSubmatch(text, -1) {
		if len(match) >= 2 {
			provider := strings.ToLower(match[1])
			analysis.Providers = append(analysis.Providers, provider)
		}
	}
	for _, match := range tfResourceRe.FindAllStringSubmatch(text, -1) {
		if len(match) < 4 {
			continue
		}
		resourceType, name := match[2], match[3]
		resource := resourceType + "." + name
		if match[1] == "data" {
			resource = "data." + resource
		}
		analysis.Resources = append(analysis.Resources, resource)
		provider := terraformProviderForType(resourceType)
		if provider != "" {
			analysis.Providers = append(analysis.Providers, provider)
			c.addCloud(CloudResource{
				Provider: provider,
				Kind:     "terraform_resource",
				Name:     resource,
				Path:     rel,
				Data:     map[string]any{"resource_type": resourceType, "mode": match[1]},
			})
		}
	}
	for _, match := range tfRegionRe.FindAllStringSubmatch(text, -1) {
		if len(match) < 3 {
			continue
		}
		key, value := match[1], match[2]
		provider := "cloud"
		switch key {
		case "project", "zone":
			provider = "gcp"
		case "location":
			provider = "azure"
		}
		if len(analysis.Providers) > 0 {
			provider = analysis.Providers[0]
		}
		c.addCloud(CloudResource{
			Provider: provider, Kind: "terraform_config", Name: key, Path: rel, Value: value,
			Data: map[string]any{"config_key": key},
		})
		c.addFact("cloud_config", provider+"."+key, value, rel, 0, "", map[string]any{"iac": "terraform"})
	}
	for _, match := range tfPortRe.FindAllStringSubmatch(text, -1) {
		if len(match) < 2 {
			continue
		}
		if port, err := strconv.Atoi(match[1]); err == nil && port > 0 && port <= 65535 {
			analysis.Ports = append(analysis.Ports, port)
			c.addPort(port)
		}
	}
	// Variables that look secret-bearing: record references, redact defaults.
	for _, match := range tfVariableRe.FindAllStringSubmatchIndex(text, -1) {
		if len(match) < 4 {
			continue
		}
		name := text[match[2]:match[3]]
		if !isSecretName(name) {
			continue
		}
		line := lineNumberAt(text, match[0])
		ref := SecretRef{Kind: "terraform_variable", Name: name, Source: "terraform", Path: rel, Line: line}
		blockEnd := len(text)
		if next := tfVariableRe.FindStringIndex(text[match[0]+1:]); next != nil {
			blockEnd = match[0] + 1 + next[0]
		}
		if block := text[match[0]:blockEnd]; true {
			if def := tfDefaultRe.FindStringSubmatch(block); len(def) >= 2 && def[1] != "" {
				ref.Value = redactValue(def[1])
				ref.Redacted = true
			}
		}
		c.addSecret(ref)
	}
	c.addIaC(analysis, rel)
}

func terraformProviderForType(resourceType string) string {
	lower := strings.ToLower(resourceType)
	switch {
	case strings.HasPrefix(lower, "aws_"):
		return "aws"
	case strings.HasPrefix(lower, "google_") || strings.HasPrefix(lower, "gcp_"):
		return "gcp"
	case strings.HasPrefix(lower, "azurerm_") || strings.HasPrefix(lower, "azure_"):
		return "azure"
	}
	return ""
}

func lineNumberAt(text string, offset int) int {
	if offset < 0 {
		return 0
	}
	if offset > len(text) {
		offset = len(text)
	}
	return strings.Count(text[:offset], "\n") + 1
}
