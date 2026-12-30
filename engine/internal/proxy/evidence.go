package proxy

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Record is one captured HTTP request/response pair. It is stored as a line in
// the evidence JSONL file and as an individual <id>.json file.
type Record struct {
	ID         string         `json:"id"`
	TaskID     string         `json:"task_id,omitempty"`
	Timestamp  time.Time      `json:"timestamp"`
	DurationMS int64          `json:"duration_ms"`
	Method     string         `json:"method"`
	URL        string         `json:"url"`
	Scheme     string         `json:"scheme,omitempty"`
	Host       string         `json:"host"`
	Port       string         `json:"port,omitempty"`
	Status     int            `json:"status"`
	Request    RequestRecord  `json:"request"`
	Response   ResponseRecord `json:"response"`
	Error      string         `json:"error,omitempty"`
}

// RequestRecord is the captured request side of a Record.
type RequestRecord struct {
	Headers       http.Header `json:"headers"`
	Body          string      `json:"body,omitempty"`
	BodyBytes     int         `json:"body_bytes"`
	BodyTruncated bool        `json:"body_truncated,omitempty"`
}

// ResponseRecord is the captured response side of a Record.
type ResponseRecord struct {
	Headers       http.Header `json:"headers"`
	Body          string      `json:"body,omitempty"`
	BodyBytes     int         `json:"body_bytes"`
	BodyTruncated bool        `json:"body_truncated,omitempty"`
}

// sensitiveHeaderNames matches the redaction list used by src/http-replay.js,
// plus set-cookie (redacted for evidence output).
var sensitiveHeaderNames = map[string]bool{
	"authorization":        true,
	"proxy-authorization":  true,
	"cookie":               true,
	"set-cookie":           true,
	"x-api-key":            true,
	"api-key":              true,
	"x-auth-token":         true,
	"x-access-token":       true,
	"x-session-token":      true,
	"x-api-token":          true,
	"x-csrf-token":         true,
	"x-xsrf-token":         true,
	"x-amz-security-token": true,
}

var authSchemePattern = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9_-]*)\s+\S`)

// RedactHeaders returns a copy of headers with sensitive values masked.
// Authorization-style headers keep their scheme prefix ("Bearer [REDACTED]").
func RedactHeaders(headers http.Header) http.Header {
	out := make(http.Header, len(headers))
	for key, values := range headers {
		lower := strings.ToLower(key)
		if !sensitiveHeaderNames[lower] {
			out[key] = append([]string(nil), values...)
			continue
		}
		masked := make([]string, len(values))
		for i, value := range values {
			if lower == "authorization" || lower == "proxy-authorization" {
				if match := authSchemePattern.FindStringSubmatch(value); len(match) == 2 {
					masked[i] = match[1] + " [REDACTED]"
				} else {
					masked[i] = "[REDACTED]"
				}
			} else {
				masked[i] = "[REDACTED]"
			}
		}
		out[key] = masked
	}
	return out
}

// evidenceRecorder appends records to a JSONL file and writes per-record JSON
// evidence files named after the record ID.
type evidenceRecorder struct {
	dir      string
	path     string
	taskID   string
	maxBytes int64

	mu sync.Mutex
}

func newEvidenceRecorder(dir, taskID string, maxBytes int64) (*evidenceRecorder, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("proxy: evidence directory is required")
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	return &evidenceRecorder{
		dir:      dir,
		path:     filepath.Join(dir, "proxy.jsonl"),
		taskID:   taskID,
		maxBytes: maxBytes,
	}, nil
}

func (r *evidenceRecorder) dirPath() string  { return r.dir }
func (r *evidenceRecorder) filePath() string { return r.path }

func newEvidenceID() string {
	buf := make([]byte, 6)
	if _, err := rand.Read(buf); err != nil {
		return "px-" + time.Now().UTC().Format("20060102150405.000000000")
	}
	return "px-" + hex.EncodeToString(buf)
}

func (r *evidenceRecorder) record(rec Record) (Record, error) {
	if rec.ID == "" {
		rec.ID = newEvidenceID()
	}
	if rec.TaskID == "" {
		rec.TaskID = r.taskID
	}
	if rec.Timestamp.IsZero() {
		rec.Timestamp = time.Now().UTC()
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return rec, err
	}
	pretty, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return rec, err
	}
	pretty = append(pretty, '\n')

	r.mu.Lock()
	defer r.mu.Unlock()
	if err := os.MkdirAll(r.dir, 0o755); err != nil {
		return rec, err
	}
	f, err := os.OpenFile(r.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return rec, err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		return rec, err
	}
	if err := f.Close(); err != nil {
		return rec, err
	}
	// Also store a standalone evidence file whose name is the evidence ID.
	evidenceFile := filepath.Join(r.dir, rec.ID+".json")
	if err := writeFileAtomic(evidenceFile, pretty, 0o644); err != nil {
		return rec, err
	}
	return rec, nil
}

func (s *Server) recordRequest(rec Record) Record {
	if s.evidence == nil {
		return rec
	}
	stored, err := s.evidence.record(rec)
	if err != nil {
		return rec
	}
	return stored
}

// ReadEvidence returns captured records from the server's evidence log,
// optionally filtered to a task ID.
func (s *Server) ReadEvidence(taskIDs ...string) ([]Record, error) {
	if s.evidence == nil {
		return nil, nil
	}
	return readEvidenceFile(s.evidence.filePath(), taskIDs...)
}

// ReadEvidence reads records from an evidence directory (containing
// proxy.jsonl) or directly from a JSONL evidence file. An optional task ID
// filters the returned records.
func ReadEvidence(path string, taskIDs ...string) ([]Record, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("proxy: evidence path is required")
	}
	info, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if info.IsDir() {
		path = filepath.Join(path, "proxy.jsonl")
	}
	return readEvidenceFile(path, taskIDs...)
}

func readEvidenceFile(path string, taskIDs ...string) ([]Record, error) {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()
	filter := ""
	if len(taskIDs) > 0 {
		filter = taskIDs[0]
	}
	var out []Record
	scanner := bufio.NewScanner(f)
	// Allow large evidence lines (bodies are capped by MaxBodyBytes, but be
	// generous for headers and formatting).
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var rec Record
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			return nil, err
		}
		if filter != "" && rec.TaskID != filter {
			continue
		}
		out = append(out, rec)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if out == nil {
		out = []Record{}
	}
	return out, nil
}

func bodyForRecord(body []byte, maxBytes int64) (string, bool) {
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBodyBytes
	}
	if int64(len(body)) <= maxBytes {
		return string(body), false
	}
	end := int(maxBytes)
	// Back off to a UTF-8 boundary so the recorded text is valid.
	for end > 0 && (body[end]&0xc0) == 0x80 {
		end--
	}
	return string(body[:end]), true
}
