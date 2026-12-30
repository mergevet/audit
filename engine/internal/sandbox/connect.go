package sandbox

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

type connectFrame struct {
	Flags   byte
	Payload any
}

func encodeConnectFrame(payload any) ([]byte, error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	frame := make([]byte, 5+len(body))
	frame[0] = 0 // compression flag: uncompressed
	binary.BigEndian.PutUint32(frame[1:5], uint32(len(body)))
	copy(frame[5:], body)
	return frame, nil
}

func decodeConnectFrames(data []byte) []connectFrame {
	var frames []connectFrame
	offset := 0
	for offset+5 <= len(data) {
		flags := data[offset]
		length := int(binary.BigEndian.Uint32(data[offset+1 : offset+5]))
		if length < 0 || offset+5+length > len(data) {
			break
		}
		text := string(data[offset+5 : offset+5+length])
		var payload any
		if text != "" {
			if err := json.Unmarshal([]byte(text), &payload); err != nil {
				payload = text
			}
		}
		frames = append(frames, connectFrame{Flags: flags, Payload: payload})
		offset += 5 + length
	}
	return frames
}

type processOutput struct {
	Stdout    string
	Stderr    string
	ExitCode  *int
	Error     any
	RawFrames []any
}

func decodeProcessOutput(frames []connectFrame) (*processOutput, error) {
	var stdoutChunks [][]byte
	var stderrChunks [][]byte
	var exitCode *int
	var errorValue any
	rawFrames := make([]any, 0, len(frames))
	for _, frame := range frames {
		payload := frame.Payload
		rawFrames = append(rawFrames, payload)
		if frame.Flags == 2 {
			if m, ok := payload.(map[string]any); ok {
				if errValue, exists := m["error"]; exists && errValue != nil {
					message := "unknown error"
					switch typed := errValue.(type) {
					case string:
						message = typed
					case map[string]any:
						if msg, ok := typed["message"].(string); ok && msg != "" {
							message = msg
						} else if code, ok := typed["code"].(string); ok && code != "" {
							message = code
						}
					}
					return nil, &SandboxError{
						Message: "sandbox process stream failed: " + message,
						Status:  200,
						Body:    payload,
					}
				}
			}
			continue
		}
		events := []any{payload}
		if m, ok := payload.(map[string]any); ok {
			if list, ok := m["events"].([]any); ok {
				events = list
			}
		}
		for _, item := range events {
			event, ok := item.(map[string]any)
			if !ok {
				continue
			}
			if inner, exists := event["event"]; exists {
				if innerMap, ok := inner.(map[string]any); ok {
					event = innerMap
				}
			}
			if data, ok := event["data"].(map[string]any); ok {
				if stdout, ok := data["stdout"].(string); ok {
					if decoded, err := base64.StdEncoding.DecodeString(stdout); err == nil {
						stdoutChunks = append(stdoutChunks, decoded)
					}
				}
				if stderr, ok := data["stderr"].(string); ok {
					if decoded, err := base64.StdEncoding.DecodeString(stderr); err == nil {
						stderrChunks = append(stderrChunks, decoded)
					}
				}
			}
			if end, ok := event["end"].(map[string]any); ok {
				if value, exists := end["exitCode"]; exists && value != nil {
					if parsed, ok := parseIntValue(value); ok {
						exitCode = &parsed
					}
				} else if value, exists := end["exit_code"]; exists && value != nil {
					if parsed, ok := parseIntValue(value); ok {
						exitCode = &parsed
					}
				}
				if errValue, exists := end["error"]; exists && errValue != nil {
					if text, ok := errValue.(string); !ok || text != "" {
						errorValue = errValue
					}
				}
			}
		}
	}
	return &processOutput{
		Stdout:    string(joinBytes(stdoutChunks)),
		Stderr:    string(joinBytes(stderrChunks)),
		ExitCode:  exitCode,
		Error:     errorValue,
		RawFrames: rawFrames,
	}, nil
}

func joinBytes(chunks [][]byte) []byte {
	total := 0
	for _, chunk := range chunks {
		total += len(chunk)
	}
	out := make([]byte, 0, total)
	for _, chunk := range chunks {
		out = append(out, chunk...)
	}
	return out
}

func parseIntValue(value any) (int, bool) {
	switch typed := value.(type) {
	case float64:
		return int(typed), true
	case json.Number:
		n, err := strconv.Atoi(typed.String())
		return n, err == nil
	case int:
		return typed, true
	case int64:
		return int(typed), true
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(typed))
		return n, err == nil
	}
	return 0, false
}

func interpreterFor(language, code string) (string, []string, error) {
	lang := strings.ToLower(strings.TrimSpace(language))
	if lang == "" {
		lang = "python"
	}
	switch lang {
	case "python", "python3", "py":
		return "python3", []string{"-c", code}, nil
	case "javascript", "js", "node":
		return "node", []string{"-e", code}, nil
	case "bash", "sh", "shell":
		return "bash", []string{"-lc", code}, nil
	default:
		return "", nil, fmt.Errorf("Unsupported sandbox runCode language: %s", language)
	}
}
