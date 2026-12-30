package engine

import (
	"context"
	"errors"
	"strings"

	"github.com/mergevet/audit/engine/internal/autofix"
	"github.com/mergevet/audit/engine/internal/llm"
	"github.com/mergevet/audit/engine/internal/verify"
)

// LLMAdapter adapts the OpenAI-compatible LLM client to the small interfaces
// used by the verifier and autofix packages.
type LLMAdapter struct {
	Client *llm.Client
}

// Complete satisfies verify.LLM.
func (a LLMAdapter) CompleteVerify(ctx context.Context, messages []verify.Message) (string, error) {
	if a.Client == nil {
		return "", errors.New("llm is not configured")
	}
	msgs := make([]llm.Message, 0, len(messages))
	for _, m := range messages {
		msgs = append(msgs, llm.Message{Role: m.Role, Content: m.Content})
	}
	resp, err := a.Client.Chat(ctx, msgs)
	if err != nil {
		return "", err
	}
	return resp.Text, nil
}

// VerifyLLM returns a verify.LLM adapter for client.
func VerifyLLM(client *llm.Client) verify.LLM {
	if client == nil {
		return nil
	}
	return verify.LLMFunc(func(ctx context.Context, messages []verify.Message) (string, error) {
		return LLMAdapter{Client: client}.CompleteVerify(ctx, messages)
	})
}

// Complete satisfies autofix.LLMClient.
func (a LLMAdapter) Complete(ctx context.Context, messages []autofix.Message) (string, error) {
	if a.Client == nil {
		return "", errors.New("llm is not configured")
	}
	msgs := make([]llm.Message, 0, len(messages))
	for _, m := range messages {
		msgs = append(msgs, llm.Message{Role: m.Role, Content: m.Content})
	}
	resp, err := a.Client.Chat(ctx, msgs)
	if err != nil {
		return "", err
	}
	return resp.Text, nil
}

// AutofixLLM returns an autofix.LLMClient adapter for client.
func AutofixLLM(client *llm.Client) autofix.LLMClient {
	if client == nil {
		return nil
	}
	return LLMAdapter{Client: client}
}

// LoadLLMClient returns an LLM client when configured, or nil.
func LoadLLMClient() *llm.Client {
	client, err := llm.NewClientFromEnv()
	if err != nil || client == nil {
		return nil
	}
	if len(client.Profiles) == 0 {
		return nil
	}
	for _, profile := range client.Profiles {
		if strings.TrimSpace(profile.BaseURL) == "" || strings.TrimSpace(profile.Model) == "" {
			return nil
		}
	}
	return client
}
