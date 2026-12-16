package codearts

import (
	"bytes"
	"encoding/json"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/Wei-Shaw/sub2api/internal/pkg/apicompat"
)

// aggregateChatSSE 把 CodeArts 的 SSE 分片聚合为标准 chat.completion JSON。
// 对齐参考实现：上游推理始终以 text/event-stream 返回，非流式调用方由网关侧聚合。
func aggregateChatSSE(raw []byte, fallbackModel string) ([]byte, error) {
	var (
		id                string
		created           int64
		respModel         string
		systemFingerprint string
		serviceTier       string
		usage             *apicompat.ChatUsage
	)
	choices := map[int]*aggChoice{}
	var order []int

	for _, line := range bytes.Split(raw, []byte("\n")) {
		line = bytes.TrimRight(line, "\r")
		if !bytes.HasPrefix(line, []byte("data:")) {
			continue
		}
		payload := bytes.TrimSpace(line[len("data:"):])
		if len(payload) == 0 || bytes.Equal(payload, []byte("[DONE]")) {
			continue
		}
		if msg, status, bad := IsUpstreamBusinessError(payload); bad {
			return nil, &UpstreamError{Status: status, Message: msg, Code: codeFromPayload(payload)}
		}
		var chunk apicompat.ChatCompletionsChunk
		if err := json.Unmarshal(payload, &chunk); err != nil {
			continue
		}
		if id == "" {
			id = chunk.ID
		}
		if created == 0 {
			created = chunk.Created
		}
		if respModel == "" {
			respModel = chunk.Model
		}
		if chunk.SystemFingerprint != "" {
			systemFingerprint = chunk.SystemFingerprint
		}
		if chunk.ServiceTier != "" {
			serviceTier = chunk.ServiceTier
		}
		if chunk.Usage != nil {
			usage = chunk.Usage
		}
		for _, ch := range chunk.Choices {
			agg, ok := choices[ch.Index]
			if !ok {
				agg = &aggChoice{index: ch.Index, tools: map[int]*aggToolCall{}}
				choices[ch.Index] = agg
				order = append(order, ch.Index)
			}
			if ch.Delta.Role != "" {
				agg.role = ch.Delta.Role
			}
			if ch.Delta.Content != nil {
				agg.content.WriteString(*ch.Delta.Content)
			}
			if ch.Delta.ReasoningContent != nil {
				agg.reasoning.WriteString(*ch.Delta.ReasoningContent)
			} else if ch.Delta.Reasoning != nil {
				agg.reasoning.WriteString(*ch.Delta.Reasoning)
			}
			if ch.Delta.Refusal != nil {
				agg.refusal.WriteString(*ch.Delta.Refusal)
			}
			for _, tc := range ch.Delta.ToolCalls {
				idx := 0
				if tc.Index != nil {
					idx = *tc.Index
				}
				tool, ok := agg.tools[idx]
				if !ok {
					tool = &aggToolCall{}
					agg.tools[idx] = tool
					agg.toolOrder = append(agg.toolOrder, idx)
				}
				if tc.ID != "" {
					tool.id = tc.ID
				}
				if tc.Type != "" {
					tool.typ = tc.Type
				}
				if tc.Function.Name != "" && tool.name == "" {
					tool.name = tc.Function.Name
				}
				tool.args.WriteString(tc.Function.Arguments)
			}
			if ch.FinishReason != nil && *ch.FinishReason != "" {
				agg.finish = *ch.FinishReason
			}
		}
	}

	if len(choices) == 0 {
		return nil, errors.New("codearts 上游流式响应为空")
	}
	if id == "" {
		id = "chatcmpl-" + RandomHex(12)
	}
	if created == 0 {
		created = time.Now().Unix()
	}
	if respModel == "" {
		respModel = fallbackModel
	}
	resp := apicompat.ChatCompletionsResponse{
		ID:                id,
		Object:            "chat.completion",
		Created:           created,
		Model:             respModel,
		SystemFingerprint: systemFingerprint,
		ServiceTier:       serviceTier,
		Usage:             usage,
	}
	sort.Ints(order)
	for _, idx := range order {
		agg := choices[idx]
		msg := apicompat.ChatMessage{
			Role:             agg.role,
			ReasoningContent: agg.reasoning.String(),
			Refusal:          agg.refusal.String(),
		}
		if msg.Role == "" {
			msg.Role = "assistant"
		}
		if agg.content.Len() > 0 {
			if rawContent, err := json.Marshal(agg.content.String()); err == nil {
				msg.Content = rawContent
			}
		}
		for _, toolIdx := range agg.toolOrder {
			tool := agg.tools[toolIdx]
			typ := tool.typ
			if typ == "" {
				typ = "function"
			}
			msg.ToolCalls = append(msg.ToolCalls, apicompat.ChatToolCall{
				ID:   tool.id,
				Type: typ,
				Function: apicompat.ChatFunctionCall{
					Name:      tool.name,
					Arguments: tool.args.String(),
				},
			})
		}
		finish := agg.finish
		if finish == "" {
			if len(msg.ToolCalls) > 0 {
				finish = "tool_calls"
			} else {
				finish = "stop"
			}
		}
		resp.Choices = append(resp.Choices, apicompat.ChatChoice{
			Index:        idx,
			Message:      msg,
			FinishReason: finish,
		})
	}
	return json.Marshal(resp)
}

type aggChoice struct {
	index     int
	role      string
	content   strings.Builder
	reasoning strings.Builder
	refusal   strings.Builder
	finish    string
	tools     map[int]*aggToolCall
	toolOrder []int
}

type aggToolCall struct {
	id   string
	typ  string
	name string
	args strings.Builder
}
