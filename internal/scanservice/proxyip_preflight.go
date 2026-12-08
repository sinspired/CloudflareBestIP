package scanservice

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/sinspired/CloudflareBestIP/internal/edgetunnel"
)

// preflightProxyIPCandidate performs one real candidate request before the
// bulk scan. The returned result is reused by the caller, so the sample is
// never checked twice. Candidate-level runtime errors are returned as data:
// a reachable API with a valid response schema is still a live API.
func preflightProxyIPCandidate(ctx context.Context, checker edgetunnel.ProxyIPChecker, candidate string) (edgetunnel.ProxyCheckResult, error) {
	results, err := checker.CheckBatch(ctx, []string{candidate})
	if err != nil {
		return edgetunnel.ProxyCheckResult{}, fmt.Errorf("API 单候选预检请求失败：%w", err)
	}
	if len(results) != 1 {
		return edgetunnel.ProxyCheckResult{}, fmt.Errorf("API 单候选预检未返回唯一结果（收到 %d 项）", len(results))
	}
	result := results[0]
	result.Candidate = candidate
	edgetunnel.NormalizeProxyCheckResult(&result)
	if strings.TrimSpace(result.ResponseFormat) == "" {
		return result, errors.New("API 返回了结果，但未能识别 JSON 字段结构")
	}
	edgetunnel.ClassifyProxyIPResult(&result)
	return result, nil
}

func isProxyIPAPICapabilityError(message string) bool {
	message = strings.ToLower(strings.TrimSpace(message))
	return strings.Contains(message, "not implemented") ||
		strings.Contains(message, "not supported") ||
		strings.Contains(message, "unsupported operation")
}
