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
	edgetunnel.ClassifyProxyIPResult(&result)
	// A single candidate can time out, be blocked, or produce a transient
	// upstream error even while the API itself is usable. Preserve that row
	// as an untested candidate and let the remaining batch continue. A valid
	// JSON response missing the OTC protocol's required `ok` field is different:
	// it proves this endpoint does not speak the selected API protocol.
	if result.RuntimeError != "" {
		if strings.Contains(result.RuntimeError, "缺少 ok 字段") {
			return result, fmt.Errorf("API 返回了 JSON，但缺少 OTC 检测协议要求的 ok 字段：%s", result.RuntimeError)
		}
		return result, nil
	}
	if strings.TrimSpace(result.ResponseFormat) == "" {
		return result, errors.New("API 响应缺少可识别的检测结果字段")
	}
	return result, nil
}

func isProxyIPAPICapabilityError(message string) bool {
	message = strings.ToLower(strings.TrimSpace(message))
	return strings.Contains(message, "not implemented") ||
		strings.Contains(message, "not supported") ||
		strings.Contains(message, "unsupported operation")
}
