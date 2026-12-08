package edgetunnel

import (
	"encoding/json"
	"sort"
	"strings"
)

// inspectProxyJSONFormat reports the top-level shape and first result object's
// field names. It is used only for diagnostics; API verdicts still come from
// the provider-specific decoder.
func inspectProxyJSONFormat(body []byte) string {
	var raw json.RawMessage
	if json.Unmarshal(body, &raw) != nil {
		return "非 JSON 响应"
	}
	kind := "JSON 对象"
	var object json.RawMessage
	if len(raw) > 0 && raw[0] == '[' {
		kind = "JSON 数组"
		var entries []json.RawMessage
		if json.Unmarshal(raw, &entries) != nil || len(entries) == 0 {
			return kind + "（无结果项）"
		}
		object = entries[0]
	} else {
		object = raw
		var wrapper map[string]json.RawMessage
		if json.Unmarshal(raw, &wrapper) == nil {
			for _, key := range []string{"results", "data", "list", "result"} {
				value := wrapper[key]
				if len(value) == 0 {
					continue
				}
				if value[0] == '[' {
					var entries []json.RawMessage
					if json.Unmarshal(value, &entries) == nil && len(entries) > 0 {
						object = entries[0]
					}
					break
				}
				if value[0] == '{' {
					object = value
					break
				}
			}
		}
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(object, &fields) != nil || len(fields) == 0 {
		return kind + "（未识别结果对象）"
	}
	keys := make([]string, 0, len(fields))
	for key := range fields {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	if len(keys) > 8 {
		keys = keys[:8]
	}
	return kind + "（字段：" + strings.Join(keys, "、") + "）"
}

func hasProxyResultJSONFields(body []byte) bool {
	var raw json.RawMessage
	if json.Unmarshal(body, &raw) != nil {
		return false
	}
	if len(raw) > 0 && raw[0] == '[' {
		var entries []json.RawMessage
		if json.Unmarshal(raw, &entries) != nil || len(entries) == 0 {
			return false
		}
		raw = entries[0]
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return false
	}
	return hasAnyJSONFields(raw, []string{"success", "runtime_error", "probe_results", "inferred_stack", "supports_ipv4", "supports_ipv6"})
}

// hasOTCResultJSONFields distinguishes a real OTC result from a generic
// health/error JSON document. A recognized false verdict is still a valid
// response; absence of all result fields is a protocol failure.
func hasOTCResultJSONFields(body []byte) bool {
	var raw json.RawMessage
	if json.Unmarshal(body, &raw) != nil {
		return false
	}
	if len(raw) > 0 && raw[0] == '[' {
		var entries []json.RawMessage
		if json.Unmarshal(raw, &entries) != nil || len(entries) == 0 {
			return false
		}
		raw = entries[0]
	} else if len(raw) > 0 && raw[0] == '{' {
		var wrapper map[string]json.RawMessage
		if json.Unmarshal(raw, &wrapper) == nil {
			for _, key := range []string{"results", "data", "list", "result"} {
				value := wrapper[key]
				if len(value) == 0 {
					continue
				}
				if value[0] == '[' {
					var entries []json.RawMessage
					if json.Unmarshal(value, &entries) == nil && len(entries) > 0 {
						raw = entries[0]
					}
					break
				}
				if value[0] == '{' {
					raw = value
					break
				}
			}
		}
	}
	if hasAnyJSONFields(raw, []string{
		"出口ip", "出口IP", "exit_ip", "exitIP", "出口IPv4", "出口IPv6",
		"supports_ipv4", "supports_ipv6", "出口类型",
	}) {
		return true
	}
	return hasAnyJSONFields(raw, []string{"目标", "target", "candidate", "candidate_ip", "ipPort", "ip_port", "address", "proxyip"}) &&
		hasAnyJSONFields(raw, []string{"有效ProxyIP", "success", "valid", "isValid", "ok", "is_valid", "available", "有效", "可用"})
}

func hasToiCFResultJSONFields(body []byte) bool {
	var raw json.RawMessage
	if json.Unmarshal(body, &raw) != nil {
		return false
	}
	if len(raw) > 0 && raw[0] == '[' {
		var entries []json.RawMessage
		if json.Unmarshal(raw, &entries) != nil || len(entries) == 0 {
			return false
		}
		raw = entries[0]
	}
	return hasAnyJSONFields(raw, []string{"candidate", "ok", "inferred_stack", "supports_ipv4", "supports_ipv6", "dual_stack", "probe_results"})
}

func hasAnyJSONFields(raw json.RawMessage, keys []string) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return false
	}
	for _, key := range keys {
		if _, ok := fields[key]; ok {
			return true
		}
	}
	return false
}
