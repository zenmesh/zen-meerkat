package logging

import (
	"fmt"
	"regexp"
	"strings"
)

// MaskUUID masks a UUID for logging (shows first 8 chars)
func MaskUUID(uuid string) string {
	if uuid == "" {
		return ""
	}
	if len(uuid) <= 8 {
		return uuid
	}
	return uuid[:8] + "..."
}

// MaskToken masks a token/API key (shows first 4 chars)
func MaskToken(token string) string {
	if token == "" {
		return ""
	}
	if len(token) <= 4 {
		return "***"
	}
	return token[:4] + "..."
}

// MaskEmail masks an email address (shows first 3 chars + domain)
func MaskEmail(email string) string {
	if email == "" {
		return ""
	}
	parts := strings.Split(email, "@")
	if len(parts) != 2 {
		return "***"
	}
	if len(parts[0]) <= 3 {
		return "***@" + parts[1]
	}
	return parts[0][:3] + "..." + "@" + parts[1]
}

// SanitizeSQL sanitizes SQL queries for logging (removes values, keeps structure)
func SanitizeSQL(query string) string {
	if query == "" {
		return ""
	}

	// Remove string literals
	re := regexp.MustCompile(`'[^']*'`)
	query = re.ReplaceAllString(query, "'?'")

	// Remove numeric literals (simple approach)
	re = regexp.MustCompile(`\b\d+\b`)
	query = re.ReplaceAllString(query, "?")

	// Remove UUIDs
	uuidRe := regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	query = uuidRe.ReplaceAllString(query, "?")

	// Limit length
	if len(query) > 200 {
		query = query[:200] + "..."
	}

	return query
}

// RedactPassword ensures passwords are never logged
func RedactPassword(password string) string {
	return "[REDACTED]"
}

// RedactSecret ensures secrets are never logged
func RedactSecret(secret string) string {
	return "[REDACTED]"
}

// MaskIP masks IP addresses (shows first octet)
func MaskIP(ip string) string {
	if ip == "" {
		return ""
	}
	parts := strings.Split(ip, ".")
	if len(parts) == 4 {
		return parts[0] + ".x.x.x"
	}
	return "***"
}

// RedactPIIFields redacts common PII fields from a map (e.g., request/response bodies)
// PLAT-P0-LOG-PRIVACY-HARDEN-012: Redacts PII fields while preserving debugging fields
func RedactPIIFields(data map[string]interface{}) map[string]interface{} {
	if data == nil {
		return data
	}

	redacted := make(map[string]interface{})

	// Common PII field names to redact
	piiFields := []string{
		"email", "user_email", "email_address",
		"password", "passwd", "pwd",
		"token", "access_token", "refresh_token", "api_key", "apikey",
		"secret", "secret_key", "private_key",
		"ssn", "social_security_number",
		"credit_card", "card_number", "cvv",
		"phone", "phone_number", "mobile",
		"address", "street_address", "postal_code",
		"name", "first_name", "last_name", "full_name",
		"body", "request_body", "response_body", // Large bodies may contain PII
	}

	// Fields to preserve (debugging fields)
	preserveFields := []string{
		"correlation_id", "request_id", "tenant_id", "user_id", "cluster_id",
		"endpoint", "route", "http_status", "duration_ms", "reason_code",
		"failure_owner", "error_code", "threshold_ms",
	}

	for k, v := range data {
		keyLower := strings.ToLower(k)

		// Check if field should be preserved
		shouldPreserve := false
		for _, pf := range preserveFields {
			if keyLower == strings.ToLower(pf) {
				shouldPreserve = true
				break
			}
		}

		if shouldPreserve {
			redacted[k] = v
			continue
		}

		// Check if field should be redacted
		shouldRedact := false
		for _, pii := range piiFields {
			if strings.Contains(keyLower, pii) {
				shouldRedact = true
				break
			}
		}

		if shouldRedact {
			// Redact based on type
			switch val := v.(type) {
			case string:
				if strings.Contains(keyLower, "email") {
					redacted[k] = MaskEmail(val)
				} else if strings.Contains(keyLower, "token") || strings.Contains(keyLower, "key") || strings.Contains(keyLower, "secret") {
					redacted[k] = MaskToken(val)
				} else if strings.Contains(keyLower, "password") || strings.Contains(keyLower, "passwd") {
					redacted[k] = RedactPassword(val)
				} else if strings.Contains(keyLower, "body") && len(val) > 100 {
					// Large bodies are redacted
					redacted[k] = "[REDACTED: body too large]"
				} else {
					redacted[k] = "[REDACTED]"
				}
			case map[string]interface{}:
				// Recursively redact nested maps
				redacted[k] = RedactPIIFields(val)
			case []interface{}:
				// Redact arrays (may contain PII)
				redacted[k] = "[REDACTED: array]"
			default:
				redacted[k] = "[REDACTED]"
			}
		} else if nested, ok := v.(map[string]interface{}); ok {
			// A non-PII key holding a map (e.g. "user") can still CONTAIN
			// PII: masking must walk the structure, not stop at the key.
			redacted[k] = RedactPIIFields(nested)
		} else {
			// Preserve non-PII fields
			redacted[k] = v
		}
	}

	return redacted
}

// SafeLogFields creates safe log fields by redacting PII from a map
// PLAT-P0-LOG-PRIVACY-HARDEN-012: Helper to create safe log fields
func SafeLogFields(data map[string]interface{}) []Field {
	if data == nil {
		return []Field{}
	}

	redacted := RedactPIIFields(data)
	fields := []Field{}

	for k, v := range redacted {
		switch val := v.(type) {
		case string:
			fields = append(fields, String(k, val))
		case int:
			fields = append(fields, Int(k, val))
		case int64:
			fields = append(fields, Int64(k, val))
		case bool:
			fields = append(fields, Bool(k, val))
		case float64:
			fields = append(fields, Float64(k, val))
		default:
			fields = append(fields, String(k, fmt.Sprintf("%v", val)))
		}
	}

	return fields
}
