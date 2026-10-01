package logging

import (
	"testing"
)

// PLAT-P0-LOG-PRIVACY-HARDEN-012: Test PII redaction functions

func TestRedactPIIFields_Email(t *testing.T) {
	data := map[string]interface{}{
		"email":          "user@example.com",
		"user_email":     "admin@test.com",
		"email_address":  "support@domain.com",
		"correlation_id": "test-123",
		"tenant_id":      "tenant-456",
	}

	redacted := RedactPIIFields(data)

	// Email fields should be masked
	if redacted["email"] == "user@example.com" {
		t.Errorf("email should be masked, got %v", redacted["email"])
	}
	if redacted["user_email"] == "admin@test.com" {
		t.Errorf("user_email should be masked, got %v", redacted["user_email"])
	}

	// Debugging fields should be preserved
	if redacted["correlation_id"] != "test-123" {
		t.Errorf("correlation_id should be preserved, got %v", redacted["correlation_id"])
	}
	if redacted["tenant_id"] != "tenant-456" {
		t.Errorf("tenant_id should be preserved, got %v", redacted["tenant_id"])
	}
}

func TestRedactPIIFields_Password(t *testing.T) {
	data := map[string]interface{}{
		"password": "secret123",
		"passwd":   "another-secret",
		"pwd":      "yet-another",
		"endpoint": "bff_me",
	}

	redacted := RedactPIIFields(data)

	// Password fields should be redacted
	if redacted["password"] != "[REDACTED]" {
		t.Errorf("password should be [REDACTED], got %v", redacted["password"])
	}
	if redacted["passwd"] != "[REDACTED]" {
		t.Errorf("passwd should be [REDACTED], got %v", redacted["passwd"])
	}

	// Endpoint should be preserved
	if redacted["endpoint"] != "bff_me" {
		t.Errorf("endpoint should be preserved, got %v", redacted["endpoint"])
	}
}

func TestRedactPIIFields_Token(t *testing.T) {
	data := map[string]interface{}{
		"token":        "abc123xyz",
		"access_token": "def456uvw",
		"api_key":      "ghi789rst",
		"http_status":  200,
	}

	redacted := RedactPIIFields(data)

	// Token fields should be masked (not fully redacted, but masked)
	if redacted["token"] == "abc123xyz" {
		t.Errorf("token should be masked, got %v", redacted["token"])
	}

	// HTTP status should be preserved
	if redacted["http_status"] != 200 {
		t.Errorf("http_status should be preserved, got %v", redacted["http_status"])
	}
}

func TestRedactPIIFields_Body(t *testing.T) {
	data := map[string]interface{}{
		"request_body":  "very long body with potentially sensitive data that exceeds 100 characters and should be redacted",
		"response_body": "another long body",
		"body":          "short",
		"reason_code":   "backend_timeout",
	}

	redacted := RedactPIIFields(data)

	// Large bodies should be redacted
	if redacted["request_body"] == data["request_body"] {
		t.Errorf("large request_body should be redacted, got %v", redacted["request_body"])
	}

	// Reason code should be preserved
	if redacted["reason_code"] != "backend_timeout" {
		t.Errorf("reason_code should be preserved, got %v", redacted["reason_code"])
	}
}

func TestRedactPIIFields_Nested(t *testing.T) {
	data := map[string]interface{}{
		"user": map[string]interface{}{
			"email":   "nested@example.com",
			"name":    "John Doe",
			"user_id": "user-123",
		},
		"correlation_id": "test-456",
	}

	redacted := RedactPIIFields(data)

	// Nested email should be masked
	userMap, ok := redacted["user"].(map[string]interface{})
	if !ok {
		t.Fatalf("user should be a map, got %T", redacted["user"])
	}
	if userMap["email"] == "nested@example.com" {
		t.Errorf("nested email should be masked, got %v", userMap["email"])
	}

	// Correlation ID should be preserved
	if redacted["correlation_id"] != "test-456" {
		t.Errorf("correlation_id should be preserved, got %v", redacted["correlation_id"])
	}
}

func TestMaskEmail(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"normal email", "user@example.com", "use...@example.com"},
		{"short local part", "ab@test.com", "***@test.com"},
		{"empty", "", ""},
		{"invalid format", "notanemail", "***"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := MaskEmail(tt.input)
			if result != tt.expected {
				t.Errorf("MaskEmail(%q) = %q, want %q", tt.input, result, tt.expected)
			}
		})
	}
}

func TestMaskToken(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"normal token", "abcdefgh123456", "abcd..."},
		{"short token", "abc", "***"},
		{"empty", "", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := MaskToken(tt.input)
			if result != tt.expected {
				t.Errorf("MaskToken(%q) = %q, want %q", tt.input, result, tt.expected)
			}
		})
	}
}
