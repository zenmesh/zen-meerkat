package logging

import (
	"context"
	"testing"
)

func TestLogger_Info_NilContext(t *testing.T) {
	// Test that logging with nil context doesn't panic
	logger := NewLogger("test-service")

	// This should not panic
	logger.Info(nil, "Test message with nil context",
		String("op", "test_operation"),
	)
}

func TestLogger_Info_WithNilContextAndFields(t *testing.T) {
	// Test that logging with nil context and fields doesn't panic
	logger := NewLogger("test-service")

	// This should not panic
	logger.Info(nil, "Test message",
		String("op", "test"),
		String("routes", "/test"),
	)
}

func TestLogger_AllLevels_NilContext(t *testing.T) {
	// Test all log levels with nil context
	logger := NewLogger("test-service")

	// These should not panic
	logger.Debug(nil, "Debug message")
	logger.Info(nil, "Info message")
	logger.Warn(nil, "Warn message")
	logger.Error(nil, "Error message", nil)
}

func TestLogger_WithContext_NilContext(t *testing.T) {
	// Test WithContext with nil context
	logger := NewLogger("test-service")

	// This should not panic
	loggerWithCtx := logger.WithContext(nil)
	loggerWithCtx.Info(nil, "Test message")
}

func TestLogger_ContextExtraction(t *testing.T) {
	// Test that context values are extracted correctly when context is not nil
	logger := NewLogger("test-service")

	ctx := context.WithValue(context.Background(), "request_id", "req-123")
	ctx = context.WithValue(ctx, "tenant_id", "tenant-456")

	// This should extract values from context
	logger.Info(ctx, "Test message with context values")
}
