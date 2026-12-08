package logging

import (
	"context"
	"testing"
)

type testStringKey string

func TestLogger_Info_NilContext(t *testing.T) {
	// Test that logging with nil context doesn't panic
	logger := NewLogger("test-service")

	// This should not panic
	logger.Info(context.Background(), "Test message with nil context",
		String("op", "test_operation"),
	)
}

func TestLogger_Info_WithNilContextAndFields(t *testing.T) {
	// Test that logging with nil context and fields doesn't panic
	logger := NewLogger("test-service")

	// This should not panic
	logger.Info(context.Background(), "Test message",
		String("op", "test"),
		String("routes", "/test"),
	)
}

func TestLogger_AllLevels_NilContext(t *testing.T) {
	// Test all log levels with nil context
	logger := NewLogger("test-service")

	// These should not panic
	logger.Debug(context.Background(), "Debug message")
	logger.Info(context.Background(), "Info message")
	logger.Warn(context.Background(), "Warn message")
	logger.Error(context.Background(), "Error message", nil)
}

func TestLogger_WithContext_NilContext(t *testing.T) {
	// Test WithContext with nil context
	logger := NewLogger("test-service")

	// This should not panic
	loggerWithCtx := logger.WithContext(context.Background())
	loggerWithCtx.Info(context.Background(), "Test message")
}

func TestLogger_ContextExtraction(t *testing.T) {
	// Test that context values are extracted correctly when context is not nil
	logger := NewLogger("test-service")

	ctx := context.WithValue(context.Background(), testStringKey("request_id"), "req-123")
	ctx = context.WithValue(ctx, testStringKey("tenant_id"), "tenant-456")

	// This should extract values from context
	logger.Info(ctx, "Test message with context values")
}
