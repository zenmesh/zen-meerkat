package logging

import (
	"context"
)

type contextKey string

const (
	requestIDKey  contextKey = "request_id"
	tenantIDKey   contextKey = "tenant_id"
	clusterIDKey  contextKey = "cluster_id"
	userIDKey     contextKey = "user_id"
	traceIDKey    contextKey = "trace_id"
	spanIDKey     contextKey = "span_id"
	adapterIDKey  contextKey = "adapter_id"
	instanceIDKey contextKey = "instance_id"
)

// WithRequestID adds request ID to context
func WithRequestID(ctx context.Context, requestID string) context.Context {
	return context.WithValue(ctx, requestIDKey, requestID)
}

// WithTenantID adds tenant ID to context
func WithTenantID(ctx context.Context, tenantID string) context.Context {
	return context.WithValue(ctx, tenantIDKey, tenantID)
}

// WithClusterID adds cluster ID to context
func WithClusterID(ctx context.Context, clusterID string) context.Context {
	return context.WithValue(ctx, clusterIDKey, clusterID)
}

// WithUserID adds user ID to context
func WithUserID(ctx context.Context, userID string) context.Context {
	return context.WithValue(ctx, userIDKey, userID)
}

// WithTraceID adds trace ID to context (W3C TraceContext)
func WithTraceID(ctx context.Context, traceID string) context.Context {
	return context.WithValue(ctx, traceIDKey, traceID)
}

// WithSpanID adds span ID to context (W3C TraceContext)
func WithSpanID(ctx context.Context, spanID string) context.Context {
	return context.WithValue(ctx, spanIDKey, spanID)
}

// GetRequestID retrieves request ID from context
func GetRequestID(ctx context.Context) string {
	if id, ok := ctx.Value(requestIDKey).(string); ok {
		return id
	}
	return ""
}

// GetTenantID retrieves tenant ID from context
func GetTenantID(ctx context.Context) string {
	if id, ok := ctx.Value(tenantIDKey).(string); ok {
		return id
	}
	return ""
}

// GetClusterID retrieves cluster ID from context
func GetClusterID(ctx context.Context) string {
	if id, ok := ctx.Value(clusterIDKey).(string); ok {
		return id
	}
	return ""
}

// WithAdapterID adds adapter ID to context
func WithAdapterID(ctx context.Context, adapterID string) context.Context {
	return context.WithValue(ctx, adapterIDKey, adapterID)
}

// WithInstanceID adds instance ID to context
func WithInstanceID(ctx context.Context, instanceID string) context.Context {
	return context.WithValue(ctx, instanceIDKey, instanceID)
}

// GetAdapterID retrieves adapter ID from context
func GetAdapterID(ctx context.Context) string {
	if id, ok := ctx.Value(adapterIDKey).(string); ok {
		return id
	}
	return ""
}

// GetInstanceID retrieves instance ID from context
func GetInstanceID(ctx context.Context) string {
	if id, ok := ctx.Value(instanceIDKey).(string); ok {
		return id
	}
	return ""
}

// GetUserID retrieves user ID from context
func GetUserID(ctx context.Context) string {
	if id, ok := ctx.Value(userIDKey).(string); ok {
		return id
	}
	return ""
}

// GetTraceID retrieves trace ID from context
func GetTraceID(ctx context.Context) string {
	if id, ok := ctx.Value(traceIDKey).(string); ok {
		return id
	}
	return ""
}

// GetSpanID retrieves span ID from context
func GetSpanID(ctx context.Context) string {
	if id, ok := ctx.Value(spanIDKey).(string); ok {
		return id
	}
	return ""
}
