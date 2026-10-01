package logging

import (
	"time"
)

// Field represents a log field
type Field func(*LogEntry)

// RequestID adds request ID field
func RequestID(id string) Field {
	return func(e *LogEntry) {
		e.RequestID = id
	}
}

// TenantID adds tenant ID field (masked)
func TenantID(id string) Field {
	return func(e *LogEntry) {
		e.TenantID = MaskUUID(id)
	}
}

// ClusterID adds cluster ID field (masked)
func ClusterID(id string) Field {
	return func(e *LogEntry) {
		e.ClusterID = MaskUUID(id)
	}
}

// UserID adds user ID field (masked)
func UserID(id string) Field {
	return func(e *LogEntry) {
		e.UserID = MaskUUID(id)
	}
}

// AdapterID adds adapter ID field (for audit logging)
func AdapterID(id string) Field {
	return func(e *LogEntry) {
		e.AdapterID = id
	}
}

// InstanceID adds instance ID field (for audit logging)
func InstanceID(id string) Field {
	return func(e *LogEntry) {
		e.InstanceID = id
	}
}

// Op adds operation name field
func Op(op string) Field {
	return func(e *LogEntry) {
		e.Op = op
	}
}

// Stage adds operation stage field
func Stage(stage string) Field {
	return func(e *LogEntry) {
		e.Stage = stage
	}
}

// LatencyMs adds latency field (milliseconds)
func LatencyMs(ms int64) Field {
	return func(e *LogEntry) {
		e.LatencyMs = ms
	}
}

// Latency adds latency field (duration)
func Latency(d time.Duration) Field {
	return func(e *LogEntry) {
		e.LatencyMs = d.Milliseconds()
	}
}

// ErrorCode adds error code field
func ErrorCode(code string) Field {
	return func(e *LogEntry) {
		e.Code = code
	}
}

// HTTPStatus adds HTTP status field
func HTTPStatus(status int) Field {
	return func(e *LogEntry) {
		e.HTTPStatus = status
	}
}

// HTTPMethod adds HTTP method field
func HTTPMethod(method string) Field {
	return func(e *LogEntry) {
		e.Method = method
	}
}

// HTTPPath adds HTTP path field
func HTTPPath(path string) Field {
	return func(e *LogEntry) {
		e.Path = path
	}
}

// RemoteAddr adds remote address field
func RemoteAddr(addr string) Field {
	return func(e *LogEntry) {
		e.RemoteAddr = addr
	}
}

// UserAgent adds user agent field
func UserAgent(ua string) Field {
	return func(e *LogEntry) {
		e.UserAgent = ua
	}
}

// TraceID adds trace ID field (W3C TraceContext)
func TraceID(id string) Field {
	return func(e *LogEntry) {
		e.TraceID = id
	}
}

// SpanID adds span ID field (W3C TraceContext)
func SpanID(id string) Field {
	return func(e *LogEntry) {
		e.SpanID = id
	}
}

// Redacted marks log entry as containing redacted data
func Redacted(redacted bool) Field {
	return func(e *LogEntry) {
		e.Redacted = redacted
	}
}

// String adds a custom string field
func String(key, value string) Field {
	return func(e *LogEntry) {
		if e.Extra == nil {
			e.Extra = make(map[string]interface{})
		}
		e.Extra[key] = value
	}
}

// Strings adds a custom string slice field
func Strings(key string, values []string) Field {
	return func(e *LogEntry) {
		if e.Extra == nil {
			e.Extra = make(map[string]interface{})
		}
		// Copy slice to avoid potential mutation
		copied := make([]string, len(values))
		copy(copied, values)
		e.Extra[key] = copied
	}
}

// Int adds a custom int field
func Int(key string, value int) Field {
	return func(e *LogEntry) {
		if e.Extra == nil {
			e.Extra = make(map[string]interface{})
		}
		e.Extra[key] = value
	}
}

// Int64 adds a custom int64 field
func Int64(key string, value int64) Field {
	return func(e *LogEntry) {
		if e.Extra == nil {
			e.Extra = make(map[string]interface{})
		}
		e.Extra[key] = value
	}
}

// Bool adds a custom bool field
func Bool(key string, value bool) Field {
	return func(e *LogEntry) {
		if e.Extra == nil {
			e.Extra = make(map[string]interface{})
		}
		e.Extra[key] = value
	}
}

// Float64 adds a custom float64 field
func Float64(key string, value float64) Field {
	return func(e *LogEntry) {
		if e.Extra == nil {
			e.Extra = make(map[string]interface{})
		}
		e.Extra[key] = value
	}
}

// Duration adds a custom duration field (as milliseconds)
func Duration(key string, value time.Duration) Field {
	return func(e *LogEntry) {
		if e.Extra == nil {
			e.Extra = make(map[string]interface{})
		}
		e.Extra[key] = value.Milliseconds()
	}
}

// EventType adds event type field (for business events)
func EventType(eventType string) Field {
	return String("event_type", eventType)
}

// ResourceID adds resource ID field
func ResourceID(id string) Field {
	return String("resource_id", id)
}

// ResourceType adds resource type field
func ResourceType(resourceType string) Field {
	return String("resource_type", resourceType)
}

// Provider adds provider field (e.g., "openai", "github")
func Provider(provider string) Field {
	return String("provider", provider)
}

// RetryCount adds retry count field
func RetryCount(count int) Field {
	return Int("retry_count", count)
}

// CacheHit adds cache hit indicator
func CacheHit(hit bool) Field {
	return Bool("cache_hit", hit)
}

// DBQuery adds database query identifier (sanitized)
func DBQuery(query string) Field {
	return String("db_query", SanitizeSQL(query))
}

// DBDurationMs adds database query duration
func DBDurationMs(ms int64) Field {
	return Int64("db_duration_ms", ms)
}

// Error adds an error detail field (for WARN/INFO logs)
func Error(err error) Field {
	return func(e *LogEntry) {
		if err == nil {
			return
		}
		if e.Extra == nil {
			e.Extra = make(map[string]interface{})
		}
		e.Extra["error_detail"] = err.Error()
	}
}
