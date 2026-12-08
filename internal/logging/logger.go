package logging

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

// LogLevel represents a log level
type LogLevel string

const (
	LevelDebug LogLevel = "DEBUG"
	LevelInfo  LogLevel = "INFO"
	LevelWarn  LogLevel = "WARN"
	LevelError LogLevel = "ERROR"
	LevelFatal LogLevel = "FATAL"
)

// LogEntry represents a structured log entry
type LogEntry struct {
	TS         string                 `json:"ts"`                    // ISO 8601 timestamp (UTC)
	Level      string                 `json:"level"`                 // DEBUG, INFO, WARN, ERROR, FATAL
	Svc        string                 `json:"svc"`                   // Service name
	Ver        string                 `json:"ver,omitempty"`         // Service version
	Sha        string                 `json:"sha,omitempty"`         // Git commit SHA
	Pod        string                 `json:"pod,omitempty"`         // Pod name (K8s)
	RequestID  string                 `json:"request_id,omitempty"`  // Request ID
	TenantID   string                 `json:"tenant_id,omitempty"`   // Tenant ID (masked)
	ClusterID  string                 `json:"cluster_id,omitempty"`  // Cluster ID (masked)
	UserID     string                 `json:"user_id,omitempty"`     // User ID (masked)
	AdapterID  string                 `json:"adapter_id,omitempty"`  // Adapter ID (for audit logging)
	InstanceID string                 `json:"instance_id,omitempty"` // Instance ID (for audit logging)
	Op         string                 `json:"op,omitempty"`          // Operation name
	Stage      string                 `json:"stage,omitempty"`       // Operation stage
	Msg        string                 `json:"msg"`                   // Human-readable message
	LatencyMs  int64                  `json:"latency_ms,omitempty"`  // Operation latency
	Err        string                 `json:"err,omitempty"`         // Error message (ERROR/FATAL only)
	Code       string                 `json:"code,omitempty"`        // Error code (ERROR/FATAL only)
	HTTPStatus int                    `json:"http_status,omitempty"` // HTTP status
	Method     string                 `json:"method,omitempty"`      // HTTP method
	Path       string                 `json:"path,omitempty"`        // HTTP path
	RemoteAddr string                 `json:"remote_addr,omitempty"` // Client IP
	UserAgent  string                 `json:"user_agent,omitempty"`  // User agent
	TraceID    string                 `json:"trace_id,omitempty"`    // W3C TraceContext trace ID
	SpanID     string                 `json:"span_id,omitempty"`     // W3C TraceContext span ID
	Redacted   bool                   `json:"redacted,omitempty"`    // Whether sensitive data was redacted
	Extra      map[string]interface{} `json:"-"`                     // Extra fields (merged into JSON)
}

// Logger provides structured logging
type Logger struct {
	svc           string
	defaultFields []Field
}

var (
	globalLogLevel LogLevel
	debugSampling  float64
	levelMu        sync.RWMutex
	levelUntil     time.Time
)

func init() {
	// Initialize from environment
	globalLogLevel = parseLogLevel(getEnv("LOG_LEVEL", "INFO"))
	debugSampling = parseFloat(getEnv("LOG_SAMPLING_DEBUG", "0.01"))
}

// NewLogger creates a new structured logger
func NewLogger(svc string) *Logger {
	return &Logger{
		svc:           svc,
		defaultFields: []Field{},
	}
}

// WithFields creates a logger with default fields
func (l *Logger) WithFields(fields ...Field) *Logger {
	return &Logger{
		svc:           l.svc,
		defaultFields: append(l.defaultFields, fields...),
	}
}

// WithContext creates a logger with context values
func (l *Logger) WithContext(ctx context.Context) *Logger {
	fields := []Field{}

	// Guard against nil context to prevent panic
	if ctx != nil {
		// Extract context values
		if requestID := ctx.Value("request_id"); requestID != nil {
			fields = append(fields, RequestID(fmt.Sprintf("%v", requestID)))
		}
		if tenantID := ctx.Value("tenant_id"); tenantID != nil {
			fields = append(fields, TenantID(fmt.Sprintf("%v", tenantID)))
		}
		if clusterID := ctx.Value("cluster_id"); clusterID != nil {
			fields = append(fields, ClusterID(fmt.Sprintf("%v", clusterID)))
		}
		if userID := ctx.Value("user_id"); userID != nil {
			fields = append(fields, UserID(fmt.Sprintf("%v", userID)))
		}
		if traceID := ctx.Value("trace_id"); traceID != nil {
			fields = append(fields, TraceID(fmt.Sprintf("%v", traceID)))
		}
		if spanID := ctx.Value("span_id"); spanID != nil {
			fields = append(fields, SpanID(fmt.Sprintf("%v", spanID)))
		}
		if adapterID := ctx.Value("adapter_id"); adapterID != nil {
			fields = append(fields, AdapterID(fmt.Sprintf("%v", adapterID)))
		}
		if instanceID := ctx.Value("instance_id"); instanceID != nil {
			fields = append(fields, InstanceID(fmt.Sprintf("%v", instanceID)))
		}
	}

	return l.WithFields(fields...)
}

// Debug logs a debug-level message (sampled in production)
func (l *Logger) Debug(ctx context.Context, msg string, fields ...Field) {
	if !shouldLog(LevelDebug) {
		return
	}
	if !shouldSampleDebug() {
		return
	}
	l.log(ctx, LevelDebug, msg, nil, fields...)
}

// Info logs an info-level message
func (l *Logger) Info(ctx context.Context, msg string, fields ...Field) {
	if !shouldLog(LevelInfo) {
		return
	}
	l.log(ctx, LevelInfo, msg, nil, fields...)
}

// Warn logs a warning-level message
func (l *Logger) Warn(ctx context.Context, msg string, fields ...Field) {
	if !shouldLog(LevelWarn) {
		return
	}
	l.log(ctx, LevelWarn, msg, nil, fields...)
}

// Error logs an error-level message
func (l *Logger) Error(ctx context.Context, msg string, err error, fields ...Field) {
	if !shouldLog(LevelError) {
		return
	}
	l.log(ctx, LevelError, msg, err, fields...)
}

// Fatal logs a fatal-level message and exits
func (l *Logger) Fatal(ctx context.Context, msg string, err error, fields ...Field) {
	l.log(ctx, LevelFatal, msg, err, fields...)
	os.Exit(1)
}

// log writes a structured log entry
func (l *Logger) log(ctx context.Context, level LogLevel, msg string, err error, fields ...Field) {
	entry := &LogEntry{
		TS:    time.Now().UTC().Format(time.RFC3339Nano),
		Level: string(level),
		Svc:   l.svc,
		Msg:   msg,
		Extra: make(map[string]interface{}),
	}

	// Add build info
	if ver := getEnv("VERSION", ""); ver != "" {
		entry.Ver = ver
	}
	if sha := getEnv("BUILD_SHA", getEnv("GIT_SHA", "")); sha != "" {
		entry.Sha = sha
	}
	if pod := getEnv("POD_NAME", getEnv("HOSTNAME", "")); pod != "" {
		entry.Pod = pod
	}

	// Apply default fields
	for _, field := range l.defaultFields {
		field(entry)
	}

	// Apply provided fields
	for _, field := range fields {
		field(entry)
	}

	// Extract context values (override fields if not set)
	// Guard against nil context to prevent panic
	if ctx != nil {
		if entry.RequestID == "" {
			if requestID := ctx.Value("request_id"); requestID != nil {
				entry.RequestID = fmt.Sprintf("%v", requestID)
			}
		}
		if entry.TenantID == "" {
			if tenantID := ctx.Value("tenant_id"); tenantID != nil {
				entry.TenantID = MaskUUID(fmt.Sprintf("%v", tenantID))
			}
		}
		if entry.ClusterID == "" {
			if clusterID := ctx.Value("cluster_id"); clusterID != nil {
				entry.ClusterID = MaskUUID(fmt.Sprintf("%v", clusterID))
			}
		}
		if entry.UserID == "" {
			if userID := ctx.Value("user_id"); userID != nil {
				entry.UserID = MaskUUID(fmt.Sprintf("%v", userID))
			}
		}
		if entry.TraceID == "" {
			if traceID := ctx.Value("trace_id"); traceID != nil {
				entry.TraceID = fmt.Sprintf("%v", traceID)
			}
		}
		if entry.SpanID == "" {
			if spanID := ctx.Value("span_id"); spanID != nil {
				entry.SpanID = fmt.Sprintf("%v", spanID)
			}
		}
		if entry.AdapterID == "" {
			if adapterID := ctx.Value("adapter_id"); adapterID != nil {
				entry.AdapterID = fmt.Sprintf("%v", adapterID)
			}
		}
		if entry.InstanceID == "" {
			if instanceID := ctx.Value("instance_id"); instanceID != nil {
				entry.InstanceID = fmt.Sprintf("%v", instanceID)
			}
		}
	}

	// Add error information
	if err != nil {
		entry.Err = err.Error()
		if entry.Code == "" {
			entry.Code = "UNKNOWN_ERROR"
		}
	}

	// Marshal to JSON (merge Extra fields)
	jsonMap := make(map[string]interface{})
	jsonBytes, _ := json.Marshal(entry)
	_ = json.Unmarshal(jsonBytes, &jsonMap)

	// Merge extra fields
	for k, v := range entry.Extra {
		jsonMap[k] = v
	}

	// Final JSON output
	finalJSON, marshalErr := json.Marshal(jsonMap)
	if marshalErr != nil {
		// Fallback to simple log if JSON marshal fails
		fmt.Printf(`{"ts":"%s","level":"ERROR","svc":"%s","msg":"log_marshal_failed","err":"%v"}`+"\n",
			time.Now().UTC().Format(time.RFC3339Nano), l.svc, marshalErr)
		return
	}

	fmt.Println(string(finalJSON))
}

// shouldLog checks if a log level should be logged
func shouldLog(level LogLevel) bool {
	levelMu.RLock()
	defer levelMu.RUnlock()

	// Check if elevated level is active
	if !levelUntil.IsZero() && levelUntil.After(time.Now()) {
		// Use elevated level (always allow DEBUG if elevated)
		return true
	}

	// Use global log level
	return level >= globalLogLevel
}

// shouldSampleDebug checks if debug log should be sampled
func shouldSampleDebug() bool {
	// In development, always log debug
	if getEnv("ENV", "") == "development" || getEnv("ENV", "") == "dev" {
		return true
	}

	// In production, sample debug logs
	return shouldSample(debugSampling)
}

// ElevateLogLevel temporarily elevates the log level
func ElevateLogLevel(level LogLevel, duration time.Duration) {
	levelMu.Lock()
	defer levelMu.Unlock()
	globalLogLevel = level
	levelUntil = time.Now().Add(duration)
}

// GetLogLevel returns the current log level
func GetLogLevel() LogLevel {
	levelMu.RLock()
	defer levelMu.RUnlock()
	return globalLogLevel
}

// Helper functions
func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

func parseLogLevel(level string) LogLevel {
	switch level {
	case "DEBUG", "debug":
		return LevelDebug
	case "INFO", "info":
		return LevelInfo
	case "WARN", "warn", "WARNING", "warning":
		return LevelWarn
	case "ERROR", "error":
		return LevelError
	case "FATAL", "fatal":
		return LevelFatal
	default:
		return LevelInfo
	}
}

func parseFloat(s string) float64 {
	var f float64
	// A malformed sample value parses to 0 by contract (best-effort
	// metric extraction); the discard is the documented behavior.
	_, _ = fmt.Sscanf(s, "%f", &f)
	return f
}

func shouldSample(rate float64) bool {
	// Simple sampling: use timestamp nanoseconds mod 100
	// This gives approximately the desired rate
	return (time.Now().UnixNano() % 100) < int64(rate*100)
}
