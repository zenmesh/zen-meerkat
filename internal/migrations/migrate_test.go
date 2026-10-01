package migrations

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/kube-zen/zen-meerkat/internal/logging"
)

// TestMigrationRunner tests the migration runner
// Note: This test requires a test database connection
// Set TEST_DATABASE_URL environment variable to run
func TestMigrationRunner(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping migration test in short mode")
	}

	// Get test database URL from environment
	testDBURL := getEnv("TEST_DATABASE_URL", "")
	if testDBURL == "" {
		t.Skip("TEST_DATABASE_URL not set, skipping migration test")
	}

	ctx := context.Background()
	logger := logging.NewLogger("test")

	// Connect to test database
	db, err := pgxpool.New(ctx, testDBURL)
	if err != nil {
		t.Fatalf("Failed to connect to test database: %v", err)
	}
	defer db.Close()

	// Test ping
	if err := db.Ping(ctx); err != nil {
		t.Fatalf("Failed to ping test database: %v", err)
	}

	// Create migration runner
	runner := NewRunner(logger, db)

	// Test EnsureMigrationTable
	if err := runner.EnsureMigrationTable(ctx); err != nil {
		t.Fatalf("Failed to ensure migration table: %v", err)
	}

	// Test LoadMigrations
	migrations, err := runner.LoadMigrations()
	if err != nil {
		t.Fatalf("Failed to load migrations: %v", err)
	}

	if len(migrations) == 0 {
		t.Fatal("No migrations found")
	}

	// Verify first migration is 001_threat_events.sql
	if migrations[0].Version != "001" {
		t.Errorf("Expected first migration version to be '001', got '%s'", migrations[0].Version)
	}

	if !contains(migrations[0].File, "threat_events") {
		t.Errorf("Expected first migration to contain 'threat_events', got '%s'", migrations[0].File)
	}

	// Test Apply (should be idempotent)
	if err := runner.Apply(ctx); err != nil {
		t.Fatalf("Failed to apply migrations: %v", err)
	}

	// Apply again to test idempotency
	if err := runner.Apply(ctx); err != nil {
		t.Fatalf("Failed to apply migrations second time (should be idempotent): %v", err)
	}

	// Verify tables exist
	var tableCount int
	err = db.QueryRow(ctx, `
		SELECT COUNT(*) 
		FROM information_schema.tables 
		WHERE table_name IN ('threat_events', 'collector_runs', 'schema_migrations')
	`).Scan(&tableCount)
	if err != nil {
		t.Fatalf("Failed to check tables: %v", err)
	}

	if tableCount < 3 {
		t.Errorf("Expected at least 3 tables (threat_events, collector_runs, schema_migrations), got %d", tableCount)
	}

	// Verify threat_events table structure
	var columnCount int
	err = db.QueryRow(ctx, `
		SELECT COUNT(*) 
		FROM information_schema.columns 
		WHERE table_name = 'threat_events'
	`).Scan(&columnCount)
	if err != nil {
		t.Fatalf("Failed to check threat_events columns: %v", err)
	}

	// threat_events should have at least 18 columns (based on schema)
	if columnCount < 18 {
		t.Errorf("Expected threat_events to have at least 18 columns, got %d", columnCount)
	}

	// Verify collector_runs table structure
	err = db.QueryRow(ctx, `
		SELECT COUNT(*) 
		FROM information_schema.columns 
		WHERE table_name = 'collector_runs'
	`).Scan(&columnCount)
	if err != nil {
		t.Fatalf("Failed to check collector_runs columns: %v", err)
	}

	// collector_runs should have at least 8 columns
	if columnCount < 8 {
		t.Errorf("Expected collector_runs to have at least 8 columns, got %d", columnCount)
	}

	// Verify migration was recorded
	var migrationCount int
	err = db.QueryRow(ctx, `
		SELECT COUNT(*) 
		FROM schema_migrations 
		WHERE version = '001'
	`).Scan(&migrationCount)
	if err != nil {
		t.Fatalf("Failed to check migration record: %v", err)
	}

	if migrationCount != 1 {
		t.Errorf("Expected migration '001' to be recorded once, got %d", migrationCount)
	}
}

// TestIsApplied tests the IsApplied method
func TestIsApplied(t *testing.T) {
	if testing.Short() {
		t.Skip("Skipping migration test in short mode")
	}

	testDBURL := getEnv("TEST_DATABASE_URL", "")
	if testDBURL == "" {
		t.Skip("TEST_DATABASE_URL not set, skipping migration test")
	}

	ctx := context.Background()
	logger := logging.NewLogger("test")

	db, err := pgxpool.New(ctx, testDBURL)
	if err != nil {
		t.Fatalf("Failed to connect to test database: %v", err)
	}
	defer db.Close()

	runner := NewRunner(logger, db)

	// Ensure migration table exists
	if err := runner.EnsureMigrationTable(ctx); err != nil {
		t.Fatalf("Failed to ensure migration table: %v", err)
	}

	// Test non-existent migration
	applied, err := runner.IsApplied(ctx, "999")
	if err != nil {
		t.Fatalf("Failed to check migration status: %v", err)
	}
	if applied {
		t.Error("Expected migration '999' to not be applied")
	}

	// Record a migration
	if err := runner.RecordMigration(ctx, "999"); err != nil {
		t.Fatalf("Failed to record migration: %v", err)
	}

	// Test that it's now applied
	applied, err = runner.IsApplied(ctx, "999")
	if err != nil {
		t.Fatalf("Failed to check migration status: %v", err)
	}
	if !applied {
		t.Error("Expected migration '999' to be applied")
	}
}

// Helper functions
func getEnv(key, defaultValue string) string {
	value := os.Getenv(key)
	if value == "" {
		return defaultValue
	}
	return value
}

func contains(s, substr string) bool {
	return strings.Contains(s, substr)
}
