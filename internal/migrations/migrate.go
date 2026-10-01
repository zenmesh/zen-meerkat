package migrations

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/kube-zen/zen-meerkat/internal/logging"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Migration represents a database migration
type Migration struct {
	Version string
	File    string
	SQL     string
}

// Runner handles database migrations
type Runner struct {
	logger *logging.Logger
	db     *pgxpool.Pool
}

// NewRunner creates a new migration runner
func NewRunner(logger *logging.Logger, db *pgxpool.Pool) *Runner {
	return &Runner{
		logger: logger,
		db:     db,
	}
}

// LoadMigrations loads all migration files from the embedded filesystem
func (r *Runner) LoadMigrations() ([]Migration, error) {
	entries, err := migrationsFS.ReadDir("migrations")
	if err != nil {
		return nil, fmt.Errorf("failed to read migrations directory: %w", err)
	}

	var migrations []Migration
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".sql") {
			continue
		}

		// Extract version from filename (e.g., "001_threat_events.sql" -> "001")
		version := strings.Split(entry.Name(), "_")[0]
		if version == "" {
			continue
		}

		sql, err := fs.ReadFile(migrationsFS, filepath.Join("migrations", entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("failed to read migration %s: %w", entry.Name(), err)
		}

		migrations = append(migrations, Migration{
			Version: version,
			File:    entry.Name(),
			SQL:     string(sql),
		})
	}

	// Sort by version
	sort.Slice(migrations, func(i, j int) bool {
		return migrations[i].Version < migrations[j].Version
	})

	return migrations, nil
}

// EnsureMigrationTable creates the migration tracking table if it doesn't exist
func (r *Runner) EnsureMigrationTable(ctx context.Context) error {
	query := `
		CREATE TABLE IF NOT EXISTS schema_migrations (
			version VARCHAR(50) PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
		);
		
		CREATE INDEX IF NOT EXISTS idx_schema_migrations_applied_at 
			ON schema_migrations(applied_at DESC);
	`

	_, err := r.db.Exec(ctx, query)
	if err != nil {
		return fmt.Errorf("failed to create migration table: %w", err)
	}

	return nil
}

// IsApplied checks if a migration has already been applied
func (r *Runner) IsApplied(ctx context.Context, version string) (bool, error) {
	var count int
	query := `SELECT COUNT(*) FROM schema_migrations WHERE version = $1`
	err := r.db.QueryRow(ctx, query, version).Scan(&count)
	if err != nil {
		return false, fmt.Errorf("failed to check migration status: %w", err)
	}
	return count > 0, nil
}

// RecordMigration records that a migration has been applied
func (r *Runner) RecordMigration(ctx context.Context, version string) error {
	query := `INSERT INTO schema_migrations (version) VALUES ($1) ON CONFLICT (version) DO NOTHING`
	_, err := r.db.Exec(ctx, query, version)
	if err != nil {
		return fmt.Errorf("failed to record migration: %w", err)
	}
	return nil
}

// Apply applies all pending migrations
func (r *Runner) Apply(ctx context.Context) error {
	r.logger.Info(ctx, "Starting database migrations", logging.Op("migrations"))

	// Ensure migration table exists
	if err := r.EnsureMigrationTable(ctx); err != nil {
		return fmt.Errorf("failed to ensure migration table: %w", err)
	}

	// Load all migrations
	migrations, err := r.LoadMigrations()
	if err != nil {
		return fmt.Errorf("failed to load migrations: %w", err)
	}

	if len(migrations) == 0 {
		r.logger.Info(ctx, "No migrations found", logging.Op("migrations"))
		return nil
	}

	r.logger.Info(ctx, "Found migrations", logging.Op("migrations"), logging.Int("count", len(migrations)))

	appliedCount := 0
	skippedCount := 0

	// Apply each migration
	for _, migration := range migrations {
		// Check if already applied
		applied, err := r.IsApplied(ctx, migration.Version)
		if err != nil {
			return fmt.Errorf("failed to check migration %s: %w", migration.Version, err)
		}

		if applied {
			r.logger.Info(ctx, "Skipping already applied migration",
				logging.Op("migrations"),
				logging.String("version", migration.Version),
				logging.String("file", migration.File))
			skippedCount++
			continue
		}

		// Apply migration
		r.logger.Info(ctx, "Applying migration",
			logging.Op("migrations"),
			logging.String("version", migration.Version),
			logging.String("file", migration.File))

		_, err = r.db.Exec(ctx, migration.SQL)
		if err != nil {
			return fmt.Errorf("failed to apply migration %s (%s): %w", migration.Version, migration.File, err)
		}

		// Record migration
		if err := r.RecordMigration(ctx, migration.Version); err != nil {
			return fmt.Errorf("failed to record migration %s: %w", migration.Version, err)
		}

		r.logger.Info(ctx, "Migration applied successfully",
			logging.Op("migrations"),
			logging.String("version", migration.Version),
			logging.String("file", migration.File))
		appliedCount++
	}

	r.logger.Info(ctx, "Migrations complete",
		logging.Op("migrations"),
		logging.Int("applied", appliedCount),
		logging.Int("skipped", skippedCount))

	return nil
}
