package api

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/zenmesh/zen-meerkat/internal/logging"
	"github.com/zenmesh/zen-meerkat/internal/models"
)

// Store implements ThreatEventStore using PostgreSQL/CockroachDB
type Store struct {
	logger *logging.Logger
	db     *pgxpool.Pool
}

// NewStore creates a new store
func NewStore(logger *logging.Logger, db *pgxpool.Pool) *Store {
	return &Store{
		logger: logger,
		db:     db,
	}
}

// GetRecent returns recent threat events
func (s *Store) GetRecent(ctx context.Context, limit int) ([]*models.ThreatEvent, error) {
	query := `
		SELECT id, source, type, severity, cvss, epss, is_kev,
		       title, description, published, updated, ingested_at,
		       components, actions, risk_score
		FROM threat_events
		ORDER BY published DESC
		LIMIT $1
	`

	rows, err := s.db.Query(ctx, query, limit)
	if err != nil {
		return nil, fmt.Errorf("query failed: %w", err)
	}
	defer rows.Close()

	events := make([]*models.ThreatEvent, 0, limit)
	for rows.Next() {
		event := &models.ThreatEvent{}
		err := rows.Scan(
			&event.ID, &event.Source, &event.Type, &event.Severity,
			&event.CVSS, &event.EPSS, &event.IsKEV,
			&event.Title, &event.Description,
			&event.Published, &event.Updated, &event.IngestedAt,
			&event.Components, &event.Actions, &event.RiskScore,
		)
		if err != nil {
			s.logger.Error(ctx, "Failed to scan row", err, logging.Op("get_recent"))
			continue
		}

		events = append(events, event)
	}

	return events, nil
}

// GetByID returns a specific threat event
func (s *Store) GetByID(ctx context.Context, id string) (*models.ThreatEvent, error) {
	query := `
		SELECT id, source, type, severity, cvss, epss, is_kev,
		       title, description, published, updated, ingested_at,
		       components, actions, risk_score, "references", raw_data
		FROM threat_events
		WHERE id = $1
	`

	event := &models.ThreatEvent{}
	err := s.db.QueryRow(ctx, query, id).Scan(
		&event.ID, &event.Source, &event.Type, &event.Severity,
		&event.CVSS, &event.EPSS, &event.IsKEV,
		&event.Title, &event.Description,
		&event.Published, &event.Updated, &event.IngestedAt,
		&event.Components, &event.Actions, &event.RiskScore,
		&event.References, &event.RawData,
	)

	if err != nil {
		return nil, fmt.Errorf("query failed: %w", err)
	}

	return event, nil
}

// GetBySeverity returns threat events by severity
func (s *Store) GetBySeverity(ctx context.Context, severity string, limit int) ([]*models.ThreatEvent, error) {
	query := `
		SELECT id, source, type, severity, cvss, epss, is_kev,
		       title, description, published, updated, ingested_at,
		       components, actions, risk_score
		FROM threat_events
		WHERE severity = $1
		ORDER BY published DESC
		LIMIT $2
	`

	rows, err := s.db.Query(ctx, query, severity, limit)
	if err != nil {
		return nil, fmt.Errorf("query failed: %w", err)
	}
	defer rows.Close()

	events := make([]*models.ThreatEvent, 0, limit)
	for rows.Next() {
		event := &models.ThreatEvent{}
		err := rows.Scan(
			&event.ID, &event.Source, &event.Type, &event.Severity,
			&event.CVSS, &event.EPSS, &event.IsKEV,
			&event.Title, &event.Description,
			&event.Published, &event.Updated, &event.IngestedAt,
			&event.Components, &event.Actions, &event.RiskScore,
		)
		if err != nil {
			s.logger.Error(ctx, "Failed to scan row", err, logging.Op("get_by_severity"))
			continue
		}

		events = append(events, event)
	}

	return events, nil
}

// Store saves threat events to database
func (s *Store) Store(ctx context.Context, events []*models.ThreatEvent) error {
	if len(events) == 0 {
		return nil
	}

	s.logger.Info(ctx, "Storing threat events", logging.Op("store"), logging.Int("count", len(events)))

	// Use UPSERT to handle duplicates
	query := `
		INSERT INTO threat_events (
			id, source, type, severity, cvss, epss, is_kev,
			title, description, "references", published, updated, ingested_at,
			components, actions, risk_score, raw_data, checksum
		) VALUES (
			$1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18
		)
		ON CONFLICT (id) DO UPDATE SET
			updated = EXCLUDED.updated,
			severity = EXCLUDED.severity,
			cvss = EXCLUDED.cvss,
			epss = EXCLUDED.epss,
			is_kev = EXCLUDED.is_kev,
			actions = EXCLUDED.actions,
			risk_score = EXCLUDED.risk_score,
			components = EXCLUDED.components,
			checksum = EXCLUDED.checksum
	`

	stored := 0
	for _, event := range events {
		_, err := s.db.Exec(ctx, query,
			event.ID, event.Source, event.Type, event.Severity,
			event.CVSS, event.EPSS, event.IsKEV,
			event.Title, event.Description, event.References,
			event.Published, event.Updated, event.IngestedAt,
			event.Components, event.Actions, event.RiskScore,
			event.RawData, event.Checksum,
		)

		if err != nil {
			s.logger.Error(ctx, "Failed to store event", err, logging.Op("store"), logging.String("id", event.ID))
			continue
		}
		stored++
	}

	s.logger.Info(ctx, "Events stored successfully",
		logging.Op("store"),
		logging.Int("total", len(events)),
		logging.Int("stored", stored))

	return nil
}

// RecordCollectorRun records a collector execution
func (s *Store) RecordCollectorRun(ctx context.Context, collectorName string, status string, eventsCollected, eventsStored int, durationMs int, errorMsg string) error {
	query := `
		INSERT INTO collector_runs (
			collector_name, status, events_collected, events_stored,
			duration_ms, error_message, started_at, completed_at
		) VALUES ($1, $2, $3, $4, $5, $6, NOW() - INTERVAL '1 second' * $5 / 1000, NOW())
	`

	_, err := s.db.Exec(ctx, query, collectorName, status, eventsCollected, eventsStored, durationMs, errorMsg)
	return err
}

// GetCollectorStatus returns collector status from recent runs
func (s *Store) GetCollectorStatus(ctx context.Context) (map[string]interface{}, error) {
	query := `
		SELECT 
			collector_name,
			status,
			events_collected,
			events_stored,
			duration_ms,
			error_message,
			started_at,
			completed_at
		FROM collector_runs
		WHERE started_at >= NOW() - INTERVAL '24 hours'
		ORDER BY started_at DESC
		LIMIT 50
	`

	rows, err := s.db.Query(ctx, query)
	if err != nil {
		return nil, fmt.Errorf("query failed: %w", err)
	}
	defer rows.Close()

	runs := make([]map[string]interface{}, 0)
	for rows.Next() {
		var collectorName, status, errorMsg string
		var eventsCollected, eventsStored, durationMs int
		var startedAt, completedAt time.Time

		err := rows.Scan(&collectorName, &status, &eventsCollected, &eventsStored, &durationMs, &errorMsg, &startedAt, &completedAt)
		if err != nil {
			s.logger.Error(ctx, "Failed to scan collector run", err, logging.Op("get_collector_status"))
			continue
		}

		runs = append(runs, map[string]interface{}{
			"collector_name":   collectorName,
			"status":           status,
			"events_collected": eventsCollected,
			"events_stored":    eventsStored,
			"duration_ms":      durationMs,
			"error_message":    errorMsg,
			"started_at":       startedAt,
			"completed_at":     completedAt,
		})
	}

	// Get event counts by severity
	severityQuery := `
		SELECT severity, COUNT(*) as count
		FROM threat_events
		WHERE ingested_at >= NOW() - INTERVAL '24 hours'
		GROUP BY severity
	`

	severityRows, err := s.db.Query(ctx, severityQuery)
	if err == nil {
		defer severityRows.Close()
		severityCounts := make(map[string]int64)
		for severityRows.Next() {
			var severity string
			var count int64
			if err := severityRows.Scan(&severity, &count); err == nil {
				severityCounts[severity] = count
			}
		}

		return map[string]interface{}{
			"runs":            runs,
			"severity_counts": severityCounts,
			"total_runs":      len(runs),
		}, nil
	}

	return map[string]interface{}{
		"runs":       runs,
		"total_runs": len(runs),
	}, nil
}

// searchSummary is the summary projection for search results.
// Search applies filters IN THE QUERY with real SQL pagination and an
// honest global COUNT. All values are parameterized; the free-text term
// is escaped for literal substring semantics (no wildcard injection).
func (s *Store) Search(ctx context.Context, f SearchFilter) ([]*models.ThreatEvent, int, error) {
	conds := make([]string, 0)
	args := make([]interface{}, 0)
	add := func(cond string, arg interface{}) {
		args = append(args, arg)
		conds = append(conds, fmt.Sprintf(cond, len(args)))
	}
	if f.Severity != "" {
		add("severity = $%d", f.Severity)
	}
	if f.Source != "" {
		add("source = $%d", f.Source)
	}
	if f.IsKEV {
		conds = append(conds, "is_kev = TRUE")
	}
	if f.Term != "" {
		// Literal substring: escape LIKE wildcards in the term, then match
		// over id/title/description/source. Escaping is DATA treatment —
		// the pattern still rides as a bound parameter.
		esc := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(f.Term)
		pattern := "%" + esc + "%"
		args = append(args, pattern)
		p := fmt.Sprintf("$%d", len(args))
		conds = append(conds, fmt.Sprintf(
			`(id ILIKE %s ESCAPE '\' OR title ILIKE %s ESCAPE '\' OR description ILIKE %s ESCAPE '\' OR source ILIKE %s ESCAPE '\')`,
			p, p, p, p))
	}

	where := ""
	if len(conds) > 0 {
		where = "WHERE " + strings.Join(conds, " AND ")
	}

	var total int
	if err := s.db.QueryRow(ctx, "SELECT COUNT(*) FROM threat_events "+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count failed: %w", err)
	}

	query := `
		SELECT id, source, type, severity, cvss, epss, is_kev,
		       title, description, published, updated, ingested_at,
		       components, actions, risk_score
		FROM threat_events
		` + where + `
		ORDER BY published DESC
		LIMIT $` + fmt.Sprintf("%d", len(args)+1) + ` OFFSET $` + fmt.Sprintf("%d", len(args)+2)
	queryArgs := append(args, f.Limit, f.Offset)

	rows, err := s.db.Query(ctx, query, queryArgs...)
	if err != nil {
		return nil, 0, fmt.Errorf("query failed: %w", err)
	}
	defer rows.Close()

	events := make([]*models.ThreatEvent, 0, f.Limit)
	for rows.Next() {
		event := &models.ThreatEvent{}
		if err := rows.Scan(
			&event.ID, &event.Source, &event.Type, &event.Severity,
			&event.CVSS, &event.EPSS, &event.IsKEV,
			&event.Title, &event.Description,
			&event.Published, &event.Updated, &event.IngestedAt,
			&event.Components, &event.Actions, &event.RiskScore,
		); err != nil {
			s.logger.Error(ctx, "Failed to scan row", err, logging.Op("search"))
			continue
		}
		events = append(events, event)
	}
	return events, total, rows.Err()
}
