package kev

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/go-redis/redis/v8"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/kube-zen/zen-meerkat/internal/logging"
	"github.com/kube-zen/zen-meerkat/internal/observability"
)

// Store provides fast KEV (Known Exploited Vulnerabilities) lookups
type Store struct {
	logger      *logging.Logger
	dbPool      *pgxpool.Pool
	redisClient *redis.Client
	cache       map[string]*KEVRecord // In-memory cache
	lastLoad    time.Time
	cacheTTL    time.Duration
}

// KEVRecord represents a KEV entry
type KEVRecord struct {
	CVE            string    `json:"cve"`
	Vendor         string    `json:"vendor"`
	Product        string    `json:"product"`
	Description    string    `json:"description"`
	DateAdded      time.Time `json:"date_added"`
	RequiredAction string    `json:"required_action"`
}

// NewStore creates a new KEV store
func NewStore(logger *logging.Logger, dbPool *pgxpool.Pool, redisClient *redis.Client) *Store {
	return &Store{
		logger:      logger,
		dbPool:      dbPool,
		redisClient: redisClient,
		cache:       make(map[string]*KEVRecord),
		cacheTTL:    1 * time.Hour, // KEV catalog updates daily
	}
}

// IsKEV checks if a CVE is in the KEV catalog
func (s *Store) IsKEV(ctx context.Context, cveID string) (bool, *KEVRecord) {
	// Check in-memory cache first
	if record, exists := s.cache[cveID]; exists {
		return true, record
	}

	// Check Redis cache
	if s.redisClient != nil {
		redisKey := fmt.Sprintf("kev:cve:%s", cveID)
		val, err := s.redisClient.Get(ctx, redisKey).Result()
		if err == nil && val != "" {
			observability.EnrichmentCacheHitsTotal.WithLabelValues("kev").Inc()
			var record KEVRecord
			if err := json.Unmarshal([]byte(val), &record); err == nil {
				// Populate in-memory cache
				s.cache[cveID] = &record
				return true, &record
			}
		}
	}

	// Check database
	if s.dbPool != nil {
		// Load cache if stale
		if time.Since(s.lastLoad) > s.cacheTTL || len(s.cache) == 0 {
			if err := s.loadFromDatabase(ctx); err != nil {
				s.logger.Warn(ctx, "Failed to load KEV from database", logging.Op("is_kev"), logging.String("error", err.Error()))
			}
		}

		// Check cache again after loading
		if record, exists := s.cache[cveID]; exists {
			return true, record
		}
	}

	return false, nil
}

// BatchIsKEV checks multiple CVEs at once
func (s *Store) BatchIsKEV(ctx context.Context, cveIDs []string) map[string]*KEVRecord {
	result := make(map[string]*KEVRecord)

	// Load cache if stale
	if time.Since(s.lastLoad) > s.cacheTTL || len(s.cache) == 0 {
		if err := s.loadFromDatabase(ctx); err != nil {
			s.logger.Warn(ctx, "Failed to load KEV from database", logging.Op("is_kev"), logging.String("error", err.Error()))
		}
	}

	// Check each CVE
	for _, cveID := range cveIDs {
		if record, exists := s.cache[cveID]; exists {
			result[cveID] = record
		} else if s.redisClient != nil {
			// Try Redis
			redisKey := fmt.Sprintf("kev:cve:%s", cveID)
			val, err := s.redisClient.Get(ctx, redisKey).Result()
			if err == nil && val != "" {
				var record KEVRecord
				if err := json.Unmarshal([]byte(val), &record); err == nil {
					s.cache[cveID] = &record
					result[cveID] = &record
				}
			}
		}
	}

	return result
}

// loadFromDatabase loads KEV records from the threat_events table
func (s *Store) loadFromDatabase(ctx context.Context) error {
	s.logger.Info(ctx, "Loading KEV catalog from database...", logging.Op("load_kev"))
	start := time.Now()

	query := `
		SELECT id, title, description, published, raw_data
		FROM threat_events
		WHERE is_kev = TRUE AND source = 'CISA_KEV'
		ORDER BY published DESC
	`

	rows, err := s.dbPool.Query(ctx, query)
	if err != nil {
		return fmt.Errorf("failed to query KEV records: %w", err)
	}
	defer rows.Close()

	newCache := make(map[string]*KEVRecord)
	count := 0

	for rows.Next() {
		var cveID, title, description string
		var published time.Time
		var rawData []byte

		if err := rows.Scan(&cveID, &title, &description, &published, &rawData); err != nil {
			s.logger.Warn(ctx, "Failed to scan KEV record", logging.Op("load_kev"), logging.String("error", err.Error()))
			continue
		}

		// Parse raw_data JSON for additional fields
		var record KEVRecord
		record.CVE = cveID
		record.Description = description
		record.DateAdded = published

		if len(rawData) > 0 {
			var raw map[string]interface{}
			if err := json.Unmarshal(rawData, &raw); err == nil {
				if vendor, ok := raw["vendor"].(string); ok {
					record.Vendor = vendor
				}
				if product, ok := raw["product"].(string); ok {
					record.Product = product
				}
				if action, ok := raw["requiredAction"].(string); ok {
					record.RequiredAction = action
				}
			}
		}

		newCache[cveID] = &record
		count++

		// Also cache in Redis
		if s.redisClient != nil {
			redisKey := fmt.Sprintf("kev:cve:%s", cveID)
			recordJSON, _ := json.Marshal(record)
			s.redisClient.Set(ctx, redisKey, recordJSON, s.cacheTTL)
		}
	}

	s.cache = newCache
	s.lastLoad = time.Now()
	duration := time.Since(start)

	s.logger.Info(ctx, "KEV catalog loaded",
		logging.Op("load_kev"),
		logging.Int("count", count),
		logging.Duration("duration", duration))

	return nil
}

// GetCacheStats returns cache statistics
func (s *Store) GetCacheStats() (int, time.Time) {
	return len(s.cache), s.lastLoad
}
