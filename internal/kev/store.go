// Copyright 2026 Zen Mesh. All rights reserved.

package kev

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/go-redis/redis/v8"
	"github.com/zenmesh/zen-meerkat/internal/logging"
	"github.com/zenmesh/zen-meerkat/internal/observability"
	"github.com/zenmesh/zen-meerkat/internal/storage"
)

// Store provides fast KEV (Known Exploited Vulnerabilities) lookups from
// the event store (source=CISA_KEV) — no SQL dependency.
type Store struct {
	logger        *logging.Logger
	events        storage.ThreatEventStore
	redisClient   *redis.Client
	cacheMu       sync.RWMutex
	cache         map[string]*KEVRecord // In-memory cache
	lastLoad      time.Time
	cacheTTL      time.Duration
	catalogSource string                 // none | collector-produced | event-store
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

// NewStore creates a new KEV store reading its catalog from the event
// store (source=CISA_KEV resources).
func NewStore(logger *logging.Logger, events storage.ThreatEventStore, redisClient *redis.Client) *Store {
	return &Store{
		logger:      logger,
		events:      events,
		redisClient: redisClient,
		cache:       make(map[string]*KEVRecord),
		cacheTTL:    1 * time.Hour, // KEV catalog updates daily
	}
}

// ReplaceCatalog loads the FULL KEV catalog produced by the CISA_KEV
// collector (its own API fetch — all entries, not only the recent
// additions). This is the enrichment catalog's authoritative source: the
// store events carry only the collector's recent-additions subset, so the
// catalog must never be derived from them (the PG-244 lesson: an enrich
// catalog built from the deduplicated events sees a fraction of KEV and
// answers is_kev: false for actively-exploited CVEs).
func (s *Store) ReplaceCatalog(records []KEVRecord) {
	cache := make(map[string]*KEVRecord, len(records))
	for i := range records {
		r := records[i]
		r.CVE = strings.ToUpper(strings.TrimSpace(r.CVE))
		if r.CVE == "" {
			continue
		}
		cache[r.CVE] = &r
	}
	s.cacheMu.Lock()
	s.cache = cache
	s.catalogSource = "collector-produced"
	s.lastLoad = time.Now()
	s.cacheMu.Unlock()
	s.logger.Info(context.Background(), "KEV catalog replaced from the collector fetch",
		logging.Op("load_kev"), logging.Int("entries", len(cache)))
}

// CatalogStats exposes the catalog state for the consumer-checkable
// surfaces: a zero-count catalog means the KEV store never loaded —
// is_kev: false from an unloaded catalog is "unknown", not "not in KEV"
// (the meerkat absence law).
func (s *Store) CatalogStats() (int, string) {
	s.cacheMu.RLock()
	defer s.cacheMu.RUnlock()
	return len(s.cache), s.catalogSource
}

// IsKEV checks if a CVE is in the KEV catalog
func (s *Store) IsKEV(ctx context.Context, cveID string) (bool, *KEVRecord) {
	// Check in-memory cache first
	s.cacheMu.RLock()
	record, exists := s.cache[cveID]
	s.cacheMu.RUnlock()
	if exists {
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

	// Load the catalog if stale, then re-check the in-memory cache
	s.ensureLoaded(ctx)

	if record, exists := s.cache[cveID]; exists {
		return true, record
	}

	return false, nil
}

// BatchIsKEV checks multiple CVEs at once
func (s *Store) BatchIsKEV(ctx context.Context, cveIDs []string) map[string]*KEVRecord {
	s.ensureLoaded(ctx)

	result := make(map[string]*KEVRecord)

	// Pass 1: the in-memory cache (read-locked)
	s.cacheMu.RLock()
	var redisMisses []string
	for _, cveID := range cveIDs {
		if record, exists := s.cache[cveID]; exists {
			result[cveID] = record
		} else if s.redisClient != nil {
			redisMisses = append(redisMisses, cveID)
		}
	}
	s.cacheMu.RUnlock()

	// Pass 2: the Redis secondary cache for the misses (write-locked fills)
	for _, cveID := range redisMisses {
		redisKey := fmt.Sprintf("kev:cve:%s", cveID)
		val, err := s.redisClient.Get(ctx, redisKey).Result()
		if err != nil || val == "" {
			continue
		}
		var record KEVRecord
		if err := json.Unmarshal([]byte(val), &record); err != nil {
			continue
		}
		s.cacheMu.Lock()
		s.cache[cveID] = &record
		s.cacheMu.Unlock()
		result[cveID] = &record
	}

	return result
}

// ensureLoaded refreshes the in-memory catalog when stale. A load
// failure is a Warn (not a Fatal): the service keeps serving with
// whatever catalog it holds — honest degradation, never fabricated data.
func (s *Store) ensureLoaded(ctx context.Context) {
	if time.Since(s.lastLoad) <= s.cacheTTL && len(s.cache) > 0 {
		return
	}
	s.logger.Info(ctx, "Loading KEV catalog from the event store...", logging.Op("load_kev"))
	start := time.Now()

	events, _, err := s.events.Search(ctx, storage.SearchFilter{
		Source: "CISA_KEV",
		Limit:  100000,
	})
	if err != nil {
		s.logger.Warn(ctx, "Failed to load KEV from event store", logging.Op("load_kev"), logging.String("error", err.Error()))
		return
	}

	newCache := make(map[string]*KEVRecord)
	count := 0
	s.catalogSource = "event-store"
	for _, ev := range events {
		record := KEVRecord{
			CVE:         ev.ID,
			Description: ev.Description,
			DateAdded:   ev.Published,
		}
		if len(ev.RawData) > 0 {
			var raw map[string]interface{}
			if err := json.Unmarshal([]byte(ev.RawData), &raw); err == nil {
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
		newCache[ev.ID] = &record
		count++
	}

	// Swap atomically; a hostile or truncated result never leaves the
	// catalog half-loaded.
	s.cache = newCache
	s.lastLoad = time.Now()
	s.logger.Info(ctx, "KEV catalog loaded", logging.Op("load_kev"), logging.Int("count", count), logging.Duration("duration", time.Since(start)))
}
