package storage

import (
	"sort"
	"sync"
)

// CodeLocation represents an internal source location referencing a package.
// This data MUST NEVER leave the internal network boundary.
type CodeLocation struct {
	Repo     string `json:"repo"`
	FilePath string `json:"file_path"`
	Line     int    `json:"line"`
}

// MappingRepository stores the internal PURL <-> CodeLocation mapping.
// Phase 1 uses InMemoryMappingRepo; Phase 2 can swap in a database implementation.
type MappingRepository interface {
	Add(purl string, loc CodeLocation)
	GetByPURL(purl string) []CodeLocation
	UsedPURLs() []string
	All() map[string][]CodeLocation
}

// InMemoryMappingRepo is a concurrency-safe in-memory implementation of MappingRepository.
type InMemoryMappingRepo struct {
	mu      sync.RWMutex
	entries map[string][]CodeLocation
	seen    map[string]map[CodeLocation]struct{}
}

// NewInMemoryMappingRepo creates an empty in-memory mapping store.
func NewInMemoryMappingRepo() *InMemoryMappingRepo {
	return &InMemoryMappingRepo{
		entries: make(map[string][]CodeLocation),
		seen:    make(map[string]map[CodeLocation]struct{}),
	}
}

// Add associates a CodeLocation with a PURL, deduplicating exact duplicates.
func (r *InMemoryMappingRepo) Add(purl string, loc CodeLocation) {
	if purl == "" {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.seen[purl] == nil {
		r.seen[purl] = make(map[CodeLocation]struct{})
	}
	if _, exists := r.seen[purl][loc]; exists {
		return
	}
	r.seen[purl][loc] = struct{}{}
	r.entries[purl] = append(r.entries[purl], loc)
}

// GetByPURL returns a sorted copy of CodeLocations for a given PURL.
func (r *InMemoryMappingRepo) GetByPURL(purl string) []CodeLocation {
	r.mu.RLock()
	defer r.mu.RUnlock()

	locs := r.entries[purl]
	if len(locs) == 0 {
		return nil
	}
	out := make([]CodeLocation, len(locs))
	copy(out, locs)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Repo != out[j].Repo {
			return out[i].Repo < out[j].Repo
		}
		if out[i].FilePath != out[j].FilePath {
			return out[i].FilePath < out[j].FilePath
		}
		return out[i].Line < out[j].Line
	})
	return out
}

// UsedPURLs returns all PURLs that have at least one code location, sorted deterministically.
func (r *InMemoryMappingRepo) UsedPURLs() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()

	out := make([]string, 0, len(r.entries))
	for purl, locs := range r.entries {
		if len(locs) > 0 {
			out = append(out, purl)
		}
	}
	sort.Strings(out)
	return out
}

// All returns a deep copy of all stored PURL -> CodeLocation mappings.
func (r *InMemoryMappingRepo) All() map[string][]CodeLocation {
	r.mu.RLock()
	defer r.mu.RUnlock()

	out := make(map[string][]CodeLocation, len(r.entries))
	for purl := range r.entries {
		locs := make([]CodeLocation, len(r.entries[purl]))
		copy(locs, r.entries[purl])
		out[purl] = locs
	}
	return out
}
