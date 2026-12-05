package games

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sync"

	"v6_4each/internal/core"
)

//go:embed profiles.json
var defaultProfilesJSON []byte

// Repo manages declarative GameProfile rules loaded from embedded JSON (and runtime overrides).
type Repo struct {
	mu       sync.RWMutex
	order    []string
	profiles map[string]core.GameProfile
}

// NewRepo loads the embedded verified game profiles (War3 1.24e, CS 1.6 p47, RoN T&P).
func NewRepo() (*Repo, error) {
	var list []core.GameProfile
	if err := json.Unmarshal(defaultProfilesJSON, &list); err != nil {
		return nil, fmt.Errorf("parse embedded game profiles: %w", err)
	}
	r := &Repo{
		profiles: make(map[string]core.GameProfile, len(list)),
	}
	for _, p := range list {
		r.order = append(r.order, p.ID)
		r.profiles[p.ID] = p
	}
	return r, nil
}

func (r *Repo) List() []core.GameProfile {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]core.GameProfile, 0, len(r.order))
	for _, id := range r.order {
		out = append(out, r.profiles[id])
	}
	return out
}

func (r *Repo) Get(id string) (core.GameProfile, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.profiles[id]
	return p, ok
}

func (r *Repo) Upsert(p core.GameProfile) error {
	if p.ID == "" {
		return fmt.Errorf("game profile id required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.profiles[p.ID]; !exists {
		r.order = append(r.order, p.ID)
	}
	r.profiles[p.ID] = p
	return nil
}
