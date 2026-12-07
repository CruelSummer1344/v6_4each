package core

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// PersistedState stores the node's stable X25519 identity, preferred port, room config,
// and known peer descriptors so restarts reconnect immediately without re-exchanging v6e:// codes.
type PersistedState struct {
	PrivKeyB64 string           `json:"priv_key_b64"`
	PubKeyB64  string           `json:"pub_key_b64"`
	LastPort   uint16           `json:"last_port,omitempty"`
	Room       RoomConfig       `json:"room"`
	SavedPeers []PeerDescriptor `json:"saved_peers,omitempty"`
	UpdatedAt  time.Time        `json:"updated_at"`
}

func loadPersistedState(path string) (PersistedState, bool) {
	if path == "" {
		return PersistedState{}, false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return PersistedState{}, false
	}
	var st PersistedState
	if err := json.Unmarshal(b, &st); err != nil {
		return PersistedState{}, false
	}
	return st, true
}

func savePersistedState(path string, st PersistedState) error {
	if path == "" {
		return nil
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return err
		}
	}
	st.UpdatedAt = time.Now()
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.%d.tmp", path, os.Getpid())
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	var renameErr error
	for attempt := 0; attempt < 3; attempt++ {
		renameErr = os.Rename(tmp, path)
		if renameErr == nil {
			return nil
		}
		time.Sleep(time.Duration(attempt+1) * 5 * time.Millisecond)
	}
	_ = os.Remove(tmp)
	return renameErr
}
