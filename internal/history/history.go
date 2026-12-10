package history

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"
)

const maxEntries = 10

// Entry stores a single local Claude exit IP observation.
type Entry struct {
	IP          string    `json:"ip"`
	CountryCode string    `json:"country_code,omitempty"`
	Location    string    `json:"location,omitempty"`
	TrustScore  *int      `json:"trust_score,omitempty"`
	Time        time.Time `json:"time"`
}

func historyPath() (string, error) {
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		home, err2 := os.UserHomeDir()
		if err2 != nil {
			return "", err
		}
		cfgDir = filepath.Join(home, ".config")
	}
	return filepath.Join(cfgDir, "trap", "history.json"), nil
}

// Load reads saved history from local disk.
func Load() ([]Entry, error) {
	p, err := historyPath()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var entries []Entry
	if err := json.Unmarshal(data, &entries); err != nil {
		return nil, nil
	}
	return entries, nil
}

// Record appends an entry to local history (same 24h dedup rule as ip.net.coffee/claude/).
func Record(e Entry) ([]Entry, error) {
	entries, _ := Load()
	if e.IP == "" {
		return entries, nil
	}
	if e.Time.IsZero() {
		e.Time = time.Now()
	}

	if len(entries) > 0 {
		last := entries[0]
		if last.IP == e.IP && e.Time.Sub(last.Time) < 24*time.Hour {
			return entries, nil
		}
	}

	entries = append([]Entry{e}, entries...)
	if len(entries) > maxEntries {
		entries = entries[:maxEntries]
	}

	p, err := historyPath()
	if err != nil {
		return entries, err
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return entries, err
	}
	data, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return entries, err
	}
	if err := os.WriteFile(p, data, 0o600); err != nil {
		return entries, err
	}
	return entries, nil
}

// Clear removes the local history file.
func Clear() error {
	p, err := historyPath()
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
