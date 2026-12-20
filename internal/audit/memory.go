package audit

// memory.go: an in-memory Storer for tests.

import "sync"

// MemoryStore is an in-memory, non-persistent Storer.
type MemoryStore struct {
	mu      sync.Mutex
	entries []Entry
}

// NewMemoryStore returns a fresh in-memory store.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{}
}

// AppendEntry appends to the in-memory slice.
func (m *MemoryStore) AppendEntry(e *Entry) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.entries = append(m.entries, *e)
	return nil
}

// LastEntry returns the last entry, or nil.
func (m *MemoryStore) LastEntry() (*Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.entries) == 0 {
		return nil, nil
	}
	e := m.entries[len(m.entries)-1]
	return &e, nil
}

// AllEntries returns a copy of all entries.
func (m *MemoryStore) AllEntries() ([]Entry, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Entry, len(m.entries))
	copy(out, m.entries)
	return out, nil
}
