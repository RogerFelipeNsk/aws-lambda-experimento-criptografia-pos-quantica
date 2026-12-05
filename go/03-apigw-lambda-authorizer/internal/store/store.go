// Package store is the records repository used by the protected API.
package store

import (
	"context"
	"errors"
	"sync"
)

// ErrNotFound is returned when a record does not exist for the given sub+id.
var ErrNotFound = errors.New("store: not found")

// Record is a DynamoDB item bound to the authenticated subject.
type Record struct {
	ID        string
	Sub       string
	Alg       string
	Role      string
	Body      string
	CreatedAt int64
}

// Store persists records keyed by (sub, id).
type Store interface {
	Put(ctx context.Context, rec Record) error
	Get(ctx context.Context, sub, id string) (Record, error)
}

type memoryKey struct {
	Sub string
	ID  string
}

// Memory is an in-process Store for tests. It is safe for concurrent use.
type Memory struct {
	mu      sync.Mutex
	records map[memoryKey]Record
}

// NewMemory returns an empty in-memory store.
func NewMemory() *Memory {
	return &Memory{records: make(map[memoryKey]Record)}
}

func (m *Memory) Put(_ context.Context, rec Record) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.records[memoryKey{Sub: rec.Sub, ID: rec.ID}] = rec
	return nil
}

func (m *Memory) Get(_ context.Context, sub, id string) (Record, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.records[memoryKey{Sub: sub, ID: id}]
	if !ok {
		return Record{}, ErrNotFound
	}
	return rec, nil
}
