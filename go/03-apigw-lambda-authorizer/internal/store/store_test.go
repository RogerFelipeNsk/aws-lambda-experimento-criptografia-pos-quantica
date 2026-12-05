package store_test

import (
	"testing"

	"apigw-authorizer/internal/store"
)

func TestMemoryIsolationBySub(t *testing.T) {
	t.Parallel()
	m := store.NewMemory()
	rec := store.Record{ID: "a1", Sub: "user-1", Alg: "ed25519", Role: "admin", CreatedAt: 1}
	if err := m.Put(t.Context(), rec); err != nil {
		t.Fatal(err)
	}
	got, err := m.Get(t.Context(), "user-1", "a1")
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != "a1" {
		t.Fatalf("%+v", got)
	}
	if _, err := m.Get(t.Context(), "user-2", "a1"); !store.IsNotFound(err) {
		t.Fatalf("got %v, want not found", err)
	}
}
