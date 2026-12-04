package main

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestReorderNodesPersistsExactPermutation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.sqlite")
	db, initial, err := openStore(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	initial.Nodes = []node{
		{ID: "first", Name: "East", Enabled: true, Mode: "nginx"},
		{ID: "second", Name: "West", Check: &nodeCheck{OK: true, Message: "ready"}},
		{ID: "third", Name: "Central", Enabled: true, Mode: "files"},
	}
	initial.Certificates = []certificate{{ID: "certificate", Targets: []string{"first", "third"}}}
	if err := writeState(db, initial); err != nil {
		t.Fatal(err)
	}
	a := &application{ctx: t.Context(), db: db, state: initial}
	mux := http.NewServeMux()
	a.register(mux, func(handler http.Handler) http.Handler { return handler })
	requestOrder := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPut, "/api/nodes/order", strings.NewReader(body))
		res := httptest.NewRecorder()
		mux.ServeHTTP(res, req)
		return res
	}

	for _, test := range []struct {
		name string
		body string
		want int
	}{
		{"missing IDs", `{}`, http.StatusBadRequest},
		{"stale length", `{"ids":["third","first"]}`, http.StatusConflict},
		{"duplicate ID", `{"ids":["third","first","first"]}`, http.StatusConflict},
		{"stale ID", `{"ids":["third","first","deleted"]}`, http.StatusConflict},
	} {
		t.Run(test.name, func(t *testing.T) {
			res := requestOrder(test.body)
			if res.Code != test.want || !reflect.DeepEqual(a.state.Nodes, initial.Nodes) {
				t.Fatalf("status = %d, want %d with original node order; body = %s", res.Code, test.want, res.Body)
			}
		})
	}

	res := requestOrder(`{"ids":["third","second","first"]}`)
	if res.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200; body = %s", res.Code, res.Body)
	}
	reopened, persisted, err := openStore(path)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	want := []node{initial.Nodes[2], initial.Nodes[1], initial.Nodes[0]}
	if !reflect.DeepEqual(a.state.Nodes, want) || !reflect.DeepEqual(persisted.Nodes, want) {
		t.Fatalf("saved order = %+v, want %+v", persisted.Nodes, want)
	}
	if !reflect.DeepEqual(persisted.Certificates, initial.Certificates) {
		t.Fatalf("reordering changed certificate state: %+v", persisted.Certificates)
	}
}
