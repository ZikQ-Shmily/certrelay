package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"certrelay/internal/deploy"
)

func TestReloadNodeRequiresEnabledNginxAndAnIdleServer(t *testing.T) {
	for _, test := range []struct {
		name      string
		nodeID    string
		jobs      []job
		reloading bool
		want      int
	}{
		{name: "missing node", nodeID: "missing", want: http.StatusNotFound},
		{name: "disabled node", nodeID: "disabled", want: http.StatusUnprocessableEntity},
		{name: "files-only node", nodeID: "files", want: http.StatusUnprocessableEntity},
		{name: "certificate job", nodeID: "nginx", jobs: []job{{Status: "running"}}, want: http.StatusConflict},
		{name: "other reload", nodeID: "nginx", reloading: true, want: http.StatusConflict},
	} {
		t.Run(test.name, func(t *testing.T) {
			a := application{
				ctx:       t.Context(),
				reloading: test.reloading,
				state: state{
					Nodes: []node{
						{ID: "disabled", Mode: "nginx"},
						{ID: "files", Mode: "files", Enabled: true},
						{ID: "nginx", Mode: "nginx", Enabled: true},
					},
					Jobs: test.jobs,
				},
			}
			req := httptest.NewRequest(http.MethodPost, "/api/nodes/"+test.nodeID+"/reload", nil)
			req.SetPathValue("id", test.nodeID)
			res := httptest.NewRecorder()
			a.reloadNode(res, req)
			if res.Code != test.want || a.reloading != test.reloading {
				t.Fatalf("reload gave status %d and busy=%v, want %d and busy=%v", res.Code, a.reloading, test.want, test.reloading)
			}
		})
	}
}

func TestReloadNodeReleasesBusyStateAfterFailedSSH(t *testing.T) {
	a := application{
		ctx: t.Context(),
		ssh: &deploy.Client{},
		state: state{Nodes: []node{
			{ID: "nginx", Mode: "nginx", Enabled: true, Host: "127.0.0.1", Port: 22},
		}},
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel() // Exercise the error path without connecting to a live SSH service.
	req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/nodes/nginx/reload", nil)
	req.SetPathValue("id", "nginx")
	res := httptest.NewRecorder()
	a.reloadNode(res, req)
	if res.Code != http.StatusOK || a.reloading {
		t.Fatalf("reload gave status %d and busy=%v, want status 200 and idle", res.Code, a.reloading)
	}
	var result nodeCheck
	if err := json.NewDecoder(res.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	if result.OK || result.At.IsZero() || result.Message == "" || a.state.Nodes[0].Check != nil {
		t.Fatalf("unexpected result or altered saved check: %+v", result)
	}
}
