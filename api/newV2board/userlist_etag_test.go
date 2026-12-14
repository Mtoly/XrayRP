package newV2board

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Mtoly/XrayRP/api"
)

func TestGetUserListContextWithCommitDefersETagUntilCommit(t *testing.T) {
	var headers []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers = append(headers, r.Header.Get("If-None-Match"))
		if r.Header.Get("If-None-Match") == "new-etag" {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Etag", "new-etag")
		_, _ = w.Write([]byte(`{"users":[{"id":1,"uuid":"uuid-1"}]}`))
	}))
	defer server.Close()

	client := newUserListTestClient(server.URL)
	client.eTags.Publish("users", "old-etag")

	users, commit, err := client.GetUserListContextWithCommit(context.Background())
	if err != nil {
		t.Fatalf("GetUserListContextWithCommit() error = %v", err)
	}
	if users == nil || len(*users) != 1 || (*users)[0].UID != 1 {
		t.Fatalf("users = %#v, want one user with uid 1", users)
	}
	if commit == nil {
		t.Fatal("commit = nil, want deferred publisher")
	}
	if got := client.eTags.Get("users"); got != "old-etag" {
		t.Fatalf("etag before commit = %q, want old-etag", got)
	}

	commit()
	if got := client.eTags.Get("users"); got != "new-etag" {
		t.Fatalf("etag after commit = %q, want new-etag", got)
	}

	if _, _, err := client.GetUserListContextWithCommit(context.Background()); !errors.Is(err, api.ErrUserNotModified) {
		t.Fatalf("second fetch error = %v, want ErrUserNotModified", err)
	}
	if len(headers) != 2 || headers[0] != "old-etag" || headers[1] != "new-etag" {
		t.Fatalf("If-None-Match headers = %#v, want [old-etag new-etag]", headers)
	}
}

func TestGetUserListContextWithCommitSkippedCommitKeepsPreviousETag(t *testing.T) {
	var headers []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers = append(headers, r.Header.Get("If-None-Match"))
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Etag", "new-etag")
		_, _ = w.Write([]byte(`{"users":[{"id":1,"uuid":"uuid-1"}]}`))
	}))
	defer server.Close()

	client := newUserListTestClient(server.URL)
	client.eTags.Publish("users", "old-etag")

	if _, _, err := client.GetUserListContextWithCommit(context.Background()); err != nil {
		t.Fatalf("GetUserListContextWithCommit() error = %v", err)
	}
	if got := client.eTags.Get("users"); got != "old-etag" {
		t.Fatalf("etag after skipped commit = %q, want old-etag", got)
	}

	if _, _, err := client.GetUserListContextWithCommit(context.Background()); err != nil {
		t.Fatalf("second fetch error = %v, want refetch", err)
	}
	if len(headers) != 2 || headers[0] != "old-etag" || headers[1] != "old-etag" {
		t.Fatalf("If-None-Match headers = %#v, want [old-etag old-etag]", headers)
	}
}

func TestGetUserListContextWithCommitRemovesStaleETagOnUntaggedSuccess(t *testing.T) {
	var headers []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers = append(headers, r.Header.Get("If-None-Match"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"users":[{"id":1,"uuid":"uuid-1"}]}`))
	}))
	defer server.Close()

	client := newUserListTestClient(server.URL)
	client.eTags.Publish("users", "old-etag")

	_, commit, err := client.GetUserListContextWithCommit(context.Background())
	if err != nil {
		t.Fatalf("GetUserListContextWithCommit() error = %v", err)
	}
	if got := client.eTags.Get("users"); got != "old-etag" {
		t.Fatalf("etag before commit = %q, want old-etag", got)
	}

	commit()
	if got := client.eTags.Get("users"); got != "" {
		t.Fatalf("etag after untagged commit = %q, want empty", got)
	}

	if _, _, err := client.GetUserListContextWithCommit(context.Background()); err != nil {
		t.Fatalf("second fetch error = %v, want refetch", err)
	}
	if len(headers) != 2 || headers[0] != "old-etag" || headers[1] != "" {
		t.Fatalf("If-None-Match headers = %#v, want [old-etag \"\"]", headers)
	}
}

func TestGetUserListContextWithCommitKeepsPreviousETagOnFailedFetch(t *testing.T) {
	var headers []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers = append(headers, r.Header.Get("If-None-Match"))
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Etag", "bad-etag")
		_, _ = w.Write([]byte(`{"users":null}`))
	}))
	defer server.Close()

	client := newUserListTestClient(server.URL)
	client.eTags.Publish("users", "old-etag")

	users, commit, err := client.GetUserListContextWithCommit(context.Background())
	if err == nil {
		t.Fatalf("GetUserListContextWithCommit() = %#v, want error", users)
	}
	if users != nil {
		t.Fatalf("GetUserListContextWithCommit() returned partial users %#v", users)
	}
	if commit != nil {
		t.Fatalf("commit = %p, want nil on failed fetch", commit)
	}
	if got := client.eTags.Get("users"); got != "old-etag" {
		t.Fatalf("etag after failed fetch = %q, want old-etag", got)
	}

	if _, _, err := client.GetUserListContextWithCommit(context.Background()); err == nil {
		t.Fatal("second fetch error = nil, want same failure")
	}
	if len(headers) != 2 || headers[0] != "old-etag" || headers[1] != "old-etag" {
		t.Fatalf("If-None-Match headers = %#v, want [old-etag old-etag]", headers)
	}
}
