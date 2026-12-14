package newV2board

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Mtoly/XrayRP/api"
)

func TestGetUserListAcceptsEmptyUsersArray(t *testing.T) {
	server, seenIfNoneMatch := newUserListTestServer(t, http.StatusOK, `{"users":[]}`, "current-etag")

	client := newUserListTestClient(server.URL)
	client.eTags.Publish("users", "old-etag")

	users, err := client.GetUserList()
	if err != nil {
		t.Fatalf("GetUserList() error = %v, want empty list", err)
	}
	if users == nil {
		t.Fatal("GetUserList() = nil, want non-nil empty list")
	}
	if len(*users) != 0 {
		t.Fatalf("GetUserList() = %#v, want empty list", *users)
	}
	if got := client.eTags.Get("users"); got != "current-etag" {
		t.Fatalf("published etag = %q, want current-etag", got)
	}
	if got := seenIfNoneMatch(); got != "old-etag" {
		t.Fatalf("If-None-Match = %q, want old-etag", got)
	}
}

func TestGetUserListRejectsMissingNullAndMalformedUsers(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
	}{
		{name: "missing users", status: http.StatusOK, body: `{}`},
		{name: "null users", status: http.StatusOK, body: `{"users":null}`},
		{name: "wrong users shape", status: http.StatusOK, body: `{"users":{}}`},
		{name: "null user entry", status: http.StatusOK, body: `{"users":[null]}`},
		{name: "invalid field type", status: http.StatusOK, body: `{"users":[{"id":"invalid","uuid":"partial"}]}`},
		{name: "malformed json", status: http.StatusOK, body: `{"users":[`},
		{name: "empty users on non-ok status", status: http.StatusCreated, body: `{"users":[]}`},
		{name: "empty users on error status", status: http.StatusInternalServerError, body: `{"users":[]}`},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server, _ := newUserListTestServer(t, test.status, test.body, "invalid-etag")

			client := newUserListTestClient(server.URL)
			client.eTags.Publish("users", "old-etag")

			users, err := client.GetUserList()
			if err == nil {
				t.Fatalf("GetUserList() = %#v, want error", users)
			}
			if users != nil {
				t.Fatalf("GetUserList() returned partial users %#v with error %v", users, err)
			}
			if got := client.eTags.Get("users"); got != "old-etag" {
				t.Fatalf("etag after failed fetch = %q, want old-etag", got)
			}
		})
	}
}

func newUserListTestServer(t *testing.T, status int, body, etag string) (*httptest.Server, func() string) {
	t.Helper()
	var ifNoneMatch string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/server/UniProxy/user" {
			t.Errorf("unexpected request path %q", r.URL.Path)
		}
		ifNoneMatch = r.Header.Get("If-None-Match")
		if etag != "" {
			w.Header().Set("Etag", etag)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	return server, func() string { return ifNoneMatch }
}

func newUserListTestClient(apiHost string) *APIClient {
	return New(&api.Config{
		APIHost:  apiHost,
		Key:      "secret",
		NodeID:   17,
		NodeType: "V2ray",
	})
}

func TestGetUserListTransportFailurePreservesETag(t *testing.T) {
	sentinel := errors.New("transport failed")
	client := newHTTPMechanicsClient("secret")
	client.client.SetTransport(newV2boardRoundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, sentinel
	}))
	client.eTags.Publish("users", "old-etag")

	users, err := client.GetUserList()
	if !errors.Is(err, sentinel) {
		t.Fatalf("GetUserList() error = %v, want transport failure", err)
	}
	if users != nil {
		t.Fatalf("GetUserList() returned users %#v with error %v", users, err)
	}
	if got := client.eTags.Get("users"); got != "old-etag" {
		t.Fatalf("etag after transport failure = %q, want old-etag", got)
	}
}
