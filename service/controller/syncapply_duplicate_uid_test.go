package controller

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/Mtoly/XrayRP/api"
)

// userListCommitAPI records whether the deferred user-list commit (the ETag
// publisher) was invoked.
type userListCommitAPI struct {
	*fakeSyncApplyAPI
	commitCalls int
}

func (a *userListCommitAPI) GetUserListContextWithCommit(context.Context) (*[]api.UserInfo, func(), error) {
	if a.userErr != nil {
		return nil, nil, a.userErr
	}
	return a.userList, func() { a.commitCalls++ }, nil
}

func assertDuplicateUIDRejected(t *testing.T, current, panel []api.UserInfo) {
	t.Helper()
	node := &api.NodeInfo{NodeType: "V2ray", NodeID: 1, Port: 443}
	client := &userListCommitAPI{fakeSyncApplyAPI: &fakeSyncApplyAPI{userList: &panel}}
	controller, recorder := newTestSyncApplyController(client)
	tag := controller.buildNodeTagFrom(node)
	controller.setNodeState(node, tag)
	controller.setUserList(&current)

	err := controller.ExecuteSyncAction(context.Background(), newSyncAction(syncActionTypeSyncUsers, syncActionSourcePolling, syncActionMetadata{Trigger: "duplicate_uid"}))
	if err == nil || !strings.Contains(err.Error(), "duplicate UID") {
		t.Fatalf("ExecuteSyncAction() error = %v, want duplicate UID rejection", err)
	}
	if client.commitCalls != 0 {
		t.Fatalf("duplicate list advanced the user ETag: commits=%d", client.commitCalls)
	}
	if recorder.addUserCalls != 0 || len(recorder.removedUsers) != 0 {
		t.Fatalf("duplicate list touched runtime users: add=%d removed=%#v", recorder.addUserCalls, recorder.removedUsers)
	}
	if recorder.appliedSnapshotCount() != 0 {
		t.Fatal("duplicate list published an applied snapshot")
	}
	_, _, appliedUsers := controller.getStateSnapshot()
	if appliedUsers == nil || !reflect.DeepEqual(*appliedUsers, current) {
		t.Fatalf("duplicate list changed applied users: %#v", appliedUsers)
	}
}

func TestSyncUsersRejectsDuplicateExistingUIDAndKeepsAppliedState(t *testing.T) {
	current := []api.UserInfo{{UID: 101, Email: "a@example.test", UUID: "uuid-a"}}
	panel := []api.UserInfo{
		{UID: 101, Email: "a@example.test", UUID: "uuid-a"},
		{UID: 101, Email: "a2@example.test", UUID: "uuid-a2"},
	}
	assertDuplicateUIDRejected(t, current, panel)
}

func TestSyncUsersRejectsDuplicateNewUIDAndKeepsAppliedState(t *testing.T) {
	current := []api.UserInfo{{UID: 102, Email: "b@example.test", UUID: "uuid-b"}}
	panel := []api.UserInfo{
		{UID: 103, Email: "a@example.test", UUID: "uuid-a"},
		{UID: 103, Email: "a2@example.test", UUID: "uuid-a2"},
		{UID: 102, Email: "b@example.test", UUID: "uuid-b"},
	}
	assertDuplicateUIDRejected(t, current, panel)
}

func TestSyncApplyAddFailureRollsBackOnlyAppliedUsersAndRestoresRemoved(t *testing.T) {
	current := []api.UserInfo{{UID: 101, Email: "a@example.test", UUID: "uuid-old"}}
	next := []api.UserInfo{
		{UID: 101, Email: "a@example.test", UUID: "uuid-new"},
		{UID: 103, Email: "c@example.test", UUID: "uuid-c"},
		{UID: 104, Email: "d@example.test", UUID: "uuid-d"},
	}
	node := &api.NodeInfo{NodeType: "V2ray", NodeID: 1, Port: 443}
	client := &userListCommitAPI{fakeSyncApplyAPI: &fakeSyncApplyAPI{userList: &next}}
	controller, recorder := newTestSyncApplyController(client)
	tag := controller.buildNodeTagFrom(node)
	addErr := errors.New("add user failed")
	runtimeUsers := make(map[string]api.UserInfo)
	addCalls := 0
	controller.syncApplyHooks.runtime.addUsers = func(users *[]api.UserInfo, _ *api.NodeInfo, tag string, _ *Config) (int, error) {
		recorder.recordAddNewUser(tag, users)
		addCalls++
		if addCalls == 1 {
			for _, user := range (*users)[:2] {
				runtimeUsers[buildRuntimeUserTag(user, tag)] = user
			}
			return 2, addErr
		}
		for _, user := range *users {
			runtimeUsers[buildRuntimeUserTag(user, tag)] = user
		}
		return len(*users), nil
	}
	controller.syncApplyHooks.runtime.removeUsers = func(keys []string, _ string) error {
		recorder.removedUsers = append(recorder.removedUsers, append([]string(nil), keys...))
		for _, key := range keys {
			delete(runtimeUsers, key)
		}
		return nil
	}
	controller.setNodeState(node, tag)
	controller.setUserList(&current)

	err := controller.ExecuteSyncAction(context.Background(), newSyncAction(syncActionTypeSyncUsers, syncActionSourcePolling, syncActionMetadata{Trigger: "partial_add_failure"}))
	if !errors.Is(err, addErr) {
		t.Fatalf("ExecuteSyncAction() error = %v, want %v", err, addErr)
	}
	// The rotated-out old credential is removed for the update; the rollback
	// then removes only the two users the hook reported as added (C and D),
	// never the failed user and never anything already in place.
	wantRemoved := [][]string{{tag + "|101"}, {tag + "|103"}, {tag + "|104"}}
	if !reflect.DeepEqual(recorder.removedUsers, wantRemoved) {
		t.Fatalf("removed users = %#v, want %#v", recorder.removedUsers, wantRemoved)
	}
	if len(recorder.addedUserPayloads) != 2 {
		t.Fatalf("add payloads = %#v, want add attempt plus old-user restore", recorder.addedUserPayloads)
	}
	assertUserPayload(t, recorder.addedUserPayloads[0], []api.UserInfo{next[1], next[2], next[0]})
	assertUserPayload(t, recorder.addedUserPayloads[1], []api.UserInfo{current[0]})
	if recorder.snapshotLimiterCalls != 1 || recorder.restoreLimiterCalls != 1 || recorder.updateLimiterCalls != 0 {
		t.Fatalf("limiter calls = snapshot:%d restore:%d update:%d, want 1/1/0", recorder.snapshotLimiterCalls, recorder.restoreLimiterCalls, recorder.updateLimiterCalls)
	}
	if client.commitCalls != 0 {
		t.Fatalf("failed apply advanced the user ETag: commits=%d", client.commitCalls)
	}
	_, _, appliedUsers := controller.getStateSnapshot()
	if appliedUsers == nil || !reflect.DeepEqual(*appliedUsers, current) {
		t.Fatalf("failed apply changed applied users: %#v", appliedUsers)
	}
	wantRuntime := map[string]api.UserInfo{buildRuntimeUserTag(current[0], tag): current[0]}
	if addCalls != 2 {
		t.Fatalf("add calls = %d, want batch add plus old-user restore", addCalls)
	}
	if !reflect.DeepEqual(runtimeUsers, wantRuntime) {
		t.Fatalf("runtime users after rollback = %#v, want original list %#v", runtimeUsers, wantRuntime)
	}
}
