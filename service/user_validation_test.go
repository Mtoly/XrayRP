package service

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Mtoly/XrayRP/api"
)

func TestValidateUniqueUserUIDs(t *testing.T) {
	t.Run("single UID zero stays allowed", func(t *testing.T) {
		users := []api.UserInfo{{UID: 0, UUID: "uuid-a"}}
		if err := ValidateUniqueUserUIDs(&users); err != nil {
			t.Fatalf("ValidateUniqueUserUIDs() error = %v, want nil", err)
		}
	})

	t.Run("two UID zero rows reject the list", func(t *testing.T) {
		users := []api.UserInfo{
			{UID: 0, UUID: "uuid-a"},
			{UID: 0, UUID: "uuid-b"},
		}
		err := ValidateUniqueUserUIDs(&users)
		if err == nil || !strings.Contains(err.Error(), "duplicate UID 0 in panel user list") {
			t.Fatalf("ValidateUniqueUserUIDs() error = %v, want duplicate UID 0", err)
		}
		if !errors.Is(err, ErrDuplicateUserUID) {
			t.Fatalf("ValidateUniqueUserUIDs() error = %v, want ErrDuplicateUserUID", err)
		}
	})
}

func TestIsOnlyDuplicateUserUID(t *testing.T) {
	duplicateUID := func(t *testing.T) error {
		t.Helper()
		users := []api.UserInfo{{UID: 0, UUID: "uuid-a"}, {UID: 0, UUID: "uuid-b"}}
		return ValidateUniqueUserUIDs(&users)
	}
	other := errors.New("refresh rules: panel unavailable")

	cases := []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil", err: nil, want: false},
		{name: "duplicate only", err: duplicateUID(t), want: true},
		{name: "wrapped duplicate", err: fmt.Errorf("apply users: %w", duplicateUID(t)), want: true},
		{name: "joined duplicate only", err: errors.Join(duplicateUID(t)), want: true},
		{name: "joined with other failure", err: errors.Join(duplicateUID(t), other), want: false},
		{name: "other only", err: other, want: false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsOnlyDuplicateUserUID(tc.err); got != tc.want {
				t.Fatalf("IsOnlyDuplicateUserUID(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}
