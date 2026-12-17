package service

import (
	"errors"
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
