package service

import (
	"errors"
	"fmt"

	"github.com/Mtoly/XrayRP/api"
)

// ErrDuplicateUserUID marks a user list rejected because two rows share a UID.
// Snapshot result callbacks use it to skip the generic retry warning after the
// specific rejection has already been logged at the input boundary.
var ErrDuplicateUserUID = errors.New("duplicate user UID in panel user list")

type duplicateUserUIDError struct {
	uid int
}

func (err duplicateUserUIDError) Error() string {
	return fmt.Sprintf("duplicate UID %d in panel user list", err.uid)
}

func (err duplicateUserUIDError) Is(target error) bool {
	return target == ErrDuplicateUserUID
}

// ValidateUniqueUserUIDs rejects a panel user list that maps two rows to the
// same UID. Ordinary and specialized runtimes key users by UID, so applying
// such a list would make one row silently replace the other; the whole list is
// rejected instead of picking a winning row.
func ValidateUniqueUserUIDs(users *[]api.UserInfo) error {
	if users == nil {
		return nil
	}
	seen := make(map[int]struct{}, len(*users))
	for _, user := range *users {
		if _, exists := seen[user.UID]; exists {
			return duplicateUserUIDError{uid: user.UID}
		}
		seen[user.UID] = struct{}{}
	}
	return nil
}
