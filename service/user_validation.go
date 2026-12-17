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

// IsOnlyDuplicateUserUID reports whether err consists solely of the
// duplicate-UID rejection already logged at the user-list input boundary.
// A joined snapshot error that also carries another failure returns false so
// that failure keeps its generic retry warning.
func IsOnlyDuplicateUserUID(err error) bool {
	if err == nil {
		return false
	}
	switch wrapped := err.(type) {
	case interface{ Unwrap() []error }:
		children := wrapped.Unwrap()
		if len(children) == 0 {
			return false
		}
		for _, child := range children {
			if !IsOnlyDuplicateUserUID(child) {
				return false
			}
		}
		return true
	case interface{ Unwrap() error }:
		return IsOnlyDuplicateUserUID(wrapped.Unwrap())
	default:
		return errors.Is(err, ErrDuplicateUserUID)
	}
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
