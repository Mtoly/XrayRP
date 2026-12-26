package controller

import "context"

// SyncUsersForTest drives one user sync through the shared action pipeline.
func (c *Controller) SyncUsersForTest(ctx context.Context) error {
	return c.ExecuteSyncAction(ctx, newSyncAction(syncActionTypeSyncUsers, syncActionSourcePolling, syncActionMetadata{}))
}
