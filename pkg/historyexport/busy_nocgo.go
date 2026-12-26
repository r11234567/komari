//go:build !cgo

package historyexport

// IsTransientDatabaseBusy reports whether err is a transient SQLite busy or
// locked error that should be retried with backoff.
func IsTransientDatabaseBusy(err error) bool {
	return transientDatabaseBusy(err)
}

// The SQLite driver is unavailable without CGO. Such deployments cannot run
// the strict export worker, but the main application must remain buildable.
func transientDatabaseBusy(error) bool { return false }
