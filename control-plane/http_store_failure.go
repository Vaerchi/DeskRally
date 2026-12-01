package controlplane

import (
	"errors"
	"log"
	"net/http"

	"github.com/jackc/pgx/v5/pgconn"
)

// isLockTimeout reports whether err is a Postgres lock_timeout expiry (SQLSTATE 55P03): bounded waits
// (the per-tenant session admission lock, the audit chain lock) give up with it under contention.
func isLockTimeout(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == pgErrLockNotAvailable
}

// writeStoreFailure answers a store error no handler case recognised. It LOGS the cause (these 500s
// were silent: a transfer/start 500 under load left nothing to diagnose, 12-01) and answers a lock
// timeout as 503 "busy, retry" - transient contention behind a deliberately bounded wait, not a
// server fault - and anything else as 500 with the caller's message.
func writeStoreFailure(w http.ResponseWriter, what string, err error, msg string) {
	if isLockTimeout(err) {
		log.Printf("%s: busy (lock wait bound reached): %v", what, err)
		writeError(w, http.StatusServiceUnavailable, "the server is busy with other sessions; retry")
		return
	}
	log.Printf("%s: %v", what, err)
	writeError(w, http.StatusInternalServerError, msg)
}
