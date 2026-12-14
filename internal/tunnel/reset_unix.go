//go:build !windows

package tunnel

import (
	"errors"
	"syscall"
)

// isConnReset reports whether err means a connection was reset or aborted by
// the peer, on either the read or the write side.
func isConnReset(err error) bool {
	return errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.EPIPE)
}
