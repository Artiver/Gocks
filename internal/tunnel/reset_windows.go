//go:build windows

package tunnel

import (
	"errors"
	"syscall"
)

// isConnReset reports whether err means a connection was reset or aborted by
// the peer, on either the read or the write side. Windows reports these with
// its own Winsock codes, which are not the Unix errnos; they are the same two
// the standard library's net package treats as connection errors.
func isConnReset(err error) bool {
	return errors.Is(err, syscall.WSAECONNRESET) ||
		errors.Is(err, syscall.WSAECONNABORTED)
}
