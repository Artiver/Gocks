package tunnel

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
)

// abortWithReset closes c so that its peer sees a TCP RST instead of a FIN,
// like a client that exits without draining its receive buffer: a zero
// SO_LINGER timeout turns Close into an abortive close.
func abortWithReset(c net.Conn) {
	c.(*net.TCPConn).SetLinger(0)
	c.Close()
}

// TestTransportDataStats_ResetAfterCleanTeardown mirrors an SSH client
// exiting: the server sends its final bytes and closes normally, and the
// client, once it has read them, closes abruptly (RST) instead of sending a
// FIN. The reset on the client side happens after the server side ended
// cleanly, so the tunnel must not report an error.
func TestTransportDataStats_ResetAfterCleanTeardown(t *testing.T) {
	clientSide, source := tcpPair(t)
	target, serverSide := tcpPair(t)
	defer clientSide.Close()
	defer serverSide.Close()

	go func() {
		serverSide.Write([]byte("tail"))
		serverSide.Close()
	}()

	// The client's EOF is delivered by the transport's half-close, so it is
	// seen only after the server->client half has finished cleanly.
	go func() {
		io.ReadAll(clientSide)
		abortWithReset(clientSide)
	}()

	stats, err := TransportDataStats(0, source, target)
	if err != nil {
		t.Fatalf("TransportDataStats: %v", err)
	}
	if stats.TargetToSource != int64(len("tail")) {
		t.Errorf("TargetToSource = %d, want %d", stats.TargetToSource, len("tail"))
	}
}

// TestTransportDataStats_ResetBeforeCleanCloseIsReported covers a client
// that aborts mid-session: its RST arrives first and only then, after the
// transport half-closes the server side, does the server close normally.
// That is a real disconnect, so the reset must still be reported.
func TestTransportDataStats_ResetBeforeCleanCloseIsReported(t *testing.T) {
	clientSide, source := tcpPair(t)
	target, serverSide := tcpPair(t)
	defer serverSide.Close()

	// The server closes normally only once it has seen the EOF that the
	// transport forwards after the client side has failed.
	go func() {
		io.Copy(io.Discard, serverSide)
		serverSide.Close()
	}()

	abortWithReset(clientSide)

	stats, err := TransportDataStats(0, source, target)
	if err == nil {
		t.Fatal("TransportDataStats returned nil error, want the client reset")
	}
	if !isConnReset(err) {
		t.Errorf("err = %v, want a connection reset", err)
	}
	if stats.SourceToTarget != 0 {
		t.Errorf("SourceToTarget = %d, want 0", stats.SourceToTarget)
	}
}

// ---------------------------------------------------------------------------
// isConnReset
// ---------------------------------------------------------------------------

// realResetErrors has one end of a TCP connection abort it with RST and
// returns the errors the other end then gets: the first one from Read,
// followed by two from Write. They come from the real network stack, so they
// carry this platform's own error codes.
func realResetErrors(t *testing.T) (readErr error, writeErrs []error) {
	t.Helper()
	a, b := tcpPair(t)
	defer b.Close()
	abortWithReset(a)

	buf := make([]byte, 1)
	for readErr == nil {
		_, readErr = b.Read(buf)
	}
	for attempts := 0; len(writeErrs) < 2 && attempts < 8; attempts++ {
		_, err := b.Write([]byte("x"))
		if err != nil {
			writeErrs = append(writeErrs, err)
		}
	}
	if len(writeErrs) < 2 {
		t.Fatalf("got %d write errors after RST, want 2", len(writeErrs))
	}
	return readErr, writeErrs
}

func TestIsConnReset(t *testing.T) {
	readErr, writeErrs := realResetErrors(t)
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"read after the peer's RST", readErr, true},
		{"first write after the peer's RST", writeErrs[0], true},
		{"later write after the peer's RST", writeErrs[1], true},
		{"wrapped reset", fmt.Errorf("relay: %w", readErr), true},
		{"io.EOF", io.EOF, false},
		{"io.ErrClosedPipe", io.ErrClosedPipe, false},
		{"context.DeadlineExceeded", context.DeadlineExceeded, false},
		{"plain text", errors.New("connection reset by peer"), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := isConnReset(tt.err); got != tt.want {
				t.Errorf("isConnReset(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// reportable (white-box)
// ---------------------------------------------------------------------------

func TestReportable(t *testing.T) {
	reset, _ := realResetErrors(t)
	failure := errors.New("read: something else")
	tests := []struct {
		name string
		done []result
		want error
	}{
		{"clean teardown", []result{{dir: 1}, {dir: 0}}, nil},
		{"client resets after the server closed cleanly",
			[]result{{dir: 1}, {dir: 0, err: reset}}, nil},
		{"server resets after the client closed cleanly",
			[]result{{dir: 0}, {dir: 1, err: reset}}, nil},
		{"client resets before the server closes",
			[]result{{dir: 0, err: reset}, {dir: 1}}, reset},
		{"both sides reset",
			[]result{{dir: 1, err: reset}, {dir: 0, err: reset}}, reset},
		{"reset, then another failure",
			[]result{{dir: 0, err: reset}, {dir: 1, err: failure}}, reset},
		{"another failure after a clean EOF",
			[]result{{dir: 0}, {dir: 1, err: failure}}, failure},
		{"the first failure wins",
			[]result{{dir: 1, err: failure}, {dir: 0, err: reset}}, failure},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := reportable(tt.done); got != tt.want {
				t.Errorf("reportable() = %v, want %v", got, tt.want)
			}
		})
	}
}
