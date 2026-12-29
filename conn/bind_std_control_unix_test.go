//go:build !windows && !wasm

package conn

import (
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// TestStdNetBindSocketControlRunsBeforeBind verifies that the per-bind
// control callback sees an unbound socket (local port 0) and that Open then
// binds it to a real port.
func TestStdNetBindSocketControlRunsBeforeBind(t *testing.T) {
	bind := NewStdNetBind().(*StdNetBind)
	var sawUnbound bool
	bind.SetSocketControl(func(network, address string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) {
			sa, err := unix.Getsockname(int(fd))
			if err != nil {
				t.Errorf("Getsockname in socket control: %v", err)
				return
			}
			var port int
			switch s := sa.(type) {
			case *unix.SockaddrInet4:
				port = s.Port
			case *unix.SockaddrInet6:
				port = s.Port
			default:
				t.Errorf("unexpected sockaddr type %T", sa)
				return
			}
			if port == 0 {
				sawUnbound = true
			}
		})
	})

	fns, port, err := bind.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer bind.Close()
	if len(fns) == 0 {
		t.Fatal("Open returned no ReceiveFuncs")
	}
	if port == 0 {
		t.Fatal("Open returned port 0")
	}
	if !sawUnbound {
		t.Fatal("socket control was not called before bind")
	}
}
