package conn

import (
	"errors"
	"sync"
	"syscall"
	"testing"
)

func TestStdNetBindSocketControlCalledBeforeBind(t *testing.T) {
	bind := NewStdNetBind().(*StdNetBind)

	var mu sync.Mutex
	calls := make(map[string]int)
	bind.SetSocketControl(func(network, address string, c syscall.RawConn) error {
		if err := c.Control(func(fd uintptr) {}); err != nil {
			return err
		}
		mu.Lock()
		calls[network]++
		mu.Unlock()
		return nil
	})

	fns, _, err := bind.Open(0)
	if err != nil {
		t.Fatal(err)
	}
	defer bind.Close()
	if len(fns) == 0 {
		t.Fatal("Open returned no ReceiveFuncs")
	}

	mu.Lock()
	defer mu.Unlock()
	if calls["udp4"] == 0 {
		t.Fatal("socket control was not called for udp4")
	}
	if bind.ipv6 != nil && calls["udp6"] == 0 {
		t.Fatal("socket control was not called for udp6")
	}
}

func TestStdNetBindSocketControlErrorAbortsOpen(t *testing.T) {
	bind := NewStdNetBind().(*StdNetBind)
	sentinel := errors.New("socket control failed")
	bind.SetSocketControl(func(network, address string, c syscall.RawConn) error {
		return sentinel
	})

	if _, _, err := bind.Open(0); !errors.Is(err, sentinel) {
		t.Fatalf("Open error = %v, want %v", err, sentinel)
	}

	// A failed Open must not leave the bind half-open: clearing the control
	// must allow a subsequent Open to succeed.
	bind.SetSocketControl(nil)
	fns, _, err := bind.Open(0)
	if err != nil {
		t.Fatalf("Open after clearing control failed: %v", err)
	}
	bind.Close()
	if len(fns) == 0 {
		t.Fatal("Open after clearing control returned no ReceiveFuncs")
	}
}

func TestStdNetBindSocketControlUpdatedOnReopen(t *testing.T) {
	bind := NewStdNetBind().(*StdNetBind)

	var mu sync.Mutex
	var calls []string
	control := func(tag string) func(network, address string, c syscall.RawConn) error {
		return func(network, address string, c syscall.RawConn) error {
			mu.Lock()
			calls = append(calls, tag+":"+network)
			mu.Unlock()
			return nil
		}
	}

	bind.SetSocketControl(control("a"))
	if _, _, err := bind.Open(0); err != nil {
		t.Fatal(err)
	}
	if err := bind.Close(); err != nil {
		t.Fatal(err)
	}

	bind.SetSocketControl(control("b"))
	if _, _, err := bind.Open(0); err != nil {
		t.Fatal(err)
	}
	if err := bind.Close(); err != nil {
		t.Fatal(err)
	}

	bind.SetSocketControl(nil)
	mu.Lock()
	before := len(calls)
	mu.Unlock()
	if _, _, err := bind.Open(0); err != nil {
		t.Fatal(err)
	}
	if err := bind.Close(); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	after := len(calls)
	var gotA, gotB bool
	for _, c := range calls {
		if len(c) >= 2 && c[:2] == "a:" {
			gotA = true
		}
		if len(c) >= 2 && c[:2] == "b:" {
			gotB = true
		}
	}
	mu.Unlock()

	if !gotA || !gotB {
		t.Fatalf("expected both controls to be called, got calls=%v", calls)
	}
	if after != before {
		t.Fatalf("cleared control was still called: before=%d after=%d calls=%v", before, after, calls)
	}
}

func TestStdNetBindSocketControlConcurrentSet(t *testing.T) {
	bind := NewStdNetBind().(*StdNetBind)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
				bind.SetSocketControl(func(network, address string, c syscall.RawConn) error {
					return nil
				})
				bind.SetSocketControl(nil)
			}
		}
	}()

	for i := 0; i < 10; i++ {
		if _, _, err := bind.Open(0); err != nil {
			close(stop)
			wg.Wait()
			t.Fatal(err)
		}
		if err := bind.Close(); err != nil {
			close(stop)
			wg.Wait()
			t.Fatal(err)
		}
	}
	close(stop)
	wg.Wait()
}
