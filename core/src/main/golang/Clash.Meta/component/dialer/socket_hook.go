package dialer

import (
	"context"
	"net"
	"sync/atomic"
	"syscall"
)

// SocketControl
// never change type traits because it's used in CMFA
type SocketControl func(network, address string, conn syscall.RawConn) error

// defaultSocketHook is stored behind an atomic pointer so the hook can be
// installed/removed from the core lifecycle thread while dialers read it from
// arbitrary goroutines. A plain function variable is a two-word value: tearing
// it or hitting a nil check-then-call races aborts the process with SIGSEGV.
var defaultSocketHook atomic.Pointer[SocketControl]

func SetDefaultSocketHook(hook SocketControl) {
	if hook == nil {
		defaultSocketHook.Store(nil)
		return
	}
	defaultSocketHook.Store(&hook)
}

func GetDefaultSocketHook() SocketControl {
	if p := defaultSocketHook.Load(); p != nil {
		return *p
	}
	return nil
}

func socketHookToToDialer(dialer *net.Dialer, hook SocketControl) {
	addControlToDialer(dialer, func(ctx context.Context, network, address string, c syscall.RawConn) error {
		if hook == nil {
			return nil
		}
		return hook(network, address, c)
	})
}

func socketHookToListenConfig(lc *net.ListenConfig, hook SocketControl) {
	addControlToListenConfig(lc, func(ctx context.Context, network, address string, c syscall.RawConn) error {
		if hook == nil {
			return nil
		}
		return hook(network, address, c)
	})
}
