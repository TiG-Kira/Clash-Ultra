package tunnel

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"sync/atomic"
	"time"

	"github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

const maxTunnelCrashLogBytes = 1 << 20 // 1 MiB

var tunnelPanicCount atomic.Int64

// recoverTunnelPanic must be used directly as a deferred function:
//
//	defer recoverTunnelPanic("handleTCPConn")
//
// It keeps an unexpected panic in one connection/packet path from terminating
// the whole :clash process (an unrecovered panic in any goroutine is fatal).
func recoverTunnelPanic(name string) {
	if r := recover(); r != nil {
		reportTunnelPanicValue(name, r)
	}
}

func reportTunnelPanicValue(name string, r interface{}) {
	count := tunnelPanicCount.Add(1)
	stack := string(debug.Stack())
	entry := fmt.Sprintf("\n===== TUNNEL PANIC #%d at %s in %s =====\n%v\n%s\n",
		count, time.Now().Format(time.RFC3339), name, r, stack)
	writeTunnelCrashLog(entry)

	func() {
		defer func() { _ = recover() }()
		log.Errorln("[GUARD] recovered panic #%d in tunnel.%s: %v", count, name, r)
	}()
}

func writeTunnelCrashLog(entry string) {
	defer func() { _ = recover() }()
	homeDir := constant.Path.HomeDir()
	if homeDir == "" {
		return
	}
	path := filepath.Join(homeDir, "crash.log")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return
	}
	defer f.Close()

	if info, err := f.Stat(); err == nil && info.Size() > maxTunnelCrashLogBytes {
		_ = f.Truncate(0)
		_, _ = f.Seek(0, 0)
	}
	_, _ = f.WriteString(entry)
}
