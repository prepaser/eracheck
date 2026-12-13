package stagemetrics

import (
	"os"
	"os/signal"
	"sync"
	"syscall"
)

var auditFlushRegistry = struct {
	sync.Mutex
	next  uint64
	items map[uint64]func()
}{items: make(map[uint64]func())}

func registerAuditFlush(flush func()) func() {
	auditFlushRegistry.Lock()
	auditFlushRegistry.next++
	id := auditFlushRegistry.next
	auditFlushRegistry.items[id] = flush
	auditFlushRegistry.Unlock()
	return func() {
		auditFlushRegistry.Lock()
		delete(auditFlushRegistry.items, id)
		auditFlushRegistry.Unlock()
	}
}

func flushAuditProgress() {
	auditFlushRegistry.Lock()
	flushers := make([]func(), 0, len(auditFlushRegistry.items))
	for _, flush := range auditFlushRegistry.items {
		flushers = append(flushers, flush)
	}
	auditFlushRegistry.Unlock()
	for _, flush := range flushers {
		flush()
	}
}

// InstallAuditSignalHandler installs the runner-level cancellation handler.
// Analyzer library users must not call this unless they own process signals.
func InstallAuditSignalHandler() func() {
	signals := make(chan os.Signal, 1)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM)
	done := make(chan struct{})
	var once sync.Once
	cleanup := func() {
		once.Do(func() {
			signal.Stop(signals)
			close(done)
		})
	}
	go func() {
		select {
		case sig := <-signals:
			flushAuditProgress()
			if sig == os.Interrupt {
				os.Exit(130)
			}
			os.Exit(143)
		case <-done:
		}
	}()
	return cleanup
}
