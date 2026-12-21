package scanservice

import (
	"sync"
)

// backgroundExecutionManager keeps one native background window open while any
// scan or route task is active. Wails iOS v3.1.0 manages a single native task;
// starting another one replaces the current task, so callers must share it.
type backgroundExecutionManager struct {
	mu           sync.Mutex
	active       int
	nativeActive bool
	start        func(string)
	stop         func()
}

func newBackgroundExecutionManager(start func(string), stop func()) *backgroundExecutionManager {
	return &backgroundExecutionManager{start: start, stop: stop}
}

func (m *backgroundExecutionManager) acquire(locale string) func() {
	m.mu.Lock()
	if !m.nativeActive {
		m.start(locale)
		m.nativeActive = true
	}
	m.active++
	m.mu.Unlock()

	var once sync.Once
	return func() {
		once.Do(func() {
			m.mu.Lock()
			m.active--
			if m.active == 0 && m.nativeActive {
				m.stop()
				m.nativeActive = false
			}
			m.mu.Unlock()
		})
	}
}

var mobileBackgroundExecution = newBackgroundExecutionManager(
	startPlatformBackgroundExecution,
	stopPlatformBackgroundExecution,
)

// markExpired records that iOS has already ended the native task. Remaining
// Go leases still unwind normally; a new task can open a fresh native window.
func (m *backgroundExecutionManager) markExpired() {
	m.mu.Lock()
	m.nativeActive = false
	m.mu.Unlock()
}

func acquireBackgroundExecution(locale string) func() {
	return mobileBackgroundExecution.acquire(locale)
}

// MarkBackgroundExecutionExpired is called when iOS reports that its native
// background window has expired or reached Wails' configured time limit.
func MarkBackgroundExecutionExpired() {
	mobileBackgroundExecution.markExpired()
}
