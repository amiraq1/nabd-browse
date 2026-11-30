package session

import (
	"context"
	"fmt"
	"time"

	"github.com/amiraq1/nabd-browse/internal/audit"
	"github.com/amiraq1/nabd-browse/internal/safety"
)

func (s *Session) startMonitor() {
	s.mu.Lock()
	startedAt := s.lastActive
	s.mu.Unlock()
	s.monWG.Add(1)
	go s.monitorLoop(startedAt)
}

func (s *Session) monitorLoop(startedAt time.Time) {
	defer s.monWG.Done()

	tickInterval := s.memoryPollInterval
	if s.idleTimeout > 0 && s.idleTimeout/2 < tickInterval {
		tickInterval = s.idleTimeout / 2
	}
	if tickInterval < 5*time.Millisecond {
		tickInterval = 5 * time.Millisecond
	}
	ticker := time.NewTicker(tickInterval)
	defer ticker.Stop()

	exited := s.engine.Exited()
	lastMemCheck := startedAt

	for {
		select {
		case <-s.stopCh:
			return
		case <-exited:
			s.markDead(DeadReasonEngineCrash, exitDetail(s.engine.ExitError()))
			return
		case <-ticker.C:
			now := s.now()
			if s.idleTimeout > 0 {
				s.mu.Lock()
				idleFor := now.Sub(s.lastActive)
				s.mu.Unlock()
				if idleFor >= s.idleTimeout {
					s.markDead(DeadReasonIdleTimeout, fmt.Sprintf("idle for %s", idleFor))
					return
				}
			}
			if s.memoryLimitBytes > 0 && now.Sub(lastMemCheck) >= s.memoryPollInterval {
				lastMemCheck = now
				mctx, cancel := context.WithTimeout(context.Background(), s.memoryPollInterval)
				sample, err := s.memReader.Read(mctx, s.engine.Pid())
				cancel()
				if sample.Bytes > s.memoryLimitBytes {
					s.markDead(DeadReasonMemoryLimit, fmt.Sprintf("memory %d > limit %d (%s)", sample.Bytes, s.memoryLimitBytes, sample.Source))
					return
				}
				if (err != nil || sample.Partial || sample.UnreadableProcs > 0) && !s.allowUnmeasurableMemory {
					// Fail-closed: if the engine exited concurrently, prefer ENGINE_CRASH.
					select {
					case <-exited:
						s.markDead(DeadReasonEngineCrash, exitDetail(s.engine.ExitError()))
					default:
						detail := "memory measurement failed"
						if err != nil {
							detail = err.Error()
						}
						s.markDead(DeadReasonMemoryLimit, detail)
					}
					return
				}
			}
		}
	}
}

func exitDetail(err error) string {
	if err == nil {
		return "engine exited"
	}
	return err.Error()
}

func (s *Session) markDead(reason DeadReason, detail string) {
	s.mu.Lock()
	if s.state != StateRunning {
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()

	_ = s.teardown("session_dead", audit.DecisionDeny, string(safety.ErrCodeSessionDead))

	s.mu.Lock()
	if s.state == StateRunning {
		s.state = StateDead
		s.deadReason = reason
		s.deadDetail = detail
	}
	s.mu.Unlock()
}
