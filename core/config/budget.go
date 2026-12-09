/*
 * Copyright 2026 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package config

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

type budgetTimer interface {
	Stop() bool
}

type activeBudget struct {
	mu          sync.Mutex
	initialized bool
	unlimited   bool
	expired     bool
	remaining   time.Duration
	startedAt   time.Time
	active      int
	nextID      uint64
	cancels     map[uint64]context.CancelCauseFunc
	timer       budgetTimer
	timerGen    uint64

	nowFn     func() time.Time
	afterFunc func(time.Duration, func()) budgetTimer
}

func (b *activeBudget) now() time.Time {
	if b.nowFn != nil {
		return b.nowFn()
	}
	return time.Now()
}

func (b *activeBudget) startTimer(d time.Duration, fn func()) budgetTimer {
	if b.afterFunc != nil {
		return b.afterFunc(d, fn)
	}
	return time.AfterFunc(d, fn)
}

func (b *activeBudget) run(
	ctx context.Context,
	timeoutFn func() time.Duration,
	sentinelErr, deadlineErr error,
	fn func(context.Context) error,
) error {
	budgetCtx, release, err := b.acquire(ctx, timeoutFn, deadlineErr)
	if err != nil {
		return err
	}
	defer release()

	err = fn(budgetCtx)
	if err != nil && errors.Is(context.Cause(budgetCtx), sentinelErr) {
		return fmt.Errorf("%w: %v", deadlineErr, err)
	}
	return err
}

func (b *activeBudget) acquire(
	ctx context.Context,
	timeoutFn func() time.Duration,
	deadlineErr error,
) (context.Context, func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}

	b.mu.Lock()
	if !b.initialized {
		b.initialized = true
		timeout := timeoutFn()
		if timeout <= 0 {
			b.unlimited = true
		} else {
			b.remaining = timeout
			b.cancels = make(map[uint64]context.CancelCauseFunc)
		}
	}

	if b.unlimited {
		b.mu.Unlock()
		return ctx, func() {}, nil
	}

	now := b.now()
	if !b.expired && b.active > 0 && now.Sub(b.startedAt) >= b.remaining {
		cancels := b.expireLocked()
		b.mu.Unlock()
		for _, cancel := range cancels {
			cancel(deadlineErr)
		}
		return nil, nil, deadlineErr
	}

	if b.expired {
		b.mu.Unlock()
		return nil, nil, deadlineErr
	}

	b.nextID++
	id := b.nextID
	budgetCtx, cancel := context.WithCancelCause(ctx)
	b.cancels[id] = cancel

	if b.active == 0 {
		b.startedAt = now
		b.timerGen++
		gen := b.timerGen
		b.timer = b.startTimer(b.remaining, func() {
			b.onExpire(gen, deadlineErr)
		})
	}
	b.active++
	b.mu.Unlock()

	release := sync.OnceFunc(func() {
		b.release(id, deadlineErr)
		cancel(nil)
	})
	return budgetCtx, release, nil
}

func (b *activeBudget) release(id uint64, deadlineErr error) {
	b.mu.Lock()
	delete(b.cancels, id)
	var cancels []context.CancelCauseFunc
	if !b.expired && b.active > 0 {
		b.active--
		if b.active == 0 {
			if b.timer != nil {
				b.timer.Stop()
				b.timer = nil
			}
			b.timerGen++
			elapsed := b.now().Sub(b.startedAt)
			if elapsed >= b.remaining {
				cancels = b.expireLocked()
			} else if elapsed > 0 {
				b.remaining -= elapsed
			}
		}
	}
	b.mu.Unlock()

	for _, cancel := range cancels {
		cancel(deadlineErr)
	}
}

func (b *activeBudget) onExpire(gen uint64, deadlineErr error) {
	b.mu.Lock()
	if b.expired || b.active == 0 || gen != b.timerGen {
		b.mu.Unlock()
		return
	}

	now := b.now()
	elapsed := now.Sub(b.startedAt)
	if elapsed < b.remaining {
		if elapsed > 0 {
			b.remaining -= elapsed
		}
		b.startedAt = now
		b.timerGen++
		nextGen := b.timerGen
		b.timer = b.startTimer(b.remaining, func() {
			b.onExpire(nextGen, deadlineErr)
		})
		b.mu.Unlock()
		return
	}

	cancels := b.expireLocked()
	b.mu.Unlock()

	for _, cancel := range cancels {
		cancel(deadlineErr)
	}
}

func (b *activeBudget) expireLocked() []context.CancelCauseFunc {
	b.expired = true
	b.active = 0
	b.remaining = 0
	if b.timer != nil {
		b.timer.Stop()
		b.timer = nil
	}
	b.timerGen++
	if len(b.cancels) == 0 {
		return nil
	}
	cancels := make([]context.CancelCauseFunc, 0, len(b.cancels))
	for _, cancel := range b.cancels {
		cancels = append(cancels, cancel)
	}
	clear(b.cancels)
	return cancels
}

func (b *activeBudget) stop() {
	b.mu.Lock()
	if b.timer != nil {
		b.timer.Stop()
		b.timer = nil
	}
	b.timerGen++
	b.active = 0
	var cancels []context.CancelCauseFunc
	if len(b.cancels) > 0 {
		cancels = make([]context.CancelCauseFunc, 0, len(b.cancels))
		for _, cancel := range b.cancels {
			cancels = append(cancels, cancel)
		}
		clear(b.cancels)
	}
	b.mu.Unlock()

	for _, cancel := range cancels {
		cancel(nil)
	}
}
