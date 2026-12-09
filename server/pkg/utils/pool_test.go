package utils

import (
	"sync/atomic"
	"testing"
)

func TestWorkerPoolPanicKeepsWorker(t *testing.T) {
	p := NewWorkerPool(1, 10)
	var done atomic.Int32

	p.Submit(func() { panic("bad job") })
	p.Submit(func() { done.Add(1) })
	p.Release()

	if done.Load() != 1 {
		t.Fatal("panic job 后 worker 不再消费任务")
	}
}
