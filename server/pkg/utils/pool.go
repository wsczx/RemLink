package utils

import (
	"log"
	"runtime/debug"
	"sync"
)

type WorkerPool struct {
	mu       sync.RWMutex
	JobQueue chan func()
	wg       sync.WaitGroup
	closed   bool
}

func NewWorkerPool(workers, queue int) *WorkerPool {
	p := &WorkerPool{JobQueue: make(chan func(), queue)}
	p.wg.Add(workers)
	for range workers {
		go func() {
			defer p.wg.Done()
			for j := range p.JobQueue {
				func() {
					defer func() {
						if err := recover(); err != nil {
							log.Printf("worker job panic: %v\n%s", err, debug.Stack())
						}
					}()
					j()
				}()
			}
		}()
	}
	return p
}

// 提交任务，队列满或已关闭时返回 false
func (p *WorkerPool) Submit(job func()) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.closed {
		return false
	}
	select {
	case p.JobQueue <- job:
		return true
	default:
		return false
	}
}

// 停止接收新任务并等待在途任务完成
func (p *WorkerPool) Release() {
	p.mu.Lock()
	if !p.closed {
		p.closed = true
		close(p.JobQueue)
	}
	p.mu.Unlock()
	p.wg.Wait()
}
