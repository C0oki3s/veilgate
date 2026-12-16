package shadow

import (
	"fmt"
	"sync"
)

type job struct {
	req  *Request
	done func(Verdict)
}

// Pool evaluates requests on a fixed set of workers. Submit never
// blocks: when the queue is full the caller records a skipped verdict.
type Pool struct {
	engine Engine
	jobs   chan job
	wg     sync.WaitGroup

	mu     sync.RWMutex
	closed bool
}

// NewPool starts workers goroutines evaluating with e.
func NewPool(e Engine, workers, queue int) *Pool {
	if workers < 1 {
		workers = 1
	}
	if queue < 1 {
		queue = 1
	}
	p := &Pool{engine: e, jobs: make(chan job, queue)}
	for i := 0; i < workers; i++ {
		p.wg.Add(1)
		go p.work()
	}
	return p
}

// Engine returns the pool's engine.
func (p *Pool) Engine() Engine { return p.engine }

func (p *Pool) work() {
	defer p.wg.Done()
	for j := range p.jobs {
		j.done(p.evaluate(j.req))
	}
}

func (p *Pool) evaluate(req *Request) (v Verdict) {
	defer func() {
		if r := recover(); r != nil {
			v = Verdict{Engine: p.engine.Name(), EngineVersion: p.engine.Version(),
				Status: StatusError, Error: fmt.Sprint("panic: ", r)}
		}
	}()
	return p.engine.Evaluate(req)
}

// Submit queues req; done runs on a worker with the verdict. It returns
// false, without calling done, when the queue is full or the pool is
// closed.
func (p *Pool) Submit(req *Request, done func(Verdict)) bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if p.closed {
		return false
	}
	select {
	case p.jobs <- job{req: req, done: done}:
		return true
	default:
		return false
	}
}

// Close stops accepting work and waits for queued evaluations to finish.
func (p *Pool) Close() {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	close(p.jobs)
	p.mu.Unlock()
	p.wg.Wait()
}
