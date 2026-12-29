package worker

import "sync"

// DefaultRingBufferCapacity is the default fixed capacity (64 KiB) used to
// drain rungvx PID 1 stdout and stderr after boot readiness.
const DefaultRingBufferCapacity = 64 << 10

// RingBuffer is a thread-safe fixed-capacity circular byte buffer implementing
// io.Writer. Writes never block or fail so PID 1 output pipes are always drained
// without stalling the container or flooding host logs.
type RingBuffer struct {
	mu   sync.Mutex
	buf  []byte
	pos  int
	full bool
}

// NewRingBuffer creates a RingBuffer with capacity cap bytes. If cap <= 0,
// DefaultRingBufferCapacity (64 KiB) is used.
func NewRingBuffer(cap int) *RingBuffer {
	if cap <= 0 {
		cap = DefaultRingBufferCapacity
	}
	return &RingBuffer{
		buf: make([]byte, cap),
	}
}

// Write appends p into the circular buffer, overwriting the oldest bytes once
// capacity is reached. It always returns len(p), nil.
func (r *RingBuffer) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	capLen := len(r.buf)
	if len(p) >= capLen {
		copy(r.buf, p[len(p)-capLen:])
		r.pos = 0
		r.full = true
		return len(p), nil
	}

	if r.pos+len(p) >= capLen {
		r.full = true
	}

	n := copy(r.buf[r.pos:], p)
	if n < len(p) {
		copy(r.buf, p[n:])
	}
	r.pos = (r.pos + len(p)) % capLen
	return len(p), nil
}

// Bytes returns a newly allocated chronological snapshot of all bytes
// currently retained in the ring buffer.
func (r *RingBuffer) Bytes() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()

	if !r.full {
		out := make([]byte, r.pos)
		copy(out, r.buf[:r.pos])
		return out
	}

	out := make([]byte, len(r.buf))
	n := copy(out, r.buf[r.pos:])
	copy(out[n:], r.buf[:r.pos])
	return out
}

// Cap returns the fixed capacity of the ring buffer in bytes.
func (r *RingBuffer) Cap() int {
	return len(r.buf)
}

// Len returns the number of bytes currently retained in the ring buffer.
func (r *RingBuffer) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.full {
		return len(r.buf)
	}
	return r.pos
}
