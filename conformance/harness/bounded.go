package harness

import (
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// AnswerWait bounds a wait on the peer under test for something it answers at once: an SSH
// global request's reply, a channel open, an echo. Generous, so only a hang trips it.
const AnswerWait = 20 * time.Second

// Within runs f and returns what it gives, failing the test if that takes longer than
// AnswerWait. An SSH request or channel open waits for its answer without a deadline of its
// own, so a peer that never answers would otherwise hang the test until go test's timeout.
// f keeps running after a failure; closing the connection it waits on ends it.
func Within[T any](t testing.TB, what string, f func() T) T {
	t.Helper()
	done := make(chan T, 1)
	go func() { done <- f() }()
	select {
	case v := <-done:
		return v
	case <-time.After(AnswerWait):
		t.Fatalf("%s: no answer within %s", what, AnswerWait)
		panic("unreachable")
	}
}

// Reply is the outcome of a global request sent with Request.
type Reply struct {
	OK      bool
	Payload []byte
	Err     error
}

// Request sends the global request name with payload, wanting a reply, bounded by AnswerWait.
func (c *SSHConn) Request(t testing.TB, name string, payload []byte) Reply {
	t.Helper()
	return Within(t, name+" request", func() Reply {
		ok, p, err := c.SendRequest(name, true, payload)
		return Reply{ok, p, err}
	})
}

// Open opens a channel of type typ with payload, bounded by AnswerWait, and discards the
// requests the peer sends on it. The error is the peer's refusal, if it refused.
func (c *SSHConn) Open(t testing.TB, typ string, payload []byte) (ssh.Channel, error) {
	t.Helper()
	type opened struct {
		ch  ssh.Channel
		err error
	}
	o := Within(t, "opening "+typ, func() opened {
		ch, reqs, err := c.OpenChannel(typ, payload)
		if err == nil {
			go ssh.DiscardRequests(reqs)
		}
		return opened{ch, err}
	})
	return o.ch, o.err
}
