package dnscache

import (
	"testing"
	"time"
)

func TestBindingAgeUsesOriginalTTLBounds(t *testing.T) {
	const name = "age.example."
	q := query(t, 0, name)
	for _, tc := range []struct {
		ttl  uint32
		life time.Duration
	}{{5, time.Minute}, {120, 2 * time.Minute}, {999999, 24 * time.Hour}} {
		c, clock := newCache()
		msg := response(t, name, ans{name: name, ip: "192.0.2.1", ttl: tc.ttl})
		if _, err := c.AddAnswerForAge(q, msg, tc.life-time.Second); err != nil {
			t.Fatal(err)
		}
		addr := ip("192.0.2.1")
		if len(c.Sites(addr)) != 1 {
			t.Fatal("missing live record")
		}
		*clock = clock.Add(2 * time.Second)
		if len(c.Sites(addr)) != 0 {
			t.Fatal("age extended record")
		}
		if n, err := c.AddAnswerForAge(q, msg, tc.life); err != nil || n != 0 || len(c.Sites(addr)) != 0 {
			t.Fatal("revived expired record")
		}
		if _, err := c.AddAnswerForAge(withID(q, 7), msg, time.Second); err != ErrUnsolicited {
			t.Fatal("accepted unrelated answer")
		}
	}
}
