package app

import (
	"strings"
	"testing"

	"github.com/lardan099/hyroute/internal/tunnels"
)

func TestFirstConnectAfterRejection(t *testing.T) {
	c, sessions := newCtl(t)
	if err := c.Connect(); err != nil {
		t.Fatal(err)
	}
	defer c.Disconnect()
	s := (*sessions)[0]
	first := tunnels.Status{ID: "a", Name: "A", State: "connecting"}
	s.tunnels = []tunnels.Status{first}
	if st := c.Status(); st.State != "connecting" || st.Message != "" {
		t.Fatal(st)
	}
	first.Rejected = 2
	s.tunnels[0] = first
	if st := c.Status(); st.State != "connecting" || !strings.Contains(st.Message, "Отклонено соединений: 2") ||
		strings.Contains(st.Message, "недоступен") || st.Tunnels[0].Rejected != 2 {
		t.Errorf("first attempt: %s %q", st.State, st.Message)
	}
	failed := tunnels.Status{ID: "b", Name: "B", State: "failed", Message: "unreachable"}
	for _, pair := range [][]tunnels.Status{{first, failed}, {failed, first}} {
		s.tunnels = pair
		if st := c.Status(); st.State != "tunnel-down" || !strings.Contains(st.Message, "B недоступен") || strings.Contains(st.Message, "A недоступен") {
			t.Errorf("mixed: %s %q", st.State, st.Message)
		}
	}
	s.tunnels = []tunnels.Status{first}
	s.tunnels[0].State = "connected"
	if st := c.Status(); st.State != "connected" || st.Message != "" || st.Tunnels[0].Rejected != 2 {
		t.Fatal(st)
	}
	s.tunnels[0].State = "connecting"
	s.tunnels[0].Restarts = 1
	if st := c.Status(); st.State != "tunnel-down" {
		t.Fatal("real restart hidden")
	}
	c.Disconnect()
	if st := c.Status(); st.State != "disconnected" || st.Message != "" {
		t.Fatal(st)
	}
}

func TestGroupFirstConnectAfterRejection(t *testing.T) {
	c, _ := newCtl(t)
	g := groupStatus{used: []string{"g"}, members: map[string][]string{"g": {"a"}}}
	ts := []tunnels.Status{{ID: "a", State: "connecting", Rejected: 1}}
	if msgs, pending := c.groupsDown(g, nil, ts); !pending || len(msgs) != 0 {
		t.Fatalf("group during first attempt: %v %v", pending, msgs)
	}
}
