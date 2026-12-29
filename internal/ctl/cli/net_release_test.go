package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/lardan099/hyroute/internal/ctl"
)

func TestNetworkOffWithKillSwitch(t *testing.T) {
	for _, tc := range []struct{ state, message string }{
		{"blocking", "release failed"}, {"blocking", ""}, {"armed", "release failed"}, {"", "release failed"}, {"", ""},
	} {
		st := ctl.StatusView{State: "disconnected", Net: []byte(`{"off":true,"offBy":"Home","rule":"Home"}`), KillSwitch: tc.state, KillSwitchError: tc.message}
		var b strings.Builder
		formatStatus(&b, st, time.Now())
		released := tc.state == "" && tc.message == ""
		if strings.Contains(b.String(), "весь трафик идёт напрямую") != released || strings.Contains(b.String(), "release failed") != (tc.message != "") {
			t.Fatal(b.String())
		}
	}
}
