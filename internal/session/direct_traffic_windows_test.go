package session

import (
	"encoding/json"
	"testing"

	"github.com/lardan099/hyroute/internal/engine"
	"github.com/lardan099/hyroute/internal/relay"
)

func TestDirectTrafficStatus(t *testing.T) {
	s := &Session{eng: engine.New(engine.Config{}), rel: &relay.Server{}}
	d := s.eng.DirectTraffic
	check := func(measured bool, sent, recv float64) {
		t.Helper()
		data, err := json.Marshal(s.Stats())
		if err != nil {
			t.Fatal(err)
		}
		var got map[string]any
		if err := json.Unmarshal(data, &got); err != nil {
			t.Fatal(err)
		}
		if got["directMeasured"] != measured || got["directSent"] != sent || got["directRecv"] != recv {
			t.Fatalf("status: %s", data)
		}
	}
	check(false, 0, 0)
	d.Measured.Store(true)
	check(true, 0, 0)
	d.Add(8, 41)
	check(true, 8, 41)
	s.eng.Core.Close()
	d.Add(3, 5)
	check(false, 8, 41)
}
