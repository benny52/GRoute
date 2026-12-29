package dnsproxy

import (
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestNegativeReplyAge(t *testing.T) {
	q := mustQuery(t, query(t, "name.example.", dnsmessage.TypeA, 0, false))
	for _, rc := range []dnsmessage.RCode{dnsmessage.RCodeNameError, dnsmessage.RCodeSuccess} {
		for _, tc := range []struct {
			ttl, minimum, life uint32
			tunnel             bool
		}{
			{3600, 30, 30, true}, {30, 3600, 30, true}, {30, 30, 30, true},
			{3600, 900, 60, true}, {3600, 30, 30, false}, {3600, 900, 900, false},
		} {
			soa := &dnsmessage.SOAResource{NS: dnsmessage.MustNewName("ns.example."), MBox: dnsmessage.MustNewName("box.example."), MinTTL: tc.minimum}
			up := answer(t, q, rc, nil, soa, tc.ttl, false)
			for _, age := range []uint32{0, tc.life - 1, tc.life, tc.life + 1} {
				out, _, err := Reply(q, up, ReplyOpts{Max: 512, Tunnel: tc.tunnel, Age: time.Duration(age) * time.Second})
				if err != nil {
					t.Fatal(err)
				}
				rr := unpack(t, out).Authorities[0]
				if got, want := min(rr.Header.TTL, rr.Body.(*dnsmessage.SOAResource).MinTTL), tc.life-min(tc.life, age); got != want {
					t.Errorf("%v ttl=%d minimum=%d age=%d: got %d, want %d", rc, tc.ttl, tc.minimum, age, got, want)
				}
			}
		}
	}
}
