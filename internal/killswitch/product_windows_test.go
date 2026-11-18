//go:build windows

package killswitch

import (
	"errors"
	"testing"
)

func TestGRouteIdentity(t *testing.T) {
	oldSublayer, oldPrefix, oldName, oldOwner, oldError := sublayerID, rulePrefix, name, ownerName, errNotOwner
	t.Cleanup(func() {
		sublayerID, rulePrefix, name, ownerName, errNotOwner = oldSublayer, oldPrefix, oldName, oldOwner, oldError
	})
	oldRule := ruleID(0, kindBlock)
	UseGRouteNames()
	if sublayerID == oldSublayer || ruleID(0, kindBlock) == oldRule || ownerName == oldOwner {
		t.Fatal("GRoute must not discover, remove or own HyRoute filters")
	}
	firstSublayer, firstRule, firstOwner := sublayerID, ruleID(3, kindPass), ownerName
	UseGRouteNames()
	if sublayerID != firstSublayer || ruleID(3, kindPass) != firstRule || ownerName != firstOwner {
		t.Fatal("a later GRoute run must find the same filters")
	}
}

func TestReadOnlySwitchDoesNotChangeFilters(t *testing.T) {
	k := &Switch{ReadOnly: true}
	for _, action := range []func() error{func() error { return k.Arm(12345) }, k.RefreshApps, k.Release} {
		if err := action(); !errors.Is(err, errNeedsAdmin) {
			t.Fatalf("ordinary settings window changed filters: %v", err)
		}
	}
	if err := k.Close(); err != nil {
		t.Fatal(err)
	}
	if k.pass != nil || owner.h != 0 {
		t.Fatal("ordinary window took ownership")
	}
}
