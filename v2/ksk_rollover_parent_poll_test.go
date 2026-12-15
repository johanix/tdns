package tdns

import (
	"testing"
)

func TestNormalizeParentAgentAddr(t *testing.T) {
	a, err := NormalizeParentAgentAddr("192.0.2.1")
	if err != nil || a != "192.0.2.1:53" {
		t.Fatalf("got %q %v", a, err)
	}
	b, err := NormalizeParentAgentAddr("192.0.2.1:5353")
	if err != nil || b != "192.0.2.1:5353" {
		t.Fatalf("got %q %v", b, err)
	}
	_, err = NormalizeParentAgentAddr("")
	if err == nil {
		t.Fatal("want error on empty")
	}
}
