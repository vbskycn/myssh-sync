package hub

import (
	"testing"
)

func TestWSTicketSingleUse(t *testing.T) {
	h := New()
	ticket, err := h.IssueTicket("user-a", "dev-1")
	if err != nil {
		t.Fatalf("IssueTicket failed: %v", err)
	}
	uid, did, ok := h.ConsumeTicket(ticket)
	if !ok || uid != "user-a" || did != "dev-1" {
		t.Fatalf("expected valid ticket, got ok=%v uid=%s did=%s", ok, uid, did)
	}
	// 二次消费必须失败
	if _, _, ok2 := h.ConsumeTicket(ticket); ok2 {
		t.Fatalf("expected single-use ticket to be rejected on reuse")
	}
}
