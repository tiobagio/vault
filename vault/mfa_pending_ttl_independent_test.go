package vault

import (
	"testing"
	"time"

	"github.com/hashicorp/vault/sdk/logical"
)

// Independent validation: PopByKey / validate redeem does not check
// TimeOfStorage against defaultMFAAuthResponseTTL — only the background
// remover does, and it removes at most one entry per tick. A past-TTL
// pending MFA request remains redeemable while still in the queue.
func TestIndependent_MFAPending_PopByKeyIgnoresTTL(t *testing.T) {
	pq := NewLoginMFAPriorityQueue()
	stale := &MFACachedAuthResponse{
		RequestID:     "stale-req",
		TimeOfStorage: time.Now().Add(-10 * time.Minute),
		CachedAuth:    &logical.Auth{},
	}
	if err := pq.Push(stale); err != nil {
		t.Fatal(err)
	}

	// Simulate validate path: pop by ID with no expiry check.
	got, err := pq.PopByKey("stale-req")
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.RequestID != "stale-req" {
		t.Fatalf("expected stale pending MFA still redeemable via PopByKey, got %#v", got)
	}

	if defaultMFAAuthResponseTTL != 5*time.Minute {
		t.Fatalf("unexpected default TTL %v", defaultMFAAuthResponseTTL)
	}
}
