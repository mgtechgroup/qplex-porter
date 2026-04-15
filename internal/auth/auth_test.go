package auth_test

import (
	"testing"
	"time"

	"github.com/qplex/porter/internal/auth"
	"github.com/qplex/porter/internal/crypto"
	"github.com/qplex/porter/pkg/types"
)

func newTestUser(t *testing.T) (*auth.User, []byte, []byte) {
	t.Helper()
	dilPub, dilPriv, err := crypto.DilithiumKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	ecPub, _, err := crypto.ECDSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	user := &auth.User{
		ID:   "user-test-1",
		Name: "Test User",
		PublicKey: types.PQCPublicKey{
			DilithiumPub: dilPub,
			ECDSAPub:     ecPub,
		},
		DeviceIDs: []types.DeviceID{{}}, // zero device ID for test
		CreatedAt: time.Now(),
	}
	return user, dilPriv, ecPub
}

func TestAuthSuccess(t *testing.T) {
	svc := auth.NewService()

	dilPub, dilPriv, err := crypto.DilithiumKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	ecPub, ecPriv, err := crypto.ECDSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	user := &auth.User{
		ID:   "user-1",
		Name: "Alice",
		PublicKey: types.PQCPublicKey{
			DilithiumPub: dilPub,
			ECDSAPub:     ecPub,
		},
		DeviceIDs: []types.DeviceID{{}},
		CreatedAt: time.Now(),
	}
	if err := svc.RegisterUser(user); err != nil {
		t.Fatal(err)
	}

	challenge, err := svc.IssueChallenge("user-1")
	if err != nil {
		t.Fatal(err)
	}

	dilSig, err := crypto.DilithiumSign(dilPriv, challenge)
	if err != nil {
		t.Fatal(err)
	}
	ecSig, err := crypto.ECDSASign(ecPriv, challenge)
	if err != nil {
		t.Fatal(err)
	}

	req := &types.AuthRequest{
		UserID:   "user-1",
		DeviceID: types.DeviceID{},
		PasskeySig: types.DualSignature{
			Dilithium: dilSig,
			ECDSA:     ecSig,
		},
		BiometricOK: true,
		Challenge:   challenge,
		Timestamp:   time.Now(),
	}

	token, err := svc.Authenticate(req)
	if err != nil {
		t.Fatalf("expected success, got: %v", err)
	}
	if token.UserID != "user-1" {
		t.Errorf("token user = %q, want %q", token.UserID, "user-1")
	}
	if token.ExpiresAt.Before(time.Now()) {
		t.Error("token already expired")
	}
}

func TestAuthFailsWithoutBiometric(t *testing.T) {
	svc := auth.NewService()
	dilPub, dilPriv, _ := crypto.DilithiumKeyPair()
	ecPub, ecPriv, _ := crypto.ECDSAKeyPair()

	svc.RegisterUser(&auth.User{
		ID: "user-2",
		PublicKey: types.PQCPublicKey{
			DilithiumPub: dilPub, ECDSAPub: ecPub,
		},
		DeviceIDs: []types.DeviceID{{}},
		CreatedAt: time.Now(),
	})

	challenge, _ := svc.IssueChallenge("user-2")
	dilSig, _ := crypto.DilithiumSign(dilPriv, challenge)
	ecSig, _ := crypto.ECDSASign(ecPriv, challenge)

	_, err := svc.Authenticate(&types.AuthRequest{
		UserID:      "user-2",
		DeviceID:    types.DeviceID{},
		PasskeySig:  types.DualSignature{Dilithium: dilSig, ECDSA: ecSig},
		BiometricOK: false, // missing biometric
		Challenge:   challenge,
		Timestamp:   time.Now(),
	})
	if err == nil {
		t.Fatal("expected auth failure without biometric")
	}
}

func TestAuthReplayPrevention(t *testing.T) {
	svc := auth.NewService()
	dilPub, dilPriv, _ := crypto.DilithiumKeyPair()
	ecPub, ecPriv, _ := crypto.ECDSAKeyPair()

	svc.RegisterUser(&auth.User{
		ID: "user-3",
		PublicKey: types.PQCPublicKey{
			DilithiumPub: dilPub, ECDSAPub: ecPub,
		},
		DeviceIDs: []types.DeviceID{{}},
		CreatedAt: time.Now(),
	})

	challenge, _ := svc.IssueChallenge("user-3")
	dilSig, _ := crypto.DilithiumSign(dilPriv, challenge)
	ecSig, _ := crypto.ECDSASign(ecPriv, challenge)

	req := &types.AuthRequest{
		UserID:      "user-3",
		DeviceID:    types.DeviceID{},
		PasskeySig:  types.DualSignature{Dilithium: dilSig, ECDSA: ecSig},
		BiometricOK: true,
		Challenge:   challenge,
		Timestamp:   time.Now(),
	}

	// First auth: success
	_, err := svc.Authenticate(req)
	if err != nil {
		t.Fatalf("first auth failed: %v", err)
	}

	// Replay: same challenge must fail (it was consumed)
	_, err = svc.Authenticate(req)
	if err == nil {
		t.Fatal("replay attack succeeded — challenge reuse not prevented")
	}
}
