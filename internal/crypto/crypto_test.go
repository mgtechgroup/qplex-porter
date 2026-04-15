package crypto_test

import (
	"bytes"
	"testing"

	"github.com/qplex/porter/internal/crypto"
)

func TestHash(t *testing.T) {
	a := crypto.Hash([]byte("hello"))
	b := crypto.Hash([]byte("hello"))
	if a != b {
		t.Fatal("hash not deterministic")
	}
	c := crypto.Hash([]byte("world"))
	if a == c {
		t.Fatal("hash collision on different inputs")
	}
}

func TestHKDF(t *testing.T) {
	key, err := crypto.HKDF([]byte("secret"), []byte("salt"), []byte("info"), 32)
	if err != nil {
		t.Fatal(err)
	}
	if len(key) != 32 {
		t.Fatalf("want 32 bytes, got %d", len(key))
	}
	key2, _ := crypto.HKDF([]byte("secret"), []byte("salt"), []byte("info"), 32)
	if !bytes.Equal(key, key2) {
		t.Fatal("HKDF not deterministic")
	}
	key3, _ := crypto.HKDF([]byte("secret"), []byte("salt"), []byte("other"), 32)
	if bytes.Equal(key, key3) {
		t.Fatal("HKDF: different info produced same output")
	}
}

func TestDilithiumRoundTrip(t *testing.T) {
	pub, priv, err := crypto.DilithiumKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("qplex-porter test message")
	sig, err := crypto.DilithiumSign(priv, msg)
	if err != nil {
		t.Fatal(err)
	}
	if !crypto.DilithiumVerify(pub, msg, sig) {
		t.Fatal("dilithium verify failed")
	}
	// Tampered message must not verify
	if crypto.DilithiumVerify(pub, append(msg, 0xFF), sig) {
		t.Fatal("dilithium verified tampered message")
	}
}

func TestECDSARoundTrip(t *testing.T) {
	pub, priv, err := crypto.ECDSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("qplex-porter ecdsa test")
	sig, err := crypto.ECDSASign(priv, msg)
	if err != nil {
		t.Fatal(err)
	}
	if !crypto.ECDSAVerify(pub, msg, sig) {
		t.Fatal("ecdsa verify failed")
	}
	if crypto.ECDSAVerify(pub, append(msg, 0x00), sig) {
		t.Fatal("ecdsa verified tampered message")
	}
}

func TestDualSignVerify(t *testing.T) {
	dilPub, dilPriv, err := crypto.DilithiumKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	ecPub, ecPriv, err := crypto.ECDSAKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("dual signature test")
	dilSig, ecSig, err := crypto.DualSign(dilPriv, ecPriv, msg)
	if err != nil {
		t.Fatal(err)
	}
	if !crypto.DualVerify(dilPub, ecPub, msg, dilSig, ecSig) {
		t.Fatal("dual verify failed")
	}
	// Only one sig valid — must fail
	if crypto.DualVerify(dilPub, ecPub, msg, dilSig, []byte("bad")) {
		t.Fatal("dual verify should fail with bad ECDSA sig")
	}
}

func TestChainHash(t *testing.T) {
	var genesis [32]byte
	entry1 := crypto.Hash([]byte("entry1"))
	chain1 := crypto.ChainHash(genesis, entry1)

	entry2 := crypto.Hash([]byte("entry2"))
	chain2 := crypto.ChainHash(chain1, entry2)

	// Verify chain continuity
	if !crypto.VerifyChain(chain1, entry2, chain2) {
		t.Fatal("chain verify failed")
	}
	// Tamper: wrong prev
	if crypto.VerifyChain(genesis, entry2, chain2) {
		t.Fatal("chain verify should fail with wrong prev")
	}
}

func TestRandomBytes(t *testing.T) {
	a, err := crypto.RandomBytes(32)
	if err != nil {
		t.Fatal(err)
	}
	b, err := crypto.RandomBytes(32)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("random bytes not random")
	}
}
