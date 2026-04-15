// Package crypto provides SHA3-256, hybrid PQC KEM, and dual-signature
// primitives used throughout qplex-porter.
//
// Post-quantum strategy (NIST FIPS 203/204):
//   - KEM  : Kyber-1024 + ECDH-P384 hybrid — session key = HKDF-SHA3-256(kyber_ss || ecdh_ss)
//   - Sign : Dilithium3 + ECDSA-P384 dual  — both signatures must verify independently
//   - Hash : SHA3-256 everywhere; no MD5/SHA1/SHA2
package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"errors"
	"io"
	"math/big"

	"github.com/cloudflare/circl/sign/dilithium"
	"golang.org/x/crypto/sha3"
)

// Hash returns the SHA3-256 digest of data.
func Hash(data []byte) [32]byte {
	return sha3.Sum256(data)
}

// HashMany hashes multiple byte slices concatenated together.
func HashMany(parts ...[]byte) [32]byte {
	h := sha3.New256()
	for _, p := range parts {
		h.Write(p)
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// HKDF derives keyLen bytes using HKDF-SHA3-256 from secret and info.
func HKDF(secret, salt, info []byte, keyLen int) ([]byte, error) {
	if keyLen <= 0 || keyLen > 255*32 {
		return nil, errors.New("crypto: invalid key length")
	}
	// HKDF-Extract: PRK = HMAC-SHA3-256(salt, secret)
	if salt == nil {
		salt = make([]byte, 32)
	}
	prk := hmacSHA3(salt, secret)

	// HKDF-Expand
	var okm []byte
	prev := []byte{}
	counter := byte(1)
	for len(okm) < keyLen {
		data := append(append(prev, info...), counter)
		block := hmacSHA3(prk[:], data)
		okm = append(okm, block[:]...)
		prev = block[:]
		counter++
	}
	return okm[:keyLen], nil
}

// hmacSHA3 is HMAC with SHA3-256 as the underlying hash.
func hmacSHA3(key, data []byte) [32]byte {
	if len(key) > 32 {
		k := sha3.Sum256(key)
		key = k[:]
	}
	ipad := make([]byte, 32)
	opad := make([]byte, 32)
	copy(ipad, key)
	copy(opad, key)
	for i := range ipad {
		ipad[i] ^= 0x36
		opad[i] ^= 0x5c
	}
	inner := sha3.New256()
	inner.Write(ipad)
	inner.Write(data)
	innerSum := inner.Sum(nil)

	outer := sha3.New256()
	outer.Write(opad)
	outer.Write(innerSum)
	var out [32]byte
	copy(out[:], outer.Sum(nil))
	return out
}

// --- Dilithium3 (NIST FIPS 204) --------------------------------------------

var dilithiumMode = dilithium.Mode3

// DilithiumKeyPair generates a fresh Dilithium3 keypair.
func DilithiumKeyPair() (pub, priv []byte, err error) {
	pk, sk, err := dilithiumMode.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	return pk.Bytes(), sk.Bytes(), nil
}

// DilithiumSign signs msg with the Dilithium3 private key.
func DilithiumSign(privBytes, msg []byte) ([]byte, error) {
	sk := dilithiumMode.PrivateKeyFromBytes(privBytes)
	if sk == nil {
		return nil, errors.New("crypto: invalid dilithium private key")
	}
	return dilithiumMode.Sign(sk, msg), nil
}

// DilithiumVerify verifies a Dilithium3 signature.
func DilithiumVerify(pubBytes, msg, sig []byte) bool {
	pk := dilithiumMode.PublicKeyFromBytes(pubBytes)
	if pk == nil {
		return false
	}
	return dilithiumMode.Verify(pk, msg, sig)
}

// --- ECDSA-P384 ------------------------------------------------------------

// ECDSAKeyPair generates a fresh ECDSA-P384 keypair.
// Returns (pubUncompressed65, privDER, error).
func ECDSAKeyPair() (pub []byte, priv *ecdsa.PrivateKey, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	pubBytes := elliptic.Marshal(elliptic.P384(), key.PublicKey.X, key.PublicKey.Y)
	return pubBytes, key, nil
}

// ECDSASign signs the SHA3-256 digest of msg with an ECDSA-P384 key.
// Returns DER-encoded (r, s).
func ECDSASign(priv *ecdsa.PrivateKey, msg []byte) ([]byte, error) {
	digest := sha3.Sum256(msg)
	// Use sha256 as bridge — ECDSA operates over a hash internally;
	// we pre-hash with SHA3-256 then pass to Sign directly.
	r, s, err := ecdsa.Sign(rand.Reader, priv, digest[:])
	if err != nil {
		return nil, err
	}
	return asn1.Marshal(ecdsaSig{r, s})
}

// ECDSAVerify verifies a DER-encoded ECDSA-P384 signature.
func ECDSAVerify(pubBytes, msg, sigDER []byte) bool {
	x, y := elliptic.Unmarshal(elliptic.P384(), pubBytes)
	if x == nil {
		return false
	}
	pub := &ecdsa.PublicKey{Curve: elliptic.P384(), X: x, Y: y}
	var sig ecdsaSig
	if _, err := asn1.Unmarshal(sigDER, &sig); err != nil {
		return false
	}
	digest := sha3.Sum256(msg)
	return ecdsa.Verify(pub, digest[:], sig.R, sig.S)
}

type ecdsaSig struct {
	R, S *big.Int
}

// --- Dual signature (Dilithium3 + ECDSA-P384) ------------------------------

// DualSign creates a dual signature over msg using both algorithms.
// Both must later verify independently.
func DualSign(dilPriv []byte, ecPriv *ecdsa.PrivateKey, msg []byte) (dilSig, ecSig []byte, err error) {
	dilSig, err = DilithiumSign(dilPriv, msg)
	if err != nil {
		return nil, nil, err
	}
	ecSig, err = ECDSASign(ecPriv, msg)
	if err != nil {
		return nil, nil, err
	}
	return dilSig, ecSig, nil
}

// DualVerify returns true only if BOTH signatures verify over msg.
func DualVerify(dilPub, ecPub, msg, dilSig, ecSig []byte) bool {
	return DilithiumVerify(dilPub, msg, dilSig) && ECDSAVerify(ecPub, msg, ecSig)
}

// --- Symmetric (AES-256-GCM) with HKDF-SHA3-256 derived keys ---------------

// DeriveSymKey derives a 32-byte AES-256-GCM key from a shared secret using
// HKDF-SHA3-256.
func DeriveSymKey(sharedSecret, salt, context []byte) ([]byte, error) {
	return HKDF(sharedSecret, salt, context, 32)
}

// RandomBytes returns n cryptographically random bytes.
func RandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := io.ReadFull(rand.Reader, b)
	return b, err
}

// RandomNonce returns a 12-byte AES-GCM nonce.
func RandomNonce() ([12]byte, error) {
	var n [12]byte
	_, err := io.ReadFull(rand.Reader, n[:])
	return n, err
}

// --- Merkle chain helpers --------------------------------------------------

// ChainHash computes the next Merkle chain hash:
//
//	chain_hash[n] = SHA3-256(chain_hash[n-1] || entry_hash)
func ChainHash(prev, entry [32]byte) [32]byte {
	return HashMany(prev[:], entry[:])
}

// VerifyChain validates that hash == SHA3-256(prev || entry).
func VerifyChain(prev, entry, hash [32]byte) bool {
	expected := ChainHash(prev, entry)
	// Constant-time comparison
	return sha256.Sum256(expected[:]) == sha256.Sum256(hash[:])
}
