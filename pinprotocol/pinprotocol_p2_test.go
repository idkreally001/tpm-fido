package pinprotocol

import (
	"bytes"
	"testing"
)

func TestProtocolTwoRoundTrip(t *testing.T) {
	ka1, err := NewKeyAgreement()
	if err != nil {
		t.Fatal(err)
	}
	ka2, err := NewKeyAgreement()
	if err != nil {
		t.Fatal(err)
	}

	x2, y2 := ka2.PublicKeyXY()
	secret1, err := ka1.SharedSecretForProtocol(ProtocolTwo, x2, y2)
	if err != nil {
		t.Fatal(err)
	}
	if len(secret1) != 64 {
		t.Fatalf("expected 64-byte Protocol 2 shared secret, got %d", len(secret1))
	}

	x1, y1 := ka1.PublicKeyXY()
	secret2, err := ka2.SharedSecretForProtocol(ProtocolTwo, x1, y1)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(secret1, secret2) {
		t.Fatal("shared secrets do not match")
	}

	plain := bytes.Repeat([]byte{0x42}, 32)
	ct1, err := EncryptForProtocol(ProtocolTwo, secret1, plain)
	if err != nil {
		t.Fatal(err)
	}
	ct2, err := EncryptForProtocol(ProtocolTwo, secret1, plain)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(ct1, ct2) {
		t.Fatal("expected random IV to produce distinct ciphertexts")
	}
	if len(ct1) != 48 {
		t.Fatalf("expected 48 bytes (16B IV + 32B CT), got %d", len(ct1))
	}

	got, err := DecryptForProtocol(ProtocolTwo, secret2, ct1)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("decrypted mismatch: got %x, want %x", got, plain)
	}

	tag := AuthenticateForProtocol(ProtocolTwo, secret1, ct1)
	if len(tag) != 32 {
		t.Fatalf("expected 32-byte Protocol 2 HMAC tag, got %d", len(tag))
	}
	if !VerifyAuthenticateForProtocol(ProtocolTwo, secret2, ct1, tag) {
		t.Fatal("expected Protocol 2 HMAC to verify")
	}

	if err := ka1.Regenerate(); err != nil {
		t.Fatal(err)
	}
	nx1, ny1 := ka1.PublicKeyXY()
	if bytes.Equal(nx1, x1) && bytes.Equal(ny1, y1) {
		t.Fatal("expected Regenerate to change public key")
	}
}
