package encstore

import (
	"bytes"
	"testing"
)

func TestSealOpenRoundTripAndLegacy(t *testing.T) {
	key := bytes.Repeat([]byte{0x5A}, 32)
	plain := []byte(`{"hello":"world"}`)

	sealed, err := Seal(key, plain)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(sealed, magic) {
		t.Fatal("expected TPMENC1 prefix")
	}

	got, err := Open(key, sealed)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("got %q, want %q", got, plain)
	}

	// Wrong key must fail.
	wrongKey := bytes.Repeat([]byte{0x99}, 32)
	if _, err := Open(wrongKey, sealed); err == nil {
		t.Fatal("expected wrong key to fail")
	}

	// Legacy plaintext passes through.
	gotLegacy, err := Open(key, plain)
	if err != nil || !bytes.Equal(gotLegacy, plain) {
		t.Fatalf("expected legacy plaintext passthrough, got %q err=%v", gotLegacy, err)
	}
}
