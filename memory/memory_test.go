package memory

import (
	"bytes"
	"testing"
)

func TestMemHMACSecret(t *testing.T) {
	m, err := New()
	if err != nil {
		t.Fatal(err)
	}

	credA := []byte("cred-a")
	credB := []byte("cred-b")
	rp1 := bytes.Repeat([]byte{0x01}, 32)
	rp2 := bytes.Repeat([]byte{0x02}, 32)
	salt1 := bytes.Repeat([]byte{0xAA}, 32)
	salt2 := bytes.Repeat([]byte{0xBB}, 32)

	out1, err := m.HMACSecret(credA, rp1, true, salt1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(out1) != 32 {
		t.Fatalf("expected 32 bytes for 1 salt, got %d", len(out1))
	}

	// Deterministic for same inputs.
	out1Repeat, err := m.HMACSecret(credA, rp1, true, salt1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out1, out1Repeat) {
		t.Fatal("expected deterministic HMACSecret output")
	}

	// 2 salts -> 64 bytes, first 32 bytes match 1-salt output.
	outBoth, err := m.HMACSecret(credA, rp1, true, salt1, salt2)
	if err != nil {
		t.Fatal(err)
	}
	if len(outBoth) != 64 || !bytes.Equal(outBoth[:32], out1) {
		t.Fatal("expected 64-byte output with first 32 bytes matching 1-salt output")
	}

	// UV vs non-UV isolation.
	outNoUV, err := m.HMACSecret(credA, rp1, false, salt1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(out1, outNoUV) {
		t.Fatal("expected UV=true and UV=false to produce distinct secrets")
	}

	// Credential & RP isolation.
	outOtherCred, err := m.HMACSecret(credB, rp1, true, salt1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(out1, outOtherCred) {
		t.Fatal("expected distinct credentials to produce distinct secrets")
	}

	outOtherRP, err := m.HMACSecret(credA, rp2, true, salt1, nil)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(out1, outOtherRP) {
		t.Fatal("expected distinct RPs to produce distinct secrets")
	}

	// Invalid salt lengths.
	if _, err := m.HMACSecret(credA, rp1, true, []byte("short"), nil); err == nil {
		t.Fatal("expected error for invalid salt1 length")
	}
	if _, err := m.HMACSecret(credA, rp1, true, salt1, []byte("short")); err == nil {
		t.Fatal("expected error for invalid salt2 length")
	}
}

func TestMemResetAndStorageKey(t *testing.T) {
	m, err := New()
	if err != nil {
		t.Fatal(err)
	}
	sk1, err := m.StorageKey()
	if err != nil || len(sk1) != 32 {
		t.Fatalf("unexpected StorageKey: len=%d err=%v", len(sk1), err)
	}
	app := bytes.Repeat([]byte{0x01}, 32)
	kh, _, _, err := m.RegisterKey(app)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Reset(); err != nil {
		t.Fatal(err)
	}
	if _, err := m.SignASN1(kh, app, bytes.Repeat([]byte{0x02}, 32)); err == nil {
		t.Fatal("expected old keyHandle to fail after Reset")
	}
}
