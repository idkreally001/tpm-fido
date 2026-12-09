package blobstore

import (
	"bytes"
	"path/filepath"
	"testing"
)

func TestBlobStoreRoundTripAndClear(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "blobs.bin")
	key := bytes.Repeat([]byte{0x3C}, 32)

	s, err := OpenWithKey(path, key)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Get()) != 17 || s.Get()[0] != 0x80 {
		t.Fatalf("expected 17-byte empty large-blob array, got %x", s.Get())
	}

	payload := append([]byte{0x81, 0x01}, bytes.Repeat([]byte{0xAA}, 16)...)
	if err := s.Set(payload); err != nil {
		t.Fatal(err)
	}

	s2, err := OpenWithKey(path, key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(s2.Get(), payload) {
		t.Fatalf("got %x, want %x", s2.Get(), payload)
	}

	if err := s2.Clear(); err != nil {
		t.Fatal(err)
	}
	if len(s2.Get()) != 17 || s2.Get()[0] != 0x80 {
		t.Fatalf("expected reset to 17-byte empty array, got %x", s2.Get())
	}
}
