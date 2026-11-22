// Package encstore provides transparent AES-256-GCM sealing/opening for
// local JSON state files (resident-credentials.json, pin-state.json).
// Files without the "TPMENC1\n" header are read as legacy plaintext and
// automatically encrypted on the next write.
package encstore

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"io"
)

var magic = []byte("TPMENC1\n")

// Seal encrypts plaintext with AES-256-GCM using key. If key is empty,
// plaintext is returned unchanged.
func Seal(key, plaintext []byte) ([]byte, error) {
	if len(key) == 0 {
		return plaintext, nil
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm: %w", err)
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("nonce: %w", err)
	}
	sealed := gcm.Seal(nil, nonce, plaintext, magic)
	out := make([]byte, 0, len(magic)+len(nonce)+len(sealed))
	out = append(out, magic...)
	out = append(out, nonce...)
	out = append(out, sealed...)
	return out, nil
}

// Open decrypts data if it carries the TPMENC1 header; otherwise it returns
// data as-is for backwards compatibility with legacy plaintext files.
func Open(key, data []byte) ([]byte, error) {
	if !bytes.HasPrefix(data, magic) {
		return data, nil
	}
	if len(key) == 0 {
		return nil, fmt.Errorf("encrypted store requires a key")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("gcm: %w", err)
	}
	rest := data[len(magic):]
	if len(rest) < gcm.NonceSize() {
		return nil, fmt.Errorf("encrypted store truncated")
	}
	nonce := rest[:gcm.NonceSize()]
	ciphertext := rest[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ciphertext, magic)
	if err != nil {
		return nil, fmt.Errorf("decrypt store: %w", err)
	}
	return plain, nil
}
