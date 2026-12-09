// Package blobstore persists the CTAP 2.1 serialized large-blob array,
// encrypted at rest via internal/encstore.
package blobstore

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/psanford/tpm-fido/internal/encstore"
)

type Store struct {
	path string
	key  []byte
	mu   sync.Mutex
	data []byte
}

func defaultEmptyArray() []byte {
	// Empty CBOR array (0x80) + left 16 bytes of SHA-256(0x80).
	sum := sha256.Sum256([]byte{0x80})
	out := make([]byte, 17)
	out[0] = 0x80
	copy(out[1:], sum[:16])
	return out
}

func defaultPath() (string, error) {
	dir := os.Getenv("XDG_CONFIG_HOME")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve home dir: %w", err)
		}
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, "tpm-fido", "large-blobs.bin"), nil
}

func OpenWithKey(path string, key []byte) (*Store, error) {
	if path == "" {
		var err error
		path, err = defaultPath()
		if err != nil {
			return nil, err
		}
	}
	s := &Store{
		path: path,
		key:  append([]byte(nil), key...),
		data: defaultEmptyArray(),
	}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return s, nil
	} else if err != nil {
		return nil, fmt.Errorf("open blob store: %w", err)
	}
	plain, err := encstore.Open(s.key, raw)
	if err != nil {
		return nil, fmt.Errorf("open blob store: %w", err)
	}
	if len(plain) >= 17 {
		s.data = plain
	}
	return s, nil
}

func (s *Store) Get() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.data...)
}

func (s *Store) Set(data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data = append([]byte(nil), data...)
	return s.persistLocked()
}

func (s *Store) Clear() error {
	return s.Set(defaultEmptyArray())
}

func (s *Store) persistLocked() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return fmt.Errorf("mkdir blob store dir: %w", err)
	}
	out, err := encstore.Seal(s.key, s.data)
	if err != nil {
		return fmt.Errorf("seal blob store: %w", err)
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return fmt.Errorf("write blob store tmp: %w", err)
	}
	return os.Rename(tmp, s.path)
}
