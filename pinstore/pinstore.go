// Package pinstore persists the CTAP2 PIN's hash and retry-counter state.
// It never stores the PIN itself, only left-16-bytes-of-SHA-256(PIN), the
// same value the platform sends over the wire during setPIN/changePIN.
package pinstore

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/psanford/tpm-fido/internal/encstore"
)

const maxRetries = 8

type state struct {
	PINHash     []byte `json:"pin_hash,omitempty"`
	PINLen      int    `json:"pin_len,omitempty"`
	RetriesLeft int    `json:"retries_left"`
}

type Store struct {
	path string
	key  []byte
	mu   sync.Mutex
	s    state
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
	return filepath.Join(dir, "tpm-fido", "pin-state.json"), nil
}

func Open(path string) (*Store, error) {
	return OpenWithKey(path, nil)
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
		s:    state{RetriesLeft: maxRetries},
	}

	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return s, nil
	} else if err != nil {
		return nil, fmt.Errorf("open pin store: %w", err)
	}

	plain, err := encstore.Open(s.key, raw)
	if err != nil {
		return nil, fmt.Errorf("open pin store: %w", err)
	}

	if err := json.Unmarshal(plain, &s.s); err != nil {
		return nil, fmt.Errorf("decode pin store: %w", err)
	}

	return s, nil
}

func (s *Store) persistLocked() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return fmt.Errorf("mkdir pin store dir: %w", err)
	}

	plain, err := json.MarshalIndent(s.s, "", "  ")
	if err != nil {
		return fmt.Errorf("encode pin store: %w", err)
	}
	plain = append(plain, '\n')

	out, err := encstore.Seal(s.key, plain)
	if err != nil {
		return fmt.Errorf("seal pin store: %w", err)
	}

	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return fmt.Errorf("write pin store tmp: %w", err)
	}

	return os.Rename(tmp, s.path)
}

// IsSet reports whether a PIN has been configured yet.
func (s *Store) IsSet() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.s.PINHash) > 0
}

// RetriesLeft returns the number of PIN attempts remaining before lockout.
func (s *Store) RetriesLeft() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.s.RetriesLeft
}

// SetPIN stores a new PIN hash unconditionally (used by the setPIN
// subcommand, which requires no prior PIN) and resets the retry counter.
func (s *Store) SetPIN(hash []byte) error {
	return s.SetPINWithLen(hash, 0)
}

// SetPINWithLen stores a new PIN hash along with its rune length (for
// auto-submit in the native Hello prompt) and resets the retry counter.
func (s *Store) SetPINWithLen(hash []byte, pinLen int) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.s.PINHash = append([]byte(nil), hash...)
	s.s.PINLen = pinLen
	s.s.RetriesLeft = maxRetries
	return s.persistLocked()
}

// PINLength returns the stored PIN rune length, or 0 if unknown.
func (s *Store) PINLength() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.s.PINLen
}

// RecordPINLength persists pinLen if it was previously unknown (0).
func (s *Store) RecordPINLength(pinLen int) error {
	if pinLen <= 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.s.PINLen != 0 {
		return nil
	}
	s.s.PINLen = pinLen
	return s.persistLocked()
}

// Clear wipes the configured PIN and resets the retry counter.
func (s *Store) Clear() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.s.PINHash = nil
	s.s.PINLen = 0
	s.s.RetriesLeft = maxRetries
	return s.persistLocked()
}
// counter to its maximum, without changing the PIN itself. Real CTAP2
// authenticators only clear lockout via a full authenticatorReset (which
// wipes the PIN and all credentials); this is a local-tool convenience that
// keeps the PIN and credentials intact, appropriate because the store is a
// local 0600 file and the actual key material stays TPM-sealed regardless of
// the counter. Returns an error if no PIN is set (nothing to unlock).
func (s *Store) ResetRetries() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(s.s.PINHash) == 0 {
		return fmt.Errorf("no PIN set")
	}
	s.s.RetriesLeft = maxRetries
	return s.persistLocked()
}

// Verify checks hash against the stored PIN hash, decrementing the retry
// counter on failure and resetting it on success. Returns (true, nil) on
// match, (false, nil) on mismatch, or a non-nil error if retries are
// already exhausted (locked out).
func (s *Store) Verify(hash []byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.s.RetriesLeft <= 0 {
		return false, fmt.Errorf("pin locked out")
	}

	match := len(hash) == len(s.s.PINHash) && subtle.ConstantTimeCompare(hash, s.s.PINHash) == 1
	if match {
		s.s.RetriesLeft = maxRetries
	} else {
		s.s.RetriesLeft--
	}

	if err := s.persistLocked(); err != nil {
		return false, err
	}

	return match, nil
}
