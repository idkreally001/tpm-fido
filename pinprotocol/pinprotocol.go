// Package pinprotocol implements CTAP2 PIN/UV Auth Protocol One (CTAP2 spec
// §6.5.6), the ECDH-based key agreement and PIN encryption scheme used by
// authenticatorClientPIN. Only the pieces this authenticator needs are
// implemented: key agreement, PIN encrypt/decrypt (AES-256-CBC, IV=0, no
// padding since PIN hashes are always exactly 16 or 32 bytes), and the
// left-16-bytes HMAC-SHA256 auth tag used for pinUvAuthParam.
package pinprotocol

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"sync"

	"golang.org/x/crypto/hkdf"
)

const (
	ProtocolOne = 1
	ProtocolTwo = 2
)

// KeyAgreement holds this authenticator's ECDH keypair. Protocol 1 reuses the
// same keypair across requests; Protocol 2 regenerates per getKeyAgreement call.
type KeyAgreement struct {
	mu   sync.RWMutex
	priv *ecdh.PrivateKey
}

func NewKeyAgreement() (*KeyAgreement, error) {
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return &KeyAgreement{priv: priv}, nil
}

// Regenerate replaces the ECDH keypair with a fresh one (required by Protocol 2
// on each getKeyAgreement request).
func (k *KeyAgreement) Regenerate() error {
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	k.mu.Lock()
	k.priv = priv
	k.mu.Unlock()
	return nil
}

// PublicKeyXY returns the uncompressed public key's X and Y coordinates,
// for encoding as a COSE_Key in the getKeyAgreement response.
func (k *KeyAgreement) PublicKeyXY() (x, y []byte) {
	k.mu.RLock()
	raw := k.priv.PublicKey().Bytes() // uncompressed point: 0x04 || X || Y
	k.mu.RUnlock()
	x = raw[1:33]
	y = raw[33:65]
	return x, y
}

// SharedSecret performs ECDH with the platform's public key and derives the
// Protocol One shared secret: SHA-256(Z).
func (k *KeyAgreement) SharedSecret(peerX, peerY []byte) ([]byte, error) {
	return k.SharedSecretForProtocol(ProtocolOne, peerX, peerY)
}

// SharedSecretForProtocol performs ECDH with the platform's public key and
// derives the shared secret for the given CTAP2 PIN/UV Auth Protocol (1 or 2).
// Protocol 1 returns 32 bytes (SHA-256(Z)); Protocol 2 returns 64 bytes
// (hmacKey || aesKey derived via HKDF-SHA-256).
func (k *KeyAgreement) SharedSecretForProtocol(proto int, peerX, peerY []byte) ([]byte, error) {
	if len(peerX) != 32 || len(peerY) != 32 {
		return nil, errors.New("invalid peer public key coordinates")
	}

	uncompressed := make([]byte, 65)
	uncompressed[0] = 0x04
	copy(uncompressed[1:33], peerX)
	copy(uncompressed[33:65], peerY)

	peerPub, err := ecdh.P256().NewPublicKey(uncompressed)
	if err != nil {
		return nil, err
	}

	k.mu.RLock()
	priv := k.priv
	k.mu.RUnlock()

	z, err := priv.ECDH(peerPub)
	if err != nil {
		return nil, err
	}

	switch proto {
	case ProtocolOne:
		sum := sha256.Sum256(z)
		return sum[:], nil
	case ProtocolTwo:
		salt := make([]byte, 32)
		out := make([]byte, 64)
		if _, err := io.ReadFull(hkdf.New(sha256.New, z, salt, []byte("CTAP2 HMAC key")), out[:32]); err != nil {
			return nil, err
		}
		if _, err := io.ReadFull(hkdf.New(sha256.New, z, salt, []byte("CTAP2 AES key")), out[32:64]); err != nil {
			return nil, err
		}
		return out, nil
	default:
		return nil, errors.New("unsupported pinUvAuthProtocol")
	}
}

// Decrypt reverses Encrypt: AES-256-CBC with a zero IV, no padding (CTAP2
// Protocol One never pads; ciphertext length is always a multiple of 16
// because inputs are always 16 or 32-byte PIN hashes).
func Decrypt(sharedSecret, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) == 0 || len(ciphertext)%aes.BlockSize != 0 {
		return nil, errors.New("invalid ciphertext length")
	}

	block, err := aes.NewCipher(sharedSecret)
	if err != nil {
		return nil, err
	}

	iv := make([]byte, aes.BlockSize)
	plaintext := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(plaintext, ciphertext)
	return plaintext, nil
}

// Encrypt is the inverse of Decrypt, used to encrypt the pinUvAuthToken
// returned to the platform.
func Encrypt(sharedSecret, plaintext []byte) ([]byte, error) {
	if len(plaintext)%aes.BlockSize != 0 {
		return nil, errors.New("plaintext must be a multiple of the AES block size")
	}

	block, err := aes.NewCipher(sharedSecret)
	if err != nil {
		return nil, err
	}

	iv := make([]byte, aes.BlockSize)
	ciphertext := make([]byte, len(plaintext))
	cipher.NewCBCEncrypter(block, iv).CryptBlocks(ciphertext, plaintext)
	return ciphertext, nil
}

// Authenticate computes pinUvAuthParam = left 16 bytes of
// HMAC-SHA256(key, message), per Protocol One §6.5.6.
func Authenticate(key, message []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	sum := mac.Sum(nil)
	return sum[:16]
}

// VerifyAuthenticate checks a pinUvAuthParam against an expected key and
// message using constant-time comparison.
func VerifyAuthenticate(key, message, authParam []byte) bool {
	expected := Authenticate(key, message)
	return hmac.Equal(expected, authParam)
}

// HashPIN implements the CTAP2 "left 16 bytes of SHA-256(PIN)" PIN hash
// used both when the platform encrypts newPinHash for setPIN/changePIN and
// when the authenticator itself needs to compare against a stored hash.
func HashPIN(pin string) []byte {
	sum := sha256.Sum256([]byte(pin))
	return sum[:16]
}

// EncryptForProtocol encrypts plaintext using Protocol 1 (AES-256-CBC, zero IV)
// or Protocol 2 (AES-256-CBC with random 16-byte IV prepended).
func EncryptForProtocol(proto int, key, plaintext []byte) ([]byte, error) {
	switch proto {
	case ProtocolOne:
		return Encrypt(key, plaintext)
	case ProtocolTwo:
		if len(key) != 64 {
			return nil, errors.New("invalid protocol 2 key length")
		}
		if len(plaintext)%aes.BlockSize != 0 {
			return nil, errors.New("plaintext must be a multiple of the AES block size")
		}
		block, err := aes.NewCipher(key[32:64])
		if err != nil {
			return nil, err
		}
		out := make([]byte, aes.BlockSize+len(plaintext))
		if _, err := io.ReadFull(rand.Reader, out[:aes.BlockSize]); err != nil {
			return nil, err
		}
		cipher.NewCBCEncrypter(block, out[:aes.BlockSize]).CryptBlocks(out[aes.BlockSize:], plaintext)
		return out, nil
	default:
		return nil, errors.New("unsupported pinUvAuthProtocol")
	}
}

// DecryptForProtocol decrypts ciphertext using Protocol 1 or Protocol 2.
func DecryptForProtocol(proto int, key, ciphertext []byte) ([]byte, error) {
	switch proto {
	case ProtocolOne:
		return Decrypt(key, ciphertext)
	case ProtocolTwo:
		if len(key) != 64 {
			return nil, errors.New("invalid protocol 2 key length")
		}
		if len(ciphertext) < 2*aes.BlockSize || len(ciphertext)%aes.BlockSize != 0 {
			return nil, errors.New("invalid ciphertext length")
		}
		block, err := aes.NewCipher(key[32:64])
		if err != nil {
			return nil, err
		}
		iv := ciphertext[:aes.BlockSize]
		ct := ciphertext[aes.BlockSize:]
		plaintext := make([]byte, len(ct))
		cipher.NewCBCDecrypter(block, iv).CryptBlocks(plaintext, ct)
		return plaintext, nil
	default:
		return nil, errors.New("unsupported pinUvAuthProtocol")
	}
}

// AuthenticateForProtocol computes pinUvAuthParam for Protocol 1 (16-byte
// truncated HMAC-SHA-256) or Protocol 2 (full 32-byte HMAC-SHA-256).
func AuthenticateForProtocol(proto int, key, message []byte) []byte {
	switch proto {
	case ProtocolOne:
		return Authenticate(key, message)
	case ProtocolTwo:
		hmacKey := key
		if len(key) == 64 {
			hmacKey = key[:32]
		}
		mac := hmac.New(sha256.New, hmacKey)
		mac.Write(message)
		return mac.Sum(nil)
	default:
		return nil
	}
}

// VerifyAuthenticateForProtocol checks authParam against key and message for proto.
func VerifyAuthenticateForProtocol(proto int, key, message, authParam []byte) bool {
	expected := AuthenticateForProtocol(proto, key, message)
	return len(expected) > 0 && hmac.Equal(expected, authParam)
}
