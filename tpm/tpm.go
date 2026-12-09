package tpm

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpmutil"
	"github.com/psanford/tpm-fido/internal/lencode"
	"golang.org/x/crypto/cryptobyte"
	"golang.org/x/crypto/cryptobyte/asn1"
	"golang.org/x/crypto/hkdf"
)

var (
	separator     = []byte("TPM")
	seedSizeBytes = 20
)

type TPM struct {
	devicePath   string
	epochPath    string
	epoch        []byte
	handleTagKey []byte
	mu           sync.Mutex

	// lastCounter tracks the highest value Counter() has ever returned,
	// so two signatures issued within the same wall-clock second (e.g.
	// GetAssertion for two different non-resident credentials in quick
	// succession) still get strictly increasing values instead of a tie
	// -- a tie or decrease is what RPs use to flag a cloned/replayed
	// authenticator.
	lastCounter uint32
}

func (t *TPM) open() (io.ReadWriteCloser, error) {
	return tpm2.OpenTPM(t.devicePath)
}

func defaultEpochPath() (string, error) {
	dir := os.Getenv("XDG_CONFIG_HOME")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("resolve home dir: %w", err)
		}
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, "tpm-fido", "epoch"), nil
}

func New(devicePath string) (*TPM, error) {
	ep, err := defaultEpochPath()
	if err != nil {
		return nil, err
	}
	return NewWithEpochPath(devicePath, ep)
}

func NewWithEpochPath(devicePath, epochPath string) (*TPM, error) {
	t := &TPM{
		devicePath: devicePath,
		epochPath:  epochPath,
	}

	if epochPath != "" {
		if data, err := os.ReadFile(epochPath); err == nil && len(data) > 0 {
			t.epoch = data
		} else if err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("read epoch: %w", err)
		}
	}

	rw, err := t.open()
	if err != nil {
		return nil, err
	}
	defer rw.Close()

	if err := t.initTagKeyLocked(rw); err != nil {
		return nil, err
	}

	return t, nil
}

func (t *TPM) initTagKeyLocked(rw io.ReadWriter) error {
	primaryHandle, _, _, _, _, _, err := tpm2.CreatePrimaryEx(rw, tpm2.HandleOwner, tpm2.PCRSelection{}, "", "", hmacPrimaryKeyTmpl(t.epoch))
	if err != nil {
		return fmt.Errorf("CreatePrimary tag key err: %w", err)
	}
	defer tpm2.FlushContext(rw, primaryHandle)

	h := sha256.New()
	h.Write([]byte("tpm-fido-handle-tag-key"))
	h.Write(t.epoch)
	tagKey, err := tpmHMAC(rw, primaryHandle, h.Sum(nil))
	if err != nil {
		return fmt.Errorf("derive handle tag key err: %w", err)
	}
	t.handleTagKey = tagKey
	return nil
}

func primaryKeyTmpl(seed, applicationParam, epoch []byte) tpm2.Public {
	info := make([]byte, 0, len("tpm-fido-application-key")+len(applicationParam)+len(epoch))
	info = append(info, []byte("tpm-fido-application-key")...)
	info = append(info, applicationParam...)
	if len(epoch) > 0 {
		info = append(info, epoch...)
	}

	r := hkdf.New(sha256.New, seed, []byte{}, info)
	unique := tpm2.ECPoint{
		XRaw: make([]byte, 32),
		YRaw: make([]byte, 32),
	}
	if _, err := io.ReadFull(r, unique.XRaw); err != nil {
		panic(err)
	}
	if _, err := io.ReadFull(r, unique.YRaw); err != nil {
		panic(err)
	}

	return tpm2.Public{
		Type:    tpm2.AlgECC,
		NameAlg: tpm2.AlgSHA256,
		Attributes: tpm2.FlagRestricted | tpm2.FlagDecrypt |
			tpm2.FlagFixedTPM | tpm2.FlagFixedParent |
			tpm2.FlagSensitiveDataOrigin | tpm2.FlagUserWithAuth,
		ECCParameters: &tpm2.ECCParams{
			Symmetric: &tpm2.SymScheme{
				Alg:     tpm2.AlgAES,
				KeyBits: 128,
				Mode:    tpm2.AlgCFB,
			},
			CurveID: tpm2.CurveNISTP256,
			Point:   unique,
		},
	}
}

var baseTime = time.Date(2021, time.January, 1, 0, 0, 0, 0, time.UTC)

func (t *TPM) Counter() uint32 {
	wallClock := uint32(time.Now().Unix() - baseTime.Unix())

	for {
		prev := atomic.LoadUint32(&t.lastCounter)
		next := wallClock
		if next <= prev {
			next = prev + 1
		}
		if atomic.CompareAndSwapUint32(&t.lastCounter, prev, next) {
			return next
		}
	}
}

// Register a new key with the TPM for the given applicationParam.
// RegisterKey returns the KeyHandle or an error.
func (t *TPM) RegisterKey(applicationParam []byte) ([]byte, *big.Int, *big.Int, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	tpm, err := t.open()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("open tpm err: %w", err)
	}
	defer tpm.Close()

	randSeed := mustRand(seedSizeBytes)

	primaryTmpl := primaryKeyTmpl(randSeed, applicationParam, t.epoch)

	childTmpl := tpm2.Public{
		Type:    tpm2.AlgECC,
		NameAlg: tpm2.AlgSHA256,
		Attributes: tpm2.FlagFixedTPM | tpm2.FlagFixedParent |
			tpm2.FlagSensitiveDataOrigin | tpm2.FlagUserWithAuth |
			tpm2.FlagSign,
		ECCParameters: &tpm2.ECCParams{

			Sign: &tpm2.SigScheme{
				Alg:  tpm2.AlgECDSA,
				Hash: tpm2.AlgSHA256,
			},
			CurveID: tpm2.CurveNISTP256,
			Point: tpm2.ECPoint{
				XRaw: make([]byte, 32),
				YRaw: make([]byte, 32),
			},
		},
	}

	parentHandle, _, err := tpm2.CreatePrimary(tpm, tpm2.HandleOwner, tpm2.PCRSelection{}, "", "", primaryTmpl)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("CreatePrimary key err: %w", err)
	}

	defer tpm2.FlushContext(tpm, parentHandle)

	private, public, _, _, _, err := tpm2.CreateKey(tpm, parentHandle, tpm2.PCRSelection{}, "", "", childTmpl)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("CreateKey (child) err: %w", err)
	}

	var out bytes.Buffer
	enc := lencode.NewEncoder(&out, lencode.SeparatorOpt(separator))

	enc.Encode(private)
	enc.Encode(public)
	enc.Encode(randSeed)

	keyHandle, _, err := tpm2.Load(tpm, parentHandle, "", public, private)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("load child key err: %w", err)
	}

	defer tpm2.FlushContext(tpm, keyHandle)

	pub, _, _, err := tpm2.ReadPublic(tpm, keyHandle)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("read public key err: %w", err)
	}

	x := new(big.Int).SetBytes(pub.ECCParameters.Point.XRaw)
	y := new(big.Int).SetBytes(pub.ECCParameters.Point.YRaw)

	return wrapHandleV2(t.handleTagKey, applicationParam, out.Bytes()), x, y, nil
}

var handleV2Magic = []byte("TFH2")

func computeHandleTag(tagKey, applicationParam, rawHandle []byte) []byte {
	mac := hmac.New(sha256.New, tagKey)
	mac.Write(applicationParam)
	mac.Write(rawHandle)
	return mac.Sum(nil)[:16]
}

func wrapHandleV2(tagKey, applicationParam, rawHandle []byte) []byte {
	if len(tagKey) == 0 {
		return rawHandle
	}
	tag := computeHandleTag(tagKey, applicationParam, rawHandle)
	out := make([]byte, 0, len(handleV2Magic)+len(tag)+len(rawHandle))
	out = append(out, handleV2Magic...)
	out = append(out, tag...)
	out = append(out, rawHandle...)
	return out
}

func unwrapHandleV2(tagKey, applicationParam, keyHandle []byte) ([]byte, bool, error) {
	if !bytes.HasPrefix(keyHandle, handleV2Magic) {
		return keyHandle, false, nil
	}
	if len(keyHandle) <= len(handleV2Magic)+16 || len(tagKey) == 0 {
		return nil, true, fmt.Errorf("invalid key handle")
	}
	gotTag := keyHandle[len(handleV2Magic) : len(handleV2Magic)+16]
	rawHandle := keyHandle[len(handleV2Magic)+16:]
	wantTag := computeHandleTag(tagKey, applicationParam, rawHandle)
	if subtle.ConstantTimeCompare(gotTag, wantTag) != 1 {
		return nil, true, fmt.Errorf("invalid key handle")
	}
	return rawHandle, true, nil
}

func (t *TPM) SignASN1(keyHandle, applicationParam, digest []byte) ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	rawHandle, _, err := unwrapHandleV2(t.handleTagKey, applicationParam, keyHandle)
	if err != nil {
		return nil, err
	}

	dec := lencode.NewDecoder(bytes.NewReader(rawHandle), lencode.SeparatorOpt(separator))

	invalidHandleErr := fmt.Errorf("invalid key handle")

	private, err := dec.Decode()
	if err != nil {
		return nil, invalidHandleErr
	}

	public, err := dec.Decode()
	if err != nil {
		return nil, invalidHandleErr
	}

	seed, err := dec.Decode()
	if err != nil {
		return nil, invalidHandleErr
	}

	_, err = dec.Decode()
	if err != io.EOF {
		return nil, invalidHandleErr
	}

	tpm, err := t.open()
	if err != nil {
		return nil, fmt.Errorf("open tpm err: %w", err)
	}
	defer tpm.Close()

	srkTemplate := primaryKeyTmpl(seed, applicationParam, t.epoch)

	parentHandle, _, err := tpm2.CreatePrimary(tpm, tpm2.HandleOwner, tpm2.PCRSelection{}, "", "", srkTemplate)
	if err != nil {
		return nil, fmt.Errorf("CreatePrimary key err: %w", err)
	}

	defer tpm2.FlushContext(tpm, parentHandle)

	key, _, err := tpm2.Load(tpm, parentHandle, "", public, private)
	if err != nil {
		return nil, fmt.Errorf("Load err: %w", err)
	}

	defer tpm2.FlushContext(tpm, key)

	scheme := &tpm2.SigScheme{
		Alg:  tpm2.AlgECDSA,
		Hash: tpm2.AlgSHA256,
	}

	sig, err := tpm2.Sign(tpm, key, "", digest[:], nil, scheme)
	if err != nil {
		return nil, fmt.Errorf("sign err: %w", err)
	}

	var b cryptobyte.Builder
	b.AddASN1(asn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1BigInt(sig.ECC.R)
		b.AddASN1BigInt(sig.ECC.S)
	})

	return b.Bytes()
}

const cmdHMAC = tpmutil.Command(0x00000155)

func hmacPrimaryKeyTmpl(epoch []byte) tpm2.Public {
	h := sha256.New()
	h.Write([]byte("tpm-fido-hmac-secret-v1"))
	if len(epoch) > 0 {
		h.Write(epoch)
	}
	unique := h.Sum(nil)
	return tpm2.Public{
		Type:    tpm2.AlgKeyedHash,
		NameAlg: tpm2.AlgSHA256,
		Attributes: tpm2.FlagFixedTPM | tpm2.FlagFixedParent |
			tpm2.FlagSensitiveDataOrigin | tpm2.FlagUserWithAuth |
			tpm2.FlagSign,
		KeyedHashParameters: &tpm2.KeyedHashParams{
			Alg:    tpm2.AlgHMAC,
			Hash:   tpm2.AlgSHA256,
			Unique: unique[:],
		},
	}
}

func tpmHMAC(rw io.ReadWriter, handle tpmutil.Handle, data []byte) ([]byte, error) {
	resp, rc, err := tpmutil.RunCommand(
		rw,
		tpm2.TagSessions,
		cmdHMAC,
		handle,
		uint32(9),
		tpm2.HandlePasswordSession,
		tpmutil.U16Bytes(nil),
		byte(tpm2.AttrContinueSession),
		tpmutil.U16Bytes(nil),
		tpmutil.U16Bytes(data),
		tpm2.AlgSHA256,
	)
	if err != nil {
		return nil, err
	}
	if rc != tpmutil.RCSuccess {
		return nil, fmt.Errorf("TPM2_HMAC failed with response code 0x%08x", uint32(rc))
	}
	var paramSize uint32
	var outHMAC tpmutil.U16Bytes
	if _, err := tpmutil.Unpack(resp, &paramSize, &outHMAC); err != nil {
		return nil, fmt.Errorf("unpack TPM2_HMAC response: %w", err)
	}
	return []byte(outHMAC), nil
}

// HMACSecret derives per-credential hmac-secret output(s) using a
// non-exportable TPM keyed-hash primary key in the owner hierarchy.
func (t *TPM) HMACSecret(keyHandle, applicationParam []byte, userVerified bool, salt1, salt2 []byte) ([]byte, error) {
	if len(salt1) != 32 || (len(salt2) != 0 && len(salt2) != 32) {
		return nil, fmt.Errorf("invalid hmac-secret salt length")
	}

	h := sha256.New()
	h.Write([]byte("tpm-fido-hmac-secret-v1"))
	if userVerified {
		h.Write([]byte{1})
	} else {
		h.Write([]byte{0})
	}
	h.Write(applicationParam)
	h.Write(keyHandle)
	domainDigest := h.Sum(nil)

	t.mu.Lock()
	defer t.mu.Unlock()

	rw, err := t.open()
	if err != nil {
		return nil, fmt.Errorf("open tpm err: %w", err)
	}
	defer rw.Close()

	primaryHandle, _, _, _, _, _, err := tpm2.CreatePrimaryEx(rw, tpm2.HandleOwner, tpm2.PCRSelection{}, "", "", hmacPrimaryKeyTmpl(t.epoch))
	if err != nil {
		return nil, fmt.Errorf("CreatePrimary hmac key err: %w", err)
	}
	defer tpm2.FlushContext(rw, primaryHandle)

	credRandom, err := tpmHMAC(rw, primaryHandle, domainDigest)
	if err != nil {
		return nil, fmt.Errorf("TPM2_HMAC err: %w", err)
	}
	defer func() {
		for i := range credRandom {
			credRandom[i] = 0
		}
	}()

	out := make([]byte, 0, 64)
	mac1 := hmac.New(sha256.New, credRandom)
	mac1.Write(salt1)
	out = append(out, mac1.Sum(nil)...)

	if len(salt2) == 32 {
		mac2 := hmac.New(sha256.New, credRandom)
		mac2.Write(salt2)
		out = append(out, mac2.Sum(nil)...)
	}

	return out, nil
}

// Reset rotates the persisted TPM-mixed epoch and re-derives the handle tag
// key, cryptographically invalidating all previously issued credentials.
func (t *TPM) Reset() error {
	t.mu.Lock()
	defer t.mu.Unlock()

	newEpoch := mustRand(16)
	if t.epochPath != "" {
		if err := os.MkdirAll(filepath.Dir(t.epochPath), 0o700); err != nil {
			return fmt.Errorf("mkdir epoch dir: %w", err)
		}
		tmp := t.epochPath + ".tmp"
		if err := os.WriteFile(tmp, newEpoch, 0o600); err != nil {
			return fmt.Errorf("write epoch tmp: %w", err)
		}
		if err := os.Rename(tmp, t.epochPath); err != nil {
			return fmt.Errorf("rename epoch: %w", err)
		}
	}
	t.epoch = newEpoch

	rw, err := t.open()
	if err != nil {
		return fmt.Errorf("open tpm err: %w", err)
	}
	defer rw.Close()

	return t.initTagKeyLocked(rw)
}

// StorageKey derives a 32-byte epoch-independent key from the TPM owner
// hierarchy for encrypting local state files (residentstore, pinstore).
func (t *TPM) StorageKey() ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	rw, err := t.open()
	if err != nil {
		return nil, fmt.Errorf("open tpm err: %w", err)
	}
	defer rw.Close()

	primaryHandle, _, _, _, _, _, err := tpm2.CreatePrimaryEx(rw, tpm2.HandleOwner, tpm2.PCRSelection{}, "", "", hmacPrimaryKeyTmpl(nil))
	if err != nil {
		return nil, fmt.Errorf("CreatePrimary storage key err: %w", err)
	}
	defer tpm2.FlushContext(rw, primaryHandle)

	return tpmHMAC(rw, primaryHandle, []byte("tpm-fido-storage-key-v1"))
}

func mustRand(size int) []byte {
	b := make([]byte, size)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}

	return b
}
