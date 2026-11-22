package tpm

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpmutil"
)

type mockTPM struct {
	written bytes.Buffer
	resp    []byte
}

func (m *mockTPM) Write(p []byte) (int, error) {
	return m.written.Write(p)
}

func (m *mockTPM) Read(p []byte) (int, error) {
	n := copy(p, m.resp)
	m.resp = m.resp[n:]
	return n, nil
}

func TestTpmHMACWireFormat(t *testing.T) {
	wantDigest := bytes.Repeat([]byte{0x5A}, 32)
	body, err := tpmutil.Pack(uint32(0), tpmutil.U16Bytes(wantDigest))
	if err != nil {
		t.Fatal(err)
	}
	hdr, err := tpmutil.Pack(tpm2.TagSessions, uint32(10+len(body)), uint32(tpmutil.RCSuccess))
	if err != nil {
		t.Fatal(err)
	}

	rw := &mockTPM{resp: append(hdr, body...)}
	got, err := tpmHMAC(rw, tpmutil.Handle(0x80000001), []byte("test-data"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, wantDigest) {
		t.Fatalf("got digest %x, want %x", got, wantDigest)
	}

	req := rw.written.Bytes()
	if gotTag := binary.BigEndian.Uint16(req[0:2]); gotTag != uint16(tpm2.TagSessions) {
		t.Errorf("got tag 0x%04x, want 0x%04x", gotTag, uint16(tpm2.TagSessions))
	}
	if gotCmd := binary.BigEndian.Uint32(req[6:10]); gotCmd != uint32(cmdHMAC) {
		t.Errorf("got cmd 0x%08x, want 0x%08x", gotCmd, uint32(cmdHMAC))
	}
}

func TestHandleV2WrapUnwrapAndFastReject(t *testing.T) {
	tagKey := bytes.Repeat([]byte{0x11}, 32)
	appParam := bytes.Repeat([]byte{0x22}, 32)
	otherApp := bytes.Repeat([]byte{0x33}, 32)
	raw := []byte("raw-lencode-handle-payload")

	wrapped := wrapHandleV2(tagKey, appParam, raw)
	got, isV2, err := unwrapHandleV2(tagKey, appParam, wrapped)
	if err != nil || !isV2 || !bytes.Equal(got, raw) {
		t.Fatalf("expected valid v2 unwrap, got isV2=%v err=%v", isV2, err)
	}

	// Wrong RP hash must fail.
	if _, _, err := unwrapHandleV2(tagKey, otherApp, wrapped); err == nil {
		t.Fatal("expected wrong applicationParam to fail v2 tag check")
	}

	// Tampered handle must fail.
	tampered := append([]byte(nil), wrapped...)
	tampered[len(tampered)-1] ^= 0xff
	if _, _, err := unwrapHandleV2(tagKey, appParam, tampered); err == nil {
		t.Fatal("expected tampered handle to fail v2 tag check")
	}

	// Legacy handle (no TFH2 prefix) passes through with isV2=false.
	gotLegacy, isV2, err := unwrapHandleV2(tagKey, appParam, raw)
	if err != nil || isV2 || !bytes.Equal(gotLegacy, raw) {
		t.Fatalf("expected legacy handle passthrough, got isV2=%v err=%v", isV2, err)
	}
}

func TestEpochMixingInPrimaryKeyTmpl(t *testing.T) {
	seed := bytes.Repeat([]byte{0xAA}, 20)
	app := bytes.Repeat([]byte{0xBB}, 32)
	tEmpty := primaryKeyTmpl(seed, app, nil)
	tEpoch := primaryKeyTmpl(seed, app, []byte("epoch-1"))
	if bytes.Equal(tEmpty.ECCParameters.Point.XRaw, tEpoch.ECCParameters.Point.XRaw) {
		t.Fatal("expected non-empty epoch to change primaryKeyTmpl unique point")
	}
}
