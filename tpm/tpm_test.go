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
