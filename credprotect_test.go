package main

import (
	"testing"

	"github.com/psanford/tpm-fido/ctap2"
	"github.com/psanford/tpm-fido/residentstore"
)

func TestIsAllowedByCredProtect(t *testing.T) {
	cases := []struct {
		cp       int
		allow    bool
		uv       bool
		expected bool
	}{
		{0, false, false, true},
		{ctap2.CredProtectUVOptional, false, false, true},
		{ctap2.CredProtectUVOptionalWithCredentialIDList, false, false, false},
		{ctap2.CredProtectUVOptionalWithCredentialIDList, true, false, true},
		{ctap2.CredProtectUVOptionalWithCredentialIDList, false, true, true},
		{ctap2.CredProtectUVRequired, false, false, false},
		{ctap2.CredProtectUVRequired, true, false, false},
		{ctap2.CredProtectUVRequired, true, true, true},
		{ctap2.CredProtectUVRequired, false, true, true},
	}
	for _, tc := range cases {
		if got := isAllowedByCredProtect(tc.cp, tc.allow, tc.uv); got != tc.expected {
			t.Errorf("cp=%d allow=%v uv=%v: got %v, want %v", tc.cp, tc.allow, tc.uv, got, tc.expected)
		}
	}
}

func TestFilterCredentialsByCredProtect(t *testing.T) {
	creds := []residentstore.Credential{
		{UserName: "default", CredProtect: 0},
		{UserName: "level1", CredProtect: ctap2.CredProtectUVOptional},
		{UserName: "level2", CredProtect: ctap2.CredProtectUVOptionalWithCredentialIDList},
		{UserName: "level3", CredProtect: ctap2.CredProtectUVRequired},
	}

	noUV := filterCredentialsByCredProtect(creds, false)
	if len(noUV) != 2 || noUV[0].UserName != "default" || noUV[1].UserName != "level1" {
		t.Fatalf("unexpected no-UV filtered creds: %+v", noUV)
	}

	withUV := filterCredentialsByCredProtect(creds, true)
	if len(withUV) != 4 {
		t.Fatalf("expected all 4 creds with UV, got %d", len(withUV))
	}
}
