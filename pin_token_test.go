package main

import (
	"testing"
	"time"

	"github.com/psanford/tpm-fido/ctap2"
	"github.com/psanford/tpm-fido/pinprotocol"
)

func TestVerifyPinTokenScopingAndExpiry(t *testing.T) {
	s := &server{}
	tok := []byte("0123456789abcdef0123456789abcdef")
	msg := []byte("client-data-hash-or-credmgmt-msg")
	mac := pinprotocol.Authenticate(tok, msg)

	// Legacy token: all supported permissions, no RP ID restriction.
	s.setPinToken(tok, pinprotocol.ProtocolOne, ctap2.PermSupportedMask, "")
	if !s.verifyPinToken(pinprotocol.ProtocolOne, msg, mac, ctap2.PermMakeCredential, "example.com") {
		t.Fatal("expected legacy token to allow PermMakeCredential")
	}
	if !s.verifyPinToken(pinprotocol.ProtocolOne, msg, mac, ctap2.PermGetAssertion, "other.com") {
		t.Fatal("expected legacy token to allow PermGetAssertion")
	}
	if !s.verifyPinToken(pinprotocol.ProtocolOne, msg, mac, ctap2.PermCredentialManagement, "") {
		t.Fatal("expected legacy token to allow PermCredentialManagement")
	}

	// Permission-scoped + RP-bound token.
	s.setPinToken(tok, pinprotocol.ProtocolOne, ctap2.PermGetAssertion, "example.com")
	if !s.verifyPinToken(pinprotocol.ProtocolOne, msg, mac, ctap2.PermGetAssertion, "example.com") {
		t.Fatal("expected matching permission and rpID to verify")
	}
	if s.verifyPinToken(pinprotocol.ProtocolOne, msg, mac, ctap2.PermMakeCredential, "example.com") {
		t.Fatal("expected disallowed permission to fail")
	}
	if s.verifyPinToken(pinprotocol.ProtocolOne, msg, mac, ctap2.PermGetAssertion, "evil.com") {
		t.Fatal("expected mismatched rpID to fail")
	}
	if s.verifyPinToken(pinprotocol.ProtocolTwo, msg, mac, ctap2.PermGetAssertion, "example.com") {
		t.Fatal("expected cross-protocol verification to fail")
	}

	// Protocol Two token (32-byte HMAC).
	mac2 := pinprotocol.AuthenticateForProtocol(pinprotocol.ProtocolTwo, tok, msg)
	s.setPinToken(tok, pinprotocol.ProtocolTwo, ctap2.PermGetAssertion, "example.com")
	if !s.verifyPinToken(pinprotocol.ProtocolTwo, msg, mac2, ctap2.PermGetAssertion, "example.com") {
		t.Fatal("expected Protocol 2 token to verify")
	}

	// Invalid HMAC.
	badMac := append([]byte(nil), mac...)
	badMac[0] ^= 0xff
	if s.verifyPinToken(pinprotocol.ProtocolOne, msg, badMac, ctap2.PermGetAssertion, "example.com") {
		t.Fatal("expected invalid HMAC to fail")
	}

	// Expired token.
	s.pinTokenMu.Lock()
	s.pinToken.expiresAt = time.Now().Add(-time.Second)
	s.pinTokenMu.Unlock()
	if s.verifyPinToken(pinprotocol.ProtocolTwo, msg, mac2, ctap2.PermGetAssertion, "example.com") {
		t.Fatal("expected expired token to fail")
	}

	// Cleared token.
	s.setPinToken(tok, pinprotocol.ProtocolOne, ctap2.PermSupportedMask, "")
	s.clearPinToken()
	if s.verifyPinToken(pinprotocol.ProtocolOne, msg, mac, ctap2.PermGetAssertion, "example.com") {
		t.Fatal("expected cleared token to fail")
	}
}
