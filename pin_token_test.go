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
	s.setPinToken(tok, pinprotocol.ProtocolOne, ctap2.PermSupportedMask, "", false)
	if ok, _ := s.verifyPinToken(pinprotocol.ProtocolOne, msg, mac, ctap2.PermMakeCredential, "example.com", true); !ok {
		t.Fatal("expected legacy token to allow PermMakeCredential")
	}
	if ok, _ := s.verifyPinToken(pinprotocol.ProtocolOne, msg, mac, ctap2.PermGetAssertion, "other.com", true); !ok {
		t.Fatal("expected legacy token to allow PermGetAssertion")
	}
	if ok, _ := s.verifyPinToken(pinprotocol.ProtocolOne, msg, mac, ctap2.PermCredentialManagement, "", false); !ok {
		t.Fatal("expected legacy token to allow PermCredentialManagement")
	}

	// Permission-scoped + RP-bound token.
	s.setPinToken(tok, pinprotocol.ProtocolOne, ctap2.PermGetAssertion, "example.com", false)
	if ok, up := s.verifyPinToken(pinprotocol.ProtocolOne, msg, mac, ctap2.PermGetAssertion, "example.com", true); !ok || up {
		t.Fatalf("expected matching permission/rpID with up=false, got ok=%v up=%v", ok, up)
	}
	if ok, _ := s.verifyPinToken(pinprotocol.ProtocolOne, msg, mac, ctap2.PermMakeCredential, "example.com", true); ok {
		t.Fatal("expected disallowed permission to fail")
	}
	if ok, _ := s.verifyPinToken(pinprotocol.ProtocolOne, msg, mac, ctap2.PermGetAssertion, "evil.com", true); ok {
		t.Fatal("expected mismatched rpID to fail")
	}
	if ok, _ := s.verifyPinToken(pinprotocol.ProtocolTwo, msg, mac, ctap2.PermGetAssertion, "example.com", true); ok {
		t.Fatal("expected cross-protocol verification to fail")
	}

	// Internal UV token: silent probe (consumeUP=false) does NOT burn UP,
	// first real use (consumeUP=true) satisfies UP, second does not.
	s.setPinToken(tok, pinprotocol.ProtocolTwo, ctap2.PermMakeCredential, "example.com", true)
	mac2 := pinprotocol.AuthenticateForProtocol(pinprotocol.ProtocolTwo, tok, msg)
	if ok, up := s.verifyPinToken(pinprotocol.ProtocolTwo, msg, mac2, ctap2.PermMakeCredential, "example.com", false); !ok || up {
		t.Fatalf("expected silent probe not to consume UP, got ok=%v up=%v", ok, up)
	}
	if ok, up := s.verifyPinToken(pinprotocol.ProtocolTwo, msg, mac2, ctap2.PermMakeCredential, "example.com", true); !ok || !up {
		t.Fatalf("expected first internal UV use to satisfy UP, got ok=%v up=%v", ok, up)
	}
	if ok, up := s.verifyPinToken(pinprotocol.ProtocolTwo, msg, mac2, ctap2.PermMakeCredential, "example.com", true); !ok || up {
		t.Fatalf("expected second internal UV use not to re-satisfy UP, got ok=%v up=%v", ok, up)
	}

	// Invalid HMAC.
	badMac := append([]byte(nil), mac...)
	badMac[0] ^= 0xff
	if ok, _ := s.verifyPinToken(pinprotocol.ProtocolOne, msg, badMac, ctap2.PermGetAssertion, "example.com", true); ok {
		t.Fatal("expected invalid HMAC to fail")
	}

	// Expired token.
	s.pinTokenMu.Lock()
	s.pinToken.expiresAt = time.Now().Add(-time.Second)
	s.pinTokenMu.Unlock()
	if ok, _ := s.verifyPinToken(pinprotocol.ProtocolTwo, msg, mac2, ctap2.PermMakeCredential, "example.com", true); ok {
		t.Fatal("expected expired token to fail")
	}

	// Cleared token.
	s.setPinToken(tok, pinprotocol.ProtocolOne, ctap2.PermSupportedMask, "", false)
	s.clearPinToken()
	if ok, _ := s.verifyPinToken(pinprotocol.ProtocolOne, msg, mac, ctap2.PermGetAssertion, "example.com", true); ok {
		t.Fatal("expected cleared token to fail")
	}
}
