package ctap2

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

func TestBuildAuthDataFlags(t *testing.T) {
	cases := []struct {
		name               string
		up, uv             bool
		wantUP, wantUV, at bool
	}{
		{"none", false, false, false, false, false},
		{"up only", true, false, true, false, false},
		{"up and uv", true, true, true, true, false},
		{"uv without up", false, true, false, true, false},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			authData, err := BuildAuthData("example.com", c.up, c.uv, 1, nil, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(authData) != 37 {
				t.Fatalf("expected 37 byte authData with no attested cred data, got %d", len(authData))
			}
			flags := authData[32]
			gotUP := flags&flagUP != 0
			gotUV := flags&flagUV != 0
			gotAT := flags&flagAT != 0
			if gotUP != c.wantUP {
				t.Errorf("UP flag: got %v want %v", gotUP, c.wantUP)
			}
			if gotUV != c.wantUV {
				t.Errorf("UV flag: got %v want %v", gotUV, c.wantUV)
			}
			if gotAT != false {
				t.Errorf("AT flag should be unset with nil credID, got %v", gotAT)
			}
		})
	}
}

func TestBuildAuthDataWithAttestedCredData(t *testing.T) {
	credID := []byte("some-cred-id")
	x := bytes.Repeat([]byte{0xAA}, 32)
	y := bytes.Repeat([]byte{0xBB}, 32)

	authData, err := BuildAuthData("example.com", true, true, 5, credID, x, y)
	if err != nil {
		t.Fatal(err)
	}

	flags := authData[32]
	if flags&flagAT == 0 {
		t.Fatal("expected AT flag to be set when credID is provided")
	}

	rpIDHash := authData[:32]
	wantHash := sha256.Sum256([]byte("example.com"))
	if !bytes.Equal(rpIDHash, wantHash[:]) {
		t.Fatal("rpIdHash mismatch")
	}

	aaguid := authData[37:53]
	if !bytes.Equal(aaguid, AAGUID[:]) {
		t.Fatal("AAGUID mismatch")
	}

	credIDLen := int(authData[53])<<8 | int(authData[54])
	if credIDLen != len(credID) {
		t.Fatalf("credIDLen mismatch: got %d want %d", credIDLen, len(credID))
	}
	gotCredID := authData[55 : 55+credIDLen]
	if !bytes.Equal(gotCredID, credID) {
		t.Fatal("credID mismatch")
	}
}

func TestPad32(t *testing.T) {
	cases := []struct {
		name string
		in   []byte
		want int
	}{
		{"short", []byte{1, 2, 3}, 32},
		{"exact", bytes.Repeat([]byte{1}, 32), 32},
		{"long", bytes.Repeat([]byte{1}, 40), 32},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := pad32(c.in)
			if len(got) != c.want {
				t.Fatalf("got len %d want %d", len(got), c.want)
			}
		})
	}

	// short input is left-padded with zeros, value preserved at the end
	got := pad32([]byte{0xAA, 0xBB})
	if got[30] != 0xAA || got[31] != 0xBB {
		t.Fatalf("expected value preserved at end of padding, got %x", got)
	}
	for _, b := range got[:30] {
		if b != 0 {
			t.Fatalf("expected leading zero padding, got %x", got)
		}
	}

	// long input is truncated to the low 32 bytes
	long := append(bytes.Repeat([]byte{0xFF}, 8), bytes.Repeat([]byte{0x11}, 32)...)
	got = pad32(long)
	if !bytes.Equal(got, bytes.Repeat([]byte{0x11}, 32)) {
		t.Fatalf("expected truncation to low 32 bytes, got %x", got)
	}
}

func TestDecodeMakeCredentialRequestValidation(t *testing.T) {
	valid := makeCredentialCbor{
		ClientDataHash: bytes.Repeat([]byte{1}, 32),
		RP:             rpEntity{ID: "example.com", Name: "Example"},
		User:           userEntity{ID: []byte("user1"), Name: "alice"},
	}
	body, err := cbor.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	req, err := DecodeMakeCredentialRequest(body)
	if err != nil {
		t.Fatal(err)
	}
	if req.RP.ID != "example.com" {
		t.Fatalf("unexpected RP.ID: %s", req.RP.ID)
	}

	badHash := valid
	badHash.ClientDataHash = []byte{1, 2, 3}
	body, _ = cbor.Marshal(badHash)
	if _, err := DecodeMakeCredentialRequest(body); err == nil {
		t.Fatal("expected error for invalid clientDataHash length")
	}

	noRPID := valid
	noRPID.RP = rpEntity{ID: "", Name: "Example"}
	body, _ = cbor.Marshal(noRPID)
	if _, err := DecodeMakeCredentialRequest(body); err == nil {
		t.Fatal("expected error for missing rp.id")
	}
}

func TestDecodeMakeCredentialRequestOptions(t *testing.T) {
	req := makeCredentialCbor{
		ClientDataHash: bytes.Repeat([]byte{1}, 32),
		RP:             rpEntity{ID: "example.com"},
		User:           userEntity{ID: []byte("user1")},
		Options:        map[string]bool{"rk": true, "uv": true},
	}
	body, err := cbor.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeMakeCredentialRequest(body)
	if err != nil {
		t.Fatal(err)
	}
	if !decoded.ResidentKey {
		t.Fatal("expected ResidentKey=true from rk option")
	}
	if !decoded.UserVerification {
		t.Fatal("expected UserVerification=true from uv option")
	}
}

func TestDecodeGetAssertionRequestDefaults(t *testing.T) {
	req := getAssertionCbor{
		RPID:           "example.com",
		ClientDataHash: bytes.Repeat([]byte{2}, 32),
	}
	body, err := cbor.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeGetAssertionRequest(body)
	if err != nil {
		t.Fatal(err)
	}
	if !decoded.UserPresence {
		t.Fatal("expected UserPresence to default to true")
	}
	if len(decoded.AllowList) != 0 {
		t.Fatalf("expected empty AllowList, got %d", len(decoded.AllowList))
	}
}

func TestDecodeGetAssertionRequestAllowListAndOptions(t *testing.T) {
	req := getAssertionCbor{
		RPID:           "example.com",
		ClientDataHash: bytes.Repeat([]byte{2}, 32),
		AllowList: []credDescriptor{
			{Type: "public-key", ID: []byte("cred-a")},
			{Type: "public-key", ID: []byte("cred-b")},
		},
		Options: map[string]bool{"up": false, "uv": true},
	}
	body, err := cbor.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeGetAssertionRequest(body)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.UserPresence {
		t.Fatal("expected UserPresence=false when up option explicitly false")
	}
	if !decoded.UserVerification {
		t.Fatal("expected UserVerification=true from uv option")
	}
	if len(decoded.AllowList) != 2 {
		t.Fatalf("expected 2 allowList entries, got %d", len(decoded.AllowList))
	}
	if string(decoded.AllowList[0]) != "cred-a" || string(decoded.AllowList[1]) != "cred-b" {
		t.Fatalf("allowList order/content mismatch: %v", decoded.AllowList)
	}
}

func TestDecodeMakeCredentialRequestPinUvAuthParam(t *testing.T) {
	req := makeCredentialCbor{
		ClientDataHash:    bytes.Repeat([]byte{1}, 32),
		RP:                rpEntity{ID: "example.com"},
		User:              userEntity{ID: []byte("user1")},
		PinUvAuthParam:    []byte("16-byte-hmac-tag"),
		PinUvAuthProtocol: 1,
	}
	body, err := cbor.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeMakeCredentialRequest(body)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded.PinUvAuthParam, []byte("16-byte-hmac-tag")) {
		t.Fatalf("PinUvAuthParam not decoded: %x", decoded.PinUvAuthParam)
	}
	if decoded.PinUvAuthProtocol != 1 {
		t.Fatalf("PinUvAuthProtocol not decoded: %d", decoded.PinUvAuthProtocol)
	}
}

func TestDecodeGetAssertionRequestPinUvAuthParam(t *testing.T) {
	req := getAssertionCbor{
		RPID:              "example.com",
		ClientDataHash:    bytes.Repeat([]byte{2}, 32),
		PinUvAuthParam:    []byte("16-byte-hmac-tag"),
		PinUvAuthProtocol: 1,
	}
	body, err := cbor.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeGetAssertionRequest(body)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(decoded.PinUvAuthParam, []byte("16-byte-hmac-tag")) {
		t.Fatalf("PinUvAuthParam not decoded: %x", decoded.PinUvAuthParam)
	}
	if decoded.PinUvAuthProtocol != 1 {
		t.Fatalf("PinUvAuthProtocol not decoded: %d", decoded.PinUvAuthProtocol)
	}
}

func TestEncodeClientPINRetriesResponse(t *testing.T) {
	body, err := EncodeClientPINRetriesResponse(5)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		PinRetries int `cbor:"3,keyasint"`
	}
	if err := cbor.Unmarshal(body, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.PinRetries != 5 {
		t.Fatalf("expected pinRetries=5, got %d", decoded.PinRetries)
	}
}

func TestEncodeClientPINUVRetriesResponse(t *testing.T) {
	body, err := EncodeClientPINUVRetriesResponse(7)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		UVRetries int `cbor:"5,keyasint"`
	}
	if err := cbor.Unmarshal(body, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.UVRetries != 7 {
		t.Fatalf("expected uvRetries=7, got %d", decoded.UVRetries)
	}
}

// getInfoOptions decodes just the options map + versions from a getInfo
// response so we can assert what's advertised.
func decodeGetInfo(t *testing.T, body []byte) (map[string]bool, []string) {
	t.Helper()
	var decoded struct {
		Versions []string        `cbor:"1,keyasint"`
		Options  map[string]bool `cbor:"4,keyasint"`
	}
	if err := cbor.Unmarshal(body, &decoded); err != nil {
		t.Fatal(err)
	}
	return decoded.Options, decoded.Versions
}

func hasVersion(vs []string, want string) bool {
	for _, v := range vs {
		if v == want {
			return true
		}
	}
	return false
}

func TestEncodeGetInfoInternalUVGating(t *testing.T) {
	// Hello mode requires BOTH the toggle on AND a PIN set.
	cases := []struct {
		name              string
		pinSet, internal  bool
		wantUV, want2_1   bool
	}{
		{"no-pin-toggle-off", false, false, false, false},
		{"no-pin-toggle-on", false, true, false, false},
		{"pin-toggle-off", true, false, false, false},
		{"pin-toggle-on", true, true, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body, err := EncodeGetInfoResponse(tc.pinSet, tc.internal)
			if err != nil {
				t.Fatal(err)
			}
			opts, versions := decodeGetInfo(t, body)

			if got := opts["uv"]; got != tc.wantUV {
				t.Errorf("uv=%t, want %t", got, tc.wantUV)
			}
			if got := opts["pinUvAuthToken"]; got != tc.wantUV {
				t.Errorf("pinUvAuthToken=%t, want %t", got, tc.wantUV)
			}
			if got := hasVersion(versions, "FIDO_2_1"); got != tc.want2_1 {
				t.Errorf("FIDO_2_1 advertised=%t, want %t", got, tc.want2_1)
			}
			// clientPin option always tracks the PIN-set state regardless.
			if got := opts["clientPin"]; got != tc.pinSet {
				t.Errorf("clientPin=%t, want %t", got, tc.pinSet)
			}
		})
	}
}

func TestDecodeClientPINRequestPermissionsAndRpID(t *testing.T) {
	req := clientPINCbor{
		PinUvAuthProtocol: 1,
		SubCommand:        ClientPINSubGetUvToken,
		Permissions:       0x01,
		RpID:              "example.com",
	}
	body, err := cbor.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeClientPINRequest(body)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.Permissions != 0x01 {
		t.Errorf("permissions=%d, want 1", decoded.Permissions)
	}
	if decoded.RpID != "example.com" {
		t.Errorf("rpID=%q, want example.com", decoded.RpID)
	}
}

func TestDecodeGetAssertionRequestValidation(t *testing.T) {
	if _, err := DecodeGetAssertionRequest([]byte{0xA0}); err == nil {
		t.Fatal("expected error for missing rpId")
	}

	badHash := getAssertionCbor{RPID: "example.com", ClientDataHash: []byte{1}}
	body, _ := cbor.Marshal(badHash)
	if _, err := DecodeGetAssertionRequest(body); err == nil {
		t.Fatal("expected error for invalid clientDataHash length")
	}
}

func TestEncodeGetAssertionResponseNumberOfCredentials(t *testing.T) {
	credID := []byte("cred1")
	authData := []byte("authdata")
	sig := []byte("sig")
	userID := []byte("uid1")

	// Single credential: numberOfCredentials should be omitted
	data1, err := EncodeGetAssertionResponse(credID, authData, sig, userID, "user1", "User One", 1)
	if err != nil {
		t.Fatal(err)
	}
	var resp1 map[int]cbor.RawMessage
	if err := cbor.Unmarshal(data1, &resp1); err != nil {
		t.Fatal(err)
	}
	if _, exists := resp1[5]; exists {
		t.Errorf("expected field 5 (numberOfCredentials) to be omitted for single cred, but found it")
	}

	// Multiple credentials: numberOfCredentials = 3
	data2, err := EncodeGetAssertionResponse(credID, authData, sig, userID, "user1", "User One", 3)
	if err != nil {
		t.Fatal(err)
	}
	var resp2 map[int]cbor.RawMessage
	if err := cbor.Unmarshal(data2, &resp2); err != nil {
		t.Fatal(err)
	}
	rawNum, exists := resp2[5]
	if !exists {
		t.Fatal("expected field 5 (numberOfCredentials) to be present for multiple creds")
	}
	var num int
	if err := cbor.Unmarshal(rawNum, &num); err != nil {
		t.Fatal(err)
	}
	if num != 3 {
		t.Errorf("got numberOfCredentials = %d, want 3", num)
	}
}

func TestEncodeEnumerateCredentialResponseDisplayName(t *testing.T) {
	dataWith, err := EncodeEnumerateCredentialResponse([]byte("cred1"), []byte("uid1"), "alice", "Alice Smith", CredProtectUVRequired, 1, true)
	if err != nil {
		t.Fatal(err)
	}
	var decodedWith struct {
		User        userEntity `cbor:"6,keyasint"`
		CredProtect int        `cbor:"10,keyasint"`
	}
	if err := cbor.Unmarshal(dataWith, &decodedWith); err != nil {
		t.Fatal(err)
	}
	if decodedWith.User.DisplayName != "Alice Smith" {
		t.Errorf("got DisplayName=%q, want %q", decodedWith.User.DisplayName, "Alice Smith")
	}
	if decodedWith.CredProtect != CredProtectUVRequired {
		t.Errorf("got CredProtect=%d, want %d", decodedWith.CredProtect, CredProtectUVRequired)
	}

	dataWithout, err := EncodeEnumerateCredentialResponse([]byte("cred1"), []byte("uid1"), "alice", "", 0, 1, true)
	if err != nil {
		t.Fatal(err)
	}
	var rawWithout struct {
		User        map[string]interface{} `cbor:"6,keyasint"`
		CredProtect *int                   `cbor:"10,keyasint"`
	}
	if err := cbor.Unmarshal(dataWithout, &rawWithout); err != nil {
		t.Fatal(err)
	}
	if _, exists := rawWithout.User["displayName"]; exists {
		t.Errorf("expected displayName to be omitted when empty")
	}
	if rawWithout.CredProtect != nil {
		t.Errorf("expected credProtect to be omitted when 0")
	}
}

func TestEncodeGetInfoAdvertisesHmacSecret(t *testing.T) {
	body, err := EncodeGetInfoResponse(true, false)
	if err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Extensions []string        `cbor:"2,keyasint"`
		Options    map[string]bool `cbor:"4,keyasint"`
	}
	if err := cbor.Unmarshal(body, &decoded); err != nil {
		t.Fatal(err)
	}
	want := []string{"credBlob", "credProtect", "hmac-secret", "largeBlobKey", "minPinLength"}
	if len(decoded.Extensions) != len(want) {
		t.Fatalf("got Extensions=%v, want %v", decoded.Extensions, want)
	}
	for i, w := range want {
		if decoded.Extensions[i] != w {
			t.Fatalf("Extensions[%d]=%q, want %q", i, decoded.Extensions[i], w)
		}
	}
	if !decoded.Options["largeBlobs"] {
		t.Fatal("expected largeBlobs=true in getInfo options")
	}
}

func TestBuildAuthDataWithExtensions(t *testing.T) {
	authData, err := BuildAuthDataWithExtensions("example.com", true, true, 7, nil, nil, nil, map[string]interface{}{
		"hmac-secret": true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if authData[32]&flagED == 0 {
		t.Fatalf("expected flagED (0x80) to be set, got flags=0x%02x", authData[32])
	}
	var ext map[string]bool
	if err := cbor.Unmarshal(authData[37:], &ext); err != nil {
		t.Fatalf("unmarshal authData extensions: %v", err)
	}
	if !ext["hmac-secret"] {
		t.Fatalf("expected hmac-secret=true in authData extensions, got %v", ext)
	}
}

func TestDecodeMakeCredentialHmacSecret(t *testing.T) {
	req := makeCredentialCbor{
		ClientDataHash: bytes.Repeat([]byte{1}, 32),
		RP:             rpEntity{ID: "example.com"},
		User:           userEntity{ID: []byte("user1")},
		Extensions:     map[string]interface{}{"hmac-secret": true},
	}
	body, err := cbor.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeMakeCredentialRequest(body)
	if err != nil {
		t.Fatal(err)
	}
	if !decoded.HmacSecret {
		t.Fatal("expected HmacSecret=true")
	}
}

func TestDecodeGetAssertionHmacSecret(t *testing.T) {
	hsMap := map[int]interface{}{
		1: coseKeyPub{Kty: 2, Alg: -25, Crv: 1, X: bytes.Repeat([]byte{0x11}, 32), Y: bytes.Repeat([]byte{0x22}, 32)},
		2: bytes.Repeat([]byte{0x33}, 32),
		3: bytes.Repeat([]byte{0x44}, 16),
	}
	rawHS, err := cbor.Marshal(hsMap)
	if err != nil {
		t.Fatal(err)
	}
	req := getAssertionCbor{
		RPID:           "example.com",
		ClientDataHash: bytes.Repeat([]byte{2}, 32),
		Extensions:     map[string]cbor.RawMessage{"hmac-secret": rawHS},
	}
	body, err := cbor.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeGetAssertionRequest(body)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.HmacSecret == nil {
		t.Fatal("expected HmacSecret to be decoded")
	}
	if decoded.HmacSecret.PinUvAuthProtocol != 1 {
		t.Errorf("expected default PinUvAuthProtocol=1, got %d", decoded.HmacSecret.PinUvAuthProtocol)
	}
	if len(decoded.HmacSecret.SaltEnc) != 32 || len(decoded.HmacSecret.SaltAuth) != 16 {
		t.Errorf("unexpected salt lengths: enc=%d auth=%d", len(decoded.HmacSecret.SaltEnc), len(decoded.HmacSecret.SaltAuth))
	}
}

func TestDecodeMakeCredentialCredProtect(t *testing.T) {
	cases := []struct {
		name string
		ext  map[string]interface{}
		want int
	}{
		{"omitted", nil, 0},
		{"level1", map[string]interface{}{"credProtect": 1}, 1},
		{"level2", map[string]interface{}{"credProtect": 2}, 2},
		{"level3", map[string]interface{}{"credProtect": 3}, 3},
		{"invalid_zero", map[string]interface{}{"credProtect": 0}, -1},
		{"invalid_four", map[string]interface{}{"credProtect": 4}, -1},
		{"invalid_type", map[string]interface{}{"credProtect": "high"}, -1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := makeCredentialCbor{
				ClientDataHash: bytes.Repeat([]byte{1}, 32),
				RP:             rpEntity{ID: "example.com"},
				User:           userEntity{ID: []byte("user1")},
				Extensions:     tc.ext,
			}
			body, err := cbor.Marshal(req)
			if err != nil {
				t.Fatal(err)
			}
			decoded, err := DecodeMakeCredentialRequest(body)
			if err != nil {
				t.Fatal(err)
			}
			if decoded.CredProtect != tc.want {
				t.Errorf("got CredProtect=%d, want %d", decoded.CredProtect, tc.want)
			}
		})
	}
}

func TestDecodeLargeBlobsAndExtensions(t *testing.T) {
	mc := makeCredentialCbor{
		ClientDataHash: bytes.Repeat([]byte{1}, 32),
		RP:             rpEntity{ID: "example.com"},
		User:           userEntity{ID: []byte("user1")},
		Extensions: map[string]interface{}{
			"credBlob":     []byte("tenant-123"),
			"minPinLength": true,
			"largeBlobKey": true,
		},
	}
	mcBody, _ := cbor.Marshal(mc)
	decMC, err := DecodeMakeCredentialRequest(mcBody)
	if err != nil {
		t.Fatal(err)
	}
	if !decMC.HasCredBlob || string(decMC.CredBlob) != "tenant-123" || !decMC.MinPinLength || !decMC.LargeBlobKey {
		t.Fatalf("unexpected decoded MakeCredential extensions: %+v", decMC)
	}

	lbReq, _ := cbor.Marshal(LargeBlobsRequest{Get: 64, Offset: 0})
	decLB, err := DecodeLargeBlobsRequest(lbReq)
	if err != nil {
		t.Fatal(err)
	}
	if decLB.Get != 64 || decLB.Offset != 0 {
		t.Fatalf("unexpected decoded LargeBlobsRequest: %+v", decLB)
	}

	msg := LargeBlobsAuthMessage(0, []byte{0x80})
	if len(msg) != 70 {
		t.Fatalf("expected 70-byte LargeBlobsAuthMessage, got %d", len(msg))
	}
}
