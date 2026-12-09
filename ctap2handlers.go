package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"log"
	"time"

	"github.com/psanford/tpm-fido/attestation"
	"github.com/psanford/tpm-fido/ctap2"
	"github.com/psanford/tpm-fido/fidohid"
	"github.com/psanford/tpm-fido/pinprotocol"
	"github.com/psanford/tpm-fido/residentstore"
	"github.com/psanford/tpm-fido/uvmethod"
)

func (s *server) handleCbor(parentCtx context.Context, token *fidohid.SoftToken, evt fidohid.AuthEvent) {
	s.cborRateLimit.Wait()

	if len(evt.Cbor) == 0 {
		log.Printf("empty cbor message")
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}

	cmd := evt.Cbor[0]
	body := evt.Cbor[1:]

	switch cmd {
	case ctap2.CmdGetInfo:
		internalUV := s.uvcfg.InternalUV()
		log.Printf("got CTAP2 authenticatorGetInfo (internalUV=%t)", internalUV)
		resp, err := ctap2.EncodeGetInfoResponse(s.pins.IsSet(), internalUV)
		if err != nil {
			log.Printf("encode getInfo response err: %s", err)
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
			return
		}
		token.WriteCborResponse(parentCtx, evt, resp, ctap2.StatusSuccess)

	case ctap2.CmdMakeCredential:
		s.handleMakeCredential(parentCtx, token, evt, body)

	case ctap2.CmdGetAssertion:
		s.handleGetAssertion(parentCtx, token, evt, body)

	case ctap2.CmdGetNextAssertion:
		s.handleGetNextAssertion(parentCtx, token, evt)

	case ctap2.CmdCredentialManagement, ctap2.CmdCredentialManagementPreview:
		s.handleCredentialManagement(parentCtx, token, evt, body)

	case ctap2.CmdClientPIN:
		s.handleClientPIN(parentCtx, token, evt, body)

	case ctap2.CmdLargeBlobs:
		s.handleLargeBlobs(parentCtx, token, evt, body)

	case ctap2.CmdReset:
		s.handleReset(parentCtx, token, evt)

	default:
		log.Printf("unrecognized CTAP2 command: 0x%02x", cmd)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusInvalidCommand)
	}
}

func (s *server) handleMakeCredential(parentCtx context.Context, token *fidohid.SoftToken, evt fidohid.AuthEvent, body []byte) {
	req, err := ctap2.DecodeMakeCredentialRequest(body)
	if err != nil {
		log.Printf("decode makeCredential request err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}

	log.Printf("got CTAP2 MakeCredential site=%s rk=%v user=%s", req.RP.ID, req.ResidentKey, req.User.Name)

	if req.CredProtect < 0 || req.CredProtect > ctap2.CredProtectUVRequired {
		log.Printf("rejecting MakeCredential with invalid credProtect=%d site=%s", req.CredProtect, req.RP.ID)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusInvalidParameter)
		return
	}

	if req.ResidentKey && len(req.User.ID) == 0 {
		// residentstore.Put keys credentials by rpId+userId; an empty
		// userId would collide with (and silently clobber) any other
		// resident credential at the same RP that also has an empty
		// userId, discarding that user's credential.
		log.Printf("rejecting resident MakeCredential with empty user.id site=%s", req.RP.ID)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusMissingParameter)
		return
	}

	// The platform signals it wants user verification in one of two ways:
	// the legacy options.uv boolean (req.UserVerification), or -- what
	// real CTAP2 platforms (Chrome, Firefox) actually send -- by
	// including pinUvAuthParam directly, having already gone through
	// clientPIN/getPINToken, without necessarily also setting options.uv.
	// Gating this purely on req.UserVerification (as an earlier version
	// of this code did) meant a platform that only sent pinUvAuthParam
	// was silently treated as not requiring UV: the pinUvAuthParam was
	// simply ignored, MakeCredential proceeded as presence-only, and the
	// resulting authData had UV=0 even though the platform did everything
	// right and the RP required uv:"required". So: verify pinUvAuthParam
	// whenever it's present, regardless of options.uv; only treat
	// options.uv=true with no param as the "go get a token" case.
	userVerified := false
	upSatisfied := false
	if len(req.PinUvAuthParam) > 0 {
		if !isSupportedPinProtocol(req.PinUvAuthProtocol) {
			log.Printf("MakeCredential site=%s: unsupported pinUvAuthProtocol %d", req.RP.ID, req.PinUvAuthProtocol)
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusInvalidParameter)
			return
		}
		ok, up := s.verifyPinToken(req.PinUvAuthProtocol, req.ClientDataHash, req.PinUvAuthParam, ctap2.PermMakeCredential, req.RP.ID, true)
		if !ok {
			log.Printf("MakeCredential site=%s: pinUvAuthParam did not verify", req.RP.ID)
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusPinAuthInvalid)
			return
		}
		userVerified = true
		upSatisfied = up
	} else if req.UserVerification {
		// Distinct from an invalid param: this tells the platform a
		// pinUvAuthToken is needed so it goes and gets one via
		// clientPIN/getPINToken, rather than (as StatusOperationDenied
		// would suggest) blindly retrying the exact same request.
		log.Printf("MakeCredential site=%s: uv required, no pinUvAuthParam supplied", req.RP.ID)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusPinRequired)
		return
	}

	if len(req.ExcludeList) > 0 {
		existing := s.resident.ByRPID(req.RP.ID)
		for _, excludeID := range req.ExcludeList {
			// First check known resident credentials.
			for _, cred := range existing {
				if string(cred.CredentialID) == string(excludeID) {
					log.Printf("credential excluded for site=%s (resident match)", req.RP.ID)
					token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusCredentialExcluded)
					return
				}
			}

			// If not matched in resident store, test whether the keyHandle
			// belongs to this authenticator for this RP (e.g. non-resident or U2F).
			rpIDHash := sha256.Sum256([]byte(req.RP.ID))
			dummySig := sha256.Sum256([]byte("meticulously-Bacardi"))
			if _, err := s.signer.SignASN1(excludeID, rpIDHash[:], dummySig[:]); err == nil {
				log.Printf("credential excluded for site=%s (non-resident/U2F match)", req.RP.ID)
				token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusCredentialExcluded)
				return
			}
		}
	}

	if upSatisfied {
		log.Printf("MakeCredential site=%s: user presence satisfied by internal UV", req.RP.ID)
	} else {
		var challengeParam, applicationParam [32]byte
		copy(challengeParam[:], req.ClientDataHash)
		rpIDHash := sha256.Sum256([]byte(req.RP.ID))
		copy(applicationParam[:], rpIDHash[:])

		pinResultCh, err := s.pe.ConfirmPresence(parentCtx, "FIDO Confirm Register", challengeParam, applicationParam)
		if err != nil {
			log.Printf("pinentry err: %s", err)
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOperationDenied)
			return
		}

		stopKA := token.StartKeepAlive(parentCtx, evt, fidohid.KeepAliveUPNeeded)
		defer stopKA()

		ctx, cancel := context.WithTimeout(parentCtx, 30*time.Second)
		defer cancel()

		select {
		case result := <-pinResultCh:
			stopKA()
			if !result.OK {
				if result.Error != nil {
					log.Printf("got pinentry result err: %s", result.Error)
				}
				token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOperationDenied)
				return
			}
			log.Printf("pinentry confirmed for MakeCredential site=%s", req.RP.ID)
		case <-ctx.Done():
			stopKA()
			if parentCtx.Err() != nil {
				log.Printf("MakeCredential canceled by platform for site=%s", req.RP.ID)
				token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusKeepAliveCancel)
				return
			}
			log.Printf("pinentry timed out (30s) for MakeCredential site=%s", req.RP.ID)
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOperationDenied)
			return
		}
	}

	rpIDHash := sha256.Sum256([]byte(req.RP.ID))

	keyHandle, x, y, err := s.signer.RegisterKey(rpIDHash[:])
	if err != nil {
		log.Printf("RegisterKey err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}
	if len(keyHandle) > 1023 {
		log.Printf("keyHandle too large: %d", len(keyHandle))
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}

	// credentialId doubles as the opaque keyHandle: SignASN1 accepts it
	// directly, same as the U2F register/authenticate path.
	credID := keyHandle

	pubKeyX := x.Bytes()
	pubKeyY := y.Bytes()

	// userVerified reflects an actual pinUvAuthParam check above, not just
	// the pinentry presence tap -- UV must never be reported true unless a
	// PIN was genuinely verified for this request.
	var extOut map[string]interface{}
	if req.HmacSecret || req.CredProtect > 0 || req.HasCredBlob || req.MinPinLength {
		extOut = make(map[string]interface{})
		if req.HmacSecret {
			extOut["hmac-secret"] = true
		}
		if req.CredProtect > 0 {
			extOut["credProtect"] = req.CredProtect
		}
		if req.HasCredBlob {
			extOut["credBlob"] = req.ResidentKey && len(req.CredBlob) > 0 && len(req.CredBlob) <= ctap2.MaxCredBlobLength
		}
		if req.MinPinLength {
			extOut["minPinLength"] = ctap2.MinPINLength
		}
	}

	var largeBlobKey []byte
	if req.LargeBlobKey && req.ResidentKey {
		largeBlobKey = make([]byte, 32)
		if _, err := rand.Read(largeBlobKey); err != nil {
			log.Printf("generate largeBlobKey err: %s", err)
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
			return
		}
	}
	var initialSignCount uint32
	if !req.ResidentKey {
		initialSignCount = s.signer.Counter()
	}
	authData, err := ctap2.BuildAuthDataWithExtensions(req.RP.ID, true, userVerified, initialSignCount, credID, pubKeyX, pubKeyY, extOut)
	if err != nil {
		log.Printf("BuildAuthData err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}

	toSign := append(append([]byte{}, authData...), req.ClientDataHash...)
	sigHash := sha256.Sum256(toSign)

	sig, err := ecdsa.SignASN1(rand.Reader, attestation.PrivateKey, sigHash[:])
	if err != nil {
		log.Printf("attestation sign err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}

	resp, err := ctap2.EncodeMakeCredentialResponseWithLargeBlobKey(authData, sig, attestation.CertDer, largeBlobKey)
	if err != nil {
		log.Printf("EncodeMakeCredentialResponse err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}

	if req.ResidentKey {
		cred := residentstore.Credential{
			CredentialID:    credID,
			RPID:            req.RP.ID,
			UserID:          req.User.ID,
			UserName:        req.User.Name,
			UserDisplayName: req.User.DisplayName,
			KeyHandle:       keyHandle,
			CredProtect:     req.CredProtect,
			LargeBlobKey:    largeBlobKey,
		}
		if len(req.CredBlob) > 0 && len(req.CredBlob) <= ctap2.MaxCredBlobLength {
			cred.CredBlob = req.CredBlob
		}
		if err := s.resident.Put(cred); err != nil {
			log.Printf("persist resident credential err: %s", err)
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
			return
		}
	}

	if err := token.WriteCborResponse(parentCtx, evt, resp, ctap2.StatusSuccess); err != nil {
		log.Printf("write makeCredential response err: %s", err)
	}
}

func (s *server) handleGetAssertion(parentCtx context.Context, token *fidohid.SoftToken, evt fidohid.AuthEvent, body []byte) {
	req, err := ctap2.DecodeGetAssertionRequest(body)
	if err != nil {
		log.Printf("decode getAssertion request err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}

	log.Printf("got CTAP2 GetAssertion site=%s allowList=%d", req.RPID, len(req.AllowList))

	// Any new GetAssertion invalidates any previous getNextAssertion session.
	s.getAssertionCursorMu.Lock()
	s.getAssertionCursor = getAssertionCursor{}
	s.getAssertionCursorMu.Unlock()

	// Verify UV before credential lookup so credProtect filtering can use userVerified.
	userVerified := false
	upSatisfied := false
	if len(req.PinUvAuthParam) > 0 {
		if !isSupportedPinProtocol(req.PinUvAuthProtocol) {
			log.Printf("GetAssertion site=%s: unsupported pinUvAuthProtocol %d", req.RPID, req.PinUvAuthProtocol)
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusInvalidParameter)
			return
		}
		ok, up := s.verifyPinToken(req.PinUvAuthProtocol, req.ClientDataHash, req.PinUvAuthParam, ctap2.PermGetAssertion, req.RPID, req.UserPresence)
		if !ok {
			log.Printf("GetAssertion site=%s: pinUvAuthParam did not verify", req.RPID)
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusPinAuthInvalid)
			return
		}
		userVerified = true
		upSatisfied = up
	} else if req.UserVerification {
		log.Printf("GetAssertion site=%s: uv required, no pinUvAuthParam supplied", req.RPID)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusPinRequired)
		return
	}

	rpIDHash := sha256.Sum256([]byte(req.RPID))

	var credID []byte
	var userID []byte
	var userName string
	var userDisplayName string
	var numCredentials int
	var creds []residentstore.Credential
	var isResident bool
	var credBlob []byte
	var largeBlobKey []byte

	if len(req.AllowList) > 0 {
		// Non-discoverable flow: the RP handed us one or more candidate
		// credential IDs (e.g. from stored credentials for multiple
		// authenticators); only one of them is ours. Probe each with a
		// dummy signature -- same technique handleAuthenticate uses for
		// the U2F path -- and use the first one this signer recognizes,
		// rather than blindly assuming AllowList[0] is ours.
		residentByID := make(map[string]residentstore.Credential)
		for _, rc := range s.resident.ByRPID(req.RPID) {
			residentByID[string(rc.CredentialID)] = rc
		}
		dummySig := sha256.Sum256([]byte("meticulously-Bacardi"))
		for _, cand := range req.AllowList {
			rc, residentMatch := residentByID[string(cand)]
			if residentMatch && !isAllowedByCredProtect(rc.CredProtect, true, userVerified) {
				continue
			}
			if _, err := s.signer.SignASN1(cand, rpIDHash[:], dummySig[:]); err == nil {
				credID = cand
				isResident = residentMatch
				if residentMatch {
					credBlob = rc.CredBlob
					largeBlobKey = rc.LargeBlobKey
				}
				break
			}
		}
		if credID == nil {
			log.Printf("no allowList credential recognized for site=%s", req.RPID)
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusNoCredentials)
			return
		}
	} else {
		// Discoverable flow: look up resident credentials for this rpId.
		creds = filterCredentialsByCredProtect(s.resident.ByRPID(req.RPID), userVerified)
		if len(creds) == 0 {
			log.Printf("no eligible resident credentials for rpId=%s (uv=%v)", req.RPID, userVerified)
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusNoCredentials)
			return
		}

		// When multiple accounts are registered for the same rpId, return
		// the first account; cursor for getNextAssertion is populated only
		// after UV and UP checks succeed.
		cred := creds[0]
		credID = cred.CredentialID
		userID = cred.UserID
		userName = cred.UserName
		userDisplayName = cred.UserDisplayName
		numCredentials = len(creds)
		isResident = true
		credBlob = cred.CredBlob
		largeBlobKey = cred.LargeBlobKey
	}

	var hmacSharedSecret, hmacSalt1, hmacSalt2 []byte
	var hmacProto int
	if req.HmacSecret != nil {
		hmacProto = req.HmacSecret.PinUvAuthProtocol
		if !isSupportedPinProtocol(hmacProto) {
			log.Printf("GetAssertion site=%s: hmac-secret unsupported pinUvAuthProtocol %d", req.RPID, hmacProto)
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusInvalidParameter)
			return
		}
		validLen := len(req.HmacSecret.SaltEnc) == 32 || len(req.HmacSecret.SaltEnc) == 64
		if hmacProto == pinprotocol.ProtocolTwo {
			validLen = len(req.HmacSecret.SaltEnc) == 48 || len(req.HmacSecret.SaltEnc) == 80
		}
		if !validLen {
			log.Printf("GetAssertion site=%s: hmac-secret invalid saltEnc length %d", req.RPID, len(req.HmacSecret.SaltEnc))
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusInvalidLength)
			return
		}
		hmacSharedSecret, err = s.keyAgreement.SharedSecretForProtocol(hmacProto, req.HmacSecret.PeerKeyX, req.HmacSecret.PeerKeyY)
		if err != nil {
			log.Printf("GetAssertion site=%s: hmac-secret SharedSecret err: %s", req.RPID, err)
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusInvalidParameter)
			return
		}
		if !pinprotocol.VerifyAuthenticateForProtocol(hmacProto, hmacSharedSecret, req.HmacSecret.SaltEnc, req.HmacSecret.SaltAuth) {
			log.Printf("GetAssertion site=%s: hmac-secret saltAuth did not verify", req.RPID)
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusPinAuthInvalid)
			return
		}
		salts, err := pinprotocol.DecryptForProtocol(hmacProto, hmacSharedSecret, req.HmacSecret.SaltEnc)
		if err != nil {
			log.Printf("GetAssertion site=%s: hmac-secret decrypt saltEnc err: %s", req.RPID, err)
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
			return
		}
		hmacSalt1 = salts[:32]
		if len(salts) == 64 {
			hmacSalt2 = salts[32:64]
		}
	}

	if req.UserPresence && upSatisfied {
		log.Printf("GetAssertion site=%s: user presence satisfied by internal UV", req.RPID)
	} else if req.UserPresence && !upSatisfied {
		var challengeParam, applicationParam [32]byte
		copy(challengeParam[:], req.ClientDataHash)
		copy(applicationParam[:], rpIDHash[:])

		pinResultCh, err := s.pe.ConfirmPresence(parentCtx, "FIDO Confirm Auth", challengeParam, applicationParam)
		if err != nil {
			log.Printf("pinentry err: %s", err)
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOperationDenied)
			return
		}

		stopKA := token.StartKeepAlive(parentCtx, evt, fidohid.KeepAliveUPNeeded)
		defer stopKA()

		ctx, cancel := context.WithTimeout(parentCtx, 30*time.Second)
		defer cancel()

		select {
		case result := <-pinResultCh:
			stopKA()
			if !result.OK {
				if result.Error != nil {
					log.Printf("got pinentry result err: %s", result.Error)
				}
				token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOperationDenied)
				return
			}
		case <-ctx.Done():
			stopKA()
			if parentCtx.Err() != nil {
				log.Printf("GetAssertion canceled by platform for site=%s", req.RPID)
				token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusKeepAliveCancel)
				return
			}
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOperationDenied)
			return
		}
	} else {
		log.Printf("silent GetAssertion (up=false) for site=%s, skipping pinentry", req.RPID)
	}

	// Only populate getNextAssertion cursor after UV and UP checks succeed.
	if numCredentials > 1 {
		s.getAssertionCursorMu.Lock()
		s.getAssertionCursor = getAssertionCursor{
			rpID:             req.RPID,
			clientDataHash:   append([]byte(nil), req.ClientDataHash...),
			userVerified:     userVerified,
			userPresence:     req.UserPresence,
			hmacSharedSecret: hmacSharedSecret,
			hmacProtocol:     hmacProto,
			hmacSalt1:        hmacSalt1,
			hmacSalt2:        hmacSalt2,
			getCredBlob:      req.GetCredBlob,
			largeBlobKey:     req.LargeBlobKey,
			creds:            creds,
			credIdx:          1,
			deadline:         time.Now().Add(getAssertionCursorTTL),
		}
		s.getAssertionCursorMu.Unlock()
	}

	// Resident credentials get their own persisted, monotonic per-credential
	// counter (as CTAP2 intends); non-resident (allowList) credentials fall
	// back to the device-wide wall-clock counter, since we have no record
	// of them to track a counter against.
	var signCount uint32
	if isResident {
		signCount, err = s.resident.IncrementSignCount(req.RPID, credID)
		if err != nil {
			log.Printf("increment sign count err: %s", err)
			signCount = s.signer.Counter()
		}
	} else {
		signCount = s.signer.Counter()
	}

	var extOut map[string]interface{}
	if len(hmacSalt1) == 32 {
		secretOut, err := s.signer.HMACSecret(credID, rpIDHash[:], userVerified, hmacSalt1, hmacSalt2)
		if err != nil {
			log.Printf("HMACSecret err: %s", err)
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
			return
		}
		encOut, err := pinprotocol.EncryptForProtocol(hmacProto, hmacSharedSecret, secretOut)
		if err != nil {
			log.Printf("encrypt hmac-secret output err: %s", err)
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
			return
		}
		extOut = map[string]interface{}{"hmac-secret": encOut}
	}
	if req.GetCredBlob && len(credBlob) > 0 {
		if extOut == nil {
			extOut = make(map[string]interface{})
		}
		extOut["credBlob"] = credBlob
	}

	authData, err := ctap2.BuildAuthDataWithExtensions(req.RPID, req.UserPresence, userVerified, signCount, nil, nil, nil, extOut)
	if err != nil {
		log.Printf("BuildAuthData err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}

	toSign := append(append([]byte{}, authData...), req.ClientDataHash...)
	sigHash := sha256.Sum256(toSign)

	sig, err := s.signer.SignASN1(credID, rpIDHash[:], sigHash[:])
	if err != nil {
		log.Printf("sign err: %s (credID size: %d)", err, len(credID))
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusInvalidCredential)
		return
	}

	var respLargeBlobKey []byte
	if req.LargeBlobKey && len(largeBlobKey) == 32 {
		respLargeBlobKey = largeBlobKey
	}
	resp, err := ctap2.EncodeGetAssertionResponseWithLargeBlobKey(credID, authData, sig, userID, userName, userDisplayName, numCredentials, respLargeBlobKey)
	if err != nil {
		log.Printf("EncodeGetAssertionResponse err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}

	if err := token.WriteCborResponse(parentCtx, evt, resp, ctap2.StatusSuccess); err != nil {
		log.Printf("write getAssertion response err: %s", err)
	}
}

// handleGetNextAssertion handles authenticatorGetNextAssertion (CTAP2 spec §6.3),
// returning the next credential discovered for the active GetAssertion session.
func (s *server) handleGetNextAssertion(parentCtx context.Context, token *fidohid.SoftToken, evt fidohid.AuthEvent) {
	s.getAssertionCursorMu.Lock()
	defer s.getAssertionCursorMu.Unlock()

	if len(s.getAssertionCursor.creds) == 0 ||
		s.getAssertionCursor.credIdx >= len(s.getAssertionCursor.creds) ||
		time.Now().After(s.getAssertionCursor.deadline) {
		s.getAssertionCursor = getAssertionCursor{}
		log.Printf("getNextAssertion: no active or non-expired credentials")
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusNotAllowed)
		return
	}

	cred := s.getAssertionCursor.creds[s.getAssertionCursor.credIdx]
	s.getAssertionCursor.credIdx++
	curIdx := s.getAssertionCursor.credIdx
	total := len(s.getAssertionCursor.creds)
	rpID := s.getAssertionCursor.rpID
	clientDataHash := s.getAssertionCursor.clientDataHash
	userPresence := s.getAssertionCursor.userPresence
	userVerified := s.getAssertionCursor.userVerified
	hmacSharedSecret := s.getAssertionCursor.hmacSharedSecret
	hmacProto := s.getAssertionCursor.hmacProtocol
	hmacSalt1 := s.getAssertionCursor.hmacSalt1
	hmacSalt2 := s.getAssertionCursor.hmacSalt2
	wantCredBlob := s.getAssertionCursor.getCredBlob
	wantLargeBlobKey := s.getAssertionCursor.largeBlobKey

	if curIdx >= total {
		s.getAssertionCursor = getAssertionCursor{}
	} else {
		s.getAssertionCursor.deadline = time.Now().Add(getAssertionCursorTTL)
	}

	rpIDHash := sha256.Sum256([]byte(rpID))

	signCount, err := s.resident.IncrementSignCount(rpID, cred.CredentialID)
	if err != nil {
		log.Printf("getNextAssertion increment sign count err: %s", err)
		signCount = s.signer.Counter()
	}

	var extOut map[string]interface{}
	if len(hmacSalt1) == 32 {
		secretOut, err := s.signer.HMACSecret(cred.CredentialID, rpIDHash[:], userVerified, hmacSalt1, hmacSalt2)
		if err != nil {
			log.Printf("getNextAssertion HMACSecret err: %s", err)
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
			return
		}
		encOut, err := pinprotocol.EncryptForProtocol(hmacProto, hmacSharedSecret, secretOut)
		if err != nil {
			log.Printf("getNextAssertion encrypt hmac-secret output err: %s", err)
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
			return
		}
		extOut = map[string]interface{}{"hmac-secret": encOut}
	}
	if wantCredBlob && len(cred.CredBlob) > 0 {
		if extOut == nil {
			extOut = make(map[string]interface{})
		}
		extOut["credBlob"] = cred.CredBlob
	}

	authData, err := ctap2.BuildAuthDataWithExtensions(rpID, userPresence, userVerified, signCount, nil, nil, nil, extOut)
	if err != nil {
		log.Printf("getNextAssertion BuildAuthData err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}

	toSign := append(append([]byte{}, authData...), clientDataHash...)
	sigHash := sha256.Sum256(toSign)

	sig, err := s.signer.SignASN1(cred.CredentialID, rpIDHash[:], sigHash[:])
	if err != nil {
		log.Printf("getNextAssertion sign err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusInvalidCredential)
		return
	}

	var respLargeBlobKey []byte
	if wantLargeBlobKey && len(cred.LargeBlobKey) == 32 {
		respLargeBlobKey = cred.LargeBlobKey
	}
	resp, err := ctap2.EncodeGetAssertionResponseWithLargeBlobKey(cred.CredentialID, authData, sig, cred.UserID, cred.UserName, cred.UserDisplayName, 0, respLargeBlobKey)
	if err != nil {
		log.Printf("EncodeGetAssertionResponse (next) err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}

	log.Printf("issued getNextAssertion for site=%s user=%s (%d/%d)", rpID, cred.UserName, curIdx, total)
	token.WriteCborResponse(parentCtx, evt, resp, ctap2.StatusSuccess)
}

// handleCredentialManagement implements the read/delete subset of
// authenticatorCredentialManagement (CTAP 2.1 §6.8): getCredsMetadata,
// enumerateRPsBegin/GetNextRP, enumerateCredentialsBegin/GetNextCredential,
// and deleteCredential. Per spec, the "Begin"/metadata/delete subcommands
// require a valid pinUvAuthParam proving possession of a pinUvAuthToken
// obtained via authenticatorClientPIN/getPINToken; the GetNext* pagination
// calls do not re-authenticate since they continue an already-authenticated
// enumeration.
func (s *server) handleCredentialManagement(parentCtx context.Context, token *fidohid.SoftToken, evt fidohid.AuthEvent, body []byte) {
	req, err := ctap2.DecodeCredentialManagementRequest(body)
	if err != nil {
		log.Printf("decode credentialManagement request err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}

	switch req.SubCommand {
	case ctap2.CredMgmtSubGetCredsMetadata, ctap2.CredMgmtSubEnumerateRPsBegin,
		ctap2.CredMgmtSubEnumerateCredsBegin, ctap2.CredMgmtSubDeleteCredential:
		if !isSupportedPinProtocol(req.PinUvAuthProtocol) {
			log.Printf("credentialManagement subcommand 0x%02x: unsupported pinUvAuthProtocol %d", req.SubCommand, req.PinUvAuthProtocol)
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusInvalidParameter)
			return
		}
		ok, _ := s.verifyPinToken(req.PinUvAuthProtocol, req.AuthenticatedMessage, req.PinUvAuthParam, ctap2.PermCredentialManagement, "", false)
		if !ok {
			log.Printf("credentialManagement subcommand 0x%02x: invalid or missing pinUvAuthParam", req.SubCommand)
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusPinAuthInvalid)
			return
		}
	}

	switch req.SubCommand {
	case ctap2.CredMgmtSubGetCredsMetadata:
		resp, err := ctap2.EncodeGetCredsMetadataResponse(s.resident.Count())
		if err != nil {
			log.Printf("EncodeGetCredsMetadataResponse err: %s", err)
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
			return
		}
		token.WriteCborResponse(parentCtx, evt, resp, ctap2.StatusSuccess)

	case ctap2.CredMgmtSubEnumerateRPsBegin:
		s.credMgmtCursorMu.Lock()
		s.credMgmtCursor = credMgmtCursor{rpIDs: s.resident.RPIDs()}
		if len(s.credMgmtCursor.rpIDs) == 0 {
			s.credMgmtCursorMu.Unlock()
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusNoCredentials)
			return
		}
		rpID := s.credMgmtCursor.rpIDs[0]
		total := len(s.credMgmtCursor.rpIDs)
		s.credMgmtCursor.rpIdx = 1
		s.credMgmtCursorMu.Unlock()
		resp, err := ctap2.EncodeEnumerateRPResponse(rpID, total, true)
		if err != nil {
			log.Printf("EncodeEnumerateRPResponse err: %s", err)
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
			return
		}
		token.WriteCborResponse(parentCtx, evt, resp, ctap2.StatusSuccess)

	case ctap2.CredMgmtSubEnumerateRPsGetNextRP:
		s.credMgmtCursorMu.Lock()
		if s.credMgmtCursor.rpIdx >= len(s.credMgmtCursor.rpIDs) {
			s.credMgmtCursorMu.Unlock()
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusNoCredentials)
			return
		}
		rpID := s.credMgmtCursor.rpIDs[s.credMgmtCursor.rpIdx]
		s.credMgmtCursor.rpIdx++
		s.credMgmtCursorMu.Unlock()
		resp, err := ctap2.EncodeEnumerateRPResponse(rpID, 0, false)
		if err != nil {
			log.Printf("EncodeEnumerateRPResponse err: %s", err)
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
			return
		}
		token.WriteCborResponse(parentCtx, evt, resp, ctap2.StatusSuccess)

	case ctap2.CredMgmtSubEnumerateCredsBegin:
		if len(req.RPIDHash) == 0 {
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
			return
		}
		rpID := s.rpIDForHash(req.RPIDHash)
		creds := s.resident.ByRPID(rpID)
		if len(creds) == 0 {
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusNoCredentials)
			return
		}
		s.credMgmtCursorMu.Lock()
		s.credMgmtCursor.creds = creds
		s.credMgmtCursor.credIdx = 1
		s.credMgmtCursorMu.Unlock()
		resp, err := ctap2.EncodeEnumerateCredentialResponse(creds[0].CredentialID, creds[0].UserID, creds[0].UserName, creds[0].UserDisplayName, creds[0].CredProtect, len(creds), true)
		if err != nil {
			log.Printf("EncodeEnumerateCredentialResponse err: %s", err)
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
			return
		}
		token.WriteCborResponse(parentCtx, evt, resp, ctap2.StatusSuccess)

	case ctap2.CredMgmtSubEnumerateCredsGetNextCred:
		s.credMgmtCursorMu.Lock()
		if s.credMgmtCursor.credIdx >= len(s.credMgmtCursor.creds) {
			s.credMgmtCursorMu.Unlock()
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusNoCredentials)
			return
		}
		cred := s.credMgmtCursor.creds[s.credMgmtCursor.credIdx]
		s.credMgmtCursor.credIdx++
		s.credMgmtCursorMu.Unlock()
		resp, err := ctap2.EncodeEnumerateCredentialResponse(cred.CredentialID, cred.UserID, cred.UserName, cred.UserDisplayName, cred.CredProtect, 0, false)
		if err != nil {
			log.Printf("EncodeEnumerateCredentialResponse err: %s", err)
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
			return
		}
		token.WriteCborResponse(parentCtx, evt, resp, ctap2.StatusSuccess)

	case ctap2.CredMgmtSubDeleteCredential:
		if len(req.CredID) == 0 {
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
			return
		}

		rpID := s.rpIDForCredential(req.CredID)
		if rpID == "" {
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusInvalidCredential)
			return
		}

		// pinUvAuthParam verification above already proves possession of
		// a valid pinUvAuthToken obtained via a PIN the user entered, so
		// no separate pinentry presence prompt is needed here -- the PIN
		// entry itself was the authorization step, same as how deleting a
		// resident credential works on real security keys.
		if err := s.resident.Delete(rpID, req.CredID); err != nil {
			log.Printf("delete credential err: %s", err)
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusInvalidCredential)
			return
		}
		log.Printf("deleted resident credential for rpId=%s", rpID)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusSuccess)

	default:
		log.Printf("unsupported credentialManagement subcommand: 0x%02x", req.SubCommand)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusUnsupportedOption)
	}
}

// rpIDForHash finds the rpId whose sha256 hash matches rpIDHash, by
// checking against every rpId currently in the resident store. The store
// indexes by plaintext rpId (not hash), so this is a linear scan; fine at
// the scale of a personal authenticator's credential count.
func (s *server) rpIDForHash(rpIDHash []byte) string {
	for _, rpID := range s.resident.RPIDs() {
		h := sha256.Sum256([]byte(rpID))
		if string(h[:]) == string(rpIDHash) {
			return rpID
		}
	}
	return ""
}

// rpIDForCredential finds which rpId a given credentialId belongs to.
func (s *server) rpIDForCredential(credID []byte) string {
	for _, rpID := range s.resident.RPIDs() {
		for _, cred := range s.resident.ByRPID(rpID) {
			if string(cred.CredentialID) == string(credID) {
				return rpID
			}
		}
	}
	return ""
}

// handleClientPIN implements the subset of authenticatorClientPIN (PIN/UV
// Auth Protocol One) needed for CTAP2 clients like libfido2 and Chrome to
// obtain a pinUvAuthToken and use it for credential management:
// getPINRetries, getKeyAgreement, setPIN, changePIN, getPINToken. The PIN
// itself never touches disk or pinentry -- only its hash (via the
// platform-computed pinHashEnc) is ever seen, and only in memory during
// verification.
func (s *server) handleClientPIN(parentCtx context.Context, token *fidohid.SoftToken, evt fidohid.AuthEvent, body []byte) {
	req, err := ctap2.DecodeClientPINRequest(body)
	if err != nil {
		log.Printf("decode clientPIN request err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}

	switch req.SubCommand {
	case ctap2.ClientPINSubSetPIN, ctap2.ClientPINSubChangePIN, ctap2.ClientPINSubGetPINToken,
		ctap2.ClientPINSubGetUvToken, ctap2.ClientPINSubGetPinTokenWithPermissions:
		if !isSupportedPinProtocol(req.PinUvAuthProtocol) {
			log.Printf("clientPIN subcommand 0x%02x: unsupported pinUvAuthProtocol %d", req.SubCommand, req.PinUvAuthProtocol)
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusInvalidParameter)
			return
		}
	}

	switch req.SubCommand {
	case ctap2.ClientPINSubGetPINRetries:
		resp, err := ctap2.EncodeClientPINRetriesResponse(s.pins.RetriesLeft())
		if err != nil {
			log.Printf("EncodeClientPINRetriesResponse err: %s", err)
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
			return
		}
		token.WriteCborResponse(parentCtx, evt, resp, ctap2.StatusSuccess)

	case ctap2.ClientPINSubGetKeyAgreement:
		if req.PinUvAuthProtocol == pinprotocol.ProtocolTwo {
			if err := s.keyAgreement.Regenerate(); err != nil {
				log.Printf("Regenerate keyAgreement err: %s", err)
				token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
				return
			}
		}
		x, y := s.keyAgreement.PublicKeyXY()
		resp, err := ctap2.EncodeClientPINKeyAgreementResponse(x, y)
		if err != nil {
			log.Printf("EncodeClientPINKeyAgreementResponse err: %s", err)
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
			return
		}
		token.WriteCborResponse(parentCtx, evt, resp, ctap2.StatusSuccess)

	case ctap2.ClientPINSubSetPIN:
		s.handleSetPIN(parentCtx, token, evt, req)

	case ctap2.ClientPINSubChangePIN:
		s.handleChangePIN(parentCtx, token, evt, req)

	case ctap2.ClientPINSubGetPINToken, ctap2.ClientPINSubGetPinTokenWithPermissions:
		s.handleGetPINToken(parentCtx, token, evt, req)

	case ctap2.ClientPINSubGetUVRetries:
		resp, err := ctap2.EncodeClientPINUVRetriesResponse(s.pins.RetriesLeft())
		if err != nil {
			log.Printf("EncodeClientPINUVRetriesResponse err: %s", err)
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
			return
		}
		token.WriteCborResponse(parentCtx, evt, resp, ctap2.StatusSuccess)

	case ctap2.ClientPINSubGetUvToken:
		s.handleGetUvToken(parentCtx, token, evt, req)

	default:
		log.Printf("unsupported clientPIN subcommand: 0x%02x", req.SubCommand)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusUnsupportedOption)
	}
}

func (s *server) handleSetPIN(parentCtx context.Context, token *fidohid.SoftToken, evt fidohid.AuthEvent, req *ctap2.ClientPINRequest) {
	if s.pins.IsSet() {
		// setPIN is only valid when no PIN exists yet; changePIN is used
		// after that. Real authenticators reject this as PIN_AUTH_INVALID.
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusPinAuthInvalid)
		return
	}

	_, newPin, ok := s.decryptNewPIN(token, parentCtx, evt, req)
	if !ok {
		return
	}

	if len(newPin) < 4 || len(newPin) > 63 {
		log.Printf("SetPIN rejected: PIN length %d violates policy (min 4, max 63 bytes)", len(newPin))
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusPinPolicyViolation)
		return
	}

	if err := s.pins.SetPINWithLen(pinprotocol.HashPIN(newPin), len([]rune(newPin))); err != nil {
		log.Printf("SetPIN err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}

	log.Printf("PIN set")
	token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusSuccess)
}

func (s *server) handleChangePIN(parentCtx context.Context, token *fidohid.SoftToken, evt fidohid.AuthEvent, req *ctap2.ClientPINRequest) {
	if !s.pins.IsSet() {
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusPinNotSet)
		return
	}

	sharedSecret, err := s.keyAgreement.SharedSecretForProtocol(req.PinUvAuthProtocol, req.PeerKeyX, req.PeerKeyY)
	if err != nil {
		log.Printf("SharedSecret err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}

	if len(req.PinHashEnc) == 0 || len(req.NewPinEnc) == 0 || len(req.PinUvAuthParam) == 0 {
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusMissingParameter)
		return
	}

	// pinUvAuthParam for changePIN is computed over newPinEnc||pinHashEnc.
	msg := append(append([]byte{}, req.NewPinEnc...), req.PinHashEnc...)
	if !pinprotocol.VerifyAuthenticateForProtocol(req.PinUvAuthProtocol, sharedSecret, msg, req.PinUvAuthParam) {
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusPinAuthInvalid)
		return
	}

	pinHash, err := pinprotocol.DecryptForProtocol(req.PinUvAuthProtocol, sharedSecret, req.PinHashEnc)
	if err != nil {
		log.Printf("decrypt pinHashEnc err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}
	if len(pinHash) != 16 {
		log.Printf("invalid decrypted pinHash length: %d", len(pinHash))
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusInvalidParameter)
		return
	}

	if len(pinHash) != 16 {
		log.Printf("invalid decrypted pinHash length: %d", len(pinHash))
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusInvalidParameter)
		return
	}

	match, err := s.pins.Verify(pinHash)
	if err != nil {
		log.Printf("PIN locked out: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusPinBlocked)
		return
	}
	if !match {
		log.Printf("PIN mismatch, %d retries left", s.pins.RetriesLeft())
		if s.pins.RetriesLeft() == 0 {
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusPinBlocked)
		} else {
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusPinInvalid)
		}
		return
	}

	newPinPadded, err := pinprotocol.DecryptForProtocol(req.PinUvAuthProtocol, sharedSecret, req.NewPinEnc)
	if err != nil {
		log.Printf("decrypt newPinEnc err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}
	newPin := trimPINPadding(newPinPadded)

	if len(newPin) < 4 || len(newPin) > 63 {
		log.Printf("ChangePIN rejected: PIN length %d violates policy (min 4, max 63 bytes)", len(newPin))
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusPinPolicyViolation)
		return
	}

	if err := s.pins.SetPINWithLen(pinprotocol.HashPIN(newPin), len([]rune(newPin))); err != nil {
		log.Printf("SetPIN err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}

	// Any previously issued token is invalidated by a PIN change.
	s.clearPinToken()

	log.Printf("PIN changed")
	token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusSuccess)
}

func (s *server) handleGetPINToken(parentCtx context.Context, token *fidohid.SoftToken, evt fidohid.AuthEvent, req *ctap2.ClientPINRequest) {
	if !s.pins.IsSet() {
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusPinNotSet)
		return
	}

	var permissions int
	var rpID string
	if req.SubCommand == ctap2.ClientPINSubGetPinTokenWithPermissions {
		if req.Permissions == 0 {
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusInvalidParameter)
			return
		}
		if req.Permissions&^ctap2.PermSupportedMask != 0 {
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusUnauthorizedPermission)
			return
		}
		permissions = req.Permissions
		rpID = req.RpID
	} else {
		permissions = ctap2.PermSupportedMask
	}

	sharedSecret, err := s.keyAgreement.SharedSecretForProtocol(req.PinUvAuthProtocol, req.PeerKeyX, req.PeerKeyY)
	if err != nil {
		log.Printf("SharedSecret err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}

	if len(req.PinHashEnc) == 0 {
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusMissingParameter)
		return
	}

	pinHash, err := pinprotocol.DecryptForProtocol(req.PinUvAuthProtocol, sharedSecret, req.PinHashEnc)
	if err != nil {
		log.Printf("decrypt pinHashEnc err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}
	if len(pinHash) != 16 {
		log.Printf("invalid decrypted pinHash length: %d", len(pinHash))
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusInvalidParameter)
		return
	}

	if len(pinHash) != 16 {
		log.Printf("invalid decrypted pinHash length: %d", len(pinHash))
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusInvalidParameter)
		return
	}

	match, err := s.pins.Verify(pinHash)
	if err != nil {
		log.Printf("PIN locked out: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusPinBlocked)
		return
	}
	if !match {
		log.Printf("PIN mismatch, %d retries left", s.pins.RetriesLeft())
		if s.pins.RetriesLeft() == 0 {
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusPinBlocked)
		} else {
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusPinInvalid)
		}
		return
	}

	pinToken := make([]byte, 32)
	if _, err := rand.Read(pinToken); err != nil {
		log.Printf("generate pinToken err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}
	s.setPinToken(pinToken, req.PinUvAuthProtocol, permissions, rpID, false)

	encryptedToken, err := pinprotocol.EncryptForProtocol(req.PinUvAuthProtocol, sharedSecret, pinToken)
	if err != nil {
		log.Printf("encrypt pinToken err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}

	resp, err := ctap2.EncodeClientPINTokenResponse(encryptedToken)
	if err != nil {
		log.Printf("EncodeClientPINTokenResponse err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}

	log.Printf("issued pinUvAuthToken")
	token.WriteCborResponse(parentCtx, evt, resp, ctap2.StatusSuccess)
}

// handleGetUvToken implements CTAP 2.1
// getPinUvAuthTokenUsingUvWithPermissions (subcommand 0x06): the
// Windows-Hello-style path. Instead of the platform sending us a
// browser-collected pinHashEnc, WE perform built-in user verification on our
// own side (via s.uvVerifier -- a system PIN dialog today, potentially
// biometrics later) and, on success, mint a UV-backed pinUvAuthToken. The
// browser never shows a PIN box.
//
// This is only reachable when getInfo advertised uv:true, which is gated on
// the internal-UV toggle plus a PIN being set; we re-check the toggle here as
// defense-in-depth in case it was flipped off between getInfo and this call.
func (s *server) handleGetUvToken(parentCtx context.Context, token *fidohid.SoftToken, evt fidohid.AuthEvent, req *ctap2.ClientPINRequest) {
	if !s.uvcfg.InternalUV() || !s.pins.IsSet() {
		log.Printf("getUvToken refused: internal UV not enabled")
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusUnsupportedOption)
		return
	}

	if req.Permissions == 0 {
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusInvalidParameter)
		return
	}
	if req.Permissions&^ctap2.PermSupportedMask != 0 {
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusUnauthorizedPermission)
		return
	}

	sharedSecret, err := s.keyAgreement.SharedSecretForProtocol(req.PinUvAuthProtocol, req.PeerKeyX, req.PeerKeyY)
	if err != nil {
		log.Printf("SharedSecret err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}

	// Built-in user verification (our own system prompt). This blocks on the
	// user; parentCtx cancellation (CTAPHID_CANCEL) aborts it.
	stopKA := token.StartKeepAlive(parentCtx, evt, fidohid.KeepAliveUPNeeded)
	outcome, err := s.uvVerifier.Verify(parentCtx, req.RpID)
	stopKA()
	if err != nil {
		log.Printf("getUvToken: uv method %q error: %s", s.uvVerifier.Name(), err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}

	switch outcome {
	case uvmethod.Verified:
		// fall through to mint the token
	case uvmethod.LockedOut:
		log.Printf("getUvToken: uv method %q locked out", s.uvVerifier.Name())
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusPinBlocked)
		return
	case uvmethod.Unavailable:
		log.Printf("getUvToken: uv method %q unavailable", s.uvVerifier.Name())
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusUnsupportedOption)
		return
	default: // Rejected
		log.Printf("getUvToken: user verification declined/failed")
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOperationDenied)
		return
	}

	uvToken := make([]byte, 32)
	if _, err := rand.Read(uvToken); err != nil {
		log.Printf("generate uvToken err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}
	s.setPinToken(uvToken, req.PinUvAuthProtocol, req.Permissions, req.RpID, true)

	encryptedToken, err := pinprotocol.EncryptForProtocol(req.PinUvAuthProtocol, sharedSecret, uvToken)
	if err != nil {
		log.Printf("encrypt uvToken err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}

	resp, err := ctap2.EncodeClientPINTokenResponse(encryptedToken)
	if err != nil {
		log.Printf("EncodeClientPINTokenResponse err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}

	log.Printf("issued UV-backed pinUvAuthToken (no browser PIN box)")
	token.WriteCborResponse(parentCtx, evt, resp, ctap2.StatusSuccess)
}

// decryptNewPIN validates and decrypts the newPinEnc field for setPIN,
// verifying pinUvAuthParam (computed over newPinEnc alone, unlike
// changePIN which includes pinHashEnc too) and stripping the zero padding
// PIN plaintexts are padded to a 64-byte boundary with.
func (s *server) decryptNewPIN(token *fidohid.SoftToken, parentCtx context.Context, evt fidohid.AuthEvent, req *ctap2.ClientPINRequest) ([]byte, string, bool) {
	sharedSecret, err := s.keyAgreement.SharedSecretForProtocol(req.PinUvAuthProtocol, req.PeerKeyX, req.PeerKeyY)
	if err != nil {
		log.Printf("SharedSecret err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return nil, "", false
	}

	if len(req.NewPinEnc) == 0 || len(req.PinUvAuthParam) == 0 {
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusMissingParameter)
		return nil, "", false
	}

	if !pinprotocol.VerifyAuthenticateForProtocol(req.PinUvAuthProtocol, sharedSecret, req.NewPinEnc, req.PinUvAuthParam) {
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusPinAuthInvalid)
		return nil, "", false
	}

	newPinPadded, err := pinprotocol.DecryptForProtocol(req.PinUvAuthProtocol, sharedSecret, req.NewPinEnc)
	if err != nil {
		log.Printf("decrypt newPinEnc err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return nil, "", false
	}

	return sharedSecret, trimPINPadding(newPinPadded), true
}

// trimPINPadding strips the trailing zero-byte padding CTAP2 platforms pad
// newPinEnc plaintext to (64 bytes for Protocol One).
func trimPINPadding(padded []byte) string {
	i := len(padded)
	for i > 0 && padded[i-1] == 0 {
		i--
	}
	return string(padded[:i])
}

func isSupportedPinProtocol(proto int) bool {
	return proto == pinprotocol.ProtocolOne || proto == pinprotocol.ProtocolTwo
}

// verifyPinToken checks pinUvAuthParam against the current pinUvAuthToken
// for a privileged (token-gated) request, enforcing protocol, token expiry,
// permission bitmask, and optional RP ID binding, using constant-time comparison
// on the derived HMAC to avoid a timing oracle.
func (s *server) verifyPinToken(proto int, message, pinUvAuthParam []byte, requiredPerm int, rpID string, consumeUP bool) (bool, bool) {
	s.pinTokenMu.Lock()
	defer s.pinTokenMu.Unlock()

	tok := s.pinToken
	if len(tok.value) == 0 || len(pinUvAuthParam) == 0 || tok.protocol != proto {
		return false, false
	}
	if time.Now().After(tok.expiresAt) {
		return false, false
	}
	if tok.permissions&requiredPerm == 0 {
		return false, false
	}
	if tok.rpID != "" && rpID != "" && tok.rpID != rpID {
		return false, false
	}
	if tok.rpID != "" && (requiredPerm == ctap2.PermMakeCredential || requiredPerm == ctap2.PermGetAssertion) && rpID == "" {
		return false, false
	}
	expected := pinprotocol.AuthenticateForProtocol(proto, tok.value, message)
	if len(expected) == 0 || subtle.ConstantTimeCompare(expected, pinUvAuthParam) != 1 {
		return false, false
	}

	upSatisfied := false
	if consumeUP && tok.fromInternalUV && !tok.upConsumed && time.Since(tok.issuedAt) <= internalUVUPWindow {
		s.pinToken.upConsumed = true
		upSatisfied = true
	}
	return true, upSatisfied
}

// handleReset implements CTAP2 authenticatorReset (0x07): after explicit
// user confirmation, rotates the TPM epoch (invalidating all non-resident and
// resident keys) and wipes the resident credential and PIN stores.
func (s *server) handleReset(parentCtx context.Context, token *fidohid.SoftToken, evt fidohid.AuthEvent) {
	log.Printf("got CTAP2 authenticatorReset")

	pinResultCh, err := s.pe.ConfirmPresence(parentCtx, "FIDO FACTORY RESET - Wipe PIN & ALL credentials?", [32]byte{}, [32]byte{})
	if err != nil {
		log.Printf("reset pinentry err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOperationDenied)
		return
	}

	stopKA := token.StartKeepAlive(parentCtx, evt, fidohid.KeepAliveUPNeeded)
	defer stopKA()

	ctx, cancel := context.WithTimeout(parentCtx, 30*time.Second)
	defer cancel()

	select {
	case result := <-pinResultCh:
		stopKA()
		if !result.OK {
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOperationDenied)
			return
		}
	case <-ctx.Done():
		stopKA()
		if parentCtx.Err() != nil {
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusKeepAliveCancel)
			return
		}
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOperationDenied)
		return
	}

	if err := s.signer.Reset(); err != nil {
		log.Printf("signer Reset err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}
	if err := s.resident.Clear(); err != nil {
		log.Printf("resident Clear err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}
	if err := s.pins.Clear(); err != nil {
		log.Printf("pins Clear err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}
	if s.blobs != nil {
		_ = s.blobs.Clear()
	}
	s.clearPinToken()
	s.getAssertionCursorMu.Lock()
	s.getAssertionCursor = getAssertionCursor{}
	s.getAssertionCursorMu.Unlock()
	s.credMgmtCursorMu.Lock()
	s.credMgmtCursor = credMgmtCursor{}
	s.credMgmtCursorMu.Unlock()

	log.Printf("authenticatorReset complete")
	token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusSuccess)
}

// handleLargeBlobs implements CTAP 2.1 authenticatorLargeBlobs (0x0C, §6.10).
func (s *server) handleLargeBlobs(parentCtx context.Context, token *fidohid.SoftToken, evt fidohid.AuthEvent, body []byte) {
	req, err := ctap2.DecodeLargeBlobsRequest(body)
	if err != nil {
		log.Printf("decode largeBlobs err: %s", err)
		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
		return
	}

	if req.Get > 0 {
		data := s.blobs.Get()
		if req.Offset < 0 || req.Offset > len(data) {
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusInvalidParameter)
			return
		}
		end := req.Offset + req.Get
		if end > len(data) {
			end = len(data)
		}
		resp, err := ctap2.EncodeLargeBlobsResponse(data[req.Offset:end])
		if err != nil {
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
			return
		}
		token.WriteCborResponse(parentCtx, evt, resp, ctap2.StatusSuccess)
		return
	}

	if len(req.Set) > 0 {
		if s.pins.IsSet() {
			if !isSupportedPinProtocol(req.PinUvAuthProtocol) {
				token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusInvalidParameter)
				return
			}
			msg := ctap2.LargeBlobsAuthMessage(req.Offset, req.Set)
			ok, _ := s.verifyPinToken(req.PinUvAuthProtocol, msg, req.PinUvAuthParam, ctap2.PermLargeBlobWrite, "", false)
			if !ok {
				token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusPinAuthInvalid)
				return
			}
		}

		s.largeBlobMu.Lock()
		defer s.largeBlobMu.Unlock()

		if req.Offset == 0 {
			if req.Length < 17 {
				token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusInvalidParameter)
				return
			}
			if req.Length > ctap2.MaxSerializedLargeBlobArray {
				token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusRequestTooLarge)
				return
			}
			s.largeBlobBuf = make([]byte, 0, req.Length)
			s.largeBlobExpectedLen = req.Length
		}

		if req.Offset != len(s.largeBlobBuf) || len(s.largeBlobBuf)+len(req.Set) > s.largeBlobExpectedLen {
			s.largeBlobBuf = nil
			s.largeBlobExpectedLen = 0
			token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusInvalidParameter)
			return
		}

		s.largeBlobBuf = append(s.largeBlobBuf, req.Set...)
		if len(s.largeBlobBuf) == s.largeBlobExpectedLen {
			buf := s.largeBlobBuf
			s.largeBlobBuf = nil
			s.largeBlobExpectedLen = 0

			sum := sha256.Sum256(buf[:len(buf)-16])
			if subtle.ConstantTimeCompare(sum[:16], buf[len(buf)-16:]) != 1 {
				token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusIntegrityFailure)
				return
			}
			if err := s.blobs.Set(buf); err != nil {
				log.Printf("largeBlobs persist err: %s", err)
				token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusOther)
				return
			}
		}

		token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusSuccess)
		return
	}

	token.WriteCborResponse(parentCtx, evt, nil, ctap2.StatusMissingParameter)
}

func isAllowedByCredProtect(credProtect int, hasAllowList, userVerified bool) bool {
	if userVerified {
		return true
	}
	switch credProtect {
	case 0, ctap2.CredProtectUVOptional:
		return true
	case ctap2.CredProtectUVOptionalWithCredentialIDList:
		return hasAllowList
	case ctap2.CredProtectUVRequired:
		return false
	default:
		return false
	}
}

func filterCredentialsByCredProtect(creds []residentstore.Credential, userVerified bool) []residentstore.Credential {
	out := make([]residentstore.Credential, 0, len(creds))
	for _, c := range creds {
		if isAllowedByCredProtect(c.CredProtect, false, userVerified) {
			out = append(out, c)
		}
	}
	return out
}
