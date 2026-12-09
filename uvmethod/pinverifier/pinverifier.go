// Package pinverifier is the PIN-backed implementation of uvmethod.Verifier.
// It collects a PIN in tpm-fido's own pinentry dialog and checks it against
// the pinstore, so CTAP 2.1 internal UV never routes the PIN through the
// browser.
package pinverifier

import (
	"context"
	"fmt"
	"log"
	"os/exec"
	"strconv"
	"strings"

	"github.com/psanford/tpm-fido/pinentry"
	"github.com/psanford/tpm-fido/pinprotocol"
	"github.com/psanford/tpm-fido/uvmethod"
)

// PINStore is the subset of *pinstore.Store this verifier needs.
type PINStore interface {
	IsSet() bool
	// Verify takes left-16-bytes-of-SHA-256(PIN), returns match, and a
	// non-nil error when locked out.
	Verify(hash []byte) (bool, error)
	RetriesLeft() int
	PINLength() int
	RecordPINLength(pinLen int) error
}

// Verifier verifies the user by PIN entry via pinentry.
type Verifier struct {
	pe  *pinentry.Pinentry
	pin PINStore
}

func New(pe *pinentry.Pinentry, pin PINStore) *Verifier {
	return &Verifier{pe: pe, pin: pin}
}

func (v *Verifier) Name() string { return "pin" }

func (v *Verifier) Verify(ctx context.Context, rpID string) (uvmethod.Outcome, error) {
	if !v.pin.IsSet() {
		// No PIN configured -> internal UV can't be performed. (getInfo
		// gates uv:true on a PIN being set, so we shouldn't normally get
		// here, but be defensive.)
		return uvmethod.Unavailable, nil
	}

	desc := "Verify your identity to sign in"
	if rpID != "" {
		desc = "Verify your identity to sign in to " + rpID
	}

	errMsg := ""
	for {
		pin, ok, usedNative := collectNativePIN(ctx, rpID, v.pin.PINLength(), errMsg)
		if !usedNative {
			ch, err := v.pe.CollectPIN(ctx, desc)
			if err != nil {
				log.Printf("pinverifier: CollectPIN err: %s", err)
				return uvmethod.Unavailable, err
			}

			var result pinentry.Result
			select {
			case result = <-ch:
			case <-ctx.Done():
				return uvmethod.Rejected, nil
			}
			ok = result.OK
			pin = result.PIN
			result.PIN = ""
		}

		if !ok || pin == "" {
			return uvmethod.Rejected, nil
		}

		pinRuneLen := len([]rune(pin))
		pinHash := pinprotocol.HashPIN(pin)
		pin = ""

		match, err := v.pin.Verify(pinHash)
		if err != nil {
			log.Printf("pinverifier: locked out: %s", err)
			return uvmethod.LockedOut, nil
		}
		if match {
			if v.pin.PINLength() == 0 {
				_ = v.pin.RecordPINLength(pinRuneLen)
			}
			return uvmethod.Verified, nil
		}

		left := v.pin.RetriesLeft()
		log.Printf("pinverifier: PIN mismatch, %d retries left", left)
		if !usedNative {
			return uvmethod.Rejected, nil
		}
		errMsg = fmt.Sprintf("Incorrect PIN (%d retries left)", left)
	}
}

func collectNativePIN(ctx context.Context, rpID string, pinLen int, errMsg string) (pin string, ok bool, usedNative bool) {
	trayPath, err := exec.LookPath("tpm-fido-tray")
	if err != nil {
		return "", false, false
	}

	args := []string{"--prompt-pin", "--rp", rpID, "--pin-len", strconv.Itoa(pinLen)}
	if errMsg != "" {
		args = append(args, "--error", errMsg)
	}

	out, err := exec.CommandContext(ctx, trayPath, args...).Output()
	if err != nil {
		return "", false, true
	}
	return strings.TrimRight(string(out), "\r\n"), true, true
}
