// Package fprintd implements uvmethod.Verifier using fprintd-verify, with
// automatic fallback to a secondary verifier (e.g. pinverifier) when no
// fingerprint reader/enrolled finger is available or verification fails.
package fprintd

import (
	"context"
	"log"
	"os"
	"os/exec"
	"strings"

	"github.com/psanford/tpm-fido/uvmethod"
)

type Verifier struct {
	fallback uvmethod.Verifier
}

func New(fallback uvmethod.Verifier) *Verifier {
	return &Verifier{fallback: fallback}
}

func (v *Verifier) Name() string {
	if v.fallback != nil {
		return "fprintd+" + v.fallback.Name()
	}
	return "fprintd"
}

func (v *Verifier) Available() bool {
	if _, err := exec.LookPath("fprintd-verify"); err != nil {
		return false
	}
	user := os.Getenv("USER")
	if user == "" {
		return false
	}
	out, err := exec.Command("fprintd-list", user).CombinedOutput()
	if err != nil {
		return false
	}
	return hasEnrolledFinger(string(out))
}

func hasEnrolledFinger(listOutput string) bool {
	return strings.Contains(listOutput, "Fingerprints for user") && strings.Contains(listOutput, " - ")
}

func (v *Verifier) Verify(ctx context.Context, rpID string) (uvmethod.Outcome, error) {
	if !v.Available() {
		if v.fallback != nil {
			return v.fallback.Verify(ctx, rpID)
		}
		return uvmethod.Unavailable, nil
	}

	cmd := exec.CommandContext(ctx, "fprintd-verify")
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return uvmethod.Rejected, nil
	}
	if err == nil && strings.Contains(string(out), "verify-match") {
		return uvmethod.Verified, nil
	}

	log.Printf("fprintd: verify did not match (%v), falling back", err)
	if v.fallback != nil {
		return v.fallback.Verify(ctx, rpID)
	}
	return uvmethod.Rejected, nil
}
