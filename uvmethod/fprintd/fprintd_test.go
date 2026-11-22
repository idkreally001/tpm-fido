package fprintd

import "testing"

func TestHasEnrolledFinger(t *testing.T) {
	enrolled := "found 1 devices\nDevice at /net/reactivated/Fprint/Device/0\nUsing device /net/reactivated/Fprint/Device/0\nFingerprints for user alice on Synaptics:\n - #0: right-index-finger\n"
	if !hasEnrolledFinger(enrolled) {
		t.Fatal("expected enrolled finger to be detected")
	}

	empty := "found 1 devices\nFingerprints for user alice on Synaptics:\nUser alice has no fingers enrolled for Synaptics.\n"
	if hasEnrolledFinger(empty) {
		t.Fatal("expected no enrolled fingers")
	}
}
