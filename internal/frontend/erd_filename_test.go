package frontend

import "testing"

func TestERDFileNamePreservesNativeTableIdentity(t *testing.T) {
	for _, base := range []string{" TABLE", "TABLE ", "TABLE @1", " TABLE@1", "TABLE@01", "TABLE@+1", "TABLE@ 1"} {
		if _, _, ok := erdFileName(base); ok {
			t.Fatalf("noncanonical native table filename %q was rebound", base)
		}
	}
	for _, base := range []string{"TABLE", "TABLE@1", "TABLE@2", "TABLE@3"} {
		if variable, _, ok := erdFileName(base); !ok || variable != "TABLE" {
			t.Fatalf("valid native table filename %q rejected", base)
		}
	}
}
