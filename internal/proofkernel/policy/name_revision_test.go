package policy

import "testing"

func TestNamePolicyRevisionOptions(t *testing.T) {
	for _, configured := range []bool{false, true} {
		for variables := NameMatch(0); variables <= 3; variables++ {
			for functions := NameMatch(0); functions <= 3; functions++ {
				for labels := NameMatch(0); labels <= 3; labels++ {
					for options := range 8 {
						p := NamePolicy{Variables: variables, Functions: functions, Labels: labels, OrdinalIgnoreCase: options&1 != 0, CommonFold: options&2 != 0, CultureSensitive: options&4 != 0, Configured: configured}
						if got, want := p.Revision(), p.Effective().computeRevision(); got != want {
							t.Fatalf("%+v: got %q, want %q", p, got, want)
						}
					}
				}
			}
		}
	}
}
