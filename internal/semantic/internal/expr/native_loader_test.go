package expr

import "testing"

func TestEnumFilesArgumentsReachable(t *testing.T) {
	for _, test := range []struct {
		directory        string
		reachable, known bool
	}{
		{"", true, true},
		{`.\.`, true, true},
		{`..\`, true, true},
		{`C:\`, false, true},
		{`\root`, false, true},
		{`../C:/root`, false, true},
		{"subdir", false, false},
	} {
		if reachable, known := EnumFilesArgumentsReachable(test.directory); reachable != test.reachable || known != test.known {
			t.Errorf("%q: got (%t, %t), want (%t, %t)", test.directory, reachable, known, test.reachable, test.known)
		}
	}
}
