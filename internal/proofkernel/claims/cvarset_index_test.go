package claims

import "testing"

func TestCVarSetSystemSizeRequiresKnownExtent(t *testing.T) {
	for _, test := range []struct {
		name      string
		size      int
		bounds    map[string][]int
		forbidden map[string]bool
		unknown   map[string]bool
		want      bool
	}{
		{"CFLAG", 1000, map[string][]int{}, nil, nil, true},
		{"PALAM", 100, map[string][]int{}, nil, nil, true},
		{"JUEL", 200, map[string][]int{}, nil, nil, true},
		{"PALAM", 100, nil, nil, nil, false},
		{"PALAM", 100, map[string][]int{}, nil, map[string]bool{"PALAM": true}, false},
		{"PALAM", 100, map[string][]int{}, nil, map[string]bool{"PALAMNAME": true}, false},
		{"PALAM", 100, map[string][]int{}, map[string]bool{"PALAMNAME": true}, nil, false},
		{"PALAM", 100, map[string][]int{"PALAM": {300}}, nil, nil, false},
		{"PALAM", 300, map[string][]int{"PALAM": {300}}, nil, nil, true},
		{"PALAM", 100, map[string][]int{"PALAMNAME": {300}}, nil, nil, false},
	} {
		catalog := NewVariableSizeCatalogWithAvailability(test.bounds, test.forbidden, test.unknown)
		if got := certifiesCVarSetSystemSize(test.name, test.size, NamePolicy{}, catalog); got != test.want {
			t.Errorf("%s size %d with bounds=%v forbidden=%v unknown=%v: %t", test.name, test.size, test.bounds, test.forbidden, test.unknown, got)
		}
	}
}
