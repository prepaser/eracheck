package engine

import (
	"slices"
	"testing"
)

func TestCallSiteActualPartsOmittedArguments(t *testing.T) {
	for _, test := range []struct {
		source string
		want   []string
	}{
		{"", nil},
		{",", nil},
		{",1,\u00a0,", []string{"1", "\u00a0"}},
		{"(1,,  )", []string{"1", ""}},
		{",1,2,", []string{"1", "2"}},
		{",1,2,  ", []string{"1", "2"}},
		{",1,2,,", []string{"1", "2", ""}},
		{",,1,2", []string{"", "1", "2"}},
		{"(,1,2,)", []string{"", "1", "2"}},
		{",(1,2),", []string{"(1,2)"}},
	} {
		got, ok := CallSiteActualParts(test.source, defaultSyntaxPolicy())
		if !ok || !slices.Equal(got, test.want) {
			t.Errorf("%q: got %q, %v; want %q", test.source, got, ok, test.want)
		}
	}
}
