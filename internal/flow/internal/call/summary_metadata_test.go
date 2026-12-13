package call

import (
	"reflect"
	"testing"
)

func TestSummaryMetadataRoundTrip(t *testing.T) {
	for _, test := range []struct {
		summary  Summary
		optional []bool
		defaults []string
	}{
		{Summary{}, []bool{}, []string{}},
		{Summary{ReturnParams: []string{"ARG"}}, []bool{false}, []string{""}},
		{Summary{ParameterCount: 2, ParameterDefaults: []string{"", "3"}, ParameterOptional: []bool{false, true}}, []bool{false, true}, []string{"", "3"}},
		{Summary{ParameterCount: 1, ParameterDefaults: []string{`"text"`}, ParameterOptional: []bool{true}}, []bool{true}, []string{`"text"`}},
	} {
		encoded := encodeSummaryCallMetadata(test.summary)
		count, optional, defaults, ok := DecodeSummaryCallMetadata(encoded)
		if !ok || count != len(test.optional) || !reflect.DeepEqual(optional, test.optional) || !reflect.DeepEqual(defaults, test.defaults) {
			t.Fatalf("metadata %q decoded as %d, %v, %v, %v", encoded, count, optional, defaults, ok)
		}
		copy := Summary{ParameterCount: count, ParameterDefaults: defaults, ParameterOptional: optional}
		if encodeSummaryCallMetadata(copy) != encoded {
			t.Fatalf("metadata did not round trip: %q", encoded)
		}
	}
	for _, input := range []string{"", "-1", "bad", "999999999999999999999", "1", "1\x1f2\x1f3", "2\x1f0\x1f"} {
		if _, _, _, ok := DecodeSummaryCallMetadata(input); ok {
			t.Fatalf("malformed metadata accepted: %q", input)
		}
	}
}
