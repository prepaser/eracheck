package model

import (
	"slices"
	"testing"
)

func TestFormattedConstructionExpressions(t *testing.T) {
	for _, test := range []struct {
		source string
		raw    bool
		want   []string
	}{
		{`@"\@0?{++CONST}#{-+VALUE}\@"`, false, []string{"0", "++CONST", "-+VALUE"}},
		{`STRLENS(\@FLAG?{VALUE}#other\@)`, false, []string{"FLAG", "VALUE"}},
		{`@"prefix {X,++CONST} suffix"`, false, []string{"X", "++CONST"}},
		{`@"{LEFT,WIDTH,RIGHT}"`, false, []string{"LEFT", "WIDTH"}},
		{`TOSTR(@"{TOSTR(@"{++CONST}")}")`, false, []string{`TOSTR(@"{++CONST}")`, "++CONST"}},
		{`@"%USER_OUTER(@"x%USER_INNER(@"%USER_TEXT%", 1)%y", "z", )%"`, false, []string{`USER_OUTER(@"x%USER_INNER(@"%USER_TEXT%", 1)%y", "z", )`, `USER_INNER(@"%USER_TEXT%", 1)`, "USER_TEXT"}},
		{`"plain {-+X}"`, false, nil},
		{`raw -+X`, true, nil},
		{`raw \@0?{++CONST}#{-+VALUE}\@`, true, []string{"0", "++CONST", "-+VALUE"}},
		{`\@1?{A}#text\@ middle \@0?left#{B}\@`, true, []string{"1", "A", "0", "B"}},
		{`\@1?\@0?{A}#{B}\@#{C}\@`, true, []string{"1", "0", "A", "B", "C"}},
	} {
		t.Run(test.source, func(t *testing.T) {
			var got []string
			collect := func(source string) { got = append(got, TrimSyntaxSpace(source, DefaultSyntaxPolicy())) }
			if test.raw {
				WalkFormattedBodyExpressions(test.source, DefaultSyntaxPolicy(), collect)
			} else {
				WalkFormattedStringExpressions(test.source, DefaultSyntaxPolicy(), collect)
			}
			if !slices.Equal(got, test.want) {
				t.Fatalf("expressions=%q want=%q", got, test.want)
			}
		})
	}
}
