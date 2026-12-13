package frontend

import "testing"

func TestAgreedDecodedDefines(t *testing.T) {
	for _, test := range []struct {
		name, first, second string
		want                bool
	}{
		{"comment varies", "#DEFINE FN USER_OTHER ; α\n", "#DEFINE FN USER_OTHER ; β\n", true},
		{"different value", "#DEFINE FN USER_OTHER\n", "#DEFINE FN STRLENS\n", false},
		{"different name", "#DEFINE FN USER_OTHER\n", "#DEFINE FN2 USER_OTHER\n", false},
		{"conditional", "[IF A]\n#DEFINE FN USER_OTHER\n[ENDIF]\n", "[IF A]\n#DEFINE FN USER_OTHER\n[ENDIF]\n", false},
		{"multiple definitions", "#DEFINE FN USER_OTHER\n#DEFINE X Y\n", "#DEFINE FN USER_OTHER\n#DEFINE X Y\n", true},
		{"numeric expression", "#DEFINE X (1-1) ; α\n", "#DEFINE X (1-1) ; β\n", true},
		{"unrelated declaration", "#DEFINE X 0 ; α\n#DIM USER_Q\n", "#DEFINE X 0 ; β\n#DIM USER_Q\n", true},
		{"unrelated quoted macro", "#DEFINE X 0\n#DEFINE Y \"α\"\n", "#DEFINE X 0\n#DEFINE Y \"β\"\n", true},
		{"unrelated active declaration", "#DEFINE X 0 ; α\n;!;#DIM USER_Q\n", "#DEFINE X 0 ; β\n;!;#DIM USER_Q\n", true},
		{"different uncertain name", "#DEFINE X 0\n#DEFINE Y \"α\"\n", "#DEFINE X 0\n#DEFINE Z \"β\"\n", false},
		{"same name uncertain", "#DEFINE X 0\n#DEFINE X \"α\"\n", "#DEFINE X 0\n#DEFINE X \"β\"\n", false},
		{"different order", "#DEFINE X Y\n#DEFINE Y Z\n", "#DEFINE Y Z\n#DEFINE X Y\n", false},
		{"conflicting definitions", "#DEFINE X 0\n#DEFINE X 1\n", "#DEFINE X 0\n#DEFINE X 1\n", false},
		{"comment hides quote", "#DEFINE X \"a;b\"\n", "#DEFINE X \"a;c\"\n", false},
		{"formatted replacement", "#DEFINE X \\@a;b\\@\n", "#DEFINE X \\@a;c\\@\n", false},
		{"debug marker", "#DEFINE FN USER_OTHER\n;#;#DEFINE FN STRLENS\n", "#DEFINE FN USER_OTHER\n;#;#DEFINE FN STRLENS\n", false},
		{"quoted value", "#DEFINE FN \"USER_OTHER\"\n", "#DEFINE FN \"USER_OTHER\"\n", false},
		{"non-ASCII value", "#DEFINE FN α\n", "#DEFINE FN α\n", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			got := agreedDecodedDefines(test.first, test.second)
			if (len(got) != 0) != test.want {
				t.Fatalf("agreement = %v, want %t", got, test.want)
			}
		})
	}
}
