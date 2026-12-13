package integration

import (
	"fmt"
	"slices"
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	"github.com/prepaser/eracheck/internal/frontend"
	"github.com/prepaser/eracheck/internal/model"
)

func TestLexicalHelpers(t *testing.T) {
	checks := []struct {
		name, source string
		want         []string
	}{
		{"split top level", `A,(B,C),"D,E"`, []string{"A", "(B,C)", `"D,E"`}},
		{"form arguments", `@"%TEXTR("A,B/C")%", "L"`, []string{`@"%TEXTR("A,B/C")%"`, ` "L"`}},
		{"quoted-percent form arguments", `@"%TEXTR("%", "A,B")%", "L"`, []string{`@"%TEXTR("%", "A,B")%"`, ` "L"`}},
		{"form modulo arguments", `@"{ARG % 60}", 1`, []string{`@"{ARG % 60}"`, " 1"}},
		{"escaped quote", `"a\"b,c", tail`, []string{`"a\"b,c"`, " tail"}},
	}
	for _, check := range checks {
		if got := splitTopLevel(check.source); !slices.Equal(got, check.want) {
			t.Fatalf("%s split = %q, want %q", check.name, got, check.want)
		}
	}
	if got, want := flowir.SplitArguments(`"button", 0, , , ,`), []string{`"button"`, " 0", " ", " ", " "}; !slices.Equal(got, want) {
		t.Fatalf("trailing-comma arguments = %q, want %q", got, want)
	}
}

func TestLogicalSourceLineCursorParity(t *testing.T) {
	lines, candidates := frontend.LogicalLines(testMainFile, "A\r\n{\r\n B\r\n C\n}\nD")
	got := make([]string, len(lines))
	for i, line := range lines {
		got[i] = fmt.Sprintf("%d-%d:%s", line.Line, line.EndLine, line.Text)
	}
	want := []string{"1-1:A", "2-5:B  C", "6-6:D"}
	if !slices.Equal(got, want) || len(candidates) != 0 {
		t.Fatalf("logical lines = %q diagnostics=%+v", got, candidates)
	}
}

func splitTopLevel(source string) []string {
	cursor := model.NewTopLevelCursor(source)
	var out []string
	for {
		value, _, _, ok := cursor.Next()
		if !ok {
			return out
		}
		out = append(out, value)
	}
}
