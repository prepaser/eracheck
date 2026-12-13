package certificate

import (
	"github.com/prepaser/eracheck/internal/model"
	"testing"
)

func TestFunctionNamesOpaqueHeaderDecoding(t *testing.T) {
	tests := []struct {
		name, path, encoding, text     string
		decoding, loader, source, want bool
	}{
		{"plain header", "file.erh", "utf-8", "; 문자\n#DIM SAVEDATA A\n#DIMS GLOBAL B, 2\n#DIM C=3000\n", true, false, false, false},
		{"macro", "file.erh", "utf-8", "#DEFINE X 1\n", true, false, false, true},
		{"case-changing macro", "file.erh", "utf-8", "#define X 1\n", true, false, false, true},
		{"marker", "file.erh", "utf-8", ";!; #DEFINE X 1\n", true, false, false, true},
		{"continuation", "file.erh", "utf-8", "{\n#DIM X\n}\n", true, false, false, true},
		{"non-ascii leading space", "file.erh", "utf-8", "\u3000#DIM X\n", true, false, false, true},
		{"non-ascii comment prefix", "file.erh", "utf-8", "\u3000; comment\n", true, false, false, true},
		{"non-ascii declaration", "file.erh", "utf-8", "#DIM 변수\n", true, false, false, true},
		{"carriage return comment", "file.erh", "utf-8", "; comment\r#DEFINE X 1\n", true, false, false, true},
		{"rename in comment", "file.erh", "utf-8", "; [[ALIAS]]\n#DIM X\n", true, false, false, true},
		{"windows line ending", "file.erh", "utf-8", "; comment\r\n#DIM X\r\n", true, false, false, false},
		{"inline comment", "file.erh", "utf-8", "#DIM X ;!; #DEFINE X 1\n", true, false, false, true},
		{"function source", "file.erb", "utf-8", "@F\nPRINTL 한글\nRETURN\n@G\nRETURN\n", true, false, false, false},
		{"function header with unicode", "file.erb", "utf-8", "@한글\nRETURN\n", true, false, false, true},
		{"unicode before function", "file.erb", "utf-8", "\u3000@F\nRETURN\n", true, false, false, true},
		{"function continuation", "file.erb", "utf-8", "{\n@F\n}\n", true, false, false, true},
		{"function preprocessor", "file.erb", "utf-8", "[IF A]\n@F\n[ENDIF]\n", true, false, false, true},
		{"function macro", "file.erb", "utf-8", "#DEFINE X @F\n", true, false, false, true},
		{"function rename", "file.erb", "utf-8", "PRINTL [[ALIAS]]\n", true, false, false, true},
		{"other encoding", "file.erh", "cp932", "#DIM X\n", true, false, false, true},
		{"unknown file", "file.erh", "utf-8", "#DIM X\n", true, true, false, true},
		{"ambiguous source set", "file.erh", "utf-8", "#DIM X\n", true, false, true, true},
		{"nonambiguous source", "file.erb", "utf-8", "@F\nRETURN\n", false, false, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := ProjectSourceReader{Sources: []model.SourceFile{{Path: tt.path, Encoding: tt.encoding, Text: tt.text, DecodingAmbiguous: tt.decoding, LoaderEffectsOpaque: tt.loader, SourceSetAmbiguous: tt.source}}}
			if got := r.FunctionNamesOpaque(); got != tt.want {
				t.Fatalf("opaque=%t, want %t", got, tt.want)
			}
		})
	}
}
