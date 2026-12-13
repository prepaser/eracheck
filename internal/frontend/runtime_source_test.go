package frontend

import "testing"

func TestDecodeRuntimeSourceUsesLegacyCP932ForEmuera1824(t *testing.T) {
	got, encoding, err := DecodeForEngine([]byte{0x82, 0xa0}, "emuera-1824")
	if err != nil {
		t.Fatal(err)
	}
	if got != "あ" || encoding != CP932 {
		t.Fatalf("decoded source = %q, %q", got, encoding)
	}
}

func TestDecodeRuntimeSourceKeepsUnicodeBOMForEmuera1824(t *testing.T) {
	got, encoding, err := DecodeForEngine([]byte{0xef, 0xbb, 0xbf, 'A'}, "emuera-1824")
	if err != nil {
		t.Fatal(err)
	}
	if got != "A" || encoding != UTF8 {
		t.Fatalf("decoded source = %q, %q", got, encoding)
	}
}

func TestDecodeRuntimeSourceRejectsMalformedCP932ForEmuera1824(t *testing.T) {
	for _, source := range [][]byte{{0x82, 0xa0, 0}, {0x81}} {
		if _, _, err := DecodeForEngine(source, "emuera-1824"); err == nil {
			t.Fatalf("emuera-1824 accepted malformed CP932 source %x", source)
		}
	}
}

func TestDecodeRuntimeSourceAcceptsCP932SingleByteExtension(t *testing.T) {
	got, encoding, err := DecodeForEngine([]byte{0xff}, "emuera-1824")
	if err != nil || encoding != CP932 || got != "\uf8f3" {
		t.Fatalf("decoded source = %q, %q, %v", got, encoding, err)
	}
}

func TestDecodeRuntimeSourceDistinguishesUTF8FromCP932UserDefinedCharacter(t *testing.T) {
	source := []byte{0xf0, 0x90, 0x80, 0x80}
	modern, err := decodeRuntimeSourceDetailed(source, "emuera-em")
	if err != nil || modern.text != "\U00010000" || modern.encoding != UTF8 {
		t.Fatalf("modern decode = %#v, %v", modern, err)
	}
	legacy, err := decodeRuntimeSourceDetailed(source, "emuera-1824")
	if err != nil || legacy.text != modern.text || !legacy.ambiguous || len(legacy.alternates) == 0 || legacy.alternates[0] != "\ue04f\u0080\u0080" {
		t.Fatalf("legacy decode = %#v, %v", legacy, err)
	}
	common, err := decodeRuntimeSourceDetailed(source, "common")
	if err != nil || common.text != modern.text || common.encoding != UTF8 || !common.ambiguous {
		t.Fatalf("common decode = %#v, %v", common, err)
	}
}

func TestDecodeRuntimeSourceCommonMarksDivergentValidDecodings(t *testing.T) {
	source := []byte("PRINTL α\n")
	decoded, err := decodeRuntimeSourceDetailed(source, "common")
	if err != nil {
		t.Fatal(err)
	}
	if decoded.text != string(source) || decoded.encoding != UTF8 || !decoded.ambiguous {
		t.Fatalf("common decode = %#v", decoded)
	}
}

func TestDecodedSourceAgreementPreservesOnlyCommentChanges(t *testing.T) {
	for _, test := range []struct {
		name, first, second string
		equal               bool
	}{
		{"full comment", "@MAIN\n; α\nRETURN\n", "@MAIN\n; β\nRETURN\n", true},
		{"define comment", "#DEFINE VALUE 0 ; α\n#DIM USER_X\n", "#DEFINE VALUE 0 ; β\n#DIM USER_X\n", true},
		{"numeric comment", "PRINTV 1/USER_X ; α\n", "PRINTV 1/USER_X ; β\n", true},
		{"plain print text", "PRINT hello;α\n", "PRINT hello;β\n", false},
		{"string literal", "PRINTS \"a;α\"\n", "PRINTS \"a;β\"\n", false},
		{"escaped literal", "PRINTS \"x\\\";α\"\n", "PRINTS \"x\\\";β\"\n", false},
		{"name", "CALL USER_い@NAME\n", "CALL USER_縺@NAME\n", false},
		{"active marker", ";!;PRINT α\n", ";!;PRINT β\n", false},
		{"legacy marker", ";^;PRINT α\n", ";^;PRINT β\n", false},
		{"continuation", "{\n; α\n}\n", "{\n; β\n}\n", false},
		{"marked continuation", ";!;{\n; α\n}\n", ";!;{\n; β\n}\n", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := equivalentDecodedSource(test.first, test.second); got != test.equal {
				t.Fatalf("equivalent = %t, want %t", got, test.equal)
			}
		})
	}
}

func TestDecodedOutputDifferencesKeepOnlyOutputLines(t *testing.T) {
	for _, test := range []struct {
		name, first, second string
		line                uint32
	}{
		{"literal output", "@MAIN\nPRINTL α\nRETURN\n", "@MAIN\nPRINTL β\nRETURN\n", 2},
		{"mixed comment", "@MAIN\n; α\nPRINTL α\nRETURN\n", "@MAIN\n; β\nPRINTL β\nRETURN\n", 3},
		{"function name", "@USER_α\nRETURN\n", "@USER_β\nRETURN\n", 1},
		{"expression", "PRINTV UNICODEBYTE(\"α\")\n", "PRINTV UNICODEBYTE(\"β\")\n", 1},
		{"formatted output", "PRINTFORM {α}\n", "PRINTFORM {β}\n", 0},
		{"rename", "PRINTL [[α]]\n", "PRINTL [[β]]\n", 0},
		{"rename elsewhere", "@MAIN\nPRINTL α\n[[NAME]]\n", "@MAIN\nPRINTL β\n[[NAME]]\n", 0},
		{"macro declaration", "#DEFINE X 1\nPRINTL α\n", "#DEFINE X 1\nPRINTL β\n", 0},
		{"continuation", "{\nPRINTL α\n}\n", "{\nPRINTL β\n}\n", 0},
		{"source marker", ";^;PRINTL α\n", ";^;PRINTL β\n", 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			lines := decodedLocalDifferences(test.first, test.second)
			if test.line == 0 && lines != nil || test.line != 0 && (len(lines) != 1 || !lines[test.line]) {
				t.Fatalf("uncertain lines = %v, want %d", lines, test.line)
			}
		})
	}
}

func TestDecodeRuntimeSourceCommonKeepsIdenticalASCIIExact(t *testing.T) {
	decoded, err := decodeRuntimeSourceDetailed([]byte("@MAIN\n"), "common")
	if err != nil {
		t.Fatal(err)
	}
	if decoded.ambiguous || decoded.text != "@MAIN\n" || decoded.encoding != UTF8 {
		t.Fatalf("common ASCII decode = %#v", decoded)
	}
}

func TestContinuationReplacementKeepsEmuera1824LegacySpace(t *testing.T) {
	request := Request{
		Engine:  "emuera-1824",
		Runtime: RuntimeConfig{ReplaceContinuationBR: "|"},
	}
	if got := continuationReplacement(request); got != " " {
		t.Fatalf("continuation replacement = %q, want legacy space", got)
	}
	request = Request{Runtime: RuntimeConfig{ReplaceContinuationBR: "|", Loaded: true}}
	if got := continuationReplacement(request); got != "|" {
		t.Fatalf("modern continuation replacement = %q", got)
	}
}

func TestScriptCommentNUL(t *testing.T) {
	const text = "@F\n\t; note\x00\nRETURN\n"
	for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
		decoded, err := decodeScript([]byte(text), engine)
		if err != nil || decoded.commentIssue == nil || decoded.text != text {
			t.Fatalf("%s: decoded=%+v err=%v", engine, decoded, err)
		}
		if _, err := decodeRuntimeSourceDetailed([]byte(text), engine); err == nil {
			t.Fatal("accepted NUL in auxiliary input")
		}
	}
	for _, bad := range []string{";!;PRINTL \x00", ";#;\x00", ";^;\x00", ";[[ALIAS]]\x00", "; comment\x00\n@MAIN\x00", "{\nPRINTL string\n;\x00\n}"} {
		if _, _, err := DecodeForEngine([]byte(bad), "common"); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}
