package frontend

import (
	"encoding/binary"
	"testing"
	"unicode/utf16"
)

func TestDecodeEncodings(t *testing.T) {
	tests := []struct {
		name     string
		source   []byte
		want     string
		encoding Encoding
	}{
		{"utf8", []byte("abc"), "abc", UTF8},
		{"utf8-bom", append([]byte{0xef, 0xbb, 0xbf}, []byte("abc")...), "abc", UTF8},
		{"cp932", []byte{0x82, 0xa0}, "あ", CP932},
		{"cp932 extensions", []byte{0x81, 0x60, 0x87, 0x40, 0xfa, 0x40, 0xfc, 0x4b}, "～①ⅰ黑", CP932},
		{"utf16le", utf16Bytes("abc", false), "abc", UTF16LE},
		{"utf16be", utf16Bytes("abc", true), "abc", UTF16BE},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, encoding, err := Decode(test.source)
			if err != nil || got != test.want || encoding != test.encoding {
				t.Fatalf("Decode() = %q, %q, %v", got, encoding, err)
			}
		})
	}
}

func TestDecodeRejectsMalformedUTF16(t *testing.T) {
	for _, source := range [][]byte{
		{0xff, 0xfe, 0x00},
		{0xff, 0xfe, 0x00, 0xd8},
		{0xfe, 0xff, 0xdc, 0x00},
		{0xff, 0xfe, 0x00, 0x00},
	} {
		if _, _, err := Decode(source); err == nil {
			t.Fatalf("Decode(%x) succeeded", source)
		}
	}
}

func TestDecodeRejectsMalformedCP932(t *testing.T) {
	for _, source := range [][]byte{{0x81}, {0x81, 0x30}, {0x81, 0x7f}, {0x81, 0xfd}, {0xf0}, {0xf0, 0x7f}, {0xf9, 0xfd}} {
		if _, _, err := DecodeForEngineWithEncoding(source, "common", "cp932"); err == nil {
			t.Fatalf("Decode(%x) succeeded", source)
		}
	}
}

func TestDecodeCP932UserDefinedCharacters(t *testing.T) {
	for _, test := range []struct {
		source []byte
		want   string
	}{
		{[]byte{0xf0, 0x40}, "\ue000"},
		{[]byte{0xf0, 0x7e}, "\ue03e"},
		{[]byte{0xf0, 0x80}, "\ue03f"},
		{[]byte{0xf0, 0xfc}, "\ue0bb"},
		{[]byte{0xf1, 0x40}, "\ue0bc"},
		{[]byte{0xf9, 0xfc}, "\ue757"},
		{[]byte{0x82, 0xa0, 0xf0, 0x40, 0xfd, 'A', 0xf9, 0xfc}, "あ\ue000\uf8f1A\ue757"},
	} {
		for _, engine := range []string{"common", "emuera-em", "emuera-1824"} {
			got, encoding, err := DecodeForEngine(test.source, engine)
			if err != nil || encoding != CP932 || got != test.want {
				t.Fatalf("DecodeForEngine(%x, %q) = %q, %q, %v; want %q", test.source, engine, got, encoding, err, test.want)
			}
		}
	}
}

func TestDecodeAcceptsCP932SingleByteExtensions(t *testing.T) {
	for _, test := range []struct {
		byte byte
		want rune
	}{
		{0xa0, '\uf8f0'}, {0xfd, '\uf8f1'}, {0xfe, '\uf8f2'}, {0xff, '\uf8f3'},
	} {
		got, encoding, err := Decode([]byte{test.byte})
		if err != nil || encoding != CP932 || []rune(got)[0] != test.want {
			t.Fatalf("Decode(%x) = %q, %q, %v", test.byte, got, encoding, err)
		}
	}
	got, _, err := Decode([]byte{0x82, 0xa0, 0xa0, 0xfd})
	if err != nil || got != "あ\uf8f0\uf8f1" {
		t.Fatalf("mixed CP932 extensions = %q, %v", got, err)
	}
}

func TestDecodeAcceptsLiteralReplacementRune(t *testing.T) {
	want := "\ufffd"
	got, encoding, err := Decode([]byte(want))
	if err != nil || got != want || encoding != UTF8 {
		t.Fatalf("Decode() = %q, %q, %v", got, encoding, err)
	}
}

func TestDecodeRejectsUndefinedCP932Pair(t *testing.T) {
	if _, _, err := DecodeForEngineWithEncoding([]byte{0x81, 0xc3}, "common", "cp932"); err == nil {
		t.Fatal("Decode() accepted an undefined CP932 pair")
	}
}

func TestDecodeRejectsMalformedUTF8BOM(t *testing.T) {
	source := []byte{0xef, 0xbb, 0xbf, '@', 0xc0, 0xaf}
	if _, _, err := Decode(source); err == nil {
		t.Fatalf("Decode(%x) succeeded", source)
	}
}

func TestDecodeRejectsNULInUTF8(t *testing.T) {
	for _, source := range [][]byte{
		{'@', 'M', 'A', 'I', 'N', 0},
		{0xef, 0xbb, 0xbf, '@', 'M', 'A', 'I', 'N', 0},
	} {
		if _, _, err := Decode(source); err == nil {
			t.Fatalf("Decode(%x) succeeded", source)
		}
	}
}

func TestLineCursorPreservesPhysicalLines(t *testing.T) {
	for _, source := range []string{"a\r\nb\nc", "a\rb\nc", "a\r\nb\rc"} {
		cursor := NewLineCursor(source)
		for i, want := range []string{"a", "b", "c"} {
			got, line, ok := cursor.Next()
			if !ok || got != want || line != i+1 {
				t.Fatalf("source %q line %d = %q, %d, %v", source, i, got, line, ok)
			}
		}
		if _, _, ok := cursor.Next(); ok {
			t.Fatalf("source %q cursor returned a line after EOF", source)
		}
	}
}

func TestLineCursorSpansExcludeAllPhysicalTerminators(t *testing.T) {
	for _, test := range []struct {
		source string
		offset uint32
	}{
		{"a\rb", 2},
		{"a\r\nb", 3},
	} {
		cursor := NewLineCursor(test.source)
		if _, _, _, _, ok := cursor.NextSpan(); !ok {
			t.Fatalf("source %q missing first line", test.source)
		}
		_, line, offset, length, ok := cursor.NextSpan()
		if !ok || uint32(line) != 2 || offset != test.offset || length != 1 {
			t.Fatalf("source %q span = %d:%d:%d, want 2:%d:1", test.source, line, offset, length, test.offset)
		}
	}
}

func utf16Bytes(text string, bigEndian bool) []byte {
	units := utf16.Encode([]rune(text))
	out := make([]byte, 2+len(units)*2)
	var order binary.ByteOrder = binary.LittleEndian
	out[0], out[1] = 0xff, 0xfe
	if bigEndian {
		order = binary.BigEndian
		out[0], out[1] = 0xfe, 0xff
	}
	for i, unit := range units {
		order.PutUint16(out[2+i*2:], unit)
	}
	return out
}
