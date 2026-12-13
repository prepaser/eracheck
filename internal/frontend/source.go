package frontend

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"fmt"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

type Encoding string

const (
	UTF8              Encoding = "utf-8"
	UTF16LE           Encoding = "utf-16le"
	UTF16BE           Encoding = "utf-16be"
	CP932             Encoding = "cp932"
	invalidCP932Error          = "invalid CP932 byte sequence at offset %d"
)

func Decode(source []byte) (string, Encoding, error) {
	text, encoding, err := decodeText(source)
	if err == nil {
		err = nulError(text, encoding)
	}
	if err != nil {
		return "", "", err
	}
	return text, encoding, nil
}

func nulError(text string, encoding Encoding) error {
	if strings.IndexByte(text, 0) < 0 {
		return nil
	}
	switch encoding {
	case UTF8:
		return fmt.Errorf("NUL byte in UTF-8 source")
	case UTF16LE, UTF16BE:
		return fmt.Errorf("NUL code unit in UTF-16 source")
	default:
		return fmt.Errorf("NUL byte in non-UTF-16 source")
	}
}

func decodeText(source []byte) (string, Encoding, error) {
	switch {
	case bytes.HasPrefix(source, []byte{0xef, 0xbb, 0xbf}):
		payload := source[3:]
		if !utf8.Valid(payload) {
			return "", "", fmt.Errorf("invalid UTF-8 payload after BOM")
		}
		return string(payload), UTF8, nil
	case bytes.HasPrefix(source, []byte{0xff, 0xfe}):
		text, err := decodeUTF16(source[2:], false)
		return text, UTF16LE, err
	case bytes.HasPrefix(source, []byte{0xfe, 0xff}):
		text, err := decodeUTF16(source[2:], true)
		return text, UTF16BE, err
	case utf8.Valid(source):
		return string(source), UTF8, nil
	}
	text, err := decodeCP932(source)
	if err != nil {
		return "", "", fmt.Errorf("cannot decode source: %w", err)
	}
	return text, CP932, nil
}

func decodeUTF16(source []byte, bigEndian bool) (string, error) {
	if len(source)%2 != 0 {
		return "", fmt.Errorf("odd UTF-16 payload length")
	}
	units := make([]uint16, len(source)/2)
	for i := range units {
		if bigEndian {
			units[i] = uint16(source[2*i])<<8 | uint16(source[2*i+1])
		} else {
			units[i] = uint16(source[2*i]) | uint16(source[2*i+1])<<8
		}
	}
	for i, value := range units {
		if err := validateUTF16Unit(units, i, value); err != nil {
			return "", err
		}
	}
	return string(utf16.Decode(units)), nil
}

//go:embed cp932.bin
var cp932Pairs []byte

func decodeCP932(source []byte) (string, error) {
	const trails = 188
	var text strings.Builder
	text.Grow(len(source))
	undefined := false
	for i := 0; i < len(source); i++ {
		b := source[i]
		switch {
		case b < 0x80:
			text.WriteByte(b)
		case b == 0x80:
			text.WriteRune(0x80)
		case b == 0xa0:
			text.WriteRune(0xf8f0)
		case b >= 0xa1 && b <= 0xdf:
			text.WriteRune(0xff61 + rune(b-0xa1))
		case b >= 0xfd:
			text.WriteRune(0xf8f1 + rune(b-0xfd))
		default:
			if i+1 == len(source) {
				return "", fmt.Errorf(invalidCP932Error, i)
			}
			t := source[i+1]
			if t < 0x40 || t == 0x7f || t > 0xfc {
				return "", fmt.Errorf(invalidCP932Error, i)
			}
			i++

			// Pack the two lead ranges and skip the unused trail byte 0x7f.
			row, col := int(b-0x81), int(t-0x40)
			if b >= 0xe0 {
				row -= 0x40
			}
			if t > 0x7f {
				col--
			}
			offset := 2 * (row*trails + col)
			code := binary.LittleEndian.Uint16(cp932Pairs[offset:])
			if code == 0 {
				// A malformed sequence later in the input takes precedence.
				undefined = true
				continue
			}
			text.WriteRune(rune(code))
		}
	}
	if undefined {
		return "", fmt.Errorf("undefined CP932 byte sequence")
	}
	return text.String(), nil
}

func validateUTF16Unit(units []uint16, at int, value uint16) error {
	if value >= 0xd800 && value <= 0xdbff {
		if at+1 == len(units) || units[at+1] < 0xdc00 || units[at+1] > 0xdfff {
			return fmt.Errorf("unpaired UTF-16 high surrogate")
		}
	} else if value >= 0xdc00 && value <= 0xdfff &&
		(at == 0 || units[at-1] < 0xd800 || units[at-1] > 0xdbff) {
		return fmt.Errorf("unpaired UTF-16 low surrogate")
	}
	return nil
}

type LineCursor = model.LineCursor

func NewLineCursor(source string) LineCursor {
	return model.NewLineCursor(source)
}

func runtimeSourceLines(source string) []string {
	return model.SourceLines(source)
}

func runtimeSourceRowsWithReplacementPolicy(source, replacement string, fullSpace model.TriState) []runtimelex.Line {
	return runtimeSourceRowsWithReplacementPolicyAndMarkers(source, replacement, fullSpace, runtimelex.MarkersNone, false)
}

func runtimeSourceRowsWithReplacementPolicyAndMarkers(source, replacement string, fullSpace model.TriState, markers runtimelex.MarkerMode, debug bool) []runtimelex.Line {
	mode := runtimelex.FullSpaceEnabled
	if fullSpace == model.TriDisabled {
		mode = runtimelex.FullSpaceDisabled
	}
	result := runtimelex.Lines(source, runtimelex.Policy{Replacement: replacement, ReplacementKnown: true, FullSpace: mode, Markers: markers, Debug: debug})
	if !result.Complete {
		return nil
	}
	return result.Rows
}

func runtimeSourceLinesWithReplacementPolicy(source, replacement string, fullSpace model.TriState) []string {
	rows := runtimeSourceRowsWithReplacementPolicy(source, replacement, fullSpace)
	lines := make([]string, len(rows))
	for i, row := range rows {
		lines[i] = row.Text
	}
	return lines
}
