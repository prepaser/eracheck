package pathencoding

import (
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"
)

func Encode(path string) (string, string) {
	if utf8.ValidString(path) {
		return path, ""
	}
	var encoded strings.Builder
	for index := 0; index < len(path); {
		if path[index] >= 0x20 && path[index] != '%' && path[index] < 0x7f {
			encoded.WriteByte(path[index])
			index++
			continue
		}
		if path[index] < 0x80 {
			fmt.Fprintf(&encoded, "%%%02X", path[index])
			index++
			continue
		}
		_, size := utf8.DecodeRuneInString(path[index:])
		if size == 1 {
			fmt.Fprintf(&encoded, "%%%02X", path[index])
			index++
			continue
		}
		encoded.WriteString(path[index : index+size])
		index += size
	}
	return encoded.String(), "percent-byte"
}

func Decode(path, encoding string) (string, error) {
	switch encoding {
	case "":
		return path, nil
	case "percent-byte":
		return url.PathUnescape(path)
	default:
		return "", fmt.Errorf("unknown path encoding %q", encoding)
	}
}
