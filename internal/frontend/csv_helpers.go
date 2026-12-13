package frontend

import (
	"strconv"
	"strings"
	"unicode"

	"github.com/prepaser/eracheck/internal/model"
)

func checkReplaceCSV(root string, add csvIssue, engines ...string) {
	checkReplaceCSVWithReader(root, add, newCSVSourceReader(runtimeEngine(engines)))
}

func checkReplaceCSVWithReader(root string, add csvIssue, reader *csvSourceReader) {
	dir, ok := csvDirectoryWithReader(root, reader, add)
	if !ok {
		return
	}
	paths, err := caseInsensitivePaths(dir, "_Replace.csv")
	if err != nil {
		reader.reportReadError(dir, err, add)
		return
	}
	if len(paths) != 1 {
		return
	}
	path := paths[0]
	decoded := reader.source(path)
	reader.discardLogicalError(path)
	if decoded.readErr != nil {
		reader.reportReadError(path, decoded.readErr, add)
		return
	}
	if decoded.decodeErr != nil {
		add(path, 1, "ERA150", "cannot decode _Replace.csv")
		return
	}
	if decoded.ambiguous {
		return
	}
}

func stripCSVComment(source string) string {
	quoted := false
	for i, current := range source {
		if current == '"' {
			quoted = !quoted
		} else if current == ';' && !quoted {
			return source[:i]
		}
	}
	return source
}

func csvPhysicalLine(source string) string {
	return strings.TrimSuffix(source, "\r")
}

func trimRuntimeCSVLinePrefix(source string, fullSpace bool) string {
	for {
		trimmed := strings.TrimLeft(source, " \t")
		if fullSpace {
			trimmed = strings.TrimLeft(trimmed, "　")
		}
		if trimmed == source {
			return source
		}
		source = trimmed
	}
}

func runtimeCSVLinePrefixAmbiguous(source string, fullSpace model.TriState) bool {
	if fullSpace != model.TriUnknown {
		return false
	}
	return strings.HasPrefix(strings.TrimLeft(csvPhysicalLine(source), " \t"), "　")
}

func parseRuntimeInt(source string) (int, error) {
	value, err := parseRuntimeInt64(source, false, 32)
	return int(value), err
}

func parseRuntimeInt64(source string, trimTrailingUnicode bool, bitSize int) (int64, error) {
	if trimTrailingUnicode {
		source = strings.TrimRightFunc(source, unicode.IsSpace)
	}
	source = strings.Trim(source, " \t\r\n\v\f")
	return strconv.ParseInt(source, 10, bitSize)
}

func csvLiteralIndex(source string) (string, int, bool) {
	at := strings.LastIndexByte(source, ':')
	if at < 1 {
		return "", 0, false
	}
	index, err := strconv.Atoi(strings.TrimSpace(source[at+1:]))
	return strings.TrimSpace(source[:at]), index, err == nil
}

func csvKey(value string) string { return strings.ToUpper(strings.TrimSpace(value)) }
