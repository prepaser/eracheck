package frontend

import (
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	"github.com/prepaser/eracheck/internal/model"
)

const gameBaseDefaultCharacterKey = "最初からいるキャラ"

func loadGameBaseDefaultCharacterEvidenceWithReader(root string, reader *csvSourceReader, add func(string, int, string, string), engines ...string) model.GameBaseDefaultCharacterEvidence {
	paths, err := caseInsensitivePaths(projectDir(root), filepath.Join("CSV", "GAMEBASE.CSV"))
	if err != nil {
		reader.reportReadError(projectDir(root), err, add)
		return model.GameBaseDefaultCharacterEvidence{}
	}
	if len(paths) != 1 {
		return model.GameBaseDefaultCharacterEvidence{}
	}
	source, ok := characterTemplateSourceWithReader(paths[0], reader, add, engines...)
	if !ok {
		return model.GameBaseDefaultCharacterEvidence{}
	}
	if _, ok := parseGameBaseDefaultCharacterWithReader(source, reader); !ok {
		return model.GameBaseDefaultCharacterEvidence{}
	}
	digest := sha256.Sum256([]byte(source))
	return model.GameBaseDefaultCharacterEvidence{
		Identity: paths[0], Source: source, SHA256: hex.EncodeToString(digest[:]),
		Engine: reader.engine, FullSpace: reader.fullSpace, Replacement: reader.replacement,
		ContextKnown: !reader.replacementAmbiguous && reader.fullSpace.Known(),
	}
}

func parseGameBaseDefaultCharacterWithReader(source string, reader *csvSourceReader) (int64, bool) {
	var value int64
	found := false
	for _, row := range reader.rows(source, false) {
		line, ok := trimGameBaseLinePrefix(row.Text, reader.fullSpace)
		if !ok {
			return 0, false
		}
		fields := strings.Split(line, ",")
		if len(fields) < 2 || fields[0] != gameBaseDefaultCharacterKey {
			continue
		}
		current, _ := parseGameBaseInteger(fields[1])
		if found {
			return 0, false
		}
		value, found = current, true
	}
	return value, found
}

func trimGameBaseLinePrefix(source string, fullSpace model.TriState) (string, bool) {
	if fullSpace == model.TriEnabled {
		return strings.TrimLeft(source, " \t　"), true
	}
	source = strings.TrimLeft(source, " \t")
	if strings.HasPrefix(source, "　") && fullSpace == model.TriUnknown {
		return "", false
	}
	return source, true
}

func parseGameBaseInteger(source string) (int64, bool) {
	if value, err := strconv.ParseInt(strings.Trim(source, " \t\r\n\v\f"), 10, 64); err == nil {
		return value, true
	}

	var prefix []rune
	for _, character := range source {
		if character > '\uffff' || !unicode.IsNumber(character) {
			break
		}
		prefix = append(prefix, character)
	}
	if len(prefix) == 0 {
		return 0, false
	}
	value, err := strconv.ParseInt(string(prefix), 10, 64)
	if err != nil {
		return 0, false
	}
	return value, true
}
