package source

import (
	"crypto/sha256"
	encodingbinary "encoding/binary"
	"encoding/hex"
	"strconv"
	"strings"
	"unicode"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
	pkvalue "github.com/prepaser/eracheck/internal/proofkernel/value"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

const gameBaseDefaultCharacterKey = "最初からいるキャラ"

type GameBaseDefaultCharacterWitness struct {
	Identity     string
	Source       string
	SHA256       string
	Profile      pkvalue.EngineProfile
	SyntaxPolicy pkpolicy.SyntaxPolicy
	Replacement  string
	ContextKnown bool
}

// GameBaseDefaultCharacterCapability is an opaque, source-bound default
// character value. It can be queried only after its identity, source hash, and
// value seal have been verified.
type GameBaseDefaultCharacterCapability struct {
	identity    string
	sourceHash  [sha256.Size]byte
	contextHash [sha256.Size]byte
	value       int64
	seal        [sha256.Size]byte
}

func IssueGameBaseDefaultCharacterCapability(witness GameBaseDefaultCharacterWitness) (GameBaseDefaultCharacterCapability, bool) {
	value, ok := VerifyGameBaseDefaultCharacter(witness)
	if !ok {
		return GameBaseDefaultCharacterCapability{}, false
	}
	capability := GameBaseDefaultCharacterCapability{
		identity: witness.Identity, sourceHash: sha256.Sum256([]byte(witness.Source)), value: value,
		contextHash: gameBaseContextHash(witness),
	}
	capability.seal = gameBaseDefaultCharacterSeal(capability.identity, capability.sourceHash, capability.contextHash, capability.value)
	return capability, true
}

func VerifyGameBaseDefaultCharacterCapability(witness GameBaseDefaultCharacterWitness, capability GameBaseDefaultCharacterCapability) bool {
	value, ok := VerifyGameBaseDefaultCharacter(witness)
	return ok && capability.valid() && capability.identity == witness.Identity &&
		capability.sourceHash == sha256.Sum256([]byte(witness.Source)) && capability.contextHash == gameBaseContextHash(witness) && capability.value == value
}

func QueryGameBaseDefaultCharacterCapability(capability GameBaseDefaultCharacterCapability) (int64, bool) {
	if !capability.valid() {
		return 0, false
	}
	return capability.value, true
}

func (c GameBaseDefaultCharacterCapability) Value() (int64, bool) {
	return QueryGameBaseDefaultCharacterCapability(c)
}

func (c GameBaseDefaultCharacterCapability) Valid() bool { return c.valid() }

func (c GameBaseDefaultCharacterCapability) valid() bool {
	return c.identity != "" && c.seal == gameBaseDefaultCharacterSeal(c.identity, c.sourceHash, c.contextHash, c.value)
}

func gameBaseDefaultCharacterSeal(identity string, sourceHash, contextHash [sha256.Size]byte, value int64) [sha256.Size]byte {
	hash := sha256.New()
	_, _ = hash.Write([]byte("eracheck/gamebase-default-character/v2\x00"))
	var length [8]byte
	encodingbinary.BigEndian.PutUint64(length[:], uint64(len(identity)))
	_, _ = hash.Write(length[:])
	_, _ = hash.Write([]byte(identity))
	_, _ = hash.Write(sourceHash[:])
	_, _ = hash.Write(contextHash[:])
	encodingbinary.BigEndian.PutUint64(length[:], uint64(value))
	_, _ = hash.Write(length[:])
	var seal [sha256.Size]byte
	copy(seal[:], hash.Sum(nil))
	return seal
}

func VerifyGameBaseDefaultCharacter(witness GameBaseDefaultCharacterWitness) (int64, bool) {
	if witness.Identity == "" || witness.Source == "" || witness.SHA256 != gameBaseDigest(witness.Source) {
		return 0, false
	}
	var value int64
	found := false
	fullSpace := runtimelex.FullSpaceDisabled
	if witness.SyntaxPolicy.Effective().AllowFullWidthSpace {
		fullSpace = runtimelex.FullSpaceEnabled
	}
	rows := runtimelex.Lines(witness.Source, runtimelex.Policy{
		Replacement: witness.Replacement, ReplacementKnown: witness.ContextKnown, FullSpace: fullSpace,
		Markers: pkpolicy.RuntimeMarkerMode(witness.SyntaxPolicy.Effective().Markers), Debug: witness.SyntaxPolicy.Effective().Debug,
	})
	if !rows.Complete || rows.Ambiguous {
		return 0, false
	}
	for _, row := range rows.Rows {
		line := strings.TrimLeft(row.Text, " \t")
		if fullSpace == runtimelex.FullSpaceEnabled {
			line = strings.TrimLeft(row.Text, " \t　")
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

func gameBaseContextHash(witness GameBaseDefaultCharacterWitness) [sha256.Size]byte {
	replacement := " "
	if witness.ContextKnown {
		replacement = witness.Replacement
	}
	return sha256.Sum256([]byte(strconv.Itoa(int(witness.Profile)) + "\x00" + witness.SyntaxPolicy.Revision() + "\x00" + replacement))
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

func gameBaseDigest(source string) string {
	digest := sha256.Sum256([]byte(source))
	return hex.EncodeToString(digest[:])
}
