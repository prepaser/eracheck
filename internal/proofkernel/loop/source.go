package loop

import (
	"strings"
	"sync"

	"github.com/prepaser/eracheck/internal/proofkernel/cfg"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
	"github.com/prepaser/eracheck/internal/proofkernel/syntax"
	"github.com/prepaser/eracheck/internal/runtimelex"
)

// Source owns a complete preprocessed file. A Scope cannot be supplied by a caller.
type Source struct {
	NamePolicy   policy.NamePolicy
	identity     string
	digest       string
	headerDigest string
	lines        []source.Line
	positions    map[uint64]int
	loops        map[uint64]sourceSpan

	mu                  sync.Mutex
	context             *Context
	contextDigest       string
	returnGates         map[string]ReturnRegionsGate
	returnGateKnown     map[string]bool
	repeatedUnreachable map[repeatedLoopKey]map[int]bool
}

type repeatedLoopKey struct {
	header int
	policy string
}

type sourceSpan struct {
	header, next, function int
	contextual             bool
}

type Scope struct {
	source *Source
	span   sourceSpan
	access int
}

func CompileSource(identity string, lines []source.Line, policies ...policy.NamePolicy) *Source {
	if identity == "" {
		return nil
	}
	names := policy.DefaultNamePolicy()
	if len(policies) != 0 {
		names = policies[0]
	}
	s := &Source{NamePolicy: names, identity: identity, lines: append([]source.Line(nil), lines...), positions: make(map[uint64]int), loops: make(map[uint64]sourceSpan)}
	s.digest = source.FileDigest(identity, s.lines)
	s.headerDigest = source.FileHeaderDigest(s.lines, names)
	for i, line := range s.lines {
		if line.ID != 0 {
			if _, duplicate := s.positions[line.ID]; duplicate {
				return nil
			}
			s.positions[line.ID] = i
		}
	}
	type header struct {
		line       int
		contextual bool
	}
	var stack []header
	var spans []sourceSpan
	inFunction, valid, functionStart, controlDepth := false, false, 0, 0
	finish := func() {
		if inFunction && valid && len(stack) == 0 && controlDepth == 0 {
			for _, span := range spans {
				s.loops[s.lines[span.header].ID] = span
			}
		}
		stack, spans = nil, nil
		controlDepth = 0
	}
	for i, line := range s.lines {
		if !line.Active {
			continue
		}
		text := strings.TrimSpace(line.Text)
		if strings.HasPrefix(text, "@") {
			finish()
			name, _, ok := syntax.SignatureHeader(text)
			inFunction, valid, functionStart = true, ok && name != "", i
			continue
		}
		if !inFunction {
			continue
		}
		if line.Ambiguous {
			valid = false
		}
		command, _ := cfg.CommandWithPolicy(text, policy.DefaultSyntaxPolicy())
		switch command {
		case "IF", "SELECTCASE", "WHILE", "REPEAT", "DO", "TRY", "TRYCCALL", "TRYCCALLFORM", "TRYCGOTO", "TRYCGOTOFORM", "TRYCJUMP", "TRYCJUMPFORM", "TRYCALLLIST", "TRYJUMPLIST", "TRYGOTOLIST", "DATA", "DATALIST", "NOSKIP":
			controlDepth++
		case "ENDIF", "ENDSELECT", "WEND", "REND", "LOOP", "ENDCATCH", "ENDDATA", "ENDLIST", "ENDNOSKIP":
			if controlDepth == 0 {
				valid = false
			} else {
				controlDepth--
			}
		case "FOR":
			if _, ok := syntax.ForHeader(text, policy.DefaultSyntaxPolicy()); !ok {
				valid = false
			}
			stack = append(stack, header{line: i, contextual: len(stack) > 0 || controlDepth > 0})
		case "NEXT":
			if !syntax.IsNext(text, policy.DefaultSyntaxPolicy()) || len(stack) == 0 {
				valid = false
				continue
			}
			start := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			spans = append(spans, sourceSpan{header: start.line, next: i, function: functionStart, contextual: start.contextual})
		}
	}
	finish()
	return s
}

func (s *Source) Digest() string {
	if s == nil {
		return ""
	}
	return s.digest
}

func (s *Source) Bind(digest string, header, access uint64) (Scope, bool) {
	if s == nil || !s.NamePolicy.ForSourceNamesKnown() || digest == "" || digest != s.digest || header == 0 || access == 0 {
		return Scope{}, false
	}
	span, found := s.loops[header]
	at, present := s.positions[access]
	if !found || span.contextual || !present || at <= span.header || at >= span.next || !s.lines[at].Active {
		return Scope{}, false
	}
	return Scope{source: s, span: span, access: at}, true
}

func (s Scope) HasConditionalControl() bool {
	if s.source == nil {
		return false
	}
	for i := s.span.header + 1; i < s.span.next; i++ {
		line := s.source.lines[i]
		if !line.Active {
			continue
		}
		command, _ := cfg.CommandWithPolicy(strings.TrimSpace(line.Text), policy.DefaultSyntaxPolicy())
		switch command {
		case "IF", "ELSEIF", "SIF", "SELECTCASE", "BREAK", "CONTINUE", "RETURN":
			return true
		}
	}
	return false
}

func (s Scope) HasValidSIFSuccessor() bool {
	if s.source == nil || s.access < 0 || s.access+1 >= len(s.source.lines) {
		return false
	}
	current, next := s.source.lines[s.access], s.source.lines[s.access+1]
	if !current.Active || !next.Active || current.Ambiguous || next.Ambiguous || current.Line == 0 || current.EndLine == 0 || next.Line == 0 || current.EndLine == ^uint32(0) || current.EndLine+1 != next.Line {
		return false
	}
	command, _ := cfg.CommandWithPolicy(strings.TrimSpace(current.Text), policy.DefaultSyntaxPolicy())
	if command != "SIF" {
		return false
	}
	command, _ = cfg.CommandWithPolicy(strings.TrimSpace(next.Text), policy.DefaultSyntaxPolicy())
	if command == "" || strings.HasPrefix(command, "#") || runtimelex.PrintDataCommand(command) {
		return false
	}
	switch command {
	case "@", "SKIPSTART", "SKIPEND", "IF", "ELSEIF", "ELSE", "ENDIF", "SELECTCASE", "CASE", "CASEELSE", "ENDSELECT", "FOR", "NEXT", "REPEAT", "REND", "WHILE", "WEND", "DO", "LOOP", "SIF", "DATA", "DATAFORM", "DATALIST", "ENDLIST", "ENDDATA", "STRDATA", "NOSKIP", "ENDNOSKIP", "TRYCCALL", "TRYCCALLFORM", "TRYCGOTO", "TRYCGOTOFORM", "TRYCJUMP", "TRYCJUMPFORM", "CATCH", "ENDCATCH", "TRYCALLLIST", "TRYJUMPLIST", "TRYGOTOLIST", "FUNC", "ENDFUNC":
		return false
	}
	return true
}
