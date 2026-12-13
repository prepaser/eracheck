package model

import (
	"regexp"
	"strings"
)

// NameTableKey identifies one runtime name table and its array dimension.
// CSV uses dimension zero. ERD uses dimension 1..3; Explicit distinguishes
// Var.ERD from Var@1.ERD.
type NameTableKey struct {
	Variable  string
	Dimension int
	Explicit  bool
}

// NameTableSource records the file that supplied a name table.
type NameTableSource struct {
	Identity string
	Source   string
	SHA256   string
}

type NameTableRow struct {
	Index  int
	Name   string
	Line   int
	Source string
}

// NameTable is a conservative, source-independent name/index mapping.
type NameTable struct {
	Variable        string
	Dimension       int
	Explicit        bool
	CaseSensitive   bool
	Ambiguous       bool
	SourceAmbiguous bool
	// CommonDecoded means Names and Indices agree across all decoded alternatives.
	CommonDecoded bool
	// AmbiguousIndices marks reverse lookups with multiple forward aliases.
	AmbiguousIndices             map[int]bool
	FullSpace                    TriState
	ContinuationReplacement      string
	ContinuationReplacementKnown bool
	Size                         int
	Rows                         []NameTableRow
	Names                        map[string]int
	Indices                      map[int]string
	Sources                      []NameTableSource
	Candidates                   []DiagnosticCandidate
	DuplicateCandidates          []DiagnosticCandidate
	DuplicateIndexCandidates     []DiagnosticCandidate
}

func (t NameTable) Lookup(name string) (int, bool) {
	if t.Ambiguous {
		return 0, false
	}
	key := name
	if !t.CaseSensitive {
		key = strings.ToUpper(strings.TrimSpace(key))
	}
	index, ok := t.Names[key]
	return index, ok
}

func (t NameTable) Name(index int) (string, bool) {
	if t.Ambiguous || t.AmbiguousIndices[index] {
		return "", false
	}
	name, ok := t.Indices[index]
	return name, ok
}

// NameTables is the set of CSV and ERD mappings discovered by the frontend.
type NameTables struct {
	Tables   map[NameTableKey]NameTable
	Complete bool
}

func (t NameTables) Table(variable string, dimension int) (NameTable, bool) {
	return t.TableWithSuffix(variable, dimension, dimension > 0)
}

// TableWithSuffix selects a CSV/unsuffixed table when explicit is false and a
// @dimension table when explicit is true.
func (t NameTables) TableWithSuffix(variable string, dimension int, explicit bool) (NameTable, bool) {
	if t.Tables == nil {
		return NameTable{}, false
	}
	table, ok := t.Tables[NameTableKey{Variable: strings.ToUpper(TrimSyntaxSpace(variable, DefaultSyntaxPolicy())), Dimension: dimension, Explicit: explicit}]
	return table, ok
}

func (t NameTables) TableUnqualified(variable string) (NameTable, bool) {
	return t.TableWithSuffix(variable, 1, false)
}

func (t NameTables) Lookup(variable string, dimension int, name string) (int, bool) {
	table, ok := t.Table(variable, dimension)
	if !ok {
		return 0, false
	}
	return table.Lookup(name)
}

// RenameTable contains the replacement text for [[alias]] source tokens.
type RenameTable struct {
	Entries map[string]string
	Source  string
	Order   []string
	Legacy  bool
}

func (t RenameTable) Lookup(alias string) (string, bool) {
	value, ok := t.Entries[alias]
	return value, ok
}

var renameTokenPattern = regexp.MustCompile(`\[\[.*?\]\]`)

func (t RenameTable) Independent(source string) bool {
	return t.independentMatches(source, renameTokenPattern.FindAllStringIndex(source, -1))
}

func (t RenameTable) independentMatches(source string, matches [][]int) bool {
	previous := 0
	for _, match := range matches {
		token := source[match[0]:match[1]]
		replacement, known := t.Lookup(token[2 : len(token)-2])
		if strings.ContainsAny(source[previous:match[0]], "[]") ||
			strings.ContainsAny(token[2:len(token)-2], "[]\r\n") ||
			known && strings.ContainsAny(replacement, "[]") {
			return false
		}
		previous = match[1]
	}
	return !strings.ContainsAny(source[previous:], "[]")
}

// Apply follows the runtime's original-match iteration for each physical line.
func (t RenameTable) Apply(source string) string {
	if len(t.Entries) == 0 || !strings.Contains(source, "[[") {
		return source
	}
	if t.Legacy {
		for _, alias := range t.Order {
			source = strings.ReplaceAll(source, "[["+alias+"]]", t.Entries[alias])
		}
		return source
	}
	var out strings.Builder
	for at := 0; at < len(source); {
		end := strings.IndexAny(source[at:], "\r\n")
		if end < 0 {
			end = len(source)
		} else {
			end += at
		}
		body, ending := source[at:end], ""
		if end < len(source) {
			ending = source[end : end+1]
			at = end + 1
			if ending == "\r" && at < len(source) && source[at] == '\n' {
				ending = "\r\n"
				at++
			}
		} else {
			at = end
		}
		matches := renameTokenPattern.FindAllStringIndex(body, -1)
		original := body
		if t.independentMatches(body, matches) {
			previous := 0
			for _, match := range matches {
				out.WriteString(body[previous:match[0]])
				token := body[match[0]:match[1]]
				if replacement, ok := t.Lookup(token[2 : len(token)-2]); ok {
					out.WriteString(replacement)
				} else {
					out.WriteString(token)
				}
				previous = match[1]
			}
			out.WriteString(body[previous:])
			out.WriteString(ending)
			continue
		}
		for _, match := range matches {
			token := original[match[0]:match[1]]
			if replacement, ok := t.Lookup(token[2 : len(token)-2]); ok {
				body = strings.ReplaceAll(body, token, replacement)
			}
		}
		out.WriteString(body)
		out.WriteString(ending)
	}
	return out.String()
}
