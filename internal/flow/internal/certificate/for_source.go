package certificate

import (
	"path/filepath"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
	graph "github.com/prepaser/eracheck/internal/proofkernel/summary/graph"

	proofloop "github.com/prepaser/eracheck/internal/proofkernel/loop"

	proofsource "github.com/prepaser/eracheck/internal/proofkernel/source"

	pkpolicy "github.com/prepaser/eracheck/internal/proofkernel/policy"
)

type ForSourceView struct {
	File       model.SourceFile    `json:"-"`
	FilePolicy pkpolicy.NamePolicy `json:"-"`
	Context    *graph.Context      `json:"-"`
	Compiled   *proofloop.Source   `json:"-"`
	Attempted  bool                `json:"-"`
}

type ProjectSourceReader struct {
	Sources        []model.SourceFile    `json:"-"`
	CustomBuiltins map[string]bool       `json:"-"`
	Runtime        model.RuntimeSettings `json:"-"`
}

func (r ProjectSourceReader) BinarySaveEnabled() (bool, bool) {
	if !r.Runtime.Loaded {
		return false, false
	}
	return r.Runtime.SystemSaveInBinary == model.TriEnabled, r.Runtime.SystemSaveInBinary.Known()
}

func (r ProjectSourceReader) SPCharactersEnabled() (bool, bool) {
	if !r.Runtime.Loaded {
		return false, false
	}
	return r.Runtime.SPCharacters == model.TriEnabled, r.Runtime.SPCharacters.Known()
}

func (r ProjectSourceReader) BuiltinOverrides() []string {
	var names []string
	for name, enabled := range r.CustomBuiltins {
		if enabled {
			names = append(names, name)
		}
	}
	return names
}

func (r ProjectSourceReader) FileCount() int { return len(r.Sources) }

func (r ProjectSourceReader) FunctionNamesOpaque() bool {
	for _, source := range r.Sources {
		if source.LoaderEffectsOpaque || source.DecodingAmbiguous && !transparentNames(source) {
			return true
		}
	}
	return false
}

// ASCII-leading syntax and ASCII function headers are invariant under the
// supported decoders. Reject constructs that can synthesize logical headers.
func transparentNames(source model.SourceFile) bool {
	ext := strings.ToUpper(filepath.Ext(source.Path))
	if (ext != ".ERH" && ext != ".ERB") || source.Encoding != "utf-8" || source.SourceSetAmbiguous || source.LoaderEffectsOpaque {
		return false
	}
	for line := range strings.Lines(source.Text) {
		if strings.Contains(strings.TrimSuffix(line, "\r\n"), "\r") || strings.Contains(line, "[[") || strings.Contains(line, ";!;") || strings.Contains(line, ";#;") || strings.Contains(line, ";^;") {
			return false
		}
		line = strings.Trim(line, " \t\r\n")
		if line == "" || strings.HasPrefix(line, ";") {
			continue
		}
		if line[0] >= 128 || line[0] == '[' || line[0] == '{' || line[0] == '}' {
			return false
		}
		if ext == ".ERB" && line[0] != '#' && line[0] != '@' {
			continue
		}
		if ext == ".ERB" && line[0] == '@' {
			if len(line) == 1 {
				return false
			}
			for _, ch := range line {
				if ch > 127 {
					return false
				}
			}
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "#DIM" && fields[0] != "#DIMS" {
			return false
		}
		for _, ch := range line {
			if ch > 127 || !strings.ContainsRune("#_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 ,=\t+-", ch) {
				return false
			}
		}
	}
	return true
}

func (r ProjectSourceReader) FileIdentity(file int) string {
	if file < 0 || file >= len(r.Sources) {
		return ""
	}
	return r.Sources[file].Path
}

func (r ProjectSourceReader) FileLineCount(file int) int {
	if file < 0 || file >= len(r.Sources) {
		return -1
	}
	return len(r.Sources[file].Lines)
}

func (r ProjectSourceReader) FileLine(file, line int) proofsource.Line {
	if file < 0 || file >= len(r.Sources) || line < 0 || line >= len(r.Sources[file].Lines) {
		return proofsource.Line{}
	}
	return proofSourceLine(r.Sources[file], r.Sources[file].Lines[line])
}

func (r ProjectSourceReader) FileGuardRegionCount(file int) int {
	if file < 0 || file >= len(r.Sources) {
		return 0
	}
	return len(r.Sources[file].GuardRegions)
}

func (r ProjectSourceReader) FileGuardRegion(file, index int) (string, proofsource.GuardRegion) {
	if file < 0 || file >= len(r.Sources) || index < 0 || index >= len(r.Sources[file].GuardRegions) {
		return "", proofsource.GuardRegion{}
	}
	source := r.Sources[file]
	region := source.GuardRegions[index]
	rows := make([]proofsource.GuardedLine, len(region.Rows))
	for i, row := range region.Rows {
		rows[i] = proofsource.GuardedLine{Line: row.Line, OpenLine: row.OpenLine, Arm: row.Arm, Text: row.Text, Active: row.Active}
	}
	return source.Text, proofsource.GuardRegion{FullWidth: r.Runtime.FullWidthSpaceEnabled(), First: region.First, Debug: region.Debug, Rows: rows}
}

func (v *ForSourceView) Scope(header, access model.StatementID) (proofloop.Scope, bool) {
	if v == nil {
		return proofloop.Scope{}, false
	}
	v.Compile()
	if v.Compiled == nil {
		return proofloop.Scope{}, false
	}
	return v.Compiled.Bind(v.Compiled.Digest(), uint64(header), uint64(access))
}

func (v *ForSourceView) Compile() {
	if v == nil || v.Attempted {
		return
	}
	v.Attempted = true
	lines := make([]proofsource.Line, len(v.File.Lines))
	for i, line := range v.File.Lines {
		lines[i] = proofSourceLine(v.File, line)
		if line.GuardRole != model.GuardNone {
			lines[i].Ambiguous = true
		}
	}
	v.Compiled = proofloop.CompileSource(v.File.Path, lines, v.FilePolicy)
	if v.Compiled != nil && v.Context != nil && !v.Compiled.AttachContext(v.Context.LoopContext()) {
		v.Compiled = nil
	}
}

func proofSourceLine(file model.SourceFile, line model.SourceLine) proofsource.Line {
	text := file.IR.Text(line.TextRef)
	guarded := line.GuardRole != model.GuardNone
	ambiguous := file.SourceSetAmbiguous || line.CFGCommand != model.CFGNone && !guarded || line.SIFBreak || line.ConditionalDepth != 0
	conditionalOnly := line.ConditionalDepth != 0 && line.Analyze && !line.Ambiguous && !file.SourceSetAmbiguous && line.CFGCommand == model.CFGNone && !line.SIFBreak
	if record := file.IR.StatementRef(line.Statement); record != nil {
		text = file.IR.Text(record.Text)
		ambiguous = ambiguous || record.Flags&model.StatementFlowInvalid != 0 || record.Flags&model.StatementUncertainOperands != 0 && !guarded
		conditionalOnly = conditionalOnly && record.Flags&(model.StatementSyntaxInvalid|model.StatementFlowInvalid) == 0
	} else {
		conditionalOnly = false
	}
	return proofsource.Line{ID: uint64(line.Statement), Line: line.Line, EndLine: line.EndLine,
		ConditionalDepth: line.ConditionalDepth, ConditionalOnly: conditionalOnly, DeclarationFree: line.DeclarationFree && !file.SourceSetAmbiguous, Text: text, Active: line.Analyze || line.SIFBreak, Ambiguous: ambiguous, GuardRole: proofsource.GuardRole(line.GuardRole), GuardDebug: guarded && len(file.GuardRegions) != 0 && file.GuardRegions[0].Debug, GuardGroup: line.GuardGroup}
}
