package flow

import (
	"strings"

	"github.com/prepaser/eracheck/internal/flow/internal/certificate"
	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
)

func VerifyConditionalProjection(original, project model.Project, choice map[string]bool, debug bool) bool {
	sources := original.SourceView()
	if original.LoaderFacts().Runtime != project.LoaderFacts().Runtime || original.LoaderFacts().Debug != project.LoaderFacts().Debug {
		return false
	}
	rename := original.LoaderFacts().RenameTable
	for _, value := range rename.Entries {
		if strings.ContainsAny(value, "\r\n") {
			return false
		}
	}
	if len(project.SourceView()) != len(sources) {
		return false
	}
	raws := make([]source.ConditionalFile, 0, len(sources))
	for i, file := range project.SourceView() {
		if file.Path != sources[i].Path || file.Text != sources[i].Text || file.ID != sources[i].ID {
			return false
		}
		raws = append(raws, source.NewConditionalFile(rename.Apply(file.Text), project.LoaderFacts().Runtime.FullWidthSpaceEnabled()))
	}
	reader := certificate.ProjectSourceReader{Sources: project.SourceView(), Runtime: project.LoaderFacts().Runtime}
	runtime := original.LoaderFacts().Runtime
	replacement := " "
	if runtime != (model.RuntimeSettings{}) && runtime.Engine != "emuera-1824" {
		replacement = strings.ReplaceAll(runtime.ReplaceContinuationBR, "\"", "")
	}
	if source.VerifyConditionalProjectionWithReplacement(raws, choice, reader, debug, replacement) {
		return true
	}
	files, ok := source.ConditionalProjectionFiles(raws, choice)
	if !ok {
		group, valid := source.ConditionalUnitGroupForChoice(raws, choice)
		if !valid {
			return false
		}
		for i, originalFile := range sources {
			var ranges []source.ConditionalUnit
			for _, unit := range group.Units {
				if unit.File == i {
					ranges = append(ranges, unit)
				}
			}
			if !equalProjectionFileExcept(originalFile, project.SourceView()[i], ranges) {
				return false
			}
		}
		originalReader := certificate.ProjectSourceReader{Sources: sources, Runtime: original.LoaderFacts().Runtime}
		return source.VerifyConditionalUnitGroup(raws, choice, originalReader, reader, debug, replacement)
	}
	for i, selected := range files {
		if !selected && !equalProjectionFile(sources[i], project.SourceView()[i]) {
			return false
		}
	}
	originalReader := certificate.ProjectSourceReader{Sources: sources, Runtime: original.LoaderFacts().Runtime}
	return source.VerifyConditionalGroup(raws, choice, originalReader, reader, debug, replacement)
}

func equalProjectionFile(original, projected model.SourceFile) bool {
	return equalProjectionFileExcept(original, projected, nil)
}

func equalProjectionFileExcept(original, projected model.SourceFile, ranges []source.ConditionalUnit) bool {
	if len(original.Lines) != len(projected.Lines) {
		return false
	}
	leftIDs, rightIDs := make(map[model.StatementID]int), make(map[model.StatementID]int)
	for i := range original.Lines {
		if id := original.Lines[i].Statement; id != 0 {
			leftIDs[id] = i + 1
		}
		if id := projected.Lines[i].Statement; id != 0 {
			rightIDs[id] = i + 1
		}
	}
	forward, reverse := map[uint32]uint32{}, map[uint32]uint32{}
	for i := range original.Lines {
		left, right := original.Lines[i], projected.Lines[i]
		selected := false
		for _, unit := range ranges {
			for _, section := range unit.Sections {
				if left.Line >= section.First && left.Line <= section.Last {
					selected = true
					break
				}
			}
			if selected {
				break
			}
		}
		if selected {
			if right.Line != left.Line || right.EndLine != left.EndLine {
				return false
			}
			continue
		}
		if len(ranges) != 0 {
			a, b := left.GuardGroup, right.GuardGroup
			if (a == 0) != (b == 0) {
				return false
			}
			if a != 0 {
				if v, ok := forward[a]; ok && v != b {
					return false
				}
				if v, ok := reverse[b]; ok && v != a {
					return false
				}
				forward[a], reverse[b] = b, a
			}
			left.GuardGroup, right.GuardGroup = 0, 0
		}
		leftID, rightID := left.Statement, right.Statement
		left.Statement, right.Statement = 0, 0
		left.TextRef, right.TextRef = model.TextRef{}, model.TextRef{}
		if left != right || original.StatementAt(leftID) != projected.StatementAt(rightID) {
			return false
		}
		lrecord, rrecord := original.IR.StatementRef(leftID), projected.IR.StatementRef(rightID)
		if (lrecord == nil) != (rrecord == nil) {
			return false
		}
		if lrecord != nil {
			lblock, rblock := lrecord.Block, rrecord.Block
			lp, rp := lblock.Pair, rblock.Pair
			lblock.Pair, rblock.Pair = 0, 0
			if lrecord.Flags != rrecord.Flags || lblock != rblock || (lp == 0) != (rp == 0) || lp != 0 && (leftIDs[lp] == 0 || leftIDs[lp] != rightIDs[rp]) {
				return false
			}
		}
	}
	return true
}

func VerifyConditionalCoverage(project model.Project, choices []map[string]bool, debug bool) bool {
	rename := project.LoaderFacts().RenameTable
	for _, value := range rename.Entries {
		if strings.ContainsAny(value, "\r\n") {
			return false
		}
	}
	var raws []source.ConditionalFile
	for _, file := range project.SourceView() {
		raws = append(raws, source.NewConditionalFile(rename.Apply(file.Text), project.LoaderFacts().Runtime.FullWidthSpaceEnabled()))
	}
	return source.VerifyConditionalUnitChoices(raws, choices, debug)
}
