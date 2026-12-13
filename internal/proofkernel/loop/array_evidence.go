package loop

import (
	"strings"

	"github.com/prepaser/eracheck/internal/proofkernel/policy"
	"github.com/prepaser/eracheck/internal/proofkernel/source"
)

func sourceForExecutionArrays(src *Source) map[string]source.ArrayDeclarationWitness {
	if src == nil {
		return nil
	}
	result := map[string]source.ArrayDeclarationWitness{}
	duplicates := map[string]bool{}
	add := func(file string, line source.Line) {
		if !line.Active {
			return
		}
		command, _ := sourceCommand(strings.TrimSpace(line.Text))
		if command != "#DIM" && command != "#DIMS" {
			return
		}
		declaredName := source.DeclarationName(line.Text, src.NamePolicy)
		if declaredName == "" {
			return
		}
		if line.Ambiguous || line.ConditionalDepth != 0 {
			duplicates[declaredName] = true
			delete(result, declaredName)
			return
		}
		name, dimensions, stringArray, ok := source.ArrayDeclarationWithEvidenceType(line.Text, nil, policy.DefaultNamePolicy())
		normalized, nameOK := src.NamePolicy.Normalize(policy.NameVariables, name)
		if !ok || len(dimensions) != 1 || dimensions[0] <= 0 || !nameOK || normalized == "" {
			duplicates[declaredName] = true
			delete(result, declaredName)
			return
		}
		name = normalized
		if _, exists := result[name]; exists {
			duplicates[name] = true
			delete(result, name)
			return
		}
		if duplicates[name] {
			return
		}
		result[name] = source.ArrayDeclarationWitness{Source: line.Text, File: file, Line: int(line.Line), Name: name, Size: dimensions[0], Dimension: 1, Dimensions: append([]int(nil), dimensions...), String: stringArray, Digest: sourceDigest(line.Text)}
	}
	src.mu.Lock()
	ctx := src.context
	src.mu.Unlock()
	if ctx != nil {
		catalog := ctx.Catalog()
		if catalog == nil {
			return nil
		}
		views, ok := catalog.FileViews()
		if !ok {
			return nil
		}
		for _, view := range views {
			for i := 0; i < view.LineCount(); i++ {
				line, ok := view.Line(i)
				if !ok {
					return nil
				}
				add(view.Identity(), line)
			}
		}
		if !catalog.Usable() || ctx.Catalog() != catalog {
			return nil
		}
		return result
	}
	for _, line := range src.lines {
		add(src.identity, line)
	}
	return result
}
