package ir

import (
	"sync"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/proofkernel/policy"
)

type localDeclarationKey struct {
	owner string
	name  string
}

type localDeclarationIndex struct {
	once   sync.Once
	states map[localDeclarationKey]bool
}

func (s Source) WithLocalDeclarationIndex() Source {
	s.localDeclarations = &localDeclarationIndex{}
	return s
}

func (s *Source) HasUniqueNumericLocal(statement Statement, name string) bool {
	if s == nil {
		return false
	}
	owner := StatementFunctionOwner(statement)
	name, known := statement.NamePolicy().Normalize(policy.NameVariables, name)
	if owner == "" || !known {
		return false
	}
	index := s.localDeclarations
	if index == nil {
		index = &localDeclarationIndex{}
	}
	index.once.Do(func() {
		index.states = make(map[localDeclarationKey]bool)
		namePolicy := statement.NamePolicy()
		for i := 0; i < s.LineCount(); i++ {
			line := s.Line(i)
			owner := StatementFunctionOwner(line)
			if owner == "" {
				continue
			}
			declaration := model.ParseDeclarationWithPolicy(line.Statement().Text, DeclarationSyntaxPolicy(namePolicy))
			if !declaration.Recognized {
				continue
			}
			name, known := namePolicy.Normalize(policy.NameVariables, declaration.Name)
			if !known {
				continue
			}
			key := localDeclarationKey{owner: owner, name: name}
			_, duplicate := index.states[key]
			index.states[key] = !duplicate && !declaration.Ambiguous && declaration.Command == "#DIM" &&
				declaration.DimensionCount <= 1 && !declaration.Has(model.DeclarationRef|model.DeclarationCharaData|model.DeclarationConst)
		}
	})
	return index.states[localDeclarationKey{owner: owner, name: name}]
}
