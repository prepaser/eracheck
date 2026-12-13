package certificate

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"testing"

	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	"github.com/prepaser/eracheck/internal/model"
)

const runtimeEffectValueDeclaration = "#DIM VALUE"

func TestRuntimeEffectIndexPreservesStatementAndSiteOrder(t *testing.T) {
	first := flowir.RuntimeEffectKey{Statement: 1, Site: 1, Family: model.RuntimeEffectVariable}
	second := flowir.RuntimeEffectKey{Statement: 1, Site: 1, Family: model.RuntimeEffectNamedVariable}
	last := flowir.RuntimeEffectKey{Statement: 1, Site: 3, Family: model.RuntimeEffectVariable}
	other := flowir.RuntimeEffectKey{Statement: 2, Family: model.RuntimeEffectVariable}
	context := SourceAuthorities{Effects: map[flowir.RuntimeEffectKey]model.RuntimeEffect{
		last: {}, other: {}, second: {}, first: {},
	}}
	want := []flowir.RuntimeEffectKey{first, second, last}
	if got := context.StatementEffects(1); !slices.Equal(got, want) {
		t.Fatalf("unindexed effects = %v, want %v", got, want)
	}
	context.effectsByStatement = indexRuntimeEffects(context.Effects)
	if got := context.StatementEffects(1); !slices.Equal(got, want) {
		t.Fatalf("indexed effects = %v, want %v", got, want)
	}
	if got := context.StatementEffects(3); len(got) != 0 {
		t.Fatalf("absent statement effects = %v", got)
	}
}

func TestAuthenticatedRuntimeEffectsRequireIndependentMutationProof(t *testing.T) {
	for _, test := range []struct {
		name, source string
		operation    model.RuntimeEffectOperation
		want         model.RuntimeEffectStatus
	}{
		{"assignment", "VALUE = 1", model.RuntimeEffectDirectAssignment, model.RuntimeEffectCertified},
		{"setvar", `SETVAR("VALUE", 1)`, model.RuntimeEffectNamedSetVar, model.RuntimeEffectCertified},
		{"unrelated source", "OTHER = 1", model.RuntimeEffectDirectAssignment, model.RuntimeEffectUnknown},
	} {
		t.Run(test.name, func(t *testing.T) {
			builder := model.NewIRBuilder([]string{test.source})
			id := builder.AddStatement(model.StatementRecord{Text: builder.SourceText(1, 0, uint32(len(test.source)))})
			reader := builder.Reader()
			semantic := model.SemanticResult{
				Globals: []model.GlobalSymbol{{
					Name: "VALUE", Evidence: []model.DeclarationEvidence{{Source: runtimeEffectValueDeclaration}},
				}},
			}
			effects := authenticatedRuntimeEffects(reader, []model.RuntimeEffect{{
				Statement: id, Family: model.RuntimeEffectVariable, Operation: test.operation,
				Status: model.RuntimeEffectCertified, Target: model.ActualOperand{Kind: model.ActualName, Name: "VALUE", Exact: true},
			}}, semantic, model.LoaderFacts{})
			if len(effects) != 1 || effects[0].Status != test.want {
				t.Fatalf("effects = %#v, want status %v", effects, test.want)
			}
		})
	}
}

func TestAuthenticatedRuntimeEffectsRequireCharacterCatalogProof(t *testing.T) {
	const source = "ADDCHARA 1"
	builder := model.NewIRBuilder([]string{source})
	operand := builder.AddOperand(builder.SourceText(1, 9, 1))
	detail := builder.AddStatementDetail(model.StatementDetail{Operands: builder.AddOperandRange([]model.OperandID{operand})})
	id := builder.AddStatement(model.StatementRecord{
		Text: builder.SourceText(1, 0, uint32(len(source))), Command: builder.Intern("ADDCHARA"), Detail: detail,
	})
	reader := builder.Reader()
	catalogSource := "NO,1\nCFLAG,0,0\n"
	digest := sha256.Sum256([]byte(catalogSource))
	loader := model.LoaderFacts{CharacterCatalog: model.CharacterCatalogEvidence{
		Complete: true,
		Sources: []model.CharacterTemplateEvidence{{
			Identity: "CSV/Chara1.csv", Source: catalogSource, SHA256: hex.EncodeToString(digest[:]),
		}},
	}}
	effects := authenticatedRuntimeEffects(reader, []model.RuntimeEffect{{
		Statement: id, Family: model.RuntimeEffectCharacter, Status: model.RuntimeEffectCertified,
	}}, model.SemanticResult{}, loader)
	if len(effects) != 1 || effects[0].Status != model.RuntimeEffectCertified {
		t.Fatalf("effects = %#v", effects)
	}
	loader.CharacterCatalog.Sources[0].SHA256 = "tampered"
	effects = authenticatedRuntimeEffects(reader, effects, model.SemanticResult{}, loader)
	if effects[0].Status != model.RuntimeEffectUnknown {
		t.Fatalf("tampered catalog status = %v", effects[0].Status)
	}
}

func TestAuthenticatedRuntimeEffectsCertifyDefaultCharacterDelta(t *testing.T) {
	for _, test := range []struct {
		name, source, gameBase string
		status                 model.RuntimeEffectStatus
		delta                  uint8
	}{
		{"one", "ADDDEFCHARA", "最初からいるキャラ,0\n", model.RuntimeEffectCertified, 1},
		{"two", "ADDDEFCHARA", "最初からいるキャラ,2\n", model.RuntimeEffectCertified, 2},
		{"bad-gamebase", "ADDDEFCHARA", "最初からいるキャラ,no\n", model.RuntimeEffectCertified, 1},
		{"arguments", "ADDDEFCHARA 1", "最初からいるキャラ,0\n", model.RuntimeEffectUnknown, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			builder := model.NewIRBuilder([]string{test.source})
			id := builder.AddStatement(model.StatementRecord{
				Text: builder.SourceText(1, 0, uint32(len(test.source))), Command: builder.Intern("ADDDEFCHARA"),
			})
			reader := builder.Reader()
			digest := sha256.Sum256([]byte(test.gameBase))
			context := newRuntimeProofContext(reader, []model.RuntimeEffect{{
				Statement: id, Family: model.RuntimeEffectCharacter, Operation: model.RuntimeEffectDefaultCharacter,
				Status: model.RuntimeEffectCertified,
			}}, model.SemanticResult{}, model.LoaderFacts{GameBaseDefaultChara: model.GameBaseDefaultCharacterEvidence{
				Identity: "CSV/GameBase.csv", Source: test.gameBase, SHA256: hex.EncodeToString(digest[:]),
			}})
			effect := context.Effects[flowir.RuntimeEffectKey{Statement: id, Family: model.RuntimeEffectCharacter}]
			if effect.Status != test.status || effect.CharacterDelta != test.delta {
				t.Fatalf("effect = %#v", effect)
			}
		})
	}
}

func TestExistVarCatalogIsBuiltOnlyForEmueraEM(t *testing.T) {
	declaration := model.DeclarationEvidence{
		At: model.Location{File: "globals.erh", Line: 1}, Source: "#DIM VALUE",
	}
	semantic := model.SemanticResult{Globals: []model.GlobalSymbol{{
		Name: "VALUE", Known: true, Count: 1, Evidence: []model.DeclarationEvidence{declaration},
	}}}
	common := newRuntimeProofContext(model.IRReader{}, nil, semantic, model.LoaderFacts{})
	if _, ok := common.ExistVars.Query("VALUE"); ok {
		t.Fatal("common profile built an EXISTVAR catalog")
	}
	emuera := newRuntimeProofContext(model.IRReader{}, nil, semantic, model.LoaderFacts{}, "emuera-em")
	capability, ok := emuera.ExistVars.Query("VALUE")
	if !ok {
		t.Fatal("emuera-em profile did not build an EXISTVAR catalog")
	}
	if value, ok := capability.Value(); !ok || value != 1 {
		t.Fatalf("VALUE capability = %d, %t", value, ok)
	}
}

func TestRuntimeMutationDeclarationsPreferVisibleLocal(t *testing.T) {
	builder := model.NewIRBuilder([]string{runtimeEffectValueDeclaration})
	declaration := builder.AddStatement(model.StatementRecord{Text: builder.SourceText(1, 0, 10)})
	reader := builder.Reader()
	functions := []model.FunctionSymbol{{Name: "MAIN", Range: model.StatementRange{Start: 1, End: 3}}}
	semantic := model.SemanticResult{
		Functions: functions,
		Variables: []model.VariableSymbol{{
			Statement: declaration, Name: "VALUE", Function: "MAIN", Count: 1,
		}},
		Globals: []model.GlobalSymbol{{
			Name: "VALUE", Evidence: []model.DeclarationEvidence{{Source: "#DIM VALUE,2"}},
		}},
	}
	got := newRuntimeMutationEvidence(reader, semantic).Declarations(model.RuntimeEffect{
		Statement: 1, Target: model.ActualOperand{Kind: model.ActualName, Name: "VALUE", Exact: true},
	})
	if len(got) != 1 || got[0].Source != runtimeEffectValueDeclaration {
		t.Fatalf("declarations = %#v", got)
	}
}

func TestAuthenticatedRuntimeEffectsReadLocalDeclarationFromIR(t *testing.T) {
	const source = "#DIM VALUE\nVALUE = 1"
	builder := model.NewIRBuilder([]string{source})
	declaration := builder.AddStatement(model.StatementRecord{Text: builder.SourceText(1, 0, 10)})
	assignment := builder.AddStatement(model.StatementRecord{Text: builder.SourceText(1, 11, 9)})
	reader := builder.Reader()
	semantic := model.SemanticResult{
		Functions: []model.FunctionSymbol{{Name: "MAIN", Range: model.StatementRange{Start: declaration, End: assignment + 1}}},
		Variables: []model.VariableSymbol{{Statement: declaration, Name: "VALUE", Function: "MAIN", Count: 1}},
	}
	effects := authenticatedRuntimeEffects(reader, []model.RuntimeEffect{{
		Statement: assignment, Family: model.RuntimeEffectVariable, Operation: model.RuntimeEffectDirectAssignment,
		Status: model.RuntimeEffectCertified, Target: model.ActualOperand{Kind: model.ActualName, Name: "VALUE", Exact: true},
	}}, semantic, model.LoaderFacts{})
	if len(effects) != 1 || effects[0].Status != model.RuntimeEffectCertified {
		t.Fatalf("effects = %#v", effects)
	}
}
