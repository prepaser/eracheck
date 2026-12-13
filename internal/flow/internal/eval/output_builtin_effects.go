package eval

import (
	"strings"

	"github.com/prepaser/eracheck/internal/contracts"
	flowcertificate "github.com/prepaser/eracheck/internal/flow/internal/certificate"
	flowir "github.com/prepaser/eracheck/internal/flow/internal/ir"
	flowstate "github.com/prepaser/eracheck/internal/flow/internal/state"
	flowvalue "github.com/prepaser/eracheck/internal/flow/internal/value"
	"github.com/prepaser/eracheck/internal/model"
	pklineage "github.com/prepaser/eracheck/internal/proofkernel/lineage"
	"github.com/prepaser/eracheck/internal/proofkernel/xmlproof"
)

// ApplyOutputBuiltinEffects invalidates the outputs a native method may write.
func ApplyOutputBuiltinEffects(name string, args []flowir.OperandIR, out flowstate.Editor) bool {
	return applyOutputBuiltinEffects(name, args, out, true, pklineage.BuiltinOutputUnknown)
}

func ApplyOutputBuiltinEffectsWithProof(name string, args []flowir.OperandIR, out flowstate.Editor, proof *flowcertificate.SourceAuthorities, statement model.StatementID) bool {
	state := Context{Reader: out, Editor: out, RuntimeProof: proof, Statement: statement}
	return applyOutputBuiltinEffects(name, args, out, true, outputBuiltinEffectProof(name, state))
}

func applyOutputBuiltinEffects(name string, args []flowir.OperandIR, out flowstate.Editor, checkShadow bool, proof pklineage.BuiltinOutputEffect) bool {
	name = flowir.Key(name)
	enum := strings.HasPrefix(name, "ENUMFUNC") || strings.HasPrefix(name, "ENUMVAR") || strings.HasPrefix(name, "ENUMMACRO")
	if !isOutputBuiltin(name) {
		return false
	}
	if out == nil || checkShadow && flowcertificate.AbstractBuiltinShadowed(out, name) {
		return false
	}
	if proof == pklineage.BuiltinOutputNoWrite {
		return true
	}
	if proof == pklineage.BuiltinOutputResultZero && name == "DT_SELECT" {
		flowstate.SetAbstractWriteFact(out, "RESULT", flowvalue.Constant(0))
		return true
	}
	value := func(index int) flowvalue.Value {
		if index >= len(args) || !args[index].Parsed || ExpressionHasUnsafeCall(args[index].Arena, args[index].Expression, out) {
			return flowvalue.Unknown()
		}
		for _, later := range args[index+1:] {
			if later.Parsed && ExpressionHasUnsafeCall(later.Arena, later.Expression, out) {
				return flowvalue.Unknown()
			}
		}
		return EvalAbstractReaderID(args[index].Arena, args[index].Expression, out)
	}
	invalidate := func(index int, whole bool) {
		if index >= len(args) {
			out.ClearMutableFacts()
			return
		}
		if whole {
			if _, ok := out.LookupFact(flowstate.NewFactKey("$CONTEXT:HAS_REF")); ok {
				invalidateReferenceFacts(out, "")
			}
			InvalidateWholeReferenceAliases(args[index], out)
		} else {
			InvalidateReferenceAliases(args[index], out)
		}
		actual := ClassifyActual(args[index])
		if whole && actual.Name != "" {
			actual.Kind = model.ActualWholeArray
		}
		invalidateRuntimeEffectTarget(out, actual, flowstate.ReaderIdentifierPolicy(out))
	}
	first := func(index int) {
		if index >= len(args) {
			out.ClearMutableFacts()
			return
		}
		InvalidateWholeReferenceAliases(args[index], out)
		if _, ok := out.LookupFact(flowstate.NewFactKey("$CONTEXT:HAS_REF")); ok {
			invalidateReferenceFacts(out, "0")
		}
		actual := ClassifyActual(args[index])
		if actual.Name != "" {
			actual.Kind = model.ActualElement
			actual.Suffix = ":0"
			actual.Exact = true
		}
		invalidateRuntimeEffectTarget(out, actual, flowstate.ReaderIdentifierPolicy(out))
	}
	implicitWhole := func(name string) {
		if _, ok := out.LookupFact(flowstate.NewFactKey("$CONTEXT:HAS_REF")); ok {
			invalidateStringReferenceFacts(out, "")
		}
		clearAbstractVariableState(out, name)
	}
	implicitFirst := func(name string, index string) {
		if _, ok := out.LookupFact(flowstate.NewFactKey("$CONTEXT:HAS_REF")); ok {
			invalidateStringReferenceFacts(out, index)
		}
		deleteAbstractFactAliases(out, flowvalue.AbstractArrayPrefix+name+":"+index)
	}

	if enum {
		if first := value(0); first.Kind == flowvalue.StringValue && first.Text == "" {
			return true
		}
		if len(args) == 2 {
			invalidate(1, true)
		} else {
			clearAbstractVariableState(out, "RESULTS")
		}
		return true
	}
	switch name {
	case "CHKDATA", "CHKCHARADATA":
		implicitFirst("RESULTS", "0")
	case "HTML_SUBSTRING":
		implicitFirst("RESULTS", "0")
		implicitFirst("RESULTS", "1")
	case "FIND_CHARADATA":
		implicitWhole("RESULTS")
	case "REGEXPMATCH":
		switch len(args) {
		case 2:
		case 3:
			if flag := value(2); !flag.IsConstant() || flag.Min != 0 {
				if _, hasRef := out.LookupFact(flowstate.NewFactKey("$CONTEXT:HAS_REF")); hasRef {
					invalidateReferenceFacts(out, "1")
				}
				flowstate.DeleteAbstractWriteFact(out, flowvalue.AbstractArrayPrefix+"RESULT:1")
				clearAbstractVariableState(out, "RESULTS")
			}
		case 4:
			invalidate(2, false)
			invalidate(3, true)
		}
	case "DT_SELECT", "DT_COLUMN_NAMES", "DT_TOXML":
		key, ok := ResourceStateKeyValueForProfile(contracts.BuiltinResourceDataTable, value(0), flowcertificate.KernelProofProfile(out))
		if ok {
			if present, known := out.LookupFact(flowstate.NewFactKey(key)); known && present.IsConstant() && present.Min == 0 {
				return true
			}
		}
		if name == "DT_TOXML" {
			if len(args) == 2 {
				first(1)
			} else {
				implicitFirst("RESULTS", "1")
			}
		} else if name == "DT_SELECT" {
			if len(args) == 4 {
				invalidate(3, true)
			} else {
				clearAbstractVariableState(out, "RESULT")
			}
		} else if len(args) == 2 {
			invalidate(1, true)
		} else {
			clearAbstractVariableState(out, "RESULTS")
		}
	case "XML_GET", "XML_GET_BYNAME":
		if len(args) < 3 {
			return true
		}
		if name == "XML_GET_BYNAME" {
			key, ok := ResourceStateKeyValueForProfile(contracts.BuiltinResourceXML, value(0), flowcertificate.KernelProofProfile(out))
			if ok {
				if present, known := out.LookupFact(flowstate.NewFactKey(key)); known && present.IsConstant() && present.Min == 0 {
					return true
				}
			}
		}
		single := false
		if name == "XML_GET" {
			doc, path := value(0), value(1)
			if doc.Kind == flowvalue.StringValue && path.Kind == flowvalue.StringValue {
				if xmlproof.XMLXPathSelectsNoNodes(doc.Text, path.Text) {
					return true
				}
				single = xmlproof.XMLXPathSelectsDocumentRoot(doc.Text, path.Text)
			}
		}
		isString, known := OperandStringType(args[2], out)
		if known && isString {
			if single {
				first(2)
			} else {
				invalidate(2, true)
			}
		} else if known {
			flag := value(2)
			if !flag.IsConstant() || flag.Min != 0 {
				if single {
					implicitFirst("RESULTS", "0")
				} else {
					implicitWhole("RESULTS")
				}
			}
		} else if single {
			first(2)
			implicitFirst("RESULTS", "0")
		} else {
			invalidate(2, true)
			implicitWhole("RESULTS")
		}
	case "ENUMFILES":
		path := value(0)
		if path.Kind == flowvalue.StringValue && (strings.HasPrefix(path.Text, "/") || strings.HasPrefix(path.Text, `\`) || len(path.Text) >= 2 && path.Text[1] == ':') {
			return true
		}
		if len(args) == 4 {
			invalidate(3, true)
		} else {
			clearAbstractVariableState(out, "RESULTS")
		}
	}
	return true
}

func outputBuiltinEffectProof(name string, state Context) pklineage.BuiltinOutputEffect {
	if name != "DT_SELECT" && name != "ENUMFUNCBEGINSWITH" && name != "REGEXPMATCH" && name != "DT_TOXML" && name != "XML_GET_BYNAME" {
		return pklineage.BuiltinOutputUnknown
	}
	if state.RuntimeProof == nil || state.RuntimeProof.CfgAuthority == nil || state.Statement == 0 {
		return pklineage.BuiltinOutputUnknown
	}
	reader := state.RuntimeProof.CertificateReader()
	statement, ok := reader.Statement(state.Statement)
	if !ok {
		return pklineage.BuiltinOutputUnknown
	}
	owner := state.RuntimeProof.Evidence.Owner(state.Statement)
	return pklineage.AuthenticatedBuiltinOutput(state.RuntimeProof.CfgAuthority, owner, uint64(state.Statement), reader.Text(statement.Text), name)
}

func invalidateStringReferenceFacts(out flowstate.Editor, index string) {
	var remove []flowstate.FactKey
	out.RangeFacts(func(key flowstate.FactKey, value flowvalue.Value) bool {
		if value.Kind != flowvalue.StringValue {
			return true
		}
		name, factIndex := key.Name, "0"
		if rest, ok := strings.CutPrefix(name, flowvalue.AbstractArrayPrefix); ok {
			var found bool
			name, factIndex, found = strings.Cut(rest, ":")
			if !found {
				return true
			}
		} else if strings.HasPrefix(name, "$") {
			return true
		}
		rank, ref := out.LookupFact(flowstate.NewFactKey("$CONTEXT:REF:" + name))
		if ref && (index == "" || !rank.IsConstant() || rank.Min != 1 || factIndex == index) {
			remove = append(remove, key)
		}
		return true
	})
	for _, key := range remove {
		out.DeleteFact(key)
	}
}

func isOutputBuiltin(name string) bool {
	return strings.HasPrefix(name, "ENUMFUNC") || strings.HasPrefix(name, "ENUMVAR") || strings.HasPrefix(name, "ENUMMACRO") || name == "REGEXPMATCH" || name == "DT_SELECT" || name == "DT_COLUMN_NAMES" || name == "ENUMFILES" || name == "DT_TOXML" || name == "XML_GET" || name == "XML_GET_BYNAME" || name == "CHKDATA" || name == "CHKCHARADATA" || name == "FIND_CHARADATA" || name == "HTML_SUBSTRING"
}
