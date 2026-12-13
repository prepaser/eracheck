package contracts

import (
	"fmt"
	"sort"
	"strings"
)

type Severity string

const (
	Error Severity = "error"
	Warn  Severity = "warn"
	Info  Severity = "info"
)

type RuleStatus string

const (
	Production  RuleStatus = "production"
	Quarantined RuleStatus = "quarantined"
)

type RuleSpec struct {
	Code        string     `json:"code"`
	Severity    Severity   `json:"severity"`
	Title       string     `json:"title"`
	Description string     `json:"description"`
	Status      RuleStatus `json:"status"`
	Reference   string     `json:"reference"`
}

const (
	loaderReference   = "Emuera loader and parser behavior"
	runtimeReference  = "Emuera runtime behavior and language contract"
	analysisReference = "eracheck control-flow and project-model invariant"
)

var ruleRegistry = buildRuleRegistry()

func buildRuleRegistry() map[string]RuleSpec {
	out := map[string]RuleSpec{}
	add := func(severity Severity, status RuleStatus, reference string, definitions map[string]string) {
		for code, description := range definitions {
			if _, exists := out[code]; exists {
				panic("duplicate diagnostic rule " + code)
			}
			title := description
			if end := strings.IndexAny(title, ".;"); end >= 0 {
				title = title[:end]
			}
			out[code] = RuleSpec{
				Code:        code,
				Severity:    severity,
				Title:       title,
				Description: description,
				Status:      status,
				Reference:   reference,
			}
		}
	}
	add(Error, Production, loaderReference, map[string]string{
		"ERA000": "Source path cannot be read.",
		"ERA001": "Source encoding is malformed or undecodable.",
		"ERA011": "Local label appears outside a function.",
		"ERA012": "Function contains a duplicate local label.",
		"ERA020": "Block branch has no matching opening command.",
		"ERA021": "Conditional branch appears after ELSE.",
		"ERA022": "Closing command does not match the innermost block.",
		"ERA023": "Structured block reaches the function or file end unclosed.",
		"ERA024": "CASE appears outside SELECTCASE.",
		"ERA025": "CASE appears after CASEELSE.",
		"ERA026": "Expression-function marker appears outside a function.",
		"ERA027": "RETURNF appears outside an expression function.",
		"ERA030": "CATCH has no matching try block.",
		"ERA031": "Try block contains more than one CATCH.",
		"ERA032": "ENDCATCH appears outside a catch block.",
		"ERA033": "Try block closes without its required CATCH.",
		"ERA034": "SIF is not followed by an executable statement.",
		"ERA035": "BREAK or CONTINUE appears outside a loop.",
		"ERA037": "Executable source appears outside a function.",
		"ERA038": "TRY list or FUNC entry has invalid structure.",
		"ERA044": "ERH source is not a supported header directive.",
		"ERA045": "NOSKIP block is nested or unmatched.",
		"ERA046": "TRYGOTOLIST FUNC entry supplies forbidden arguments.",
		"ERA047": "Selected emuera-em runtime rejects arguments on a reserved system function.",
		"ERA049": "CASE and SELECTCASE have incompatible known types.",
		"ERA050": "Function declaration syntax is malformed.",
		"ERA051": "Expression function contains a runtime-unsafe statement.",
		"ERA052": "Executable statement precedes the first CASE.",
		"ERA053": "Expression-function name starts with a digit.",
		"ERA054": "Source line uses an invalid colon label prefix.",
		"ERA055": "Function or local-label declaration has no valid name.",
		"ERA056": "Function has conflicting numeric and string return markers.",
		"ERA057": "Local-size directive has no size expression.",
		"ERA100": "Required static target is absent in a closed world.",
		"ERA101": "Static local jump target is absent.",
		"ERA102": "Call target kind is incompatible with the call operation.",
		"ERA103": "Unknown command in a closed world.",
		"ERA130": "Function-local declaration is duplicated.",
		"ERA155": "Logical statement has an unclosed string literal.",
		"ERA159": "Logical statement has malformed delimiters or continuation.",
		"ERA170": "Variable declaration violates a proven loader contract.",
		"ERA171": "Data block contains a forbidden statement or has invalid placement.",
		"ERA172": "REF argument is missing, non-assignable, or incompatible.",
		"ERA174": "Static call omits a required function argument.",
		"ERA176": "Function argument declaration or default is invalid.",
		"ERA177": "Expression target is absent in a closed world.",
		"ERA179": "Event function declares a forbidden argument list.",
	})
	add(Error, Production, runtimeReference, map[string]string{
		"ERA146": "Evaluated expression divides or takes a remainder by zero.",
		"ERA156": "Command arguments, target, or function context violate a proven runtime contract.",
		"ERA178": "Built-in method call violates a proven runtime contract.",
		"ERA213": "Source uses a feature proven disabled by the selected runtime.",
		"ERA215": "Required input is reached while output skipping is proven active.",
		"ERA216": "Source attempts to mutate a read-only built-in variable.",
	})
	add(Warn, Production, runtimeReference, map[string]string{
		"ERA104": "Unknown command in an open world.",
		"ERA028": "Unmatched SKIPEND is ignored with a runtime warning.",
		"ERA029": "SKIPSTART reaches file end with a runtime warning.",
		"ERA036": "Conditional-compilation block reaches file end with a runtime warning.",
		"ERA039": "Nested SKIPSTART is ignored with a runtime warning.",
		"ERA040": "Invalid preprocessor arguments produce a runtime warning.",
		"ERA041": "Malformed or unknown bracketed preprocessor directive produces a runtime warning.",
		"ERA042": "Sharp directive outside an ERB function header is ignored with a runtime warning.",
		"ERA048": "Expression-function marker on a reserved system function is ignored by the runtime.",
		"ERA043": "Malformed, unknown, or unsupported sharp directive is ignored with a runtime warning.",
		"ERA145": "Unmatched or repeated conditional-compilation branch produces a runtime warning.",
		"ERA131": "Expression-function marker is repeated.",
		"ERA133": "SELECTCASE literal ranges overlap or a comparison clause is fully shadowed.",
		"ERA134": "Source mutates a known CONST declaration.",
		"ERA135": "Macro declaration is malformed.",
		"ERA137": "Literal index exceeds a VariableSize dimension.",
		"ERA138": "Known variable index or range exceeds its declaration.",
		"ERA139": "Call supplies arguments beyond an explicit signature.",
		"ERA140": "VariableSize source is undecodable or violates a supported size contract.",
		"ERA141": "VariableSize declares a variable more than once.",
		"ERA142": "Enabled rename source is missing, undecodable, malformed, or out of range.",
		"ERA143": "Macro name is redefined.",
		"ERA144": "Macro expansion is recursive or does not stabilize.",
		"ERA147": "FOR loop has a constant zero step.",
		"ERA148": "Assignment value has a proven type mismatch.",
		"ERA149": "RETURNF value has a proven return-type mismatch.",
		"ERA150": "Replace CSV cannot be decoded.",
		"ERA151": "Local variable dimension is outside loader limits.",
		"ERA152": "CASE range is empty or cannot match its constant selector.",
		"ERA153": "Statement is skipped by a nonliteral constant false SIF.",
		"ERA154": "Call argument has a proven parameter-type mismatch.",
		"ERA157": "Loop body cannot execute.",
		"ERA158": "Variable-name CSV, ERD, or alias source violates a name-table contract.",
		"ERA160": "Name-table row has a malformed index, missing name, or conflicting mapping.",
		"ERA161": "FOR loop has statically empty bounds.",
		"ERA164": "FOR range can index outside a declared dimension.",
		"ERA173": "Lazy-loading manifest is malformed or inconsistent.",
		"ERA175": "Function parameters or call arguments alias the same storage through multiple positions.",
		"ERA180": "Nested loop counter reuse can prevent termination.",
		"ERA181": "Event modifier is duplicated, conflicting, misplaced, or used on an incompatible function.",
		"ERA182": "Event function declares an ignored local size.",
		"ERA183": "Source after a local-label name is ignored.",
		"ERA184": "Numeric command omits an argument and receives zero.",
		"ERA185": "Local-size directive is repeated.",
		"ERA186": "TIMES has a malformed literal or trailing source ignored by the runtime.",
		"ERA187": "SAVEVAR repeats a direct variable target.",
		"ERA188": "Selected event declares more than one ONLY handler.",
		"ERA189": "VARSIZE ignores trailing source.",
		"ERA190": "ARRAYSORT ignores trailing arguments.",
		"ERA191": "SORTCHARA ignores trailing source.",
		"ERA192": "Fixed-arity command ignores excess source.",
		"ERA193": "Literal command value has altered or backend-dependent behavior.",
		"ERA194": "PRINT_SPACE uses its warning-producing four-dimensional form.",
		"ERA195": "Source uses a deprecated runtime feature.",
		"ERA196": "UNICODE names a runtime-warning control character.",
		"ERA197": "Comparison operators are chained at one expression level.",
		"ERA199": "Function implicitly creates ARG or ARGS.",
		"ERA200": "Condition or statement is unreachable under proven control flow.",
		"ERA211": "Known variable uses compatibility-only equality assignment.",
		"ERA212": "DataTable mutation targets the reserved id column.",
		"ERA214": "Runtime path is absolute or contains parent traversal.",
	})
	add(Info, Production, runtimeReference, map[string]string{
		"ERA002": "Source uses a legacy encoding.",
		"ERA003": "Selected source set mixes encodings.",
		"ERA162": "Expression function always uses an implicit default return.",
		"ERA163": "Expression function can use an implicit default return.",
		"ERA201": "Non-empty source is excluded by SKIPSTART.",
	})
	add(Info, Production, analysisReference, map[string]string{
		"ERA202": "Optional static target is absent in a closed world.",
		"ERA204": "Dynamic function or local-label prefix has no target in a closed world.",
		"ERA205": "Reachable static calls form a recursive component.",
		"ERA206": "Optional static local jump target is absent.",
		"ERA207": "Data block produces no value.",
		"ERA208": "SIF-guarded statement is not physically adjacent.",
		"ERA209": "Lazy-loading provider shadows a duplicate function body.",
		"ERA210": "Legacy advisory for names that start with a digit.",
		"ERA217": "Literal condition disables a source region.",
		"ERA218": "Certified CONST declaration disables a source region.",
		"ERA219": "Certified function gate disables a source region or empty branch.",
		"ERA220": "Known TRY target leaves its CATCH fallback inactive.",
	})
	overrides := map[string]struct {
		description string
		reference   string
	}{
		"ERA138": {
			"Known scalar index, array index or complete abstract range is invalid for its declaration; mixed valid/invalid ranges and unknown bounds are silent.",
			"Emuera variable dimension and bounds contract; eracheck range proof",
		},
		"ERA146": {
			"Evaluated divisor or remainder operand is proven exactly zero; a range that merely includes zero is silent.",
			"Emuera expression arithmetic contract; eracheck divisor proof",
		},
		"ERA200": {
			"Condition is proven constant or a statement has no path from function entry; unknown calls and ambiguous state preserve all possible branches.",
			"Emuera conditional and return contract; eracheck CFG proof",
		},
	}
	for code, override := range overrides {
		rule := out[code]
		rule.Description = override.description
		rule.Reference = override.reference
		rule.Title = override.description
		if end := strings.IndexAny(rule.Title, ".;"); end >= 0 {
			rule.Title = rule.Title[:end]
		}
		out[code] = rule
	}
	return out
}

func Rule(code string) (RuleSpec, bool) {
	rule, ok := ruleRegistry[strings.ToUpper(strings.TrimSpace(code))]
	return rule, ok
}

func Rules() []RuleSpec {
	rules := make([]RuleSpec, 0, len(ruleRegistry))
	for _, rule := range ruleRegistry {
		rules = append(rules, rule)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].Code < rules[j].Code })
	return rules
}

func RuleTableMarkdown(severity Severity) string {
	var out strings.Builder
	out.WriteString("| Code | Check |\n|---|---|\n")
	for _, rule := range Rules() {
		if rule.Severity != severity {
			continue
		}
		fmt.Fprintf(&out, "| `%s` | %s |\n", rule.Code, strings.ReplaceAll(rule.Description, "|", "\\|"))
	}
	return out.String()
}

func ValidateRule(code string, severity Severity) RuleSpec {
	rule, ok := Rule(code)
	if !ok {
		panic("unregistered diagnostic rule " + code)
	}
	if rule.Severity != severity {
		panic(fmt.Sprintf("diagnostic %s uses severity %s, registry requires %s", code, severity, rule.Severity))
	}
	return rule
}
