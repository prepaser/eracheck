package check

import (
	"fmt"
	"math"
	"strconv"
	"strings"

	"github.com/prepaser/eracheck/internal/model"
	"github.com/prepaser/eracheck/internal/proofkernel/xmlproof"
	"github.com/prepaser/eracheck/internal/semantic/internal/literal"
)

// methodStringChecks contains checks whose input is a constant string. The
// caller is responsible for selecting a runtime with a stable method contract.
func (a *Checker) methodStringChecks(ref model.ExpressionReference, name string) {
	switch name {
	case "TOSTR", "MONEYSTR":
		a.checkNumericFormat(ref, name)
	case "STRFORM":
		a.checkStringTemplate(ref)
	case "HTML_STRINGLEN":
		a.checkHTMLStringLength(ref)
	case "HTML_STRINGLINES":
		a.checkHTMLStringLines(ref)
	case "XML_DOCUMENT":
		a.checkXMLDocument(ref)
	case "XML_GET", "XML_GET_BYNAME", "XML_SET", "XML_SET_BYNAME",
		"XML_ADDNODE", "XML_ADDNODE_BYNAME", "XML_REMOVENODE", "XML_REMOVENODE_BYNAME",
		"XML_ADDATTRIBUTE", "XML_ADDATTRIBUTE_BYNAME", "XML_REMOVEATTRIBUTE", "XML_REMOVEATTRIBUTE_BYNAME",
		"XML_REPLACE", "XML_REPLACE_BYNAME":
		a.checkXMLMethod(ref, name)
	}
}

func (a *Checker) checkNumericFormat(ref model.ExpressionReference, name string) {
	format, known := methodString(ref, 1)
	if known && literal.NumericFormatInvalid(format, a.config.Engine) {
		_, ready := methodInteger(ref, 0)
		if !ready && len(ref.Arguments) != 0 {
			_, ready = model.ParseIntLiteral(strings.TrimSpace(ref.Arguments[0].Source))
		}
		a.guardedMethodIssue(ref, "ERA178", fmt.Sprintf("argument 2 for built-in method %q is an invalid numeric format literal", ref.Target), model.ArgumentGuardNumeric, model.GuardOperands{}, 0, ready)
	}
}

func (a *Checker) checkStringTemplate(ref model.ExpressionReference) {
	template, known := methodString(ref, 0)
	if known && literal.StringTemplateInvalid(template) {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 1 for built-in method %q is an invalid formatted string literal", ref.Target))
	}
}

func (a *Checker) checkHTMLStringLength(ref model.ExpressionReference) {
	source, known := methodString(ref, 0)
	if known && literal.HTMLInvalid(source) {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 1 for built-in method %q is an invalid HTML string literal", ref.Target))
	}
}

func (a *Checker) checkHTMLStringLines(ref model.ExpressionReference) {
	source, known := methodString(ref, 0)
	if !known || source == "" {
		return
	}
	if literal.HTMLStringLinesInvalidEntity(source) {
		message := fmt.Sprintf("argument 1 for built-in method %q has an invalid HTML character reference", ref.Target)
		a.guardedMethodIssue(ref, "ERA178", message, model.ArgumentGuardOperands, model.GuardOperands{Count: 2}, 0, methodLiteralOperands(ref, 2))
		return
	}
	if width, known := methodRuntimeInt32(ref, 1); known {
		if literal.HTMLStringLinesStalls(source) {
			a.methodIssue(ref, "ERA178", fmt.Sprintf("built-in method %q cannot advance past the break tag", ref.Target))
			return
		}
		if !htmlWidthNonPositive(width, a.loader.Runtime) {
			return
		}
		if literal.HTMLPureMarkup(source) || htmlWidthCanBeZero(width, a.loader.Runtime) && literal.HTMLZeroWidthMarkup(source) {
			return
		}
		a.methodIssue(ref, "ERA178", fmt.Sprintf("argument 2 for built-in method %q must be positive", ref.Target))
	}
}

func htmlWidthCanBeZero(width int32, settings model.RuntimeSettings) bool {
	fontSize, known := settings.EffectiveFontSize()
	if !known {
		return width == 0
	}
	if fontSize == 0 {
		fontSize = 18
	}
	return int32(int64(width)*int64(fontSize))/2 == 0
}

func htmlWidthNonPositive(width int32, settings model.RuntimeSettings) bool {
	fontSize, known := settings.EffectiveFontSize()
	if !known {
		return width == 0 || width == -1
	}
	if fontSize < 0 {
		return width == 0 || width == -1
	}
	if fontSize == 0 {
		fontSize = 18
	}
	pixels := int32(int64(width)*int64(fontSize)) / 2
	return pixels <= 0
}

func methodRuntimeInt32(ref model.ExpressionReference, index int) (int32, bool) {
	value, known := methodInteger(ref, index)
	if !known {
		return 0, false
	}
	if index >= 0 && index < len(ref.Arguments) {
		source := strings.TrimSpace(ref.Arguments[index].Source)
		literal, err := strconv.ParseInt(source, 10, 64)
		if err != nil {
			literal, err = strconv.ParseInt(source, 0, 64)
		}
		if err == nil {
			return int32(literal), true
		}
	}
	return int32(value), true
}

func (a *Checker) checkXMLDocument(ref model.ExpressionReference) {
	value, known := methodString(ref, 1)
	if known && literal.XMLDocumentInvalid(value) {
		a.xmlMethodIssue(ref, fmt.Sprintf("argument 2 for built-in method %q is an invalid XML document literal", ref.Target))
	} else if !known {
		a.guardedMethodIssue(ref, "ERA178", fmt.Sprintf("argument 2 for built-in method %q is an invalid XML document", ref.Target), model.ArgumentGuardXMLDocumentPayload, model.GuardOperands{}, 0, false)
	}
}

func (a *Checker) checkXMLMethod(ref model.ExpressionReference, name string) {
	if xmlMutationTypeRejected(ref, name) {
		a.methodIssue(ref, "ERA178", fmt.Sprintf("built-in method %q has an argument with the wrong value type", ref.Target))
		return
	}
	xpathInvalid := false
	switch name {
	case "XML_GET", "XML_SET", "XML_ADDNODE", "XML_REMOVENODE", "XML_ADDATTRIBUTE", "XML_REMOVEATTRIBUTE", "XML_REPLACE":
		if name == "XML_REPLACE" && len(ref.Arguments) < 3 {
			break
		}
		if _, literal := methodString(ref, 0); !literal {
			variable, known := a.xmlGetArgumentVariable(ref, 0)
			if name == "XML_GET" && len(ref.Arguments) >= 2 && len(ref.Arguments) <= 4 || known && variable.String && !variable.Constant {
				message := fmt.Sprintf("argument 1 for built-in method %q is an invalid XML document", ref.Target)
				a.guardedMethodIssue(ref, "ERA178", message, model.ArgumentGuardXMLInlineDocument, model.GuardOperands{}, 0, false)
			}
		}
	}
	if (name == "XML_SET" || name == "XML_SET_BYNAME") && len(ref.Arguments) == 5 {
		value, known := methodString(ref, 2)
		if !known || !strings.ContainsAny(value, ":&") && xmlproof.InvalidXMLDocument("<r>"+value+"</r>") {
			a.guardedMethodIssue(ref, "ERA178", fmt.Sprintf("argument 3 for built-in method %q is invalid XML content", ref.Target), model.ArgumentGuardXMLMutation, model.GuardOperands{}, 0, false)
		}
	}
	if name == "XML_ADDATTRIBUTE" || name == "XML_ADDATTRIBUTE_BYNAME" {
		value, known := methodString(ref, 2)
		if !known || xmlproof.InvalidXMLAttributeName(value) {
			a.guardedMethodIssue(ref, "ERA178", fmt.Sprintf("argument 3 for built-in method %q is an invalid XML attribute name", ref.Target), model.ArgumentGuardXMLMutation, model.GuardOperands{}, 0, false)
		}
	}
	if name == "XML_ADDNODE_BYNAME" {
		value, known := methodString(ref, 2)
		if !known || xmlproof.InvalidXMLDocument(value) {
			a.guardedMethodIssue(ref, "ERA178", fmt.Sprintf("argument 3 for built-in method %q is an invalid XML document", ref.Target), model.ArgumentGuardXMLMutation, model.GuardOperands{}, 0, false)
		}
	}
	if name == "XML_ADDNODE" || name == "XML_ADDATTRIBUTE" {
		path, known := methodString(ref, 1)
		if !known || strings.TrimSpace(path) == "/" || strings.HasSuffix(strings.TrimSpace(path), "/text()") || strings.Contains(path, "/@") {
			a.guardedMethodIssue(ref, "ERA178", fmt.Sprintf("built-in method %q cannot insert into the selected XML node", ref.Target), model.ArgumentGuardXMLInsertion, model.GuardOperands{}, 0, false)
		}
	}
	if name == "XML_GET" {
		if document, known := methodString(ref, 0); known && literal.XMLDocumentInvalid(document) {
			a.xmlMethodIssueAlways(ref, fmt.Sprintf("argument 1 for built-in method %q is an invalid XML document literal", ref.Target))
		}
	}
	if index, ok := xmlXPathArgument(name, len(ref.Arguments)); ok {
		if xpath, known := methodString(ref, index); known && literal.XPathInvalid(xpath) && a.xmlXPathValidationReachable(ref, name) {
			a.xmlMethodIssueAfterDocument(ref, name, fmt.Sprintf("argument %d for built-in method %q is an invalid XPath literal", index+1, ref.Target))
			xpathInvalid = true
		} else if !known && (name == "XML_GET" || name == "XML_GET_BYNAME") {
			a.guardedMethodIssue(ref, "ERA178", fmt.Sprintf("argument %d for built-in method %q is an invalid XPath", index+1, ref.Target), model.ArgumentGuardXMLGetXPath, model.GuardOperands{}, 0, false)
		}
	}
	if !xpathInvalid && (name == "XML_SET" || name == "XML_SET_BYNAME") {
		a.guardedMethodIssue(ref, "ERA178", fmt.Sprintf("built-in method %q cannot set the selected XML node with this style", ref.Target), model.ArgumentGuardXMLSetNode, model.GuardOperands{}, 0, false)
	}
	if index, ok := xmlPayloadArgument(name, len(ref.Arguments)); ok {
		if payload, known := methodString(ref, index); known && literal.XMLDocumentInvalid(payload) {
			message := fmt.Sprintf("argument %d for built-in method %q is an invalid XML document literal", index+1, ref.Target)
			if name == "XML_ADDNODE" || name == "XML_ADDNODE_BYNAME" {
				a.xmlMethodIssueGuarded(ref, name+":PAYLOAD", message)
			} else {
				a.xmlMethodIssueAlways(ref, message)
			}
		} else if !known && name == "XML_ADDNODE" {
			a.guardedMethodIssue(ref, "ERA178", fmt.Sprintf("argument %d for built-in method %q is an invalid XML document", index+1, ref.Target), model.ArgumentGuardXMLMutation, model.GuardOperands{}, 0, false)
		}
	}
	if !xpathInvalid && (name == "XML_GET" || name == "XML_GET_BYNAME") {
		if a.xmlGetIntegerArgumentSafe(ref, 2) && a.xmlGetXPathKnown(ref) &&
			(len(ref.Arguments) <= 3 || a.xmlGetIntegerArgumentSafe(ref, 3)) && !a.xmlDocumentKnownInvalid(ref, name) {
			message := fmt.Sprintf("argument 3 for built-in method %q must be a nonzero output selector or a string array", ref.Target)
			if value, known := methodInteger(ref, 2); known && value == 0 {
				a.xmlMethodIssueAfterDocument(ref, name, message)
			} else if !known {
				a.guardedMethodIssue(ref, "ERA178", message, model.ArgumentGuardXMLGetSelector, model.GuardOperands{}, 0, false)
			}
		}
	}
	addAttribute := name == "XML_ADDATTRIBUTE" || name == "XML_ADDATTRIBUTE_BYNAME"
	methodTypeOmitted := addAttribute && len(ref.Arguments) > 4 && model.TrimSyntaxSpace(ref.Arguments[4].Source, model.DefaultSyntaxPolicy()) == ""
	if methodTypeOmitted {
		a.xmlMethodIssueAlways(ref, fmt.Sprintf("argument 5 for built-in method %q cannot be omitted", ref.Target))
	}
	if index, ok := xmlOptionalArgumentStart(name); ok {
		if omitted := firstRetainedOptionalNil(ref.Arguments, index); omitted >= 0 {
			if addAttribute && omitted == 4 {
				if !methodTypeOmitted {
					a.xmlMethodIssueAlways(ref, fmt.Sprintf("argument 5 for built-in method %q cannot be omitted", ref.Target))
				}
				return
			}
			if xpathInvalid && (!(name == "XML_ADDNODE" || name == "XML_ADDNODE_BYNAME") || omitted != 3) {
				return
			}
			message := fmt.Sprintf("argument %d for built-in method %q cannot be omitted before a later argument", omitted+1, ref.Target)
			if name == "XML_GET" || name == "XML_GET_BYNAME" {
				if omitted == 3 && a.xmlGetXPathKnown(ref) && a.xmlGetOutputArgumentSafe(ref) {
					a.xmlMethodIssueAfterDocument(ref, name, fmt.Sprintf("argument 4 for built-in method %q cannot be omitted", ref.Target))
				} else if omitted == 2 && a.xmlGetXPathKnown(ref) {
					if len(ref.Arguments) > 3 && model.TrimSyntaxSpace(ref.Arguments[3].Source, model.DefaultSyntaxPolicy()) == "" {
						a.xmlMethodIssueAfterDocument(ref, name, fmt.Sprintf("argument 4 for built-in method %q cannot be omitted", ref.Target))
					} else if len(ref.Arguments) <= 3 || a.xmlGetIntegerArgumentSafe(ref, 3) {
						if len(ref.Arguments) <= 3 {
							message = fmt.Sprintf("argument 3 for built-in method %q cannot be omitted", ref.Target)
						}
						a.xmlMethodIssueAfterDocument(ref, name, message)
					}
				}
			} else if name == "XML_ADDNODE" || name == "XML_ADDNODE_BYNAME" {
				if omitted == 3 {
					a.xmlMethodIssueAlways(ref, message)
				} else if omitted == 4 {
					a.xmlMethodIssueSelected(ref, name, message)
				}
			} else if addAttribute {
				if omitted == 3 || omitted == 5 {
					a.xmlMethodIssueSelected(ref, name, message)
				}
			} else {
				a.xmlMethodIssueSelected(ref, name, message)
			}
		}
	}
}

func xmlMutationTypeRejected(ref model.ExpressionReference, name string) bool {
	byName := strings.HasSuffix(name, "_BYNAME")
	name = strings.TrimSuffix(name, "_BYNAME")
	var stringCount int
	switch name {
	case "XML_ADDATTRIBUTE":
		stringCount = 4
	case "XML_ADDNODE", "XML_SET":
		stringCount = 3
	default:
		return false
	}
	for index, argument := range ref.Arguments {
		if index == 0 && !byName {
			continue
		}
		if strings.TrimSpace(argument.Source) == "" {
			continue
		}
		isString, known := argument.ValueString, argument.ValueKnown
		if !known {
			if _, valid := semanticStringLiteral(argument.Source); valid {
				isString, known = true, true
			} else if _, valid := model.ParseIntLiteral(strings.TrimSpace(argument.Source)); valid {
				isString, known = false, true
			}
		}
		if known && isString != (index < stringCount) {
			return true
		}
	}
	return false
}

func (a *Checker) xmlGetOutputArgumentSafe(ref model.ExpressionReference) bool {
	if a.xmlGetIntegerArgumentSafe(ref, 2) {
		return true
	}
	declaration, known := a.xmlGetArgumentVariable(ref, 2)
	return known && declaration.String && !declaration.Constant && len(declaration.Dimensions) == 1
}

func (a *Checker) xmlGetIntegerArgumentSafe(ref model.ExpressionReference, index int) bool {
	if index < 0 || index >= len(ref.Arguments) {
		return false
	}
	source := model.TrimSyntaxSpace(ref.Arguments[index].Source, model.DefaultSyntaxPolicy())
	if !strings.Contains(source, "_") {
		value, err := strconv.ParseInt(source, 0, 64)
		if err == nil {
			return value != math.MinInt64
		}
	}
	declaration, known := a.xmlGetArgumentVariable(ref, index)
	return known && !declaration.String && (!declaration.Constant || declaration.ConstKnown || ref.Arguments[index].IntegerKnown)
}

func (a *Checker) xmlGetArgumentVariable(ref model.ExpressionReference, index int) (model.VariableSymbol, bool) {
	if index < 0 || index >= len(ref.Arguments) || a.source == nil && a.host == nil || !a.names.VariableKnown() {
		return model.VariableSymbol{}, false
	}
	source := model.TrimSyntaxSpace(ref.Arguments[index].Source, model.DefaultSyntaxPolicy())
	store := model.NewExprStore()
	id, parsed := model.ParseExpression(&store, source)
	node, ok := store.Expr(id)
	if !parsed || !ok || node.Kind != model.ExprName {
		return model.VariableSymbol{}, false
	}
	name := a.names.VariableReference(store.Symbol(node.Symbol()))
	if name == "" || strings.Contains(name, "@") {
		return model.VariableSymbol{}, false
	}
	declaration, known := a.variable(name)
	if !known || declaration.Count > 1 || !declaration.TypeKnown || declaration.Character || declaration.Ref || declaration.UnknownArray || len(declaration.Dimensions) > 1 || len(declaration.Dimensions) == 1 && declaration.Dimensions[0] <= 0 {
		return model.VariableSymbol{}, false
	}
	return declaration, true
}

func (a *Checker) xmlGetStringArgument(ref model.ExpressionReference, index int) (string, bool) {
	if value, known := methodString(ref, index); known {
		return value, true
	}
	declaration, known := a.xmlGetArgumentVariable(ref, index)
	if !known || !declaration.String || !declaration.Constant {
		return "", false
	}
	return a.constantMethodString(ref, index)
}

func (a *Checker) xmlGetXPathKnown(ref model.ExpressionReference) bool {
	if len(ref.Arguments) == 0 || model.TrimSyntaxSpace(ref.Arguments[0].Source, model.DefaultSyntaxPolicy()) == "" {
		return false
	}
	if _, literal := methodString(ref, 0); !literal {
		declaration, known := a.xmlGetArgumentVariable(ref, 0)
		if !a.xmlGetIntegerArgumentSafe(ref, 0) && (!known || !declaration.String) {
			return false
		}
	}
	path, known := a.xmlGetStringArgument(ref, 1)
	if !known {
		return false
	}
	path = strings.Trim(path, " \t\r\n")
	if path == "/" {
		return true
	}
	if path == "" || strings.HasSuffix(path, "/") || strings.Contains(path, "///") {
		return false
	}
	parts := strings.Split(path, "/")
	for index, part := range parts {
		if part == "" {
			if index == 0 || index < len(parts)-1 && (parts[index-1] != "" || index == 1) {
				continue
			}
			return false
		}
		switch part {
		case ".", "..", "*", "node()", "text()", "comment()", "processing-instruction()":
			continue
		}
		part = strings.TrimPrefix(part, "@")
		if part == "*" {
			continue
		}
		// A synthetic element checks the name independently of the selected nodes.
		if part == "" || literal.XMLPathSelection("<"+part+"/>", "/"+part) != literal.XMLSelectionNonEmpty {
			return false
		}
	}
	return true
}

func xmlXPathArgument(name string, count int) (int, bool) {
	if name == "XML_REPLACE" || name == "XML_REPLACE_BYNAME" {
		return 1, count >= 3
	}
	switch name {
	case "XML_GET", "XML_GET_BYNAME", "XML_SET", "XML_SET_BYNAME",
		"XML_ADDNODE", "XML_ADDNODE_BYNAME", "XML_REMOVENODE", "XML_REMOVENODE_BYNAME",
		"XML_ADDATTRIBUTE", "XML_ADDATTRIBUTE_BYNAME", "XML_REMOVEATTRIBUTE", "XML_REMOVEATTRIBUTE_BYNAME":
		return 1, true
	}
	return 0, false
}

func xmlPayloadArgument(name string, count int) (int, bool) {
	switch name {
	case "XML_REPLACE", "XML_REPLACE_BYNAME":
		if count == 2 {
			return 1, true
		}
		return 2, count >= 3
	case "XML_ADDNODE", "XML_ADDNODE_BYNAME":
		return 2, count >= 3
	}
	return 0, false
}

func xmlOptionalArgumentStart(name string) (int, bool) {
	switch name {
	case "XML_GET", "XML_GET_BYNAME":
		return 2, true
	case "XML_SET", "XML_SET_BYNAME", "XML_ADDNODE", "XML_ADDNODE_BYNAME":
		return 3, true
	case "XML_REPLACE", "XML_REPLACE_BYNAME":
		return 3, true
	case "XML_REMOVENODE", "XML_REMOVENODE_BYNAME", "XML_REMOVEATTRIBUTE", "XML_REMOVEATTRIBUTE_BYNAME":
		return 2, true
	case "XML_ADDATTRIBUTE", "XML_ADDATTRIBUTE_BYNAME":
		return 3, true
	}
	return 0, false
}

func (a *Checker) xmlMethodIssueSelected(ref model.ExpressionReference, name, message string) {
	if selection, known := a.xmlLiteralSelection(ref, name); known {
		switch selection {
		case literal.XMLSelectionEmpty:
			return
		case literal.XMLSelectionNonEmpty:
			a.xmlMethodIssueAlways(ref, message)
			return
		}
	}
	a.xmlMethodIssueAfterDocument(ref, name, message)
}

func (a *Checker) xmlLiteralSelection(ref model.ExpressionReference, name string) (literal.XMLSelection, bool) {
	if strings.HasSuffix(name, "_BYNAME") {
		return literal.XMLSelectionUnknown, false
	}
	document, documentKnown := a.constantMethodString(ref, 0)
	pathIndex, pathKnown := xmlXPathArgument(name, len(ref.Arguments))
	if !documentKnown || !pathKnown {
		return literal.XMLSelectionUnknown, false
	}
	path, pathLiteral := a.constantMethodString(ref, pathIndex)
	if !pathLiteral {
		return literal.XMLSelectionUnknown, false
	}
	return literal.XMLPathSelection(document, path), true
}

func (a *Checker) xmlXPathValidationReachable(ref model.ExpressionReference, name string) bool {
	if name == "XML_REPLACE" || name == "XML_REPLACE_BYNAME" {
		if len(ref.Arguments) < 3 {
			return true
		}
		if payload, known := a.constantMethodString(ref, 2); known && literal.XMLDocumentInvalid(payload) {
			return false
		}
	}
	if strings.HasSuffix(name, "_BYNAME") {
		return true
	}
	if document, known := a.constantMethodString(ref, 0); known && literal.XMLDocumentInvalid(document) {
		return false
	}
	return true
}

func (a *Checker) xmlMethodIssue(ref model.ExpressionReference, message string) {
	a.xmlMethodIssueWithSuppression(ref, message, false)
}

func (a *Checker) xmlMethodIssueAfterDocument(ref model.ExpressionReference, name, message string) {
	if a.xmlDocumentKnownInvalid(ref, name) {
		return
	}
	if name == "XML_SET" || name == "XML_SET_BYNAME" {
		a.xmlMethodIssue(ref, message)
		return
	}
	if a.xmlInlineDocument(ref, name) {
		a.xmlMethodIssueAlways(ref, message)
		return
	}
	a.xmlMethodIssue(ref, message)
}

func (a *Checker) xmlDocumentKnownInvalid(ref model.ExpressionReference, name string) bool {
	if strings.HasSuffix(name, "_BYNAME") {
		return false
	}
	document, known := a.constantMethodString(ref, 0)
	return known && literal.XMLDocumentInvalid(document)
}

func (a *Checker) xmlMethodIssueAlways(ref model.ExpressionReference, message string) {
	a.xmlMethodIssueWithSuppression(ref, message, true)
}

func (a *Checker) xmlMethodIssueGuarded(ref model.ExpressionReference, precondition, message string) {
	before := len(a.result.RuntimeChecks)
	a.methodIssue(ref, "ERA178", message)
	if len(a.result.RuntimeChecks) > before {
		check := &a.result.RuntimeChecks[len(a.result.RuntimeChecks)-1]
		check.PreconditionBuiltin = precondition
		check.Suppressed = true
	}
}

func (a *Checker) xmlMethodIssueWithSuppression(ref model.ExpressionReference, message string, always bool) {
	before := len(a.result.RuntimeChecks)
	a.methodIssue(ref, "ERA178", message)
	if len(a.result.RuntimeChecks) > before {
		check := &a.result.RuntimeChecks[len(a.result.RuntimeChecks)-1]
		if always {
			check.Suppressed = false
			return
		}
		check.PreconditionBuiltin = Key(ref.Target)
		check.Suppressed = !a.xmlInlineDocument(ref, Key(ref.Target))
	}
}

func (a *Checker) xmlInlineDocument(ref model.ExpressionReference, name string) bool {
	if name == "XML_REPLACE" || name == "XML_REPLACE_BYNAME" {
		if name != "XML_REPLACE" || len(ref.Arguments) < 3 {
			return false
		}
		payload, payloadKnown := a.constantMethodString(ref, 2)
		return payloadKnown && literal.XMLDocumentValid(payload) && a.xmlDocumentArgumentKnown(ref)
	}
	if strings.HasSuffix(name, "_BYNAME") {
		return false
	}
	return a.xmlDocumentArgumentKnown(ref)
}

func (a *Checker) xmlDocumentArgumentKnown(ref model.ExpressionReference) bool {
	document, known := a.constantMethodString(ref, 0)
	return known && literal.XMLDocumentValid(document)
}
