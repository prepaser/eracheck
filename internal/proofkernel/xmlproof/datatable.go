package xmlproof

import (
	"encoding/xml"
	"io"
	"strconv"
	"strings"
)

const (
	dataTableXMLSchemaNamespace = "http://www.w3.org/2001/XMLSchema"
	dataTableXMLNamespace       = "http://www.w3.org/XML/1998/namespace"
	dataTableXMLNSNamespace     = "http://www.w3.org/2000/xmlns/"
)

type DataTableXMLValidation uint8

const (
	DataTableXMLUnknown DataTableXMLValidation = iota
	DataTableXMLValid
	DataTableXMLInvalid
)

type dataTableXMLNode struct {
	name     xml.Name
	attrs    []xml.Attr
	children []*dataTableXMLNode
	parent   *dataTableXMLNode
	text     string
}

func ValidateDataTableFromXML(key, schema, data string) DataTableXMLValidation {
	schemaRoot, schemaStatus := parseDataTableXML(schema)
	if schemaStatus == DataTableXMLInvalid {
		return DataTableXMLInvalid
	}
	if schemaStatus == DataTableXMLUnknown {
		return DataTableXMLUnknown
	}
	if schemaHasInvalidStructuralText(schemaRoot) {
		return DataTableXMLInvalid
	}
	if schemaRoot.name.Local != "schema" || schemaRoot.name.Space != dataTableXMLSchemaNamespace {
		return DataTableXMLUnknown
	}
	tableName, columnName, supported := validDataTableSchema(schemaRoot)
	if !supported {
		return DataTableXMLUnknown
	}
	if keyStatus := dataTableKeyValidation(key, tableName); keyStatus != DataTableXMLValid {
		return keyStatus
	}
	dataRoot, dataStatus := parseDataTableXML(data)
	if dataStatus == DataTableXMLInvalid {
		return DataTableXMLInvalid
	}
	if dataStatus == DataTableXMLUnknown {
		return DataTableXMLUnknown
	}
	return validateDataTableData(dataRoot, tableName, columnName)
}

func parseDataTableXML(source string) (*dataTableXMLNode, DataTableXMLValidation) {
	decoder := xml.NewDecoder(strings.NewReader(source))
	decoder.CharsetReader = func(_ string, input io.Reader) (io.Reader, error) {
		return input, nil
	}
	var root *dataTableXMLNode
	stack := []*dataTableXMLNode{}
	unsupported := strings.Contains(strings.ToUpper(source), "<!DOCTYPE") || strings.Contains(strings.ToUpper(source), "<!ENTITY")
	xmlDeclarationSeen := false
	documentStarted := false
	for {
		token, err := decoder.Token()
		if err == io.EOF {
			if root == nil || len(stack) != 0 {
				return nil, DataTableXMLInvalid
			}
			if unsupported {
				return root, DataTableXMLUnknown
			}
			return root, DataTableXMLValid
		}
		if err != nil {
			if unsupported || strings.Contains(err.Error(), "invalid character entity") {
				return nil, DataTableXMLUnknown
			}
			return nil, DataTableXMLInvalid
		}
		switch token := token.(type) {
		case xml.StartElement:
			if !validXMLNamespaceAttributes(token.Attr) ||
				token.Name.Space == "xmlns" || token.Name.Space == dataTableXMLNSNamespace {
				return nil, DataTableXMLInvalid
			}
			for index, attr := range token.Attr {
				for _, previous := range token.Attr[:index] {
					if previous.Name == attr.Name {
						return nil, DataTableXMLInvalid
					}
				}
			}
			documentStarted = true
			node := &dataTableXMLNode{name: token.Name, attrs: append([]xml.Attr(nil), token.Attr...)}
			if len(stack) == 0 {
				if root != nil {
					return nil, DataTableXMLInvalid
				}
				root = node
			} else {
				parent := stack[len(stack)-1]
				node.parent = parent
				parent.children = append(parent.children, node)
			}
			stack = append(stack, node)
		case xml.EndElement:
			if len(stack) == 0 || stack[len(stack)-1].name != token.Name {
				return nil, DataTableXMLInvalid
			}
			stack = stack[:len(stack)-1]
		case xml.CharData:
			if len(stack) == 0 {
				documentStarted = true
				if strings.Trim(string(token), " \t\r\n") != "" {
					return nil, DataTableXMLInvalid
				}
				continue
			}
			stack[len(stack)-1].text += string(token)
		case xml.Comment:
			if len(stack) == 0 {
				documentStarted = true
			}
		case xml.ProcInst:
			if token.Target == "xml" {
				if xmlDeclarationSeen || documentStarted {
					return nil, DataTableXMLUnknown
				}
				xmlDeclarationSeen = true
				continue
			}
			unsupported = true
			if len(stack) == 0 {
				documentStarted = true
			}
		case xml.Directive:
			unsupported = true
			if len(stack) == 0 {
				documentStarted = true
			}
		}
	}
}

func schemaHasInvalidStructuralText(root *dataTableXMLNode) bool {
	if root == nil {
		return false
	}
	if root.name.Space != dataTableXMLSchemaNamespace {
		return false
	}
	switch root.name.Local {
	case "annotation", "documentation", "appinfo":
		return false
	case "schema", "element", "complexType", "choice", "sequence":
		if strings.Trim(root.text, " \t\r\n") != "" {
			return true
		}
	}
	for _, child := range root.children {
		if schemaHasInvalidStructuralText(child) {
			return true
		}
	}
	return false
}

func validDataTableSchema(root *dataTableXMLNode) (string, string, bool) {
	if root.name.Local != "schema" || root.name.Space != dataTableXMLSchemaNamespace ||
		!hasOnlyAttrs(root, map[string]string{"id": "NewDataSet"}) || len(root.children) != 1 {
		return "", "", false
	}
	dataset := root.children[0]
	if name, valid := schemaElementName(dataset, false); !valid || name != "NewDataSet" || len(dataset.children) != 1 {
		return "", "", false
	}
	datasetType := dataset.children[0]
	if !schemaChild(datasetType, "complexType") || len(datasetType.attrs) != 0 || len(datasetType.children) != 1 {
		return "", "", false
	}
	choice := datasetType.children[0]
	if !schemaChild(choice, "choice") || !hasOnlyAttrs(choice, map[string]string{"maxOccurs": "unbounded"}) || len(choice.children) != 1 {
		return "", "", false
	}
	table := choice.children[0]
	tableName, ok := schemaElementName(table, false)
	if !ok || len(table.children) != 1 {
		return "", "", false
	}
	tableType := table.children[0]
	if !schemaChild(tableType, "complexType") || len(tableType.attrs) != 0 || len(tableType.children) != 1 {
		return "", "", false
	}
	sequence := tableType.children[0]
	if !schemaChild(sequence, "sequence") || len(sequence.attrs) != 0 || len(sequence.children) != 1 {
		return "", "", false
	}
	column := sequence.children[0]
	columnName, ok := schemaElementName(column, true)
	if !ok || !schemaLongType(column) || !optionalZero(column) || len(column.children) != 0 {
		return "", "", false
	}
	return tableName, columnName, true
}

func validateDataTableData(root *dataTableXMLNode, tableName, columnName string) DataTableXMLValidation {
	if root.name.Local != "NewDataSet" || root.name.Space != "" || len(root.attrs) != 0 || len(root.children) != 1 {
		return DataTableXMLUnknown
	}
	table := root.children[0]
	if table.name.Local != tableName || table.name.Space != "" || len(table.attrs) != 0 || len(table.children) != 1 {
		return DataTableXMLUnknown
	}
	column := table.children[0]
	if column.name.Local != columnName || column.name.Space != "" || len(column.attrs) != 0 || len(column.children) != 0 {
		return DataTableXMLUnknown
	}
	if strings.Trim(root.text, " \t\r\n") != "" || strings.Trim(table.text, " \t\r\n") != "" {
		return DataTableXMLUnknown
	}
	_, err := strconv.ParseInt(strings.Trim(column.text, " \t\r\n"), 10, 64)
	if err != nil {
		return DataTableXMLInvalid
	}
	return DataTableXMLValid
}

func schemaElementName(node *dataTableXMLNode, allowType bool) (string, bool) {
	if node.name.Local != "element" || node.name.Space != dataTableXMLSchemaNamespace {
		return "", false
	}
	name := attr(node, "name")
	return name, isASCIIName(name) && optionalZero(node) && (!attrPresent(node, "type") || allowType)
}

func schemaChild(node *dataTableXMLNode, name string) bool {
	return node.name.Local == name && node.name.Space == dataTableXMLSchemaNamespace
}

func optionalZero(node *dataTableXMLNode) bool {
	for _, item := range node.attrs {
		if item.Name.Space == "xmlns" || (item.Name.Space == "" && item.Name.Local == "xmlns") {
			continue
		}
		if item.Name.Space != "" || (item.Name.Local != "name" && item.Name.Local != "type" && item.Name.Local != "minOccurs") {
			return false
		}
	}
	if !attrPresent(node, "minOccurs") {
		return true
	}
	return attr(node, "minOccurs") == "0"
}

func attr(node *dataTableXMLNode, name string) string {
	for _, item := range node.attrs {
		if item.Name.Space == "" && item.Name.Local == name {
			return item.Value
		}
	}
	return ""
}

func attrPresent(node *dataTableXMLNode, name string) bool {
	for _, item := range node.attrs {
		if item.Name.Space == "" && item.Name.Local == name {
			return true
		}
	}
	return false
}

func schemaLongType(node *dataTableXMLNode) bool {
	return attr(node, "type") == "xs:long" && namespaceBinding(node, "xs") == dataTableXMLSchemaNamespace
}

func namespaceBinding(node *dataTableXMLNode, prefix string) string {
	for current := node; current != nil; current = current.parent {
		for _, item := range current.attrs {
			if item.Name.Space == "xmlns" && item.Name.Local == prefix {
				return item.Value
			}
			if prefix == "" && item.Name.Space == "" && item.Name.Local == "xmlns" {
				return item.Value
			}
		}
	}
	return ""
}

func isASCIIName(name string) bool {
	if name == "" || strings.Contains(name, "_x") || !((name[0] >= 'A' && name[0] <= 'Z') || (name[0] >= 'a' && name[0] <= 'z') || name[0] == '_') {
		return false
	}
	for index := 1; index < len(name); index++ {
		ch := name[index]
		if !((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_' || ch == '-' || ch == '.') {
			return false
		}
	}
	return true
}

func dataTableKeyValidation(key, tableName string) DataTableXMLValidation {
	if key == tableName {
		return DataTableXMLValid
	}
	if !isASCIIName(key) {
		return DataTableXMLUnknown
	}
	if len(key) != len(tableName) {
		return DataTableXMLInvalid
	}
	for index := range key {
		left, right := key[index], tableName[index]
		if left >= 'A' && left <= 'Z' {
			left += 'a' - 'A'
		}
		if right >= 'A' && right <= 'Z' {
			right += 'a' - 'A'
		}
		if left != right {
			return DataTableXMLInvalid
		}
	}
	return DataTableXMLValid
}

func hasOnlyAttrs(node *dataTableXMLNode, expected map[string]string) bool {
	for _, item := range node.attrs {
		if item.Name.Space == "xmlns" || item.Name.Space == "" && item.Name.Local == "xmlns" {
			continue
		}
		want, ok := expected[item.Name.Local]
		if !ok || want != item.Value || item.Name.Space != "" {
			return false
		}
		delete(expected, item.Name.Local)
	}
	return len(expected) == 0
}

func validXMLNamespaceAttributes(attrs []xml.Attr) bool {
	for _, item := range attrs {
		switch {
		case item.Name.Space == "xmlns":
			switch item.Name.Local {
			case "xml":
				if item.Value != dataTableXMLNamespace {
					return false
				}
			case "xmlns":
				return false
			default:
				if item.Value == "" || item.Value == dataTableXMLNamespace || item.Value == dataTableXMLNSNamespace {
					return false
				}
			}
		case item.Name.Space == "" && item.Name.Local == "xmlns":
			if item.Value == dataTableXMLNamespace || item.Value == dataTableXMLNSNamespace {
				return false
			}
		case item.Name.Space == dataTableXMLNSNamespace:
			return false
		}
	}
	return true
}
