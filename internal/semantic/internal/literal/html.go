package literal

import (
	"strconv"
	"strings"
	"unicode/utf8"
)

func HTMLPureMarkup(source string) bool {
	return htmlZeroWidthMarkup(source, false)
}

func HTMLZeroWidthMarkup(source string) bool {
	return htmlZeroWidthMarkup(source, true)
}

func htmlZeroWidthMarkup(source string, allowNewline bool) bool {
	var ok bool
	if source, ok = unescapeSemanticHTML(source); !ok {
		return false
	}
	depth := 0
	for offset := 0; offset < len(source); {
		if allowNewline && source[offset] == '\n' {
			offset++
			continue
		}
		if source[offset] != '<' {
			return false
		}
		end := semanticHTMLTagEnd(source, offset+1)
		if end < 0 {
			return false
		}
		body := source[offset+1 : end]
		if strings.ContainsRune(body, '<') {
			return false
		}
		closing := len(body) > 0 && body[0] == '/'
		if closing {
			body = body[1:]
		}
		nameEnd := strings.IndexByte(body, ' ')
		if nameEnd < 0 {
			nameEnd = len(body)
		}
		name := body[:nameEnd]
		if name == "img" || name == "shape" {
			offset = end + 1
			continue
		}
		if name == "br" {
			if body != "br" {
				return false
			}
			if closing {
				if depth == 0 {
					return false
				}
				depth--
			}
		} else if closing {
			if depth == 0 {
				return false
			}
			depth--
		} else {
			depth++
		}
		offset = end + 1
	}
	return depth == 0
}

// HTMLStringLinesStalls reports markup that the substring parser repeatedly
// leaves in its remainder regardless of the requested width.
func HTMLStringLinesStalls(source string) bool {
	var ok bool
	if source, ok = unescapeSemanticHTML(source); !ok || source == "" || strings.ContainsRune(source, '&') {
		return false
	}
	depth := 0
	for source != "" {
		if source[0] != '<' {
			return false
		}
		end := semanticHTMLTagEnd(source, 1)
		if end < 0 {
			return false
		}
		body := source[1:end]
		if body == "" || strings.ContainsRune(body, '<') {
			return false
		}
		if body[0] == '/' {
			if depth == 0 {
				return false
			}
			depth--
			source = source[end+1:]
			continue
		}
		name, _, _ := strings.Cut(body, " ")
		if name == "img" || name == "shape" || name == "br" && body != "br" {
			return false
		}
		if name != "br" {
			depth++
		}
		source = source[end+1:]
	}
	return depth != 0
}

func HTMLStringLinesInvalidEntity(source string) bool {
	_, ok := unescapeSemanticHTML(source)
	return !ok
}

func semanticHTMLTagEnd(source string, start int) int {
	end := strings.IndexByte(source[start:], '>')
	if end < 0 {
		return -1
	}
	return start + end
}

func unescapeSemanticHTML(source string) (string, bool) {
	if !strings.ContainsRune(source, '&') {
		return source, true
	}
	var result strings.Builder
	result.Grow(len(source))
	for index := 0; index < len(source); {
		found := strings.IndexByte(source[index:], '&')
		if found < 0 {
			result.WriteString(source[index:])
			break
		}
		found += index
		result.WriteString(source[index:found])
		end := strings.IndexByte(source[found+1:], ';')
		if end <= 0 {
			return "", false
		}
		end += found + 1
		word := source[found+1 : end]
		switch strings.ToLower(word) {
		case "nbsp":
			result.WriteByte(' ')
		case "amp":
			result.WriteByte('&')
		case "gt":
			result.WriteByte('>')
		case "lt":
			result.WriteByte('<')
		case "quot":
			result.WriteByte('"')
		case "apos":
			result.WriteByte('\'')
		default:
			digits := word
			base := 10
			if len(digits) > 2 && (digits[:2] == "#x" || digits[:2] == "#X") {
				digits, base = digits[2:], 16
			} else if strings.HasPrefix(digits, "#") {
				digits = digits[1:]
			} else {
				return "", false
			}
			if base == 16 {
				if strings.HasPrefix(digits, "-") {
					return "", false
				}
				digits = strings.TrimPrefix(digits, "+")
				if strings.HasPrefix(digits, "0x") || strings.HasPrefix(digits, "0X") {
					digits = digits[2:]
				}
				if strings.HasPrefix(digits, "+") || strings.HasPrefix(digits, "-") {
					return "", false
				}
			}
			value, err := strconv.ParseInt(digits, base, 32)
			if err != nil || value < 0 || value > 0xffff {
				return "", false
			}
			result.WriteRune(rune(value))
		}
		index = end + 1
	}
	return result.String(), true
}

func HTMLInvalid(source string) bool {
	stack := make([]string, 0, 4)
	active := make(map[string]bool, 7)
	divFrames := make([]htmlStringDivFrame, 0, 1)
	lineHead := true
	closedLineTag := false
	alignment := "left"
	buttonPositioned := false
	positionedContent := false
	for offset := 0; offset < len(source); {
		found := strings.IndexByte(source[offset:], '<')
		if found < 0 {
			_, ok := unescapeSemanticHTML(source[offset:])
			if !ok {
				return true
			}
			if closedLineTag {
				tail := source[offset:]
				if newline := strings.LastIndexByte(tail, '\n'); newline >= 0 {
					tail = tail[newline+1:]
				}
				if tail != "" {
					return true
				}
			}
			if buttonPositioned && strings.Trim(source[offset:], "\n") != "" {
				positionedContent = true
			}
			break
		}
		found += offset
		if found > offset {
			if _, ok := unescapeSemanticHTML(source[offset:found]); !ok {
				return true
			}
			lineHead = htmlStringLineHeadAfter(source[offset:found], lineHead)
			if buttonPositioned && strings.Trim(source[offset:found], "\n") != "" {
				positionedContent = true
			}
		}
		if strings.HasPrefix(source[found:], "<!--") {
			end := strings.Index(source[found+4:], "-->")
			if end < 0 {
				return true
			}
			offset = found + 4 + end + 3
			continue
		}
		end := htmlTagEnd(source, found+1)
		if end < 0 {
			return true
		}
		body := strings.TrimSpace(source[found+1 : end])
		if body == "" {
			return true
		}
		closing := body[0] == '/'
		if closing {
			body = strings.TrimSpace(body[1:])
		}
		nameEnd := strings.IndexAny(body, " \t\r\n\u3000")
		if nameEnd < 0 {
			nameEnd = len(body)
		}
		name := strings.ToLower(body[:nameEnd])
		if name == "" || !htmlStringTag(name) {
			return true
		}
		if closing && strings.TrimSpace(body[nameEnd:]) != "" {
			return true
		}
		if closing {
			if name == "div" {
				if len(divFrames) == 0 || len(stack) != 0 || htmlStringActiveTagRequiresClose(active) {
					return true
				}
				frame := divFrames[len(divFrames)-1]
				divFrames = divFrames[:len(divFrames)-1]
				if positionedContent && (!active["nobr"] || alignment != "left") {
					return true
				}
				stack, active = frame.stack, frame.active
				lineHead, closedLineTag = frame.lineHead, frame.closedLineTag
				alignment, buttonPositioned, positionedContent = frame.alignment, frame.buttonPositioned, frame.positionedContent
			} else {
				switch {
				case htmlStringStyleTag(name):
					if !active[name] {
						return true
					}
					delete(active, name)
				case name == "p" || name == "nobr":
					if !active[name] || active[name+":closed"] {
						return true
					}
					active[name+":closed"] = true
				case name == "clearbutton":
					if !active[name] {
						return true
					}
					delete(active, name)
				default:
					index := len(stack) - 1
					for index >= 0 && stack[index] != name {
						index--
					}
					if index < 0 {
						return true
					}
					stack = append(stack[:index], stack[index+1:]...)
					if name == "button" || name == "nonbutton" {
						buttonPositioned = false
					}
				}
			}
		} else {
			attributes, ok := parseHTMLStringAttributes(body[nameEnd:])
			if !ok || !validHTMLStringAttributes(name, attributes) {
				return true
			}
			if (name == "p" || name == "nobr") && !lineHead {
				return true
			}
			if name == "div" {
				if len(divFrames) != 0 || len(stack) != 0 || htmlStringActiveTagRequiresClose(active) {
					return true
				}
				divFrames = append(divFrames, htmlStringDivFrame{
					stack: stack, active: active, lineHead: lineHead, closedLineTag: closedLineTag,
					alignment: alignment, buttonPositioned: buttonPositioned, positionedContent: positionedContent,
				})
				stack = nil
				active = make(map[string]bool, 7)
				lineHead, closedLineTag = true, false
				alignment, buttonPositioned, positionedContent = "left", false, false
			} else {
				switch {
				case name == "p":
					if active["nobr"] {
						return true
					}
					active[name] = true
					alignment, _ = unescapeSemanticHTML(attributes[0].value)
					alignment = strings.ToLower(alignment)
				case htmlStringStyleTag(name), htmlStringOptionalTag(name):
					if active[name] {
						return true
					}
					active[name] = true
				case htmlStringTagNeedsClose(name):
					if (name == "button" || name == "nonbutton") && htmlStringHasButton(stack) {
						return true
					}
					stack = append(stack, name)
					if name == "button" || name == "nonbutton" {
						for _, attribute := range attributes {
							if attribute.name == "pos" {
								buttonPositioned = true
							}
						}
					}
				case name == "img" || name == "shape":
					positionedContent = positionedContent || buttonPositioned
				}
			}
		}
		if closing && (name == "p" || name == "nobr") {
			closedLineTag = true
		}
		offset = end + 1
	}
	return len(divFrames) != 0 || len(stack) != 0 || htmlStringActiveTagRequiresClose(active) || positionedContent && (!active["nobr"] || alignment != "left")
}

type htmlStringDivFrame struct {
	stack             []string
	active            map[string]bool
	lineHead          bool
	closedLineTag     bool
	alignment         string
	buttonPositioned  bool
	positionedContent bool
}

func htmlStringLineHeadAfter(text string, lineHead bool) bool {
	for _, r := range text {
		if r != '\n' {
			lineHead = false
		}
	}
	return lineHead
}

type htmlStringAttribute struct {
	name  string
	value string
}

func parseHTMLStringAttributes(source string) ([]htmlStringAttribute, bool) {
	attributes := make([]htmlStringAttribute, 0, 4)
	for index := 0; ; {
		for width := htmlStringSpaceWidth(source, index); width > 0; width = htmlStringSpaceWidth(source, index) {
			index += width
		}
		if index == len(source) {
			return attributes, true
		}
		start := index
		for index < len(source) && isHTMLIdentifierRune(source[index]) {
			index++
		}
		if start == index {
			return nil, false
		}
		name := strings.ToLower(source[start:index])
		for width := htmlStringSpaceWidth(source, index); width > 0; width = htmlStringSpaceWidth(source, index) {
			index += width
		}
		if index == len(source) || source[index] != '=' {
			return nil, false
		}
		index++
		for width := htmlStringSpaceWidth(source, index); width > 0; width = htmlStringSpaceWidth(source, index) {
			index += width
		}
		if index == len(source) || (source[index] != '\'' && source[index] != '"') {
			return nil, false
		}
		quote := source[index]
		index++
		valueStart := index
		for index < len(source) {
			if source[index] == '\\' && index+1 < len(source) {
				index += 2
				continue
			}
			if source[index] == quote {
				break
			}
			index++
		}
		if index == len(source) {
			return nil, false
		}
		value, ok := decodeHTMLAttributeEscapes(source[valueStart:index])
		if !ok {
			return nil, false
		}
		attributes = append(attributes, htmlStringAttribute{name: name, value: value})
		index++
	}
}

func htmlStringSpaceWidth(source string, index int) int {
	if index >= len(source) {
		return 0
	}
	switch source[index] {
	case ' ', '\t', '\r', '\n':
		return 1
	}
	if index+3 <= len(source) && source[index] == '\xe3' && source[index+1] == '\x80' && source[index+2] == '\x80' {
		return 3
	}
	return 0
}

func isHTMLIdentifierRune(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z' || value >= '0' && value <= '9' || value == '_'
}

func validHTMLStringAttributes(name string, attributes []htmlStringAttribute) bool {
	values := make(map[string]string, len(attributes))
	divCoordinates := make(map[string]bool, 4)
	for _, attribute := range attributes {
		if name != "clearbutton" {
			if _, ok := unescapeSemanticHTML(attribute.value); !ok {
				return false
			}
		}
		if previous, duplicate := values[attribute.name]; duplicate {
			switch {
			case name == "clearbutton" && attribute.name == "notooltip":
				if !strings.EqualFold(previous, "true") && !strings.EqualFold(previous, "false") {
					return false
				}
			case name == "div" && attribute.name == "display":
				value, ok := unescapeSemanticHTML(previous)
				if !ok || !strings.EqualFold(value, "absolute") && !strings.EqualFold(value, "relative") {
					return false
				}
			case name == "div" && attribute.name == "depth":
				value, ok := unescapeSemanticHTML(previous)
				if !ok || !validHTMLStringInt(value) {
					return false
				}
				depth, _ := strconv.ParseInt(strings.Trim(value, " \t\n\r\v\f"), 10, 32)
				if depth != 0 {
					return false
				}
			default:
				return false
			}
		}
		if name == "div" {
			var coordinates []string
			switch attribute.name {
			case "xpos", "ypos", "width", "height":
				coordinates = []string{attribute.name}
			case "size":
				coordinates = []string{"width", "height"}
			case "rect":
				coordinates = []string{"xpos", "ypos", "width", "height"}
			}
			for _, coordinate := range coordinates {
				if divCoordinates[coordinate] {
					return false
				}
				divCoordinates[coordinate] = true
			}
		}
		values[attribute.name] = attribute.value
	}
	allowed := func(names ...string) bool {
		for _, attribute := range attributes {
			found := false
			for _, allowedName := range names {
				if attribute.name == allowedName {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
		return true
	}
	switch name {
	case "b", "i", "u", "s", "br", "nobr":
		return len(attributes) == 0
	case "p":
		if len(attributes) != 1 || !allowed("align") {
			return false
		}
		value, ok := unescapeSemanticHTML(values["align"])
		return ok && (strings.EqualFold(value, "left") || strings.EqualFold(value, "center") || strings.EqualFold(value, "right"))
	case "button":
		if !allowed("value", "title", "pos") {
			return false
		}
		return validHTMLStringIntAttribute(values, "pos")
	case "nonbutton":
		return allowed("title", "pos") && validHTMLStringIntAttribute(values, "pos")
	case "font":
		return len(attributes) > 0 && allowed("color", "bcolor", "face") && validHTMLStringColorAttributes(values, "color", "bcolor")
	case "img":
		_, hasSource := values["src"]
		return hasSource && allowed("src", "srcb", "srcm", "height", "width", "ypos") && validHTMLStringMixedAttributes(values, "height", "width", "ypos")
	case "shape":
		_, hasType := values["type"]
		_, hasParam := values["param"]
		param, paramOK := htmlStringAttributeValue(values, "param")
		return hasType && hasParam && paramOK && validHTMLStringMixedList(param, 1, 0) && allowed("type", "param", "color", "bcolor") && validHTMLStringColorAttributes(values, "color", "bcolor")
	case "clearbutton":
		if !allowed("notooltip") {
			return false
		}
		value, exists := values["notooltip"]
		return !exists || strings.EqualFold(value, "true") || strings.EqualFold(value, "false")
	case "div":
		_, width := values["width"]
		_, height := values["height"]
		_, size := values["size"]
		_, rect := values["rect"]
		if !allowed("height", "width", "ypos", "xpos", "depth", "color", "size", "rect", "bcolor", "display", "border", "radius", "margin", "padding") || !(width && height || size || rect) {
			return false
		}
		if !validHTMLStringColorAttributes(values, "color") || !validHTMLStringBColorAttribute(values, "bcolor") {
			return false
		}
		if !validHTMLStringMixedAttributes(values, "height", "width", "ypos", "xpos") || !validHTMLStringIntAttribute(values, "depth") {
			return false
		}
		sizeValue, sizeOK := htmlStringAttributeValue(values, "size")
		rectValue, rectOK := htmlStringAttributeValue(values, "rect")
		if size && (!sizeOK || !validHTMLStringMixedList(sizeValue, 2, 2)) || rect && (!rectOK || !validHTMLStringMixedList(rectValue, 4, 4)) {
			return false
		}
		for _, name := range []string{"border", "radius", "margin", "padding"} {
			if value, exists := htmlStringAttributeValue(values, name); exists && !validHTMLStringMixedList(value, 1, 4) {
				return false
			}
		}
		if value, exists := htmlStringAttributeValue(values, "display"); exists && !strings.EqualFold(value, "absolute") && !strings.EqualFold(value, "relative") {
			return false
		}
		return true
	default:
		return false
	}
}

func htmlStringAttributeValue(values map[string]string, name string) (string, bool) {
	value, exists := values[name]
	if !exists {
		return "", false
	}
	value, ok := unescapeSemanticHTML(value)
	return value, ok
}

func decodeHTMLAttributeEscapes(source string) (string, bool) {
	var decoded strings.Builder
	decoded.Grow(len(source))
	for index := 0; index < len(source); {
		r, size := utf8.DecodeRuneInString(source[index:])
		if r != '\\' {
			decoded.WriteRune(r)
			index += size
			continue
		}
		index += size
		if index == len(source) {
			return "", false
		}
		r, size = utf8.DecodeRuneInString(source[index:])
		switch r {
		case '\n':
		case 's':
			decoded.WriteByte(' ')
		case 'S':
			decoded.WriteRune('\u3000')
		case 't':
			decoded.WriteByte('\t')
		case 'n':
			decoded.WriteByte('\n')
		default:
			decoded.WriteRune(r)
		}
		index += size
	}
	return decoded.String(), true
}

func validHTMLStringIntAttribute(values map[string]string, name string) bool {
	value, exists := htmlStringAttributeValue(values, name)
	return !exists || validHTMLStringInt(value)
}

func validHTMLStringMixedAttributes(values map[string]string, names ...string) bool {
	for _, name := range names {
		value, exists := htmlStringAttributeValue(values, name)
		if exists && !validHTMLStringMixedNumber(value) {
			return false
		}
	}
	return true
}

func validHTMLStringColorAttributes(values map[string]string, names ...string) bool {
	for _, name := range names {
		value, exists := htmlStringAttributeValue(values, name)
		if exists && !validHTMLStringColor(value) {
			return false
		}
	}
	return true
}

func validHTMLStringBColorAttribute(values map[string]string, name string) bool {
	value, exists := htmlStringAttributeValue(values, name)
	if !exists {
		return true
	}
	parts := strings.Split(value, ",")
	if len(parts) < 1 || len(parts) > 4 {
		return false
	}
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" || !validHTMLStringBColor(part) {
			return false
		}
	}
	return true
}

func validHTMLStringBColor(value string) bool {
	return validHTMLStringColor(value)
}

func validHTMLStringColor(value string) bool {
	if value == "" || strings.EqualFold(value, "transparent") {
		return false
	}
	if value[0] != '#' {
		return htmlNamedColor(value)
	}
	value = value[1:]
	value = strings.TrimPrefix(value, "+")
	if strings.HasPrefix(value, "0x") || strings.HasPrefix(value, "0X") {
		value = value[2:]
	}
	if value == "" {
		return false
	}
	parsed, err := strconv.ParseUint(value, 16, 32)
	return err == nil && parsed <= 0xFFFFFF
}

func htmlNamedColor(value string) bool {
	_, ok := htmlColorNames[strings.ToLower(value)]
	return ok
}

var htmlColorNames = map[string]struct{}{
	"activeborder": {}, "activecaption": {}, "activecaptiontext": {}, "appworkspace": {}, "buttonface": {}, "buttonhighlight": {},
	"buttonshadow": {}, "control": {}, "controldark": {}, "controldarkdark": {}, "controllight": {},
	"controllightlight": {}, "controltext": {}, "desktop": {}, "graytext": {}, "gradientactivecaption": {}, "gradientinactivecaption": {}, "highlight": {}, "highlighttext": {},
	"hottrack": {}, "inactiveborder": {}, "inactivecaption": {}, "inactivecaptiontext": {}, "info": {}, "infotext": {},
	"menu": {}, "menubar": {}, "menuhighlight": {}, "menutext": {}, "scrollbar": {}, "window": {}, "windowframe": {}, "windowtext": {},
	"aliceblue": {}, "antiquewhite": {}, "aqua": {}, "aquamarine": {}, "azure": {}, "beige": {}, "bisque": {},
	"black": {}, "blanchedalmond": {}, "blue": {}, "blueviolet": {}, "brown": {}, "burlywood": {}, "cadetblue": {},
	"chartreuse": {}, "chocolate": {}, "coral": {}, "cornflowerblue": {}, "cornsilk": {}, "crimson": {}, "cyan": {},
	"darkblue": {}, "darkcyan": {}, "darkgoldenrod": {}, "darkgray": {}, "darkgreen": {}, "darkkhaki": {},
	"darkmagenta": {}, "darkolivegreen": {}, "darkorange": {}, "darkorchid": {}, "darkred": {}, "darksalmon": {},
	"darkseagreen": {}, "darkslateblue": {}, "darkslategray": {}, "darkturquoise": {}, "darkviolet": {},
	"deeppink": {}, "deepskyblue": {}, "dimgray": {}, "dodgerblue": {}, "firebrick": {}, "floralwhite": {},
	"forestgreen": {}, "fuchsia": {}, "gainsboro": {}, "ghostwhite": {}, "gold": {}, "goldenrod": {}, "gray": {}, "green": {},
	"greenyellow": {}, "honeydew": {}, "hotpink": {}, "indianred": {}, "indigo": {}, "ivory": {}, "khaki": {},
	"lavender": {}, "lavenderblush": {}, "lawngreen": {}, "lemonchiffon": {}, "lightblue": {}, "lightcoral": {}, "lightcyan": {},
	"lightgoldenrodyellow": {}, "lightgray": {}, "lightgreen": {}, "lightpink": {}, "lightsalmon": {},
	"lightseagreen": {}, "lightskyblue": {}, "lightslategray": {}, "lightsteelblue": {}, "lightyellow": {},
	"lime": {}, "limegreen": {}, "linen": {}, "magenta": {}, "maroon": {}, "mediumaquamarine": {}, "mediumblue": {},
	"mediumorchid": {}, "mediumpurple": {}, "mediumseagreen": {}, "mediumslateblue": {}, "mediumspringgreen": {}, "mediumturquoise": {},
	"mediumvioletred": {}, "midnightblue": {}, "mintcream": {}, "mistyrose": {}, "moccasin": {}, "navajowhite": {}, "navy": {},
	"oldlace": {}, "olive": {}, "olivedrab": {}, "orange": {}, "orangered": {}, "orchid": {}, "palegoldenrod": {}, "palegreen": {},
	"paleturquoise": {}, "palevioletred": {}, "papayawhip": {}, "peachpuff": {}, "peru": {}, "pink": {}, "plum": {}, "powderblue": {},
	"purple": {}, "rebeccapurple": {}, "red": {}, "rosybrown": {}, "royalblue": {}, "saddlebrown": {}, "salmon": {}, "sandybrown": {},
	"seagreen": {}, "seashell": {}, "sienna": {}, "silver": {}, "skyblue": {}, "slateblue": {}, "slategray": {},
	"snow": {}, "springgreen": {}, "steelblue": {}, "tan": {}, "teal": {}, "thistle": {}, "tomato": {}, "turquoise": {},
	"violet": {}, "wheat": {}, "white": {}, "whitesmoke": {}, "yellow": {}, "yellowgreen": {},
}

func validHTMLStringInt(value string) bool {
	_, err := strconv.ParseInt(strings.Trim(value, " \t\n\r\v\f"), 10, 32)
	return err == nil
}

func validHTMLStringMixedNumber(value string) bool {
	if strings.HasSuffix(strings.ToLower(value), "px") {
		value = value[:len(value)-2]
	}
	return validHTMLStringInt(value)
}

func validHTMLStringMixedList(value string, minimum, maximum int) bool {
	parts := strings.Split(value, ",")
	if len(parts) < minimum || maximum > 0 && len(parts) > maximum {
		return false
	}
	for _, part := range parts {
		if !validHTMLStringMixedNumber(strings.TrimSpace(part)) {
			return false
		}
	}
	return true
}

func htmlTagEnd(source string, start int) int {
	quote := byte(0)
	for i := start; i < len(source); i++ {
		if quote != 0 && source[i] == '\\' && i+1 < len(source) {
			i++
			continue
		}
		switch source[i] {
		case '\'', '"':
			if quote == 0 {
				quote = source[i]
			} else if quote == source[i] {
				quote = 0
			}
		case '>':
			if quote == 0 {
				return i
			}
		}
	}
	return -1
}

func htmlStringTag(name string) bool {
	switch name {
	case "b", "i", "u", "s", "p", "nobr", "font", "button", "nonbutton", "clearbutton", "div", "br", "img", "shape":
		return true
	default:
		return false
	}
}

func htmlStringTagNeedsClose(name string) bool {
	switch name {
	case "font", "button", "nonbutton", "div":
		return true
	default:
		return false
	}
}

func htmlStringStyleTag(name string) bool {
	switch name {
	case "b", "i", "u", "s":
		return true
	default:
		return false
	}
}

func htmlStringOptionalTag(name string) bool {
	switch name {
	case "p", "nobr", "clearbutton":
		return true
	default:
		return false
	}
}

func htmlStringActiveTagRequiresClose(active map[string]bool) bool {
	for _, name := range []string{"b", "i", "u", "s", "font", "button", "nonbutton", "div"} {
		if active[name] {
			return true
		}
	}
	return false
}

func htmlStringHasButton(stack []string) bool {
	for _, name := range stack {
		if name == "button" || name == "nonbutton" {
			return true
		}
	}
	return false
}
