package literal

import (
	"strings"

	"github.com/prepaser/eracheck/internal/model"
)

func StringTemplateInvalid(template string) bool {
	for i := 0; i < len(template); i++ {
		if template[i] == '\n' || template[i] == '\x00' {
			return false
		}
		switch template[i] {
		case '\\':
			if i+1 == len(template) {
				return true
			}
			if template[i+1] == '@' {
				end, invalid := templateConditionalEnd(template, i)
				if invalid {
					return true
				}
				i = end - 1
				continue
			}
			i++
		case '%':
			end := templateDelimiter(template, i+1, '%')
			if end == len(template) || templateFieldInvalid(template[i+1:end]) {
				return true
			}
			i = end
		case '{':
			end := templateDelimiter(template, i+1, '}')
			if end == len(template) || templateFieldInvalid(template[i+1:end]) {
				return true
			}
			i = end
		}
	}
	return false
}

func templateFieldInvalid(field string) bool {
	cursor := model.NewTopLevelCursor(field)
	count := 0
	for {
		part, _, end, ok := cursor.Next()
		if !ok {
			return count == 0
		}
		count++
		part = strings.Trim(part, " \t")
		if count == 1 && part == "" || count > 3 {
			return true
		}
		if count == 3 && !(part == "" && end == len(field)) && !strings.EqualFold(part, "LEFT") && !strings.EqualFold(part, "RIGHT") {
			return true
		}
	}
}

func StringTemplateConstant(template string) bool {
	for i := 0; i < len(template); i++ {
		if template[i] == '\n' || template[i] == '\x00' {
			return true
		}
		if template[i] == '\\' {
			if i+1 < len(template) {
				if template[i+1] == '@' {
					return false
				}
				i++
			}
			continue
		}
		if template[i] == '%' || template[i] == '{' {
			return false
		}
	}
	return true
}

func templateDelimiter(template string, start int, delimiter byte) int {
	quote := byte(0)
	escaped := false
	parentheses, brackets := 0, 0
	for i := start; i < len(template); i++ {
		c := template[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		switch c {
		case '(':
			parentheses++
		case ')':
			if parentheses > 0 {
				parentheses--
			}
		case '[':
			brackets++
		case ']':
			if brackets > 0 {
				brackets--
			}
		}
		if c == delimiter && parentheses == 0 && brackets == 0 {
			return i
		}
	}
	return len(template)
}

func templateConditionalEnd(template string, start int) (int, bool) {
	if start+2 >= len(template) || template[start+1] != '@' {
		return 0, true
	}
	condition := templateDelimiter(template, start+2, '?')
	if condition == len(template) {
		return 0, true
	}
	branch, delimiter := scanConditionalBranch(template, condition+1, true)
	if delimiter == '@' {
		return branch + 2, false
	}
	if delimiter != '#' {
		return 0, true
	}
	end, delimiter := scanConditionalBranch(template, branch+1, false)
	if delimiter != '@' {
		return 0, true
	}
	return end + 2, false
}

func scanConditionalBranch(template string, start int, stopHash bool) (int, byte) {
	for i := start; i < len(template); i++ {
		if template[i] == '\n' || template[i] == '\x00' {
			return len(template), 0
		}
		if template[i] == '\\' && i+1 < len(template) && template[i+1] == '@' {
			return i, '@'
		}
		if template[i] == '\\' {
			i++
			continue
		}
		if template[i] == '%' || template[i] == '{' {
			delimiter := byte('%')
			if template[i] == '{' {
				delimiter = '}'
			}
			end := templateDelimiter(template, i+1, delimiter)
			if end == len(template) || templateFieldInvalid(template[i+1:end]) {
				return len(template), 0
			}
			i = end
			continue
		}
		if stopHash && template[i] == '#' {
			return i, '#'
		}
	}
	return len(template), 0
}
