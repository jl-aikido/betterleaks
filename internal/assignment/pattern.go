package assignment

import (
	"strconv"
	"strings"
)

const (
	// ValuePadding is the space and punctuation allowed before an assigned value.
	ValuePadding = `[\x60'"\s=]{0,5}`
	// ValueTerminator is the standard delimiter after a credential value.
	ValueTerminator = `\\?['"\x60]|[\s;)]|\\[nr]|$`

	maxParentIndent   = 16
	callerSuffixLimit = 16

	fieldOperator = `[ \t]{0,16}(?::=|=>|[:=])`
	fieldRoles    = `key|token|secret|password|passphrase`
	fieldName     = `(?:(?:api|access|auth|client|consumer|private|personal|repo)[_.-]?)?(?:` + fieldRoles + `)`
	field         = `["'\x60.]?` + fieldName + `["'\x60]?` + fieldOperator
	space         = `[ \t]*(?:\r?\n[ \t]*){0,4}`
	scalar        = `(?:"(?:[^"\\\r\n]|\\[^\r\n])*"|'(?:[^'\\\r\n]|\\[^\r\n])*'|\x60[^\x60\r\n]*\x60|[\w./+-]+)`
	// Do not skip over a credential field while looking for a later one.
	optionName    = `(?:enabled|model|timeout|region|endpoint|(?:base|server)[_.-]?url|url|organization|project|retries|debug|environment)`
	optionStart   = `["'\x60]?` + optionName + `["'\x60]?` + fieldOperator + `[ \t]*`
	inlineSibling = `(?:` + optionStart + `)?` + scalar + `[ \t]*,` + space
	inlineField   = space + `(?:` + inlineSibling + `){0,4}(?:` + field + `|["']` + fieldName + `["'][ \t]{0,16},)`
	callOrObject  = `(?:[ \t]{0,16}\((?:` + space + `\{)?|` + space + `\{|["']?[ \t]{0,16}(?:=>|[:=])` + space + `(?:@?\{|\[))` + inlineField
	fieldAccessor = `(?:\[["']` + fieldName + `["']\]` + fieldOperator + `|(?:\.|->|::)(?:set|with)?` + fieldName + `[ \t]{0,16}\()`
	sectionGap    = `(?:[ \t]*(?:[#;][^\r\n]*)?\r?\n){1,5}`
	tableSibling  = `[ \t]*` + optionStart + scalar + sectionGap
	tableField    = `\]` + sectionGap + `(?:` + tableSibling + `){0,4}[ \t]{0,32}` + field
	yamlBlock     = `["']?[ \t]{0,16}:` + sectionGap
	callerStart   = `\b(?:new|create|make|init|configure|setup|set_up)?_?`
)

var callerTail = `[\w-]{0,` + strconv.Itoa(callerSuffixLimit) + `}(?:` + fieldAccessor + `|(?:(?:\.|::)[\w.]{1,32})?` + callOrObject + `)`

// Pattern holds value length bounds and the inputs for lazy promotion matchers.
type Pattern struct {
	MinLength      int
	MaxLength      int
	names          string
	value          string
	foldTerminator bool
}

// Shape renders a whole-value matcher without any provider context.
func (p *Pattern) Shape() string {
	return `\A(?:` + p.value + `)\z`
}

// Context renders the structured matcher, with the value as its first capture.
func (p *Pattern) Context() string {
	var b strings.Builder
	b.WriteString(`(?i:` + parents(p.names) + `)` + ValuePadding + `(`)
	b.WriteString(p.value)
	b.WriteString(`)(?`)
	// Assignment's leading (?i) also folds the escaped line terminators.
	if p.foldTerminator {
		b.WriteByte('i')
	}
	b.WriteString(`:` + ValueTerminator + `)`)
	return b.String()
}

func parents(names string) string {
	var b strings.Builder
	b.WriteString(callerStart + names + callerTail + `|(?m:^(?:`)
	// Each alternative requires both the options and field to be deeper than the
	// parent. Keep the shared field expression outside the alternatives.
	for depth := 0; depth <= maxParentIndent; depth++ {
		if depth > 0 {
			b.WriteByte('|')
		}
		indent := `[ \t]{` + strconv.Itoa(depth+1) + `,32}`
		b.WriteString(`[ \t]{` + strconv.Itoa(depth) + `}["']?` + names + yamlBlock)
		b.WriteString(yamlFieldPrefix(indent))
	}
	b.WriteString(`)` + field + `)|(?m:^[ \t]{0,32}\[[ \t]{0,16}["']?(?:[\w-]{1,32}\.){0,4}` + names + `["']?[ \t]{0,16}` + tableField + `)`)
	return b.String()
}

// yamlFieldPrefix consumes optional sibling settings and the credential field's
// indentation. The caller appends field so the full pattern can share it.
func yamlFieldPrefix(indent string) string {
	return `(?:` + indent + optionStart + scalar + sectionGap + `){0,2}` + indent
}
