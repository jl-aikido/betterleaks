// Package assignment derives structured promotion matchers from named captures.
package assignment

import (
	"fmt"
	"regexp/syntax"
	"strings"
)

const (
	IdentifierName = "assignment_identifier"
	ValueName      = "assignment_value"
)

// Captures locates the reserved named captures in either order.
func Captures(parsed *syntax.Regexp) (identifier, value *syntax.Regexp) {
	if parsed.Op == syntax.OpCapture {
		switch parsed.Name {
		case IdentifierName:
			identifier = parsed
		case ValueName:
			value = parsed
		}
	}
	for _, child := range parsed.Sub {
		id, val := Captures(child)
		if identifier == nil {
			identifier = id
		}
		if value == nil {
			value = val
		}
		if identifier != nil && value != nil {
			break
		}
	}
	return identifier, value
}

// ValidatePromotion checks that the destination has unambiguous, separate captures.
func ValidatePromotion(parsed *syntax.Regexp, valueGroup int) error {
	names := parsed.CapNames()
	var identifier, value int
	for group, name := range names {
		switch name {
		case IdentifierName:
			if identifier != 0 {
				return fmt.Errorf("capture %q must be unique", name)
			}
			identifier = group
		case ValueName:
			if value != 0 {
				return fmt.Errorf("capture %q must be unique", name)
			}
			value = group
		}
	}
	if identifier == 0 || value == 0 {
		return fmt.Errorf("requires named captures %q and %q", IdentifierName, ValueName)
	}
	id, val := Captures(parsed)
	if val.Cap <= id.MaxCap() && id.Cap <= val.MaxCap() {
		return fmt.Errorf("requires separate, non-nested captures")
	}
	if shortest, _ := runeBounds(id.Sub[0]); shortest == 0 {
		return fmt.Errorf("capture %q must consume a provider identifier", IdentifierName)
	}
	if valueGroup != 0 && value != valueGroup {
		return fmt.Errorf("valueGroup must select the %q capture (group %d)", ValueName, value)
	}
	return nil
}

// FromCaptures prepares promotion from the validated captures without changing
// the syntax tree shared with direct-match optimizations.
func FromCaptures(identifier, value *syntax.Regexp) *Pattern {
	minLength, maxLength := runeBounds(value.Sub[0])
	return &Pattern{
		MinLength:      minLength,
		MaxLength:      maxLength,
		names:          parentNames(withoutCaptures(identifier.Sub[0])),
		value:          value.Sub[0].String(),
		foldTerminator: value.Flags&syntax.FoldCase != 0,
	}
}

func parentNames(re *syntax.Regexp) string {
	branches := []*syntax.Regexp{re}
	if re.Op == syntax.OpAlternate {
		branches = re.Sub
	}
	var names []string
	for _, branch := range branches {
		names = append(names, branch.String())
		names = append(names, credentialParentStems(branch)...)
	}
	return `(?-i:(?:` + strings.Join(names, "|") + `))`
}

// A required suffix like "_api_key" belongs to the direct field name. The
// caller can use just the name before that suffix, since the child must name
// the credential itself. Leave other regex fragments intact.
func credentialParentStems(re *syntax.Regexp) []string {
	branches := []*syntax.Regexp{re}
	if re.Op == syntax.OpAlternate {
		branches = re.Sub
	}
	var stems []string
	for _, branch := range branches {
		if branch.Op != syntax.OpConcat || len(branch.Sub) < 2 {
			continue
		}
		prefix := branch.Sub[0]
		if prefix.Op != syntax.OpLiteral || len(prefix.Rune) < 3 || !credentialRole(branch.Sub[len(branch.Sub)-1]) {
			continue
		}
		end := len(branch.Sub) - 1
		for end > 1 && credentialQualifier(branch.Sub[end-1]) {
			end--
		}
		stem := &syntax.Regexp{Op: syntax.OpConcat, Sub: branch.Sub[:end]}
		stems = append(stems, stem.String())
	}
	return stems
}

func credentialQualifier(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpLiteral:
		switch strings.Trim(strings.ToLower(string(re.Rune)), " _.-") {
		case "", "api", "auth", "client", "agent", "access", "personal", "workspace", "repo":
			return true
		}
		return credentialRole(re)
	case syntax.OpCharClass:
		for i := 0; i < len(re.Rune); i += 2 {
			for r := re.Rune[i]; r <= re.Rune[i+1]; r++ {
				if !strings.ContainsRune(" _.-", r) {
					return false
				}
			}
		}
		return true
	case syntax.OpQuest, syntax.OpStar, syntax.OpRepeat:
		return credentialQualifier(re.Sub[0])
	case syntax.OpConcat, syntax.OpAlternate:
		for _, part := range re.Sub {
			if !credentialQualifier(part) {
				return false
			}
		}
		return true
	}
	return false
}

func credentialRole(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpLiteral:
		switch strings.Trim(strings.ToLower(string(re.Rune)), " _.-") {
		case "key", "token", "secret", "password", "passphrase", "private", "access", "authtoken", "login":
			return true
		}
	case syntax.OpAlternate:
		for _, part := range re.Sub {
			if !credentialRole(part) {
				return false
			}
		}
		return true
	}
	return false
}

func withoutCaptures(re *syntax.Regexp) *syntax.Regexp {
	if re.Op == syntax.OpCapture {
		return withoutCaptures(re.Sub[0])
	}
	if len(re.Sub) == 0 {
		return re
	}
	copy := *re
	copy.Sub = make([]*syntax.Regexp, len(re.Sub))
	for i, sub := range re.Sub {
		copy.Sub[i] = withoutCaptures(sub)
	}
	return &copy
}
