package scan

import (
	"regexp/syntax"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/betterleaks/betterleaks/v2/internal/assignment"
	"github.com/betterleaks/betterleaks/v2/internal/codec"
	"github.com/betterleaks/betterleaks/v2/internal/confidence"
	"github.com/betterleaks/betterleaks/v2/internal/ruletiming"
	"github.com/betterleaks/betterleaks/v2/regexp"
	"github.com/betterleaks/betterleaks/v2/report"
	"github.com/betterleaks/betterleaks/v2/sources"
)

// valueSpan is the captured value's byte range in the current decoding pass.
type valueSpan struct{ start, end int }

// Keep decoded offsets and keyword hits together until final finding selection.
type promotionPass struct {
	raw     string
	encoded []*codec.EncodedSegment
	rules   []uint64
}

type promotionCandidate struct {
	pass  *promotionPass
	value valueSpan
}

const confirmationValueGroup = 1

type assignmentPromotion struct {
	minLength, maxLength int
	shape                func() (*regexp.Regexp, error)
	context              func() (*regexp.Regexp, error)
}

func newAssignmentPromotion(identifier, value *syntax.Regexp, engine regexp.Engine) *assignmentPromotion {
	pattern := assignment.FromCaptures(identifier, value)
	lazyCompile := func(render func() string) func() (*regexp.Regexp, error) {
		return sync.OnceValues(func() (*regexp.Regexp, error) {
			re, err := regexp.CompileWithEngine(render(), engine)
			if err != nil {
				return nil, err
			}
			return re, re.Compile()
		})
	}
	return &assignmentPromotion{
		minLength: pattern.MinLength,
		maxLength: pattern.MaxLength,
		shape:     lazyCompile(pattern.Shape),
		context:   lazyCompile(pattern.Context),
	}
}

func (s *Scanner) promoteFinding(timings *ruletiming.Collector, fragment sources.Fragment, lineOffsets []int, finding *report.Finding, candidate promotionCandidate) {
	pass := candidate.pass
	specificity := s.ruleSpecificity(finding.RuleID)
	length := utf8.RuneCountInString(finding.Match.Value)
	yieldRuleIndexes(pass.rules, func(index int) bool {
		rule := &s.rulesBySpecificity[index]
		if rule.rule.Specificity <= specificity {
			return false // Remaining rules have equal or lower specificity.
		}
		promotion := rule.promotion
		if length < promotion.minLength || length > promotion.maxLength {
			return true
		}
		shape, err := promotion.shape()
		if err != nil {
			s.logger.Warn("could not promote finding", "rule_id", rule.rule.ID, "error", err)
			return true
		}
		if !shape.MatchString(finding.Match.Value) {
			return true
		}
		// The source already passed precedence checks. Checking again against
		// the wider context could mistake a different occurrence for this one.
		check := detectionState{lineOffsets: lineOffsets, confirmation: &candidate.value}
		matches, err := s.detectFragmentWithRuleTimed(timings, fragment, pass.raw, rule, pass.encoded, nil, &check)
		if err != nil {
			s.logger.Warn("could not promote finding", "rule_id", rule.rule.ID, "error", err)
			return true
		}
		for _, match := range matches {
			if confidence.Meets(match.Confidence, s.minimumConfidence) {
				match.Match.Fingerprint = finding.Match.Fingerprint
				*finding = match
				return false
			}
		}
		return true
	})
}

func confirmationMatches(regex *regexp.Regexp, raw string, value valueSpan) [][]int {
	// The shared grammar uses at most 30 lines before the value, including
	// option lines and comments. Cap the bytes too: a minified file can put
	// many generic findings on a single long line.
	const lookbackLines = 32
	const lookbackBytes = 16 * 1024
	earliest := max(0, value.start-lookbackBytes)
	start := value.start
	for range lookbackLines + 1 {
		newline := strings.LastIndexByte(raw[earliest:start], '\n')
		if newline < 0 {
			if earliest == 0 || raw[earliest-1] == '\n' {
				start = earliest
			} else {
				// Keep one preceding byte so the cutoff cannot create a word
				// boundary; discard matches starting on that extra byte below.
				start = earliest - 1
			}
			break
		}
		start = earliest + newline
	}
	// Read past the value so a real terminator is required. Assignment's
	// terminator consumes at most two bytes.
	end := min(len(raw), value.end+4)
	matches := regex.FindAllStringSubmatchIndex(raw[start:end], -1)
	selected := matches[:0]
	for _, indexes := range matches {
		if indexes[0]+start < earliest {
			continue
		}
		group := valueCaptureIndex(indexes, confirmationValueGroup)
		// Confirm only the value captured by the generic rule.
		if group <= 0 || indexes[group] < 0 || indexes[group]+start != value.start || indexes[group+1]+start != value.end {
			continue
		}
		for i, offset := range indexes {
			if offset >= 0 {
				indexes[i] = offset + start
			}
		}
		selected = append(selected, indexes)
	}
	return selected
}
