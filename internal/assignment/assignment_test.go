package assignment

import (
	"math"
	"regexp"
	"regexp/syntax"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPromotionCaptures(t *testing.T) {
	parsed, err := syntax.Parse(`(?i)(?P<assignment_identifier>vend[_.-]?(?P<role>key|token))=(?P<assignment_value>(?-i:fixture_)(?<suffix>[a-z]{3}))`, syntax.Perl)
	require.NoError(t, err)
	before := parsed.String()
	identifier, value := Captures(parsed)
	promotion := FromCaptures(identifier, value)
	require.NotNil(t, promotion)
	require.Equal(t, before, parsed.String(), "promotion must not change the direct-match syntax tree")
	require.Equal(t, 11, promotion.MinLength)
	require.Equal(t, 11, promotion.MaxLength)
	shape := regexp.MustCompile(promotion.Shape())
	require.True(t, shape.MatchString("fixture_AbC"))
	require.False(t, shape.MatchString("FIXTURE_AbC"))
	context := regexp.MustCompile(promotion.Context())
	require.Equal(t, []string{"", "", "suffix"}, context.SubexpNames())
	matches := context.FindStringSubmatch(`Vend(token=fixture_AbC\N`)
	require.Equal(t, []string{`Vend(token=fixture_AbC\N`, "fixture_AbC", "AbC"}, matches)
}

func TestPromotionValueLengthBounds(t *testing.T) {
	for _, tc := range []struct {
		pattern  string
		min, max int
	}{
		{`(?:ab){2,4}|é[0-9]?`, 1, 8},
		{`(?i:[a-z]){6}|[0-9]{12}`, 6, 12},
		{`\Aα+\d{2,}\z`, 3, math.MaxInt},
		{`(?:[ab]*){0}[^\n]{3}`, 3, 3},
	} {
		t.Run(tc.pattern, func(t *testing.T) {
			parsed, err := syntax.Parse(tc.pattern, syntax.Perl)
			require.NoError(t, err)
			shortest, longest := runeBounds(parsed)
			require.Equal(t, tc.min, shortest)
			require.Equal(t, tc.max, longest)
		})
	}
}
