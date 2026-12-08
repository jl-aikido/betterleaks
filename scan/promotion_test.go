package scan

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/regexp"
	"github.com/betterleaks/betterleaks/v2/regexp/re2"
	"github.com/betterleaks/betterleaks/v2/report"
	"github.com/betterleaks/betterleaks/v2/sources"
	"github.com/stretchr/testify/require"
)

func TestFindingPromotion(t *testing.T) {
	const value = "fixture_abcd12"
	cfg := &config.Config{Rules: []config.Rule{
		{ID: "fixture-provider", Description: "Specific provider", Confidence: "high",
			Regex:              `(?i:(?P<assignment_identifier>FixtureVendor[_.-]?(?P<role>key|token)|AlternateProvider))[ \t]*=[ "']*(?P<assignment_value>fixture_(?P<suffix>[a-z0-9]{6}))`,
			PromoteFromGeneric: true, ValueGroup: 3, Keywords: []string{"fixturevendor"}, Path: `\.cfg$`,
			FilterExpr: `attributes["path"] == "excluded.cfg"`,
			Components: []config.Component{{RuleID: "fixture-account", Within: "2L"}}},
		{ID: "fixture-account", Regex: `account = (acct[0-9]{3})`, SkipReport: true},
		{ID: "fixture-username", Regex: `username = (user[0-9]{3})`, SkipReport: true},
		{ID: "fixture-source", Regex: `(?:token|password)="([a-z_0-9]+)"`, Specificity: -100, Confidence: "low", PromoteToSpecific: true,
			Keywords:   []string{"token", "password"},
			Components: []config.Component{{RuleID: "fixture-username", Within: "3L", Optional: true}}},
	}}
	for _, engine := range []regexp.Engine{regexp.Stdlib{}, re2.RE2{}} {
		t.Run(engine.Version(), func(t *testing.T) {
			s := mustNew(t, cfg, WithRegexEngine(engine), WithMaxDecodeDepth(1), WithMatchContext("2L"))
			scan := func(raw, path string) []report.Finding {
				return s.detectFragment(t.Context(), sources.Fragment{Raw: raw, StartLine: 7,
					Attributes: map[string]string{sources.AttrPath: path}})
			}
			withContext := "account = acct123\n" + `FixtureVendor(token="` + value + `")`
			findings := scan(withContext+"\n"+`Other(token="`+value+`")`, "ok.cfg")
			require.Len(t, findings, 2)
			require.Equal(t, "fixture-provider", findings[0].RuleID)
			require.Equal(t, "Specific provider", findings[0].Description)
			require.Equal(t, "high", findings[0].Confidence)
			require.Equal(t, value, findings[0].Match.Value)
			require.Equal(t, map[string]string{"suffix": "abcd12"}, findings[0].Match.Captures)
			require.Equal(t, 8, findings[0].Location.StartLine)
			require.Len(t, findings[0].ComponentSets, 1)
			require.Equal(t, "acct123", findings[0].ComponentSets[0].Components[0].Match.Value)
			require.Equal(t, "fixture-source", findings[1].RuleID)
			for _, tc := range []struct{ raw, path string }{
				{withContext, "excluded.cfg"},
				{withContext, "wrong.txt"},
				{`FixtureVendor(token="` + value + `")`, "ok.cfg"},
				{"account = acct123\nFixtureVendor\n" + `Other(token="` + value + `")`, "ok.cfg"},
				{"account = acct123\n" + `FixtureVendor(token="` + value + `extra")`, "ok.cfg"},
				{"account = acct123\n" + `FixtureVendor(token="otherxx_abcd12")`, "ok.cfg"},
				{"account = acct123\n" + `AlternateProvider(token="` + value + `")`, "ok.cfg"},
			} {
				findings = scan(tc.raw, tc.path)
				require.Len(t, findings, 1)
				require.Equal(t, "fixture-source", findings[0].RuleID)
			}
			findings = scan("FixtureVendor\naccount = acct123\n"+`AlternateProvider(token="`+value+`")`, "ok.cfg")
			require.Len(t, findings, 1)
			require.Equal(t, "fixture-provider", findings[0].RuleID)
			findings = scan("username = user123\n"+withContext, "excluded.cfg")
			require.Len(t, findings, 1)
			require.Equal(t, "fixture-source", findings[0].RuleID)
			require.Len(t, findings[0].ComponentSets, 1)
			require.Equal(t, "user123", findings[0].ComponentSets[0].Components[0].Match.Value)
			required := cfg.Rules[3]
			required.Components = []config.Component{{RuleID: "fixture-username", Within: "+2L"}}
			requiredRules := append([]config.Rule(nil), cfg.Rules...)
			requiredRules[3] = required
			requiredScanner := mustNew(t, &config.Config{Rules: requiredRules}, WithRegexEngine(engine))
			fragment := sources.Fragment{Raw: withContext, Attributes: map[string]string{sources.AttrPath: "ok.cfg"}}
			require.Empty(t, requiredScanner.detectFragment(t.Context(), fragment), "a generic finding must pass its own component checks first")
			fragment.Raw = `Other(token="` + value + `")` + "\n" + withContext + "\nusername = user123"
			findings = requiredScanner.detectFragment(t.Context(), fragment)
			require.Len(t, findings, 1)
			require.Equal(t, "fixture-provider", findings[0].RuleID)
			require.Equal(t, 3, findings[0].Location.StartLine)

			lowConfidence := mustNew(t, cfg, WithRegexEngine(engine), WithMinimumConfidence("high"))
			require.Empty(t, lowConfidence.ScanString(withContext), "a provider cannot rescue a generic finding below the confidence threshold")

			encoded := base64.StdEncoding.EncodeToString([]byte(withContext))
			findings = scan(encoded, "ok.cfg")
			require.Len(t, findings, 1)
			require.Equal(t, "fixture-provider", findings[0].RuleID)
			require.Equal(t, 1, findings[0].DecodeDepth)
			findings = scan("account = acct123\n"+`FixtureVendor(api_key="`+value+`")`, "ok.cfg")
			require.Empty(t, findings, "structured confirmation requires a generic finding")

			valueFirst := cfg.Rules[0]
			valueFirst.Regex = `(?P<assignment_value>fixture_(?P<suffix>[a-z0-9]{6}))[ \t]+(?i:(?P<assignment_identifier>FixtureVendor[_.-]?(?P<role>key|token)|AlternateProvider))`
			valueFirst.ValueGroup = 0
			valueFirstScanner := mustNew(t, &config.Config{Rules: append([]config.Rule{valueFirst}, cfg.Rules[1:]...)}, WithRegexEngine(engine))
			fragment.Raw = withContext
			findings = valueFirstScanner.detectFragment(t.Context(), fragment)
			require.Len(t, findings, 1)
			require.Equal(t, "fixture-provider", findings[0].RuleID)
			require.Equal(t, map[string]string{"suffix": "abcd12"}, findings[0].Match.Captures)

			rawRule := cfg.Rules[0]
			rawRule.PromoteFromGeneric = false
			rawScanner := mustNew(t, &config.Config{Rules: append([]config.Rule{rawRule}, cfg.Rules[1:]...)}, WithRegexEngine(engine))
			fragment.Raw = withContext
			findings = rawScanner.detectFragment(t.Context(), fragment)
			require.Len(t, findings, 1)
			require.Equal(t, "fixture-source", findings[0].RuleID, "the destination must opt in")
			fragment.Raw = "account = acct123\n" + `FixtureVendor_key="` + value + `"`
			findings = rawScanner.detectFragment(t.Context(), fragment)
			require.Len(t, findings, 1)
			require.Equal(t, "fixture-provider", findings[0].RuleID)
			require.Equal(t, map[string]string{"role": "key", "suffix": "abcd12"}, findings[0].Match.Captures)

			unpromotable := append([]config.Rule(nil), cfg.Rules...)
			unpromotable[3].ID, unpromotable[3].PromoteToSpecific = "generic-unmarked", false
			sourceScanner := mustNew(t, &config.Config{Rules: unpromotable}, WithRegexEngine(engine))
			fragment.Raw = withContext
			findings = sourceScanner.detectFragment(t.Context(), fragment)
			require.Len(t, findings, 1)
			require.Equal(t, "generic-unmarked", findings[0].RuleID, "the source must opt in")
		})
	}
}

func TestPromotionPreservesExistingFindings(t *testing.T) {
	cfg := &config.Config{Rules: []config.Rule{
		{ID: "provider", Regex: `(?P<assignment_identifier>Vendor)=(?P<assignment_value>fixture_value)`, PromoteFromGeneric: true, ValueGroup: 2, Keywords: []string{"vendor"}, Specificity: 10},
		{ID: "existing", Regex: `fixture_value`, Specificity: 5},
		{ID: "generic-test", Regex: `token="(fixture_value)"`, Specificity: -10, PromoteToSpecific: true},
	}}
	s := mustNew(t, cfg)
	// The existing rule has precedence over the generic match and must retain
	// ownership even though it does not match the provider context.
	findings := s.ScanString(`Vendor(token="fixture_value")`)
	require.Len(t, findings, 1)
	require.Equal(t, "existing", findings[0].RuleID)

	// The provider's wider context overlaps a different occurrence of the
	// same value. Neither finding should suppress the other after promotion.
	cfg.Rules[1].Regex = `model="(fixture_value)"`
	for _, specificity := range []int{5, 15} {
		cfg.Rules[1].Specificity = specificity
		s = mustNew(t, cfg)
		findings = s.ScanString(`Vendor(model="fixture_value", token="fixture_value")`)
		require.Len(t, findings, 2)
		require.Equal(t, "existing", findings[0].RuleID)
		require.Equal(t, "provider", findings[1].RuleID)
	}
}

func TestPromotionReportsOriginalFragmentCoordinates(t *testing.T) {
	const before = "before-sentinel"
	const after = "after-sentinel"
	const prefix = before + " | "
	const direct = `Vendor_token="fixture_value"`
	const valueLine = `  token="fixture_value"`
	const contextual = "Vendor(\n" + valueLine + ")"
	const startLine, columnOffset = 7, 100
	cfg := &config.Config{Rules: []config.Rule{
		{ID: "provider", Regex: `(?P<assignment_identifier>Vendor)_token="(?P<assignment_value>fixture_value)"`, PromoteFromGeneric: true, Keywords: []string{"vendor"}},
		{ID: "generic-test", Regex: `token="(fixture_value)"`, Specificity: -10, PromoteToSpecific: true},
		{ID: "unrelated", Regex: before + "|" + after},
	}}
	baselineRules := append([]config.Rule(nil), cfg.Rules...)
	baselineRules[1].PromoteToSpecific = false
	encoded := base64.StdEncoding.EncodeToString([]byte(contextual))
	for _, engine := range []regexp.Engine{regexp.Stdlib{}, re2.RE2{}} {
		for _, tc := range []struct {
			name, input string
			decodeDepth int
		}{
			{"plain", contextual, 0},
			{"base64", encoded, 1},
			{"nested-base64", base64.StdEncoding.EncodeToString([]byte(encoded)), 2},
		} {
			t.Run(engine.Version()+"/"+tc.name, func(t *testing.T) {
				s := mustNew(t, cfg, WithRegexEngine(engine), WithMaxDecodeDepth(2))
				baseline := mustNew(t, &config.Config{Rules: baselineRules}, WithRegexEngine(engine), WithMaxDecodeDepth(2))
				fragment := sources.Fragment{
					Raw:       prefix + tc.input + "\n" + direct + "\n" + `Other(token="fixture_value")` + "\n" + after,
					StartLine: startLine, StartColumnOffset: columnOffset,
				}
				findings := s.detectFragment(t.Context(), fragment)
				original := baseline.detectFragment(t.Context(), fragment)
				require.Len(t, findings, 5)
				require.Len(t, original, 5)
				var promoted report.Finding
				var unrelated []report.Finding
				for _, f := range findings {
					if f.RuleID == "provider" && f.Match.Full != direct {
						promoted = f
						continue
					}
					unrelated = append(unrelated, f)
				}
				wantLocation := report.Location{StartLine: startLine, StartColumn: columnOffset + len(prefix) + 1}
				if tc.decodeDepth == 0 {
					wantLocation.EndLine, wantLocation.EndColumn = startLine+1, len(valueLine)
				} else {
					wantLocation.EndLine, wantLocation.EndColumn = startLine, columnOffset+len(prefix)+len(tc.input)
					require.Equal(t, []string{"base64"}, promoted.Encodings)
				}
				require.Equal(t, "provider", promoted.RuleID)
				require.Equal(t, wantLocation, promoted.Location)
				require.Equal(t, tc.decodeDepth, promoted.DecodeDepth)
				require.Equal(t, strings.TrimSuffix(contextual, ")"), promoted.Match.Full)
				for i, f := range original {
					if f.RuleID == "generic-test" && f.Location.EndLine == wantLocation.EndLine {
						require.Equal(t, f.Match.Fingerprint, promoted.Match.Fingerprint)
						require.Equal(t, f.Match.Value, promoted.Match.Value)
						original = append(original[:i], original[i+1:]...)
						break
					}
				}
				// Toggling the source opt-in changes its rule hash, even when the
				// finding is not promoted.
				sourceHash, err := cfg.RuleHash("generic-test")
				require.NoError(t, err)
				for i := range original {
					if original[i].RuleID == "generic-test" {
						original[i].RuleHash = sourceHash
					}
				}
				require.Equal(t, original, unrelated, "direct and unrelated findings must be identical with promotion enabled")
			})
		}
	}
}

func TestPromotionWithLongLines(t *testing.T) {
	cfg := &config.Config{Rules: []config.Rule{
		{ID: "provider", Regex: `(?P<assignment_identifier>Vendor)=(?P<assignment_value>fixture_value)`, PromoteFromGeneric: true, ValueGroup: 2, Keywords: []string{"vendor"}},
		{ID: "generic-test", Regex: `token[:=]"(fixture_value)"`, Specificity: -10, PromoteToSpecific: true},
	}}
	s := mustNew(t, cfg)
	prefix := strings.Repeat("-", 32*1024)
	findings := s.ScanString(prefix + ` Vendor(token="fixture_value")`)
	require.Len(t, findings, 1)
	require.Equal(t, "provider", findings[0].RuleID)

	// Put "Vendor:" exactly at the byte cutoff, in the middle of a line.
	// Clipping must not turn it into a YAML parent at the start of a line.
	const field = "Vendor:\n  #\n  token:\""
	comment := strings.Repeat("-", 16*1024-len(field))
	findings = s.ScanString(prefix + "Vendor:\n  #" + comment + "\n  token:\"fixture_value\"")
	require.Len(t, findings, 1)
	require.Equal(t, "generic-test", findings[0].RuleID)
}
