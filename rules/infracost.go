package rules

import (
	"github.com/betterleaks/betterleaks/v2/config"
	"github.com/betterleaks/betterleaks/v2/internal/rulebuilder"
)

var _ = rulebuilder.Add(config.Rule{
	ID:          "infracost-api-token",
	Confidence:  "high",
	Description: "Detected an Infracost CLI v2 or service account API token, which may grant access to cloud cost estimates or organization settings.",
	Regex:       rulebuilder.Token(`ics_v1_[A-Za-z0-9]{22}_[A-Za-z0-9]{49}`),
	Keywords:    []string{"ics_v1_"},
	// The Cloud API authenticates tokens before checking their type or looking
	// up the organization. An authenticated CLI token gets the service-account
	// restriction; a service account token proceeds to the organization lookup.
	ValidateExpr: `let r = http.get("https://api.infracost.io/v1/orgs/betterleaks-validation/guardrails?page%5Bsize%5D=1", {
  "Authorization": "Bearer " + finding["secret"],
  "Accept": "application/json"
});
let cloudError = r.json?.error;
(r.status == 403 && cloudError == "Forbidden: this endpoint is only available to API service accounts") ||
  (r.status == 404 && cloudError == "Organization not found") ||
  (r.status == 200 && type(r.json?.data) == "array") ? {"result": "valid"} :
  r.status == 401 && cloudError == "Unauthorized: this endpoint is only available to authenticated API service accounts" ?
    {"result": "invalid", "reason": "Unauthorized"} :
  validate.unknown(r)`,
	FilterExpr: `entropy(finding["secret"]) <= 3.0`,
	Tests: []config.RuleTest{
		rulebuilder.Match("versioned token", `INFRACOST_API_KEY="ics_v1_RFbD56TI2smTyVsGd5Xav0_P8mv3kL4qT7zA2nW9rY5cDsE6hJ1uoF0xQbVNlCKi7Za53Mpd"`, "ics_v1_RFbD56TI2smTyVsGd5Xav0_P8mv3kL4qT7zA2nW9rY5cDsE6hJ1uoF0xQbVNlCKi7Za53Mpd"),
		rulebuilder.NoMatch("versioned token missing separator", "ics_v1_RFbD56TI2smTyVsGd5Xav0P8mv3kL4qT7zA2nW9rY5cDsE6hJ1uoF0xQbVNlCKi7Za53Mpd"),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "infracost-legacy-cli-token",
	Confidence:  "high",
	Description: "Detected an Infracost CLI v0.1 token, which may grant access to the Cloud Pricing API.",
	Regex:       rulebuilder.Token(`ico-[A-Za-z0-9]{32}`),
	Keywords:    []string{"ico-"},
	ValidateExpr: `let r = http.post("https://pricing.api.infracost.io/graphql", {
  "X-Api-Key": finding["secret"],
  "Content-Type": "application/json"
}, '{"query":"query { __typename }"}');
r.status == 200 && r.json?.data?.__typename == "Query" ? {"result": "valid"} :
  r.status in [401, 403] && r.json?.error_code == "invalid_api_key" ? {"result": "invalid", "reason": "Unauthorized"} :
  validate.unknown(r)`,
	FilterExpr: `entropy(finding["secret"]) <= 3.0`,
	Tests: []config.RuleTest{
		rulebuilder.Match("assignment", `icoToken = "ico-RFbD56TI2smTyVsGd5Xav0yu99ZAMPTA"`, "ico-RFbD56TI2smTyVsGd5Xav0yu99ZAMPTA"),
		rulebuilder.Match("true positive 1", "  variable {\n    name = \"INFRACOST_API_KEY\"\n    secret_value = \"ico-mlCr1Mn3SRcRiZMObUZOTHLcgtH2Lpgt\"\n    is_secret = true\n  }", "ico-mlCr1Mn3SRcRiZMObUZOTHLcgtH2Lpgt"),
		rulebuilder.NoMatch("Low entropy", "ico-XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX"),
		rulebuilder.NoMatch("Invalid", "http://assets.r7.com/assets/media_box_tv_tres_colunas/video_box.ico-7a388b69018576d24b59331fd60aab0c.png"),
		rulebuilder.NoMatch("false positive 1", "https://explosivelab.notion.site/Pianificazione-Nerdz-Ng-pubblico-1bc826ecc0994dd8915be97fc3489cde?pvs=74"),
		rulebuilder.NoMatch("false positive 2", "http://ece252-2.uwaterloo.ca:2540/image?q=gAAAAABdHkoqb9ZaJ3q4dlzEvTgG9WYwKcD9Aw7OUXeFicO-5M5IdNDjHBpKw7KBK3nCVqtuga4yzUaFEpJn8BqA1LzZprIJBw=="),
	},
})

var _ = rulebuilder.Add(config.Rule{
	ID:          "infracost-mcp-token",
	Confidence:  "high",
	Description: "Detected an Infracost MCP token, which may expose Infracost Cloud data and allow actions as the token owner.",
	Regex:       rulebuilder.Token(`infracost_mcp_[A-Za-z0-9_-]{43}`),
	Keywords:    []string{"infracost_mcp_"},
	// The MCP endpoint authenticates the request before checking the payload.
	ValidateExpr: `let r = http.post("https://mcp.infracost.io", {
  "Authorization": "Bearer " + finding["secret"],
  "Content-Type": "application/json",
  "Accept": "application/json, text/event-stream"
}, "{}");
let message = lower(r.body);
r.status == 400 && (message contains "malformed payload") ? {"result": "valid"} :
  r.status == 401 && (message contains "unauthorized") ? {"result": "invalid", "reason": "Unauthorized"} :
  validate.unknown(r)`,
	FilterExpr: rulebuilder.MinEntropy(3.0),
	Tests: []config.RuleTest{
		rulebuilder.Match("base64url token", `token = "infracost_mcp_RFbD56TI2smTyVsGd5Xav0_P8mv3k-L4qT7zA2nW9rY"`, "infracost_mcp_RFbD56TI2smTyVsGd5Xav0_P8mv3k-L4qT7zA2nW9rY"),
		rulebuilder.NoMatch("token too long", "infracost_mcp_RFbD56TI2smTyVsGd5Xav0_P8mv3k-L4qT7zA2nW9rY5"),
	},
})
