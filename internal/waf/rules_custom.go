package waf

import (
	"net/http"
	"regexp"
	"strings"

	"github.com/modestpharaoh/wp-local-waf/internal/storage"
)

// EvaluateCustomRules checks user-defined L7 rules ordered by priority.
func EvaluateCustomRules(rules []storage.CustomRule, siteID int64, r *http.Request, clientIP, countryCode string) (storage.CustomRule, bool) {
	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		if rule.SiteID != 0 && rule.SiteID != siteID {
			continue
		}
		if matchRule(rule, r, clientIP, countryCode) {
			return rule, true
		}
	}
	return storage.CustomRule{}, false
}

func matchRule(rule storage.CustomRule, r *http.Request, clientIP, countryCode string) bool {
	var target string
	switch strings.ToLower(rule.Field) {
	case "uri":
		target = r.URL.Path
	case "query":
		target = r.URL.RawQuery
	case "method":
		target = r.Method
	case "user_agent":
		target = r.UserAgent()
	case "ip":
		target = clientIP
	case "country":
		target = strings.ToUpper(countryCode)
	case "host":
		target = r.Host
	case "header":
		// Format: "Header-Name:expected"
		if idx := strings.Index(rule.Value, ":"); idx > 0 {
			hdrName := strings.TrimSpace(rule.Value[:idx])
			expected := strings.TrimSpace(rule.Value[idx+1:])
			return compareOp(r.Header.Get(hdrName), rule.Operator, expected)
		}
		return false
	default:
		return false
	}
	return compareOp(target, rule.Operator, rule.Value)
}

func compareOp(target, op, val string) bool {
	switch strings.ToLower(op) {
	case "equals":
		return strings.EqualFold(target, val)
	case "contains":
		return strings.Contains(strings.ToLower(target), strings.ToLower(val))
	case "prefix":
		return strings.HasPrefix(strings.ToLower(target), strings.ToLower(val))
	case "regex":
		re, err := regexp.Compile(val)
		if err != nil {
			return false
		}
		return re.MatchString(target)
	default:
		return false
	}
}
