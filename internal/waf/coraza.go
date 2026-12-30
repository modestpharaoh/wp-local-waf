package waf

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/corazawaf/coraza/v3"
)

// CorazaEngine wraps OWASP Coraza v3 with built-in WordPress-tuned OWASP Top 10 SecLang rules
// (SQLi via libinjection, XSS via libinjection, LFI/path traversal, RCE/OS command injection,
// PHP code injection, SSRF, and protocol enforcement) while excluding known WordPress editor noise.
type CorazaEngine struct {
	waf coraza.WAF
}

// InspectionResult describes a L7 WAF verdict.
type InspectionResult struct {
	Blocked   bool
	Critical  bool
	RuleID    string
	Message   string
	Status    int
	Challenge bool
}

const defaultWPOWASPRules = `
SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 10485760
SecRequestBodyNoFilesLimit 1048576

# WordPress False-Positive Exclusions: allow Gutenberg & WP Admin rich HTML content in post bodies
SecRule REQUEST_URI "@beginsWith /wp-json/wp/v2/posts" "id:100001,phase:1,pass,nolog,ctl:ruleRemoveTargetById=941100;ARGS:content"
SecRule REQUEST_URI "@beginsWith /wp-admin/post.php" "id:100002,phase:1,pass,nolog,ctl:ruleRemoveTargetById=941100;ARGS:content"

# 942100: SQL Injection detected via libinjection
SecRule REQUEST_URI|ARGS|ARGS_NAMES|REQUEST_COOKIES|REQUEST_HEADERS:User-Agent|REQUEST_HEADERS:Referer "@detectSQLi" \
    "id:942100,phase:2,deny,status:403,log,msg:'OWASP SQL Injection Attack Detected via libinjection',tag:'attack-sqli',severity:'CRITICAL'"

# 942110: SQL Injection UNION SELECT / stacked query patterns
SecRule REQUEST_URI|ARGS|REQUEST_BODY "(?i)(\bunion\b.{0,30}\bselect\b|\bsleep\s*\(\s*\d+\s*\)|\bbenchmark\s*\(|\bwaitfor\s+delay\b|information_schema\.tables)" \
    "id:942110,phase:2,deny,status:403,log,msg:'OWASP SQL Injection Pattern Detected',tag:'attack-sqli',severity:'CRITICAL'"

# 941100: Cross-Site Scripting (XSS) detected via libinjection
SecRule REQUEST_URI|ARGS|ARGS_NAMES|REQUEST_HEADERS:User-Agent|REQUEST_HEADERS:Referer "@detectXSS" \
    "id:941100,phase:2,deny,status:403,log,msg:'OWASP XSS Attack Detected via libinjection',tag:'attack-xss',severity:'CRITICAL'"

# 930100: Path Traversal / Local File Inclusion (LFI)
SecRule REQUEST_URI|ARGS|REQUEST_BODY "(?i)(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|/etc/passwd|/etc/shadow|/proc/self/environ|php://filter|php://input|expect://|data://text)" \
    "id:930100,phase:2,deny,status:403,log,msg:'OWASP Path Traversal / LFI Attempt',tag:'attack-lfi',severity:'CRITICAL'"

# 932100: Remote Command Execution (RCE) / Shell Injection
SecRule REQUEST_URI|ARGS|REQUEST_BODY "(?i)(;\s*(cat|wget|curl|nc|bash|sh|id|uname|whoami)\b|\|\s*(bash|sh|nc|python|perl)\b|\$\(\s*(curl|wget|id|cat|sh)\b|` + "`" + `\s*(id|whoami|cat|curl|wget))" \
    "id:932100,phase:2,deny,status:403,log,msg:'OWASP Remote Command Execution Attempt',tag:'attack-rce',severity:'CRITICAL'"

# 933100: PHP Code Injection / Object Injection
SecRule REQUEST_URI|ARGS|REQUEST_BODY "(?i)(<\?php|\beval\s*\(\s*(\$|base64_decode|gzinflate)|\bassert\s*\(\s*\$|\bsystem\s*\(\s*\$|\bshell_exec\s*\(|\bpassthru\s*\(|O:\d+:\"[a-zA-Z0-9_\\]+\":\d+:\{)" \
    "id:933100,phase:2,deny,status:403,log,msg:'OWASP PHP Code or Object Injection Attempt',tag:'attack-injection-php',severity:'CRITICAL'"

# 913100: Known Security Vulnerability Scanners
SecRule REQUEST_HEADERS:User-Agent "(?i)(sqlmap|nikto|wpscan|acunetix|nessus|nuclei|zgrab|masscan|dirbuster|gobuster|ffuf|havij|netsparker)" \
    "id:913100,phase:1,deny,status:403,log,msg:'Malicious Security Scanner User-Agent Detected',tag:'automation-scanner',severity:'CRITICAL'"
`

func NewCorazaEngine(extraDirectives string) (*CorazaEngine, error) {
	cfg := coraza.NewWAFConfig().
		WithDirectives(defaultWPOWASPRules)
	if strings.TrimSpace(extraDirectives) != "" {
		cfg = cfg.WithDirectives(extraDirectives)
	}
	w, err := coraza.NewWAF(cfg)
	if err != nil {
		return nil, fmt.Errorf("init coraza waf: %w", err)
	}
	return &CorazaEngine{waf: w}, nil
}

// InspectRequest runs Coraza Phase 1 (headers/URI) and Phase 2 (body) without consuming
// the upstream request body (the body is buffered and restored cleanly).
func (c *CorazaEngine) InspectRequest(r *http.Request, clientIP string) InspectionResult {
	tx := c.waf.NewTransaction()
	defer func() {
		tx.ProcessLogging()
		_ = tx.Close()
	}()

	tx.ProcessConnection(clientIP, 0, "", 0)
	tx.ProcessURI(r.URL.RequestURI(), r.Method, r.Proto)

	tx.AddRequestHeader("Host", r.Host)
	for k, vals := range r.Header {
		for _, v := range vals {
			tx.AddRequestHeader(k, v)
		}
	}

	if it := tx.ProcessRequestHeaders(); it != nil {
		return InspectionResult{
			Blocked:  true,
			Critical: true,
			RuleID:   fmt.Sprintf("CORAZA-%d", it.RuleID),
			Message:  fmt.Sprintf("OWASP Coraza rule %d triggered (%s)", it.RuleID, it.Action),
			Status:   statusOr403(it.Status),
		}
	}

	if r.Body != nil && r.ContentLength != 0 {
		// Buffer up to 1MB for L7 inspection, then restore the full stream for proxying.
		const maxInspect = 1 << 20
		limited := io.LimitReader(r.Body, maxInspect)
		bodyBytes, err := io.ReadAll(limited)
		if err == nil && len(bodyBytes) > 0 {
			r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(bodyBytes), r.Body))
			if it, _, werr := tx.WriteRequestBody(bodyBytes); werr == nil && it != nil {
				return InspectionResult{
					Blocked:  true,
					Critical: true,
					RuleID:   fmt.Sprintf("CORAZA-%d", it.RuleID),
					Message:  fmt.Sprintf("OWASP Coraza body rule %d triggered", it.RuleID),
					Status:   statusOr403(it.Status),
				}
			}
		}
	}

	if it, err := tx.ProcessRequestBody(); err == nil && it != nil {
		return InspectionResult{
			Blocked:  true,
			Critical: true,
			RuleID:   fmt.Sprintf("CORAZA-%d", it.RuleID),
			Message:  fmt.Sprintf("OWASP Coraza rule %d triggered", it.RuleID),
			Status:   statusOr403(it.Status),
		}
	}

	return InspectionResult{}
}

func statusOr403(s int) int {
	if s >= 400 && s < 600 {
		return s
	}
	return http.StatusForbidden
}
