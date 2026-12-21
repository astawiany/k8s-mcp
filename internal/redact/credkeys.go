package redact

import (
	"fmt"
	"regexp"
	"strings"
)

// Key-name rules for text that is not a Secret but often holds credentials:
// ConfigMap data, annotations, Helm values and log lines. Workload applies
// them to returned objects, pod_logs to log lines. They are heuristics:
// credentials under other names, or split across lines, still pass.

const credWords = `(?:password|passwd|passphrase|pwd|secret|token|api[-_.]?key|access[-_.]?key|private[-_.]?key|credential|authorization)`

var (
	credKey = regexp.MustCompile(`(?i)` + credWords)
	// credKeyRef marks names that point at a credential (secretName,
	// tokenFile) rather than hold one.
	credKeyRef = regexp.MustCompile(`(?i)(name|ref|file|path|enabled)$`)

	// assignment is key, separator, value: password=x, "token": "x", api_key: x.
	assignment = regexp.MustCompile(`(?i)(["']?[A-Za-z0-9_.\-]*` + credWords + `[A-Za-z0-9_.\-]*["']?)([ \t]*[=:][ \t]*)("[^"\n]*"|'[^'\n]*'|[^\s,;}\]]+)`)
	// authzLine hides everything after an Authorization header name, since
	// the value has a scheme and a credential ("Basic dXNl...").
	authzLine = regexp.MustCompile(`(?i)(\bauthorization["']?[ \t]*[=:][ \t]*)[^\n]+`)
	bearerTok = regexp.MustCompile(`(?i)(\bbearer[ \t]+)[A-Za-z0-9._~+/=-]{20,}`)
)

// KeyHoldsCredential reports whether a field or variable name says its value
// is a credential.
func KeyHoldsCredential(name string) bool {
	return credKey.MatchString(name) && !credKeyRef.MatchString(name)
}

// MaskLines hides the value of every credential assignment in s (one line or
// many), keeping the rest of the text.
func MaskLines(s string) string {
	s = authzLine.ReplaceAllString(s, "${1}"+Redacted)
	s = bearerTok.ReplaceAllString(s, "${1}"+Redacted)
	return assignment.ReplaceAllStringFunc(s, func(m string) string {
		sub := assignment.FindStringSubmatch(m)
		key, sep, val := sub[1], sub[2], sub[3]
		if !KeyHoldsCredential(strings.Trim(key, `"'`)) || strings.HasPrefix(strings.Trim(val, `"'`), "[redacted") {
			return m
		}
		if q := val[0]; q == '"' || q == '\'' {
			return key + sep + string(q) + Redacted + string(q)
		}
		return key + sep + Redacted
	})
}

// CredentialLine reports whether a log line holds a credential assignment, an
// Authorization header or a long bearer token.
func CredentialLine(line string) bool { return MaskLines(line) != line }

// maskCreds masks credential values inside v in place: a scalar under a
// credential-named key, and credential assignments inside strings. force is
// set below a credential-named key, where every scalar is masked.
func maskCreds(v any, force bool) any {
	switch t := v.(type) {
	case map[string]any:
		for k, e := range t {
			t[k] = maskCreds(e, force || KeyHoldsCredential(k))
		}
	case []any:
		for i, e := range t {
			t[i] = maskCreds(e, force)
		}
	case string:
		if force && t != "" {
			return Redacted
		}
		return MaskLines(t)
	case float64, int64, int, uint64:
		if force {
			return Redacted
		}
	}
	return v
}

// maskConfig applies the key-name rules to annotations, ConfigMap data and
// Helm values anywhere in the tree (List items, pod templates, custom
// resources). parent is the normalised key v sits under.
func maskConfig(v any, parent string) {
	switch t := v.(type) {
	case []any:
		for _, e := range t {
			maskConfig(e, parent)
		}
	case map[string]any:
		if md, ok := lookup(t, "metadata").(map[string]any); ok {
			if ann, ok := lookup(md, "annotations").(map[string]any); ok {
				maskCreds(ann, false)
			}
		}
		if normKey(fmt.Sprint(lookup(t, "kind"))) == "configmap" {
			maskCreds(lookup(t, "data"), false)
			maskCreds(lookup(t, "binaryData"), false)
		}
		for k, e := range t {
			nk := normKey(k)
			switch {
			case (nk == "values" || nk == "valuesobject") && (parent == "spec" || parent == "helm"):
				t[k] = maskCreds(e, false)
			case nk == "parameters" && parent == "helm":
				if l, ok := e.([]any); ok {
					maskNameValues(l, func(name, value string) string {
						if KeyHoldsCredential(name) {
							return Redacted
						}
						return MaskLines(value)
					})
				}
			}
			maskConfig(t[k], nk)
		}
	}
}
