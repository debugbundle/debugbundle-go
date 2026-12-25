package redaction

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

const (
	maxTelemetryBytes = 256 * 1024
	// Bounded pre-redaction JSON ceiling accommodates worst-case JSON escaping
	// (\u0000 = 6x) of a 256 KiB pre-scanned input so payloads that fit after
	// redaction are not needlessly dropped before visiting.
	maxPreRedactionEncodedBytes = 6 * maxTelemetryBytes
)

var ErrUnsafeTelemetry = errors.New("unsafe_input")
var ErrTelemetryBudget = errors.New("budget_exceeded")

var telemetryHeaders = regexp.MustCompile(`(?i)\b(Authorization|Proxy-Authorization|Cookie|Set-Cookie)\s*:\s*[^\r\n]*`)
var telemetryBearer = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/-]{4,}={0,2}`)
var telemetryToken = regexp.MustCompile(`\bdbundle_(?:proj|mem|sec|probe|agent|invite|org_invite|org_transfer|whsec|asec)_[A-Za-z0-9_-]+\b`)

type providerTokenRule struct {
	prefix  string
	alt     string
	pattern *regexp.Regexp
}

var telemetryProviderTokens = []providerTokenRule{
	{prefix: "eyJ", pattern: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)},
	{prefix: "AKIA", alt: "ASIA", pattern: regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{prefix: "_live_", alt: "_test_", pattern: regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}\b`)},
	{prefix: "whsec_", pattern: regexp.MustCompile(`\bwhsec_[0-9A-Za-z]{16,}\b`)},
	{prefix: "gh", alt: "github_pat_", pattern: regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b`)},
	{prefix: "sk-proj-", alt: "sk-ant-", pattern: regexp.MustCompile(`\bsk-(?:proj-|ant-)[A-Za-z0-9_-]{20,}\b`)},
	{prefix: "AIza", pattern: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
	{prefix: "xox", pattern: regexp.MustCompile(`\bxox[bpears]-[0-9A-Za-z-]{10,}\b`)},
	{prefix: "SG.", pattern: regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b`)},
	{prefix: "sbp_", pattern: regexp.MustCompile(`\bsbp_[a-f0-9]{40}\b`)},
	{prefix: "re_", pattern: regexp.MustCompile(`\bre_[A-Za-z0-9_]{20,}\b`)},
	{prefix: "npm_", alt: "pypi-", pattern: regexp.MustCompile(`\b(?:npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_-]{20,})\b`)},
}
var telemetryPem = regexp.MustCompile(`(?i)-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----`)
var telemetryPemStart = regexp.MustCompile(`(?i)-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----`)
var telemetryUrl = regexp.MustCompile(`(?i)\b(?:https?|postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|s?ftp|wss?)://[^\s<>"']+`)
var telemetryCard = regexp.MustCompile(`(?:[0-9][ -]?){12,18}[0-9]`)
var telemetrySSN = regexp.MustCompile(`[0-9]{3}-[0-9]{2}-[0-9]{4}`)
var telemetryGenericAssignment = regexp.MustCompile(`([A-Za-z0-9_.-]+)(["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s&,;]+)`)
var telemetryMalformed = regexp.MustCompile(`(?i)(?:password|token|secret|authorization|cookie|api_key|apikey)["']?\s*[:=]`)
var telemetryEscapedLabel = regexp.MustCompile(`(?i)(?:password|token|secret|authorization|cookie)%3[ad]`)
var telemetryAcronym = regexp.MustCompile(`([A-Z]+)([A-Z][a-z])`)
var telemetryCamel = regexp.MustCompile(`([a-z0-9])([A-Z])`)
var telemetrySeparators = regexp.MustCompile(`[^a-z0-9]+`)

// TelemetryOptions configures additive broad and exact custom redaction fields.
type TelemetryOptions struct {
	AdditionalFields []string
	ExactFields      []string
}

type telemetryWork struct {
	nodes     int
	textBytes int
	fields    map[string]struct{}
	exact     map[string]struct{}
}

// ProtectTelemetry enforces mandatory credential rules in addition to caller fields.
// It returns JSON-safe data and never returns the original input on budget or parse failure.
func ProtectTelemetry(value any, additionalFields []string) (protected any, failure error) {
	return ProtectTelemetryWithOptions(value, TelemetryOptions{AdditionalFields: additionalFields})
}

// ProtectTelemetryWithOptions enforces mandatory credential rules in addition to
// caller broad (segment-matched) and exact (whole-key) fields.
func ProtectTelemetryWithOptions(value any, options TelemetryOptions) (protected any, failure error) {
	// Application-defined MarshalJSON methods can panic. Never let them crash the host.
	defer func() {
		if recover() != nil {
			protected = nil
			failure = ErrUnsafeTelemetry
		}
	}()
	if len(options.AdditionalFields)+len(options.ExactFields) > 128 {
		return nil, ErrUnsafeTelemetry
	}
	fields := map[string]struct{}{}
	exact := map[string]struct{}{}
	for _, field := range DefaultSensitiveFields {
		fields[canonicalKey(field)] = struct{}{}
	}
	for _, field := range options.AdditionalFields {
		if len(field) == 0 || len(field) > 64 || !utf8.ValidString(field) || strings.TrimSpace(field) == "" {
			return nil, ErrUnsafeTelemetry
		}
		if canonical := canonicalKey(field); canonical != "" {
			fields[canonical] = struct{}{}
		}
	}
	for _, field := range options.ExactFields {
		if len(field) == 0 || len(field) > 64 || !utf8.ValidString(field) || strings.TrimSpace(field) == "" {
			return nil, ErrUnsafeTelemetry
		}
		exact[asciiLower(strings.TrimSpace(field))] = struct{}{}
	}
	work := telemetryWork{
		fields: fields,
		exact:  exact,
	}
	if err := checkTelemetryInput(value); err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(value)
	if err != nil || len(encoded) > maxPreRedactionEncodedBytes {
		return nil, ErrUnsafeTelemetry
	}
	decoder := json.NewDecoder(bytes.NewReader(encoded))
	decoder.UseNumber()
	var decoded any
	if err := decoder.Decode(&decoded); err != nil {
		return nil, ErrUnsafeTelemetry
	}
	result, err := work.visit(decoded, 0, true)
	if err != nil {
		return nil, err
	}
	output, err := json.Marshal(result)
	if err != nil || len(output) > maxTelemetryBytes {
		return nil, ErrTelemetryBudget
	}
	return result, nil
}

func canonicalKey(value string) string {
	var result strings.Builder
	for _, letter := range strings.ToLower(value) {
		if unicode.IsLetter(letter) || unicode.IsDigit(letter) {
			result.WriteRune(letter)
		}
	}
	return result.String()
}

func (work *telemetryWork) exactSensitiveKey(key string) bool {
	if len(work.exact) == 0 {
		return false
	}
	_, found := work.exact[asciiLower(strings.TrimSpace(key))]
	return found
}

func (work *telemetryWork) sensitiveKey(key string) bool {
	return matchesSensitiveSegments(key, work.fields)
}

func (work *telemetryWork) visit(value any, depth int, structured bool) (any, error) {
	work.nodes++
	if work.nodes > 4096 {
		return nil, ErrTelemetryBudget
	}
	if depth > 16 {
		return redactedMarker, nil
	}
	switch current := value.(type) {
	case string:
		if !utf8.ValidString(current) {
			return nil, ErrUnsafeTelemetry
		}
		if len(current) > 16*1024 {
			return redactedMarker, nil
		}
		work.textBytes += len(current)
		if work.textBytes > maxTelemetryBytes {
			return nil, ErrTelemetryBudget
		}
		if structured && (strings.HasPrefix(current, "{") || strings.HasPrefix(current, "[")) {
			var nested any
			decoder := json.NewDecoder(strings.NewReader(current))
			decoder.UseNumber()
			if decoder.Decode(&nested) == nil {
				if _, object := nested.(map[string]any); object {
					return work.structuredString(nested)
				}
				if _, array := nested.([]any); array {
					return work.structuredString(nested)
				}
			}
		}
		cleaned := work.scrubText(current)
		if cleaned == current && (strings.HasPrefix(current, "{") || strings.HasPrefix(current, "[")) && telemetryMalformed.MatchString(current) {
			return redactedMarker, nil
		}
		return cleaned, nil
	case map[string]any:
		if len(current) > 256 {
			return redactedMarker, nil
		}
		output := make(map[string]any, len(current))
		for key, nested := range current {
			if len(key) > 128 {
				continue
			}
			work.textBytes += len(key)
			if work.textBytes > maxTelemetryBytes {
				return nil, ErrTelemetryBudget
			}
			if work.scrubText(key) != key {
				continue
			}
			if work.sensitiveKey(key) || work.exactSensitiveKey(key) {
				output[key] = redactedMarker
				continue
			}
			cleaned, err := work.visit(nested, depth+1, structured)
			if err != nil {
				return nil, err
			}
			output[key] = cleaned
		}
		return output, nil
	case []any:
		if len(current) > 256 {
			return redactedMarker, nil
		}
		output := make([]any, len(current))
		for index, nested := range current {
			cleaned, err := work.visit(nested, depth+1, structured)
			if err != nil {
				return nil, err
			}
			output[index] = cleaned
		}
		return output, nil
	case json.Number:
		// Downstream capture policy consumes response_status as an int. The
		// JSON clone must preserve integral values as numbers with that type.
		if integer, err := strconv.ParseInt(string(current), 10, 0); err == nil {
			return int(integer), nil
		}
		fraction, err := strconv.ParseFloat(string(current), 64)
		if err != nil || math.IsInf(fraction, 0) || math.IsNaN(fraction) {
			return nil, ErrUnsafeTelemetry
		}
		return fraction, nil
	default:
		return value, nil
	}
}

func (work *telemetryWork) structuredString(value any) (any, error) {
	cleaned, err := work.visit(value, 0, false)
	if err != nil {
		return nil, err
	}
	encoded, err := json.Marshal(cleaned)
	if err != nil {
		return nil, ErrUnsafeTelemetry
	}
	return string(encoded), nil
}

func validCard(candidate string) bool {
	digits := make([]int, 0, 19)
	for _, letter := range candidate {
		if letter >= '0' && letter <= '9' {
			digits = append(digits, int(letter-'0'))
		}
	}
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	same := true
	for _, digit := range digits[1:] {
		if digit != digits[0] {
			same = false
			break
		}
	}
	if same {
		return false
	}
	sum := 0
	for index := len(digits) - 1; index >= 0; index-- {
		digit := digits[index]
		if (len(digits)-index)%2 == 0 {
			digit *= 2
			if digit > 9 {
				digit -= 9
			}
		}
		sum += digit
	}
	return sum%10 == 0
}

func validSSN(candidate string) bool {
	if len(candidate) != 11 {
		return false
	}
	area := candidate[0:3]
	group := candidate[4:6]
	serial := candidate[7:11]
	return area != "000" && area != "666" && area[0] != '9' && group != "00" && serial != "0000"
}

func (work *telemetryWork) scrubText(input string) string {
	return work.scrubTextValue(input, true)
}

func (work *telemetryWork) scrubTextValue(input string, scanURLs bool) string {
	if strings.Contains(input, "-----") && telemetryPemStart.MatchString(input) && !telemetryPem.MatchString(input) {
		return redactedMarker
	}
	output := input
	if strings.Contains(output, "%3") && telemetryEscapedLabel.MatchString(output) {
		decoded, err := url.PathUnescape(output)
		if err != nil {
			return redactedMarker
		}
		output = decoded
	}
	if strings.Contains(output, "-----") {
		output = telemetryPem.ReplaceAllString(output, redactedMarker)
	}
	if strings.ContainsRune(output, ':') {
		output = telemetryHeaders.ReplaceAllString(output, `${1}: [REDACTED]`)
	}
	// Scrub URLs and database/broker connection strings before generic key:val assignment
	// matching so scheme://token:secret@host preserves host/port context.
	if scanURLs && strings.Contains(output, "://") {
		output = telemetryUrl.ReplaceAllStringFunc(output, func(candidate string) string {
			trimmed := strings.TrimRight(candidate, ").,;")
			return work.scrubURL(trimmed) + candidate[len(trimmed):]
		})
	}
	if strings.ContainsAny(output, " \t") {
		output = telemetryBearer.ReplaceAllString(output, `${1} [REDACTED]`)
	}
	if strings.Contains(output, "dbundle_") {
		output = telemetryToken.ReplaceAllString(output, redactedMarker)
	}
	for _, rule := range telemetryProviderTokens {
		if strings.Contains(output, rule.prefix) || (rule.alt != "" && strings.Contains(output, rule.alt)) {
			output = rule.pattern.ReplaceAllString(output, redactedMarker)
		}
	}
	if strings.ContainsRune(output, '-') {
		output = scrubBoundedMatches(output, telemetrySSN, validSSN)
	}
	if strings.ContainsAny(output, ":=") {
		output = work.scrubAssignments(output)
	}
	if hasAtLeastDigits(output, 13) {
		output = scrubBoundedMatches(output, telemetryCard, validCard)
	}
	return output
}

func hasAtLeastDigits(value string, minimum int) bool {
	count := 0
	for index := 0; index < len(value); index++ {
		if value[index] >= '0' && value[index] <= '9' {
			count++
			if count >= minimum {
				return true
			}
		}
	}
	return false
}

func scrubBoundedMatches(input string, pattern *regexp.Regexp, validator func(string) bool) string {
	ranges := pattern.FindAllStringIndex(input, -1)
	output := input
	for index := len(ranges) - 1; index >= 0; index-- {
		start, end := ranges[index][0], ranges[index][1]
		if (start > 0 && identifierByte(output[start-1])) || (end < len(output) && identifierByte(output[end])) {
			continue
		}
		if validator(output[start:end]) {
			output = output[:start] + redactedMarker + output[end:]
		}
	}
	return output
}

func (work *telemetryWork) scrubAssignments(input string) string {
	var builder strings.Builder
	offset := 0
	lastWritten := 0
	changed := false
	for offset < len(input) {
		match := telemetryGenericAssignment.FindStringSubmatchIndex(input[offset:])
		if match == nil {
			break
		}
		absKeyStart := offset + match[2]
		absKeyEnd := offset + match[3]
		absSepEnd := offset + match[5]
		absMatchEnd := offset + match[1]
		// Go RE2 has no lookaround; enforce non-identifier [A-Za-z0-9_.-] boundaries manually.
		if (absKeyStart > 0 && assignmentIdentByte(input[absKeyStart-1])) || absKeyEnd-absKeyStart > 128 {
			offset = absSepEnd
			continue
		}
		lhs := input[absKeyStart:absKeyEnd]
		rawVal := input[absSepEnd:absMatchEnd]
		if isAlreadyRedactedValue(rawVal) || (!work.sensitiveKey(lhs) && !work.exactSensitiveKey(lhs)) {
			offset = absSepEnd
			continue
		}
		builder.WriteString(input[lastWritten:absSepEnd])
		builder.WriteString(redactedMarker)
		lastWritten = absMatchEnd
		offset = absMatchEnd
		changed = true
	}
	if !changed {
		return input
	}
	builder.WriteString(input[lastWritten:])
	return builder.String()
}

func isAlreadyRedactedValue(value string) bool {
	return value == redactedMarker ||
		value == `"`+redactedMarker+`"` ||
		value == `'`+redactedMarker+`'` ||
		value == "%5BREDACTED%5D"
}

func assignmentIdentByte(value byte) bool {
	return identifierByte(value) || value == '.'
}

func identifierByte(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z' || value >= '0' && value <= '9' || value == '_' || value == '-'
}

func (work *telemetryWork) scrubURL(raw string) string {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		return redactedMarker
	}
	if parsed.User != nil {
		parsed.User = url.User("REDACTED")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if parsed.Path == "" && (scheme == "http" || scheme == "https") {
		parsed.Path = "/"
	}
	query := make([]string, 0)
	if parsed.RawQuery != "" {
		for _, pair := range strings.Split(parsed.RawQuery, "&") {
			parts := strings.SplitN(pair, "=", 2)
			key, keyError := url.QueryUnescape(parts[0])
			if keyError != nil {
				return redactedMarker
			}
			value := ""
			if len(parts) == 2 {
				value, err = url.QueryUnescape(parts[1])
				if err != nil {
					return redactedMarker
				}
			}
			if len(key) > 128 || work.scrubTextValue(key, false) != key {
				continue
			}
			if work.sensitiveKey(key) || work.exactSensitiveKey(key) || work.scrubTextValue(value, false) != value {
				value = redactedMarker
			}
			query = append(query, url.QueryEscape(key)+"="+url.QueryEscape(value))
		}
	}
	parsed.RawQuery = strings.Join(query, "&")
	parsed.Fragment = ""
	return parsed.String()
}

// SafeEventIdentity scans scalar identities without masking protocol field names.
func SafeEventIdentity(event map[string]any, extra []string) bool {
	return SafeEventIdentityWithOptions(event, TelemetryOptions{AdditionalFields: extra})
}

// SafeEventIdentityWithOptions scans scalar identities using broad and exact custom rules.
func SafeEventIdentityWithOptions(event map[string]any, options TelemetryOptions) bool {
	values := []any{event["schema_version"], event["sdk_name"], event["sdk_version"]}
	if correlation := event["correlation"]; correlation != nil {
		fields, ok := correlation.(map[string]any)
		if !ok || len(fields) > 8 {
			return false
		}
		for _, value := range fields {
			values = append(values, value)
		}
	}
	for _, value := range values {
		if value == nil {
			continue
		}
		scalar, ok := value.(string)
		if !ok {
			return false
		}
		cleaned, err := ProtectTelemetryWithOptions(scalar, options)
		if err != nil || cleaned != scalar {
			return false
		}
	}
	return true
}
