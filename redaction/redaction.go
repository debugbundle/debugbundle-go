package redaction

import (
	"fmt"
	"reflect"
	"strings"
)

const redactedMarker = "[REDACTED]"

var DefaultSensitiveFields = []string{
	"password",
	"secret",
	"token",
	"api_key",
	"apikey",
	"access_token",
	"refresh_token",
	"private_key",
	"reference_key",
	"passwd",
	"card_number",
	"cvv",
	"cvc",
	"pin",
	"expiry",
	"phone",
	"bearer",
	"session_id",
	"otp",
	"verification_code",
	"authorization",
	"cookie",
	"ssn",
	"credit_card",
}

type Redactor struct {
	sensitive map[string]struct{}
	exact     map[string]struct{}
	maxDepth  int
	maxItems  int
	maxString int
}

func New(fields []string) *Redactor {
	return NewWithExactFields(fields, nil)
}

// NewWithExactFields constructs a redactor with segment-matched fields and
// ASCII case-insensitive whole-key exact fields where punctuation is significant.
func NewWithExactFields(fields []string, exactFields []string) *Redactor {
	if len(fields) == 0 {
		fields = DefaultSensitiveFields
	}
	sensitive := map[string]struct{}{}
	for _, field := range fields {
		if canonical := canonicalKey(field); canonical != "" {
			sensitive[canonical] = struct{}{}
		}
	}
	exact := map[string]struct{}{}
	for _, field := range exactFields {
		trimmed := strings.TrimSpace(field)
		if trimmed != "" {
			exact[asciiLower(trimmed)] = struct{}{}
		}
	}
	return &Redactor{
		sensitive: sensitive,
		exact:     exact,
		maxDepth:  6,
		maxItems:  50,
		maxString: 2048,
	}
}

func (redactor *Redactor) Redact(value any) any {
	visitedNodes := 0
	return redactor.redactValue(reflect.ValueOf(value), 0, "", map[visitKey]struct{}{}, &visitedNodes)
}

// Track the active traversal path: repeated data and empty slice storage are not cycles.
const maxRedactionNodes = 2_048

type visitKey struct {
	kind reflect.Kind
	ptr  uintptr
}

func (redactor *Redactor) redactValue(value reflect.Value, depth int, key string, visited map[visitKey]struct{}, visitedNodes *int) any {
	if !value.IsValid() {
		return nil
	}
	if *visitedNodes >= maxRedactionNodes {
		return "[TruncatedItems]"
	}
	(*visitedNodes)++
	if depth > redactor.maxDepth {
		return "[TruncatedDepth]"
	}
	for value.Kind() == reflect.Interface || value.Kind() == reflect.Pointer {
		if value.IsNil() {
			return nil
		}
		if value.Kind() == reflect.Pointer {
			identifier := visitKey{kind: value.Kind(), ptr: value.Pointer()}
			if identifier.ptr != 0 {
				if _, exists := visited[identifier]; exists {
					return "[Circular]"
				}
				visited[identifier] = struct{}{}
				defer delete(visited, identifier)
			}
		}
		value = value.Elem()
	}

	if redactor.isSensitive(key) {
		return redactedMarker
	}

	switch value.Kind() {
	case reflect.String:
		text := value.String()
		if len(text) > redactor.maxString {
			return text[:redactor.maxString] + "...[truncated]"
		}
		return text
	case reflect.Bool:
		return value.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return value.Int()
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return value.Uint()
	case reflect.Float32, reflect.Float64:
		return value.Float()
	case reflect.Slice, reflect.Array:
		if value.Kind() == reflect.Slice {
			identifier := visitKey{kind: value.Kind(), ptr: value.Pointer()}
			if identifier.ptr != 0 {
				if _, exists := visited[identifier]; exists {
					return "[Circular]"
				}
				visited[identifier] = struct{}{}
				defer delete(visited, identifier)
			}
		}
		limit := value.Len()
		if limit > redactor.maxItems {
			limit = redactor.maxItems
		}
		result := make([]any, 0, limit)
		for index := 0; index < limit; index++ {
			result = append(result, redactor.redactValue(value.Index(index), depth+1, key, visited, visitedNodes))
		}
		if value.Len() > limit {
			result = append(result, fmt.Sprintf("...[truncated %d items]", value.Len()-limit))
		}
		return result
	case reflect.Map:
		identifier := visitKey{kind: value.Kind(), ptr: value.Pointer()}
		if identifier.ptr != 0 {
			if _, exists := visited[identifier]; exists {
				return "[Circular]"
			}
			visited[identifier] = struct{}{}
			defer delete(visited, identifier)
		}
		result := map[string]any{}
		iter := value.MapRange()
		count := 0
		for iter.Next() {
			if count >= redactor.maxItems {
				result["_truncated"] = fmt.Sprintf("%d additional entries omitted", value.Len()-count)
				break
			}
			mapKey, supported := safeMapKey(iter.Key())
			if supported {
				result[mapKey] = redactor.redactValue(iter.Value(), depth+1, mapKey, visited, visitedNodes)
			}
			count++
		}
		return result
	case reflect.Struct:
		result := map[string]any{}
		count := 0
		for index := 0; index < value.NumField(); index++ {
			field := value.Type().Field(index)
			if !field.IsExported() {
				continue
			}
			if count >= redactor.maxItems {
				result["_truncated"] = fmt.Sprintf("%d additional fields omitted", value.NumField()-count)
				break
			}
			fieldName := field.Name
			if jsonTag := field.Tag.Get("json"); jsonTag != "" {
				parts := strings.Split(jsonTag, ",")
				if parts[0] != "" && parts[0] != "-" {
					fieldName = parts[0]
				}
			}
			result[fieldName] = redactor.redactValue(value.Field(index), depth+1, fieldName, visited, visitedNodes)
			count++
		}
		return result
	default:
		return "[unsupported value]"
	}
}

func safeMapKey(value reflect.Value) (string, bool) {
	for value.Kind() == reflect.Interface {
		if value.IsNil() {
			return "", false
		}
		value = value.Elem()
	}
	switch value.Kind() {
	case reflect.String:
		return value.String(), true
	case reflect.Bool:
		return fmt.Sprint(value.Bool()), true
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return fmt.Sprint(value.Int()), true
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return fmt.Sprint(value.Uint()), true
	default:
		return "", false
	}
}

func (redactor *Redactor) isSensitive(key string) bool {
	trimmed := strings.TrimSpace(key)
	if trimmed == "" {
		return false
	}
	if len(redactor.exact) > 0 {
		if _, exists := redactor.exact[asciiLower(trimmed)]; exists {
			return true
		}
	}
	return matchesSensitiveSegments(trimmed, redactor.sensitive)
}

func matchesSensitiveSegments(key string, fields map[string]struct{}) bool {
	segments := splitSegments(key)
	for start := 0; start < len(segments); start++ {
		combined := ""
		for _, segment := range segments[start:] {
			combined += segment
			if _, exists := fields[combined]; exists {
				return true
			}
		}
	}
	return false
}

func asciiLower(value string) string {
	hasUpper := false
	for index := 0; index < len(value); index++ {
		if value[index] >= 'A' && value[index] <= 'Z' {
			hasUpper = true
			break
		}
	}
	if !hasUpper {
		return value
	}
	bytes := []byte(value)
	for index, b := range bytes {
		if b >= 'A' && b <= 'Z' {
			bytes[index] = b + ('a' - 'A')
		}
	}
	return string(bytes)
}

func splitSegments(value string) []string {
	normalized := strings.TrimSpace(value)
	if normalized == "" {
		return nil
	}
	normalized = telemetryAcronym.ReplaceAllString(normalized, "${1}_${2}")
	normalized = telemetryCamel.ReplaceAllString(normalized, "${1}_${2}")
	parts := telemetrySeparators.Split(strings.ToLower(normalized), -1)
	segments := make([]string, 0, len(parts))
	for _, part := range parts {
		if part != "" {
			segments = append(segments, part)
		}
	}
	return segments
}
