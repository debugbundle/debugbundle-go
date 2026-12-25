package redaction

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

type panickingTelemetryMarshaler struct{}

func (panickingTelemetryMarshaler) MarshalJSON() ([]byte, error) {
	panic("application marshaler failed")
}

func TestPanickingApplicationMarshalerIsWithheld(t *testing.T) {
	if _, err := ProtectTelemetry(map[string]any{"message": panickingTelemetryMarshaler{}}, nil); !errors.Is(err, ErrUnsafeTelemetry) {
		t.Fatalf("application marshaler failure must withhold telemetry: %v", err)
	}
}

func TestPortablePrivacyConformance(t *testing.T) {
	body, err := os.ReadFile("../tests/fixtures/privacy-conformance.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Policy string `json:"policy"`
		Cases  []struct {
			ID       string `json:"id"`
			Input    any    `json:"input"`
			Expected any    `json:"expected"`
		} `json:"cases"`
		ExactKeyCases []struct {
			ID             string   `json:"id"`
			AdditionalKeys []string `json:"additional_keys"`
			ExactKeys      []string `json:"exact_keys"`
			Input          any      `json:"input"`
			Expected       any      `json:"expected"`
		} `json:"exact_key_cases"`
	}
	if err := json.Unmarshal(body, &corpus); err != nil {
		t.Fatal(err)
	}
	if corpus.Policy != "telemetry-privacy-v1" {
		t.Fatal("privacy policy version drift")
	}
	if len(corpus.ExactKeyCases) == 0 {
		t.Fatal("missing exact_key_cases in privacy conformance fixture")
	}
	for _, fixture := range corpus.Cases {
		t.Run(fixture.ID, func(t *testing.T) {
			result, err := ProtectTelemetry(fixture.Input, nil)
			if err != nil {
				t.Fatal(err)
			}
			actual, _ := json.Marshal(result)
			expected, _ := json.Marshal(fixture.Expected)
			if string(actual) != string(expected) {
				t.Fatalf("unexpected sanitation: %s, want %s", actual, expected)
			}
			second, err := ProtectTelemetry(result, nil)
			secondBytes, _ := json.Marshal(second)
			if err != nil || string(secondBytes) != string(actual) {
				t.Fatal("privacy pass is not idempotent")
			}
		})
	}
	for _, fixture := range corpus.ExactKeyCases {
		t.Run(fixture.ID, func(t *testing.T) {
			options := TelemetryOptions{
				AdditionalFields: fixture.AdditionalKeys,
				ExactFields:      fixture.ExactKeys,
			}
			result, err := ProtectTelemetryWithOptions(fixture.Input, options)
			if err != nil {
				t.Fatal(err)
			}
			actual, _ := json.Marshal(result)
			expected, _ := json.Marshal(fixture.Expected)
			if string(actual) != string(expected) {
				t.Fatalf("unexpected exact-key sanitation: %s, want %s", actual, expected)
			}
			second, err := ProtectTelemetryWithOptions(result, options)
			secondBytes, _ := json.Marshal(second)
			if err != nil || string(secondBytes) != string(actual) {
				t.Fatal("exact-key privacy pass is not idempotent")
			}
		})
	}
}

func TestMandatoryProtectionAndBudget(t *testing.T) {
	result, err := ProtectTelemetry(map[string]any{"password": "secret", "businessField": 1}, []string{"businessField"})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(result, map[string]any{"password": redactedMarker, "businessField": redactedMarker}) {
		t.Fatal("mandatory policy was replaced by custom fields")
	}
	tooMany := make([]any, 4097)
	if _, err := ProtectTelemetry(map[string]any{"many": tooMany}, nil); err != nil {
		// Oversized optional collections are masked and can remain a safe event.
		t.Fatal(err)
	}
}

func TestTelemetryAdversarialInputs(t *testing.T) {
	for _, fields := range [][]string{make([]string, 129), {""}, {strings.Repeat("x", 65)}} {
		if _, err := ProtectTelemetry(map[string]any{"safe": "ok"}, fields); !errors.Is(err, ErrUnsafeTelemetry) {
			t.Fatalf("invalid custom fields must fail closed: %v", err)
		}
	}
	for _, input := range []string{
		"-----BEGIN PRIVATE KEY----- incomplete",
		"password%3A%ZZ value",
		strings.Repeat("x", 16*1024) + " password=secret",
	} {
		result, err := ProtectTelemetry(map[string]any{"message": input}, nil)
		if err != nil {
			t.Fatal(err)
		}
		message := result.(map[string]any)["message"].(string)
		if strings.Contains(message, "secret") || strings.Contains(message, "incomplete") {
			t.Fatal("unsafe text was returned")
		}
	}
	result, err := ProtectTelemetry(map[string]any{"message": `{"accessToken":"secret","safe":true}`}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := result.(map[string]any)["message"].(string); got != `{"accessToken":"[REDACTED]","safe":true}` {
		t.Fatalf("structured string was not protected: %s", got)
	}
	result, err = ProtectTelemetry(map[string]any{"message": "customer_code=secret safe=ok"}, []string{"customer_code"})
	if err != nil || result.(map[string]any)["message"] != "customer_code=[REDACTED] safe=ok" {
		t.Fatalf("custom text labels must add to mandatory rules: %v, %v", result, err)
	}
	result, err = ProtectTelemetry(map[string]any{"message": "https://example.test/%ZZ?password=secret"}, nil)
	if err != nil || result.(map[string]any)["message"] != redactedMarker {
		t.Fatalf("malformed credential URL must be withheld: %v, %v", result, err)
	}
}

func TestProtocolIdentityValuesAreChecked(t *testing.T) {
	if SafeEventIdentity(map[string]any{"correlation": map[string]any{"trace_id": "dbundle_sec_SYNTHETIC_SECRET"}}, nil) {
		t.Fatal("security source credential accepted as an identity")
	}
	if SafeEventIdentity(map[string]any{"sdk_version": "referenceKey=2222222222222222222222222222222222222222222222222222222222222222"}, nil) {
		t.Fatal("referenceKey accepted as an identity")
	}
	if SafeEventIdentity(map[string]any{"sdk_version": "reference_key=SYNTHETIC_SECRET"}, nil) {
		t.Fatal("reference_key accepted as an identity")
	}
	if !SafeEventIdentity(map[string]any{"correlation": map[string]any{"session_id": "session-123"}}, nil) {
		t.Fatal("safe identity lost")
	}
	if SafeEventIdentity(map[string]any{"correlation": map[string]any{"trace_id": "dbundle_proj_SYNTHETIC_SECRET"}}, nil) {
		t.Fatal("unsafe identity accepted")
	}
	if SafeEventIdentity(map[string]any{"sdk_version": "password=SYNTHETIC_SECRET"}, nil) {
		t.Fatal("unsafe metadata accepted")
	}
}

func TestConcurrentCustomPoliciesKeepLiteralLabelsAndIndependentState(t *testing.T) {
	for _, fixture := range []struct {
		field, expected string
	}{
		{"account.code", "account.code=[REDACTED] accountXcode=public business_code=business password=[REDACTED]"},
		{"business_code", "account.code=account accountXcode=public business_code=[REDACTED] password=[REDACTED]"},
	} {
		fixture := fixture
		t.Run(fixture.field, func(t *testing.T) {
			t.Parallel()
			for iteration := 0; iteration < 20; iteration++ {
				input := map[string]any{"message": "account.code=account accountXcode=public business_code=business password=secret"}
				result, err := ProtectTelemetry(input, []string{fixture.field})
				if err != nil || result.(map[string]any)["message"] != fixture.expected {
					t.Fatalf("custom policy changed or leaked: %v, %v", result, err)
				}
			}
		})
	}
}

type callbackTelemetryMarshaler struct{ calls *int }

func (value callbackTelemetryMarshaler) MarshalJSON() ([]byte, error) {
	*value.calls++
	return []byte(`"safe"`), nil
}
func TestInputIsBoundedBeforeJSONEncoding(t *testing.T) {
	calls := 0
	if _, err := ProtectTelemetry(callbackTelemetryMarshaler{&calls}, nil); !errors.Is(err, ErrUnsafeTelemetry) || calls != 0 {
		t.Fatal("application serializer executed")
	}
	if _, err := ProtectTelemetry(strings.Repeat("x", maxTelemetryBytes+1), nil); err == nil {
		t.Fatal("unbounded input accepted")
	}
	if _, err := ProtectTelemetry(make([]any, 65537), nil); err == nil {
		t.Fatal("unbounded collection accepted")
	}
}

func TestBoundedInputRetainsPlainTypedValuesAndRejectsUnscannableGraphs(t *testing.T) {
	type evidence struct {
		Route    string  `json:"route"`
		Optional *string `json:"optional,omitempty"`
		Ignored  string  `json:"-"`
		hidden   string
	}
	route := "/checkout"
	for _, input := range []any{
		nil, &route, []int{1, 2}, [2]string{"safe", "route"},
		evidence{
			Route:   route,
			Ignored: strings.Repeat("x", maxTelemetryBytes+1),
			hidden:  strings.Repeat("x", maxTelemetryBytes+1),
		},
		json.RawMessage(`{"password":"secret","route":"/checkout"}`),
	} {
		if _, err := ProtectTelemetry(input, nil); err != nil {
			t.Fatalf("plain value rejected: %T %v", input, err)
		}
	}
	circular := map[string]any{}
	circular["self"] = circular
	for _, input := range []any{
		circular,
		map[int]string{1: "unsafe map keys"},
		map[string]any{"nested": strings.Repeat("x", maxTelemetryBytes+1)},
		[]any{strings.Repeat("x", maxTelemetryBytes+1)},
		json.RawMessage(strings.Repeat(" ", maxTelemetryBytes+1)),
	} {
		if _, err := ProtectTelemetry(input, nil); err == nil {
			t.Fatalf("unscannable value accepted: %T", input)
		}
	}
	if SafeEventIdentity(map[string]any{"correlation": []any{}}, nil) {
		t.Fatal("invalid correlation accepted")
	}
	if SafeEventIdentity(map[string]any{"sdk_name": 42}, nil) {
		t.Fatal("invalid metadata accepted")
	}
	if SafeEventIdentity(map[string]any{"sdk_name": "safe"}, []string{""}) {
		t.Fatal("invalid options accepted")
	}
}

func TestExactFieldsBoundsBoundariesAndIdentityChecks(t *testing.T) {
	halfBroad := make([]string, 64)
	halfExact := make([]string, 64)
	for index := 0; index < 64; index++ {
		halfBroad[index] = "broad_" + string(rune('a'+(index%26))) + strings.Repeat("x", index/26)
		halfExact[index] = "exact_" + string(rune('a'+(index%26))) + strings.Repeat("y", index/26)
	}
	if _, err := ProtectTelemetryWithOptions(map[string]any{"safe": 1}, TelemetryOptions{
		AdditionalFields: halfBroad,
		ExactFields:      halfExact,
	}); err != nil {
		t.Fatalf("128 combined custom keys should be accepted: %v", err)
	}
	if _, err := ProtectTelemetryWithOptions(map[string]any{"safe": 1}, TelemetryOptions{
		AdditionalFields: halfBroad,
		ExactFields:      append(append([]string{}, halfExact...), "overflow"),
	}); !errors.Is(err, ErrUnsafeTelemetry) {
		t.Fatalf("129 combined custom keys must fail closed: %v", err)
	}
	for _, invalidExact := range [][]string{{""}, {"   "}, {strings.Repeat("k", 65)}, {"bad\xffkey"}} {
		if _, err := ProtectTelemetryWithOptions(map[string]any{"safe": 1}, TelemetryOptions{ExactFields: invalidExact}); !errors.Is(err, ErrUnsafeTelemetry) {
			t.Fatalf("invalid exact key %q must fail closed: %v", invalidExact, err)
		}
	}

	// Verify overlapping boundary scan and literal metacharacter quoting.
	result, err := ProtectTelemetryWithOptions(map[string]any{
		"message": "my-tag=tag=SYNTHETIC_SECRET my-tag=keep tag=FIRST tag=SECOND account.tag=SECRET accountXtag=keep",
	}, TelemetryOptions{ExactFields: []string{"tag", "account.tag"}})
	if err != nil {
		t.Fatal(err)
	}
	want := "my-tag=tag=[REDACTED] my-tag=keep tag=[REDACTED] tag=[REDACTED] account.tag=[REDACTED] accountXtag=keep"
	if got := result.(map[string]any)["message"]; got != want {
		t.Fatalf("exact text boundary mismatch:\n got: %v\nwant: %v", got, want)
	}

	if !SafeEventIdentityWithOptions(map[string]any{"correlation": map[string]any{"trace_id": "tag_name=script"}}, TelemetryOptions{ExactFields: []string{"tag"}}) {
		t.Fatal("exact key should not reject compound sibling in identity")
	}
	if SafeEventIdentityWithOptions(map[string]any{"correlation": map[string]any{"trace_id": "tag=SYNTHETIC_SECRET"}}, TelemetryOptions{ExactFields: []string{"tag"}}) {
		t.Fatal("exact key assignment in identity must be rejected")
	}
}

func TestTelemetryRedactsBeforeEnforcing256KiBOutputLimit(t *testing.T) {
	// Raw Go string is ~60 KiB (within pre-scan guard), but JSON escaping expands \x00 6x to ~360 KiB (> 256 KiB).
	// Visiting and redacting before enforcing the 256 KiB reject check retains the safe sanitized payload.
	escapedSecret := strings.Repeat("\x00", 60*1024)
	result, err := ProtectTelemetry(map[string]any{
		"password": escapedSecret,
		"route":    "/checkout",
	}, nil)
	if err != nil {
		t.Fatalf("expected payload that fits after redaction to succeed, got error: %v", err)
	}
	fields := result.(map[string]any)
	if fields["password"] != redactedMarker || fields["route"] != "/checkout" {
		t.Fatalf("unexpected sanitized output: %#v", fields)
	}

	// Payloads that STILL exceed 256 KiB after redaction (or violate pre-scan guards) must fail closed.
	oversizedSafe := map[string]any{}
	for index := 0; index < 20; index++ {
		oversizedSafe[string(rune('a'+index))] = strings.Repeat("\x00", 4*1024)
	}
	if _, err := ProtectTelemetry(oversizedSafe, nil); !errors.Is(err, ErrTelemetryBudget) {
		t.Fatalf("expected post-redaction >256 KiB payload to fail with budget error, got: %v", err)
	}
}

func TestConnectionStringsProviderTokensPEMAndSSNRedaction(t *testing.T) {
	cases := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "connection_strings",
			input: "pg=postgres://admin:SYNTHETIC@db.internal:5432/app?sslmode=require rd=redis://:SYNTHETIC@cache.internal:6379/0 mg=mongodb+srv://u:SYNTHETIC@cluster.internal/db my=mysql://root:SYNTHETIC@mysql.internal:3306/app mq=amqp://guest:SYNTHETIC@rabbit.internal:5672/%2f",
			want:  "pg=postgres://REDACTED@db.internal:5432/app?sslmode=require rd=redis://REDACTED@cache.internal:6379/0 mg=mongodb+srv://REDACTED@cluster.internal/db my=mysql://REDACTED@mysql.internal:3306/app mq=amqp://REDACTED@rabbit.internal:5672/%2f",
		},
		{
			name:  "debugbundle_and_provider_tokens",
			input: "w=dbundle_whsec_SYNTHETIC_SECRET a=dbundle_asec_SYNTHETIC_SECRET aws=AKIAIOSFODNN7EXAMPLE gh=" + "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz sl=" + "xoxb-" + "1234567890-abcdef st=" + "sk_live_" + "1234567890abcdef",
			want:  "w=[REDACTED] a=[REDACTED] aws=[REDACTED] gh=[REDACTED] sl=[REDACTED] st=[REDACTED]",
		},
		{
			name:  "pem_rsa_private_key",
			input: "-----BEGIN " + "RSA PRIVATE KEY-----\nSYNTHETIC_KEY_BODY\n-----END RSA PRIVATE KEY-----",
			want:  "[REDACTED]",
		},
		{
			name:  "valid_and_invalid_us_ssn",
			input: "id 123-45-6789; invalid 000-12-3456, 666-12-3456, 900-12-3456, 123-00-4567, 123-45-0000, slug-123-45-6789",
			want:  "id [REDACTED]; invalid 000-12-3456, 666-12-3456, 900-12-3456, 123-00-4567, 123-45-0000, slug-123-45-6789",
		},
		{
			name:  "compound_assignments",
			input: "user_password=SYNTHETIC_SECRET DBPassword=SYNTHETIC_SECRET JWTToken=SYNTHETIC_SECRET HTTPAuthorization=SYNTHETIC_SECRET SSLPrivateKey=SYNTHETIC_SECRET",
			want:  "user_password=[REDACTED] DBPassword=[REDACTED] JWTToken=[REDACTED] HTTPAuthorization=[REDACTED] SSLPrivateKey=[REDACTED]",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result, err := ProtectTelemetry(map[string]any{"message": tc.input}, nil)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			got := result.(map[string]any)["message"].(string)
			if got != tc.want {
				t.Fatalf("mismatch:\n got: %s\nwant: %s", got, tc.want)
			}
			second, err := ProtectTelemetry(result, nil)
			if err != nil || second.(map[string]any)["message"].(string) != got {
				t.Fatalf("not idempotent: %v, %#v", err, second)
			}
		})
	}
}
