package debugbundle

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var securityOpaque = regexp.MustCompile("^[A-Za-z0-9_.:-]{1,128}$")

// SecurityEvents encodes single-event bodies for an application-owned server queue.
type SecurityEvents struct {
	key     []byte
	version int
	tenant  string
}

// Keep private key bytes and tenant names out of ordinary and Go-syntax formatting.
func (SecurityEvents) String() string   { return "debugbundle.SecurityEvents" }
func (SecurityEvents) GoString() string { return "debugbundle.SecurityEvents" }

// Security creates a server encoder or returns nil for invalid configuration.
// Pass ("", 0, "") or use SecurityFramework() for identity-free framework decisions.
func Security(key string, version int, tenant string) *SecurityEvents {
	if key == "" && version == 0 && tenant == "" {
		return &SecurityEvents{}
	}
	if len(key) != 64 || strings.ToLower(key) != key || version < 1 || version > 65535 || !securityOpaque.MatchString(tenant) {
		return nil
	}
	decoded, err := hex.DecodeString(key)
	if err != nil {
		return nil
	}
	return &SecurityEvents{decoded, version, tenant}
}

// SecurityFramework creates an identity-free server encoder for framework decisions and anonymous sign-in failures.
func SecurityFramework() *SecurityEvents {
	return &SecurityEvents{}
}

func (c *SecurityEvents) SignInFailed(accountRef ...string) string {
	if len(accountRef) > 1 {
		return ""
	}
	if len(accountRef) == 0 {
		return c.body("auth.sign_in_failed", "account", nil, "")
	}
	return c.body("auth.sign_in_failed", "account", &accountRef[0], "")
}

func (c *SecurityEvents) AccessDenied(actorRef, action string) string {
	switch action {
	case "data_export", "role_change", "api_key_create":
		return c.body("admin.action_denied", "actor", &actorRef, action)
	}
	return ""
}

// FrameworkDecision reports a final framework outcome without an identity.
func (c *SecurityEvents) FrameworkDecision(action string) string {
	switch action {
	case "sign_in_failed", "access_denied", "account_locked", "csrf_rejected":
		return c.body("framework.decision", "framework", nil, action)
	}
	return ""
}

func (c *SecurityEvents) CredentialRevokedUse(credentialRef string) string {
	return c.body("auth.revoked_credential_presented", "credential", &credentialRef, "")
}

func (c *SecurityEvents) body(name, purpose string, ref *string, action string) string {
	if c == nil || (ref != nil && len(c.key) != 32) {
		return ""
	}
	e := map[string]any{"schema_version": 1, "name": name, "event_id": newEventID(), "occurred_at": time.Now().UTC().Format(time.RFC3339Nano)}
	if ref != nil {
		if !securityOpaque.MatchString(*ref) {
			return ""
		}
		mac := hmac.New(sha256.New, c.key)
		mac.Write([]byte(strings.Join([]string{"debugbundle.security.v1", strconv.Itoa(c.version), purpose, c.tenant, *ref}, "\x00")))
		e[purpose+"_ref"] = map[string]any{"key_version": c.version, "digest": hex.EncodeToString(mac.Sum(nil))}
	}
	if action != "" {
		e["action"] = action
	}
	body, err := json.Marshal(map[string]any{"events": []any{e}})
	if err != nil {
		return ""
	}
	return string(body)
}
