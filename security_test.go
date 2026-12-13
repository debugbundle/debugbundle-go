package debugbundle

import (
	"fmt"
	"strings"
	"testing"
)

func TestSecurityDecisions(t *testing.T) {
	c := Security(strings.Repeat("2", 64), 1, "acme")
	for _, format := range []string{"%v", "%+v", "%#v"} {
		if got := fmt.Sprintf(format, c); strings.Contains(got, "acme") || strings.Contains(got, "34 34") {
			t.Fatal("formatting the encoder exposed private fields")
		}
	}
	if !strings.Contains(c.FrameworkDecision("account_locked"), "framework.decision") || c.FrameworkDecision("other") != "" {
		t.Fatal("unsafe framework action")
	}
	body := c.SignInFailed("opaque-7")
	if strings.Contains(body, "opaque-7") || !strings.Contains(body, "384daec88bf9ab16f35e05ca7b50954529d67e194db4d0cf6458c12c045a0da5") || strings.Contains(c.SignInFailed(), "account_ref") || c.AccessDenied("actor", "other") != "" || c.AccessDenied("actor", "data_export") == "" || c.CredentialRevokedUse("id") == "" || c.SignInFailed("person@example.org") != "" {
		t.Fatal("invalid security decision")
	}
	fw := SecurityFramework()
	if !strings.Contains(fw.FrameworkDecision("csrf_rejected"), "framework.decision") || fw.SignInFailed() == "" || fw.SignInFailed("opaque-7") != "" || fw.AccessDenied("actor", "data_export") != "" {
		t.Fatal("invalid identity-free security encoder")
	}
	var nilClient *SecurityEvents
	if nilClient.FrameworkDecision("account_locked") != "" || Security("BAD", 0, "acme") != nil || Security(strings.Repeat("2", 64), 65536, "acme") != nil {
		t.Fatal("boundary validation failed")
	}
}
