package analyzer

import (
	"context"
	"strings"
	"testing"

	"github.com/brightcolor/sender-report/internal/model"
)

// Only a signature that passed can align. The receiver names the passing domains
// in its Authentication-Results line.
func TestDKIMAlignmentUsesThePassingDomains(t *testing.T) {
	raw := strings.Join([]string{
		"Authentication-Results: mx.example.test; spf=none smtp.mailfrom=esp.invalid; dkim=pass header.d=esp.invalid; dmarc=fail header.from=kunde.invalid",
		"DKIM-Signature: v=1; a=rsa-sha256; d=kunde.invalid; s=s; bh=x; b=y",
		"DKIM-Signature: v=1; a=rsa-sha256; d=esp.invalid; s=s; bh=x; b=y",
		"From: a@kunde.invalid",
		"Subject: s",
		"",
		"Hallo",
	}, "\r\n")
	report := New(Options{}).Analyze(context.Background(), Input{
		Message:    model.Message{SMTPFrom: "b@esp.invalid", HELO: "mail.esp.invalid", RemoteIP: "203.0.113.10", RawSource: raw},
		SMTPDomain: "example.test",
	})
	for _, c := range report.Checks {
		if c.ID == "dkim_alignment" {
			if c.Status == "pass" {
				t.Errorf("the failed signature of the From domain counted as aligned: %s", c.Summary)
			}
			return
		}
	}
	t.Fatal("no dkim_alignment check")
}
