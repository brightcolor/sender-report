package analyzer

import (
	"context"
	"testing"

	"github.com/brightcolor/sender-report/internal/model"
)

// bounce.example.org and news.example.org belong to the same organisation, the
// same rule spf_alignment applies.
func TestFromAlignmentAcceptsSiblingSubdomains(t *testing.T) {
	for envelope, want := range map[string]string{
		"b@bounce.example.invalid": "pass",
		"b@example.invalid":        "pass",
		"b@news.example.invalid":   "pass",
		"b@notexample.invalid":     "warn",
	} {
		report := New(Options{}).Analyze(context.Background(), Input{
			Message: model.Message{SMTPFrom: envelope, HELO: "mail.example.invalid", RemoteIP: "203.0.113.10",
				RawSource: "From: a@news.example.invalid\r\nSubject: s\r\n\r\nHallo"},
			SMTPDomain: "example.test",
		})
		for _, c := range report.Checks {
			if c.ID == "from_alignment" && c.Status != want {
				t.Errorf("%s: %s (%s), want %s", envelope, c.Status, c.Summary, want)
			}
		}
	}
}

func TestDisplayNameAcceptsAddressesOfTheSameOrganisation(t *testing.T) {
	for header, want := range map[string]bool{
		`"info@bounce.example.invalid" <a@news.example.invalid>`: false,
		`"info@notexample.invalid" <a@news.example.invalid>`:     true,
	} {
		report := New(Options{}).Analyze(context.Background(), Input{
			Message:    model.Message{SMTPFrom: "a@news.example.invalid", RawSource: "From: " + header + "\r\nSubject: s\r\n\r\nHallo"},
			SMTPDomain: "example.test",
		})
		for _, c := range report.Checks {
			if c.ID == "display_name" && (c.Status == "warn") != want {
				t.Errorf("%s: %s (%s)", header, c.Status, c.Summary)
			}
		}
	}
}
