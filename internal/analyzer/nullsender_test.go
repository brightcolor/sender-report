package analyzer

import (
	"context"
	"strings"
	"testing"

	"github.com/brightcolor/sender-report/internal/model"
)

// A bounce has an empty envelope sender. That is what the standard asks for, so
// the checks that compare the envelope sender must not take points for it.
func TestNullSenderCostsNoPoints(t *testing.T) {
	raw := strings.Join([]string{
		"Return-Path: <>",
		"From: Mailer-Daemon <mailer-daemon@example.invalid>",
		"To: test@example.test",
		"Subject: Unzustellbar",
		"List-ID: <liste.example.invalid>",
		"Message-ID: <abc@example.invalid>",
		"",
		"Die Nachricht konnte nicht zugestellt werden.",
	}, "\r\n")
	report := New(Options{}).Analyze(context.Background(), Input{
		Message:    model.Message{SMTPFrom: "", HELO: "mail.example.invalid", RemoteIP: "203.0.113.10", RawSource: raw},
		SMTPDomain: "example.test",
	})
	seen := 0
	for _, c := range report.Checks {
		switch c.ID {
		case "from_alignment", "return_path", "envelope_mx":
			seen++
			if c.Status != "info" || c.ScoreDelta != 0 {
				t.Errorf("%s: status %s, delta %v, summary %q", c.ID, c.Status, c.ScoreDelta, c.Summary)
			}
			if !strings.Contains(c.Summary, "<>") || !strings.Contains(c.SummaryEN, "<>") {
				t.Errorf("%s does not explain the empty sender: %q / %q", c.ID, c.Summary, c.SummaryEN)
			}
		}
	}
	if seen != 3 {
		t.Errorf("expected from_alignment, return_path and envelope_mx, saw %d of them", seen)
	}
}
