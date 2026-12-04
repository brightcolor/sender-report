package main

import (
	"net/mail"
	"strings"
	"testing"

	"github.com/brightcolor/sender-report/internal/smtp"
)

// The final delivery writes Return-Path (RFC 5321 §4.4). Without it the report
// told bulk senders that the header was missing.
func TestReturnPathIsWrittenAndRemovedAgain(t *testing.T) {
	const host = "mx.sender.test"
	original := "Return-Path: <forged@example.net>\r\nFrom: a@example.org\r\nSubject: s\r\n\r\nHallo\r\n"
	for _, tc := range []struct{ mailFrom, want string }{
		{"bounce@example.org", "<bounce@example.org>"},
		{"", "<>"},
		{"a<b>\r\nX-Evil: 1@example.org", "<abX-Evil: 1@example.org>"},
	} {
		rm := smtp.ReceivedMail{RemoteIP: "203.0.113.5", HELO: "mail.example.org", MailFrom: tc.mailFrom, RcptTo: "x@" + host}
		enriched := prependHeaders(original, []string{buildReturnPathHeader(rm.MailFrom), buildReceivedHeader(host, rm, "")})
		msg, err := mail.ReadMessage(strings.NewReader(enriched))
		if err != nil {
			t.Fatalf("%q: %v", tc.mailFrom, err)
		}
		if got := msg.Header.Get("Return-Path"); got != tc.want {
			t.Errorf("%q: Return-Path = %q, want %q", tc.mailFrom, got, tc.want)
		}
		if msg.Header.Get("X-Evil") != "" {
			t.Errorf("%q broke out of the header", tc.mailFrom)
		}
		// A recheck removes our line and keeps the one the sender brought.
		if clean, _ := stripReceiverHeaders(enriched, host); clean != original {
			t.Errorf("%q: recheck changed the message:\n got %q\nwant %q", tc.mailFrom, clean, original)
		}
	}
}
