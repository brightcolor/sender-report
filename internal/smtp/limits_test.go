package smtp

import (
	"strings"
	"testing"
)

func TestOverlongCommandLineIsRefused(t *testing.T) {
	s := testServer()
	s.MaxCommandLength = 512
	tc := dialText(t, s)
	command(t, tc, "EHLO client.example.org")
	code, msg := command(t, tc, "NOOP "+strings.Repeat("x", 9000))
	if code != 500 || !strings.Contains(msg, "512") {
		t.Fatalf("overlong line: %d %s, want 500 naming the limit", code, msg)
	}
	if code, msg := command(t, tc, "NOOP"); code != 250 {
		t.Fatalf("next command: %d %s", code, msg)
	}
	command(t, tc, "QUIT")
}

func TestRecipientLimit(t *testing.T) {
	s := testServer()
	s.MaxRecipients = 2
	tc := dialText(t, s)
	command(t, tc, "EHLO client.example.org")
	command(t, tc, "MAIL FROM:<a@example.org>")
	for _, want := range []int{250, 250, 452} {
		if code, msg := command(t, tc, "RCPT TO:<x@mx.sender.test>"); code != want {
			t.Fatalf("RCPT: %d %s, want %d", code, msg, want)
		}
	}
	command(t, tc, "RSET")
	command(t, tc, "MAIL FROM:<a@example.org>")
	if code, msg := command(t, tc, "RCPT TO:<x@mx.sender.test>"); code != 250 {
		t.Fatalf("after RSET: %d %s", code, msg)
	}
	command(t, tc, "QUIT")
}
