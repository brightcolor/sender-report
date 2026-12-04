package smtp

import (
	"bufio"
	"context"
	"strings"
	"testing"
	"time"
)

// Bounces and automatic replies use the empty sender MAIL FROM:<> (RFC 5321 §4.5.5).
func TestNullSenderIsAccepted(t *testing.T) {
	got := make(chan ReceivedMail, 1)
	s := testServer()
	s.HandleMail = func(_ context.Context, m ReceivedMail) error {
		got <- m
		return nil
	}
	tc := dialText(t, s)
	for _, step := range []struct {
		line string
		code int
	}{
		{"EHLO client.example.org", 250},
		{"MAIL FROM:<> BODY=8BITMIME", 250},
		{"RCPT TO:<x@mx.sender.test>", 250},
		{"DATA", 354},
	} {
		if code, msg := command(t, tc, step.line); code != step.code {
			t.Fatalf("%q: %d %s, want %d", step.line, code, msg, step.code)
		}
	}
	if code, msg := command(t, tc, "Subject: bounce\r\n\r\nzurueck\r\n."); code != 250 {
		t.Fatalf("end of data: %d %s", code, msg)
	}
	select {
	case m := <-got:
		if m.MailFrom != "" {
			t.Errorf("MailFrom = %q, want empty", m.MailFrom)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no message reached the handler")
	}
	// The transaction is over: DATA needs a new MAIL command.
	if code, msg := command(t, tc, "DATA"); code != 503 {
		t.Errorf("DATA without a new MAIL: %d %s, want 503", code, msg)
	}
	command(t, tc, "QUIT")
}

func TestMailWithoutAddressIsRefused(t *testing.T) {
	tc := dialText(t, testServer())
	command(t, tc, "EHLO client.example.org")
	for _, line := range []string{"MAIL FROM:", "MAIL FROM: BODY=8BITMIME"} {
		code, msg := command(t, tc, line)
		if code != 501 || !strings.Contains(msg, "MAIL FROM:<>") {
			t.Errorf("%q: %d %s, want 501 naming the empty form", line, code, msg)
		}
	}
	command(t, tc, "QUIT")
}

// An oversized message gets exactly one reply, and its remaining lines are no commands.
func TestOversizedMessageIsDiscardedUpToItsEnd(t *testing.T) {
	called := false
	s := testServer()
	s.MaxMessageBytes = 64
	s.HandleMail = func(context.Context, ReceivedMail) error { called = true; return nil }
	tc := dialText(t, s)
	command(t, tc, "EHLO client.example.org")
	command(t, tc, "MAIL FROM:<a@example.org>")
	command(t, tc, "RCPT TO:<x@mx.sender.test>")
	command(t, tc, "DATA")
	body := strings.Repeat("x", 100) + "\r\nQUIT\r\n" + strings.Repeat("y", 9000) + "\r\nRCPT TO:<z@mx.sender.test>\r\n."
	code, msg := command(t, tc, body)
	if code != 552 || !strings.Contains(msg, "64") {
		t.Fatalf("end of oversized data: %d %s, want 552 naming the limit", code, msg)
	}
	if code, msg := command(t, tc, "NOOP"); code != 250 {
		t.Fatalf("next command: %d %s, want 250", code, msg)
	}
	command(t, tc, "QUIT")
	if called {
		t.Error("an oversized message reached the handler")
	}
}

// A line longer than the read buffer keeps its bytes, and a dot at a buffer
// boundary is no end marker.
func TestReadDataLongLines(t *testing.T) {
	long := strings.Repeat("a", 16) + ".\r\n"
	input := long + "..stuffed\r\n.\r\n"
	data, err := readData(bufio.NewReaderSize(strings.NewReader(input), 16), 1024)
	if err != nil {
		t.Fatalf("readData: %v", err)
	}
	if want := long + ".stuffed\r\n"; string(data) != want {
		t.Fatalf("got %q, want %q", data, want)
	}
}
