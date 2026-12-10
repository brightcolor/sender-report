package analyzer

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/brightcolor/sender-report/internal/model"
)

// slowSpamd antwortet erst nach der angegebenen Verzögerung.
func slowSpamd(t *testing.T, delay time.Duration) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = bufio.NewReader(c).ReadString('\n')
				time.Sleep(delay)
				_, _ = io.WriteString(c, "SPAMD/1.1 0 EX_OK\r\nSpam: False ; 0.0 / 5.0\r\n\r\n")
			}()
		}
	}()
	return ln.Addr().String()
}

// SPAMASSASSIN_TIMEOUT bestimmt, wie lange auf spamd gewartet wird.
func TestSpamAssassinTimeoutDecidesHowLongToWait(t *testing.T) {
	addr := slowSpamd(t, 400*time.Millisecond)
	raw := "Subject: x\r\n\r\nHallo\r\n"

	res := spamAssassinHeuristic(context.Background(), addr, raw, 0.9, 100*time.Millisecond)
	if res.Status != "info" || !strings.Contains(res.Summary, "nicht rechtzeitig") || !strings.Contains(res.Summary, "100ms") {
		t.Errorf("Befund bei Überschreitung: %q %q, erwartet info mit „nicht rechtzeitig“ und dem Zeitlimit", res.Status, res.Summary)
	}
	if !strings.Contains(res.Suggestion, "SPAMASSASSIN_TIMEOUT") {
		t.Errorf("Empfehlung nennt die Einstellung nicht: %q", res.Suggestion)
	}

	res = spamAssassinHeuristic(context.Background(), addr, raw, 0.9, 3*time.Second)
	if res.Status != "pass" {
		t.Errorf("Mit längerem Zeitlimit: %q %q, erwartet pass", res.Status, res.Summary)
	}
}

// RSPAMD_TIMEOUT bestimmt, wie lange auf Rspamd gewartet wird.
func TestRspamdTimeoutDecidesHowLongToWait(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(400 * time.Millisecond)
		_, _ = io.WriteString(w, `{"score":0,"required_score":15,"action":"no action","symbols":{}}`)
	}))
	t.Cleanup(srv.Close)
	msg := model.Message{RawSource: "Subject: x\r\n\r\nHallo\r\n"}

	res := rspamdHeuristic(context.Background(), srv.URL, "", msg, 100*time.Millisecond)
	if res.Status != "info" || !strings.Contains(res.Summary, "nicht rechtzeitig") || !strings.Contains(res.Summary, "100ms") {
		t.Errorf("Befund bei Überschreitung: %q %q, erwartet info mit „nicht rechtzeitig“ und dem Zeitlimit", res.Status, res.Summary)
	}
	if !strings.Contains(res.Suggestion, "RSPAMD_TIMEOUT") {
		t.Errorf("Empfehlung nennt die Einstellung nicht: %q", res.Suggestion)
	}

	res = rspamdHeuristic(context.Background(), srv.URL, "", msg, 3*time.Second)
	if strings.Contains(res.Summary, "nicht rechtzeitig") {
		t.Errorf("Mit längerem Zeitlimit trotzdem abgebrochen: %q", res.Summary)
	}
}
