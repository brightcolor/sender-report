package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/brightcolor/sender-report/internal/db"
	"github.com/brightcolor/sender-report/internal/model"
	"github.com/brightcolor/sender-report/internal/sealedbox"
	"github.com/brightcolor/sender-report/internal/smtp"
	"github.com/brightcolor/sender-report/internal/store"
)

// latin1Message carries single bytes above 127 that are no valid UTF-8, as a
// sender using 8BITMIME with ISO-8859-1 delivers them.
const latin1Message = "From: a@example.org\r\nSubject: Test\r\n" +
	"Content-Type: text/plain; charset=iso-8859-1\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" +
	"Gr\xfc\xdfe aus L\xfcbeck\r\n"

const utf8Message = "From: a@example.org\r\nSubject: Test\r\n" +
	"Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" +
	"Grüße aus Lübeck\r\n"

// The receiver headers go in front of the message and come off again for a
// re-check; the 8-bit bytes behind them stay as they arrived.
func TestReceiverHeadersKeepEightBitBytes(t *testing.T) {
	const host = "mx.sender.test"
	rm := smtp.ReceivedMail{RemoteIP: "203.0.113.5", HELO: "mail.example.org", MailFrom: "a@example.org", RcptTo: "x@mx.sender.test"}
	for _, original := range []string{latin1Message, utf8Message} {
		enriched := prependHeaders(original, []string{buildReceivedHeader(host, rm, ""), "X-Sender-Report-DKIM-Detail: none"})
		if !strings.HasSuffix(enriched, original[strings.Index(original, "From:"):]) {
			t.Errorf("prependHeaders changed the message: %q", enriched)
		}
		if clean, _ := stripReceiverHeaders(enriched, host); clean != original {
			t.Errorf("stripReceiverHeaders changed the message:\n got %q\nwant %q", clean, original)
		}
	}
}

func TestStorageKeepsEightBitBytes(t *testing.T) {
	database, err := db.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	defer database.Close()
	st := store.New(database)
	ctx := context.Background()
	mb, err := st.CreateMailbox(ctx, "tok8bit", "tok8bit@mx.sender.test", "", "127.0.0.1", time.Hour)
	if err != nil {
		t.Fatalf("mailbox: %v", err)
	}
	saved, err := st.SaveMessage(ctx, model.Message{
		MailboxID: mb.ID, RCPTTo: mb.Address, ReceivedAt: time.Now().UTC(),
		RawSource: latin1Message, HeaderBlock: "From: a@example.org", Subject: "Test", SizeBytes: int64(len(latin1Message)),
	})
	if err != nil {
		t.Fatalf("save: %v", err)
	}
	got, err := st.GetMessage(ctx, saved.ID)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got.RawSource != latin1Message {
		t.Errorf("stored source changed:\n got %q\nwant %q", got.RawSource, latin1Message)
	}
}

// openPayload decrypts a sealed payload the way the browser does.
func openPayload(t *testing.T, sealed string, secret []byte) map[string]any {
	t.Helper()
	blob, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil {
		t.Fatalf("base64: %v", err)
	}
	plain, err := sealedbox.Open(blob, secret)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !utf8.Valid(plain) {
		t.Fatal("the payload is no valid UTF-8, the browser could not read it")
	}
	var out map[string]any
	if err := json.Unmarshal(plain, &out); err != nil {
		t.Fatalf("json: %v", err)
	}
	return out
}

// JSON holds text only, so a source with bytes outside UTF-8 travels in
// raw_source_b64 next to the readable raw_source.
func TestEncryptedPayloadKeepsEightBitBytes(t *testing.T) {
	keys, err := sealedbox.GenerateKeyPair()
	if err != nil {
		t.Fatalf("keys: %v", err)
	}

	sealed, err := buildEncryptedPayload(latin1Message, "h", "s", model.Message{}, model.AnalysisReport{}, keys.Public[:])
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	payload := openPayload(t, sealed, keys.Secret[:])
	b64, _ := payload["raw_source_b64"].(string)
	exact, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || string(exact) != latin1Message {
		t.Errorf("raw_source_b64 does not hold the exact bytes: %v %q", err, exact)
	}
	if view, _ := payload["raw_source"].(string); !strings.Contains(view, "beck") {
		t.Errorf("raw_source stays readable: %q", view)
	}

	sealed, err = buildEncryptedPayload(utf8Message, "h", "s", model.Message{}, model.AnalysisReport{}, keys.Public[:])
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	payload = openPayload(t, sealed, keys.Secret[:])
	if payload["raw_source"] != utf8Message {
		t.Errorf("UTF-8 source changed: %q", payload["raw_source"])
	}
	if _, ok := payload["raw_source_b64"]; ok {
		t.Error("a UTF-8 source needs no raw_source_b64")
	}
}
