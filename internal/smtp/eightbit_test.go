package smtp

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"io"
	"log"
	"net"
	netsmtp "net/smtp"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/emersion/go-msgauth/dkim"
)

// startSession serves exactly one connection with s and returns its address.
func startSession(t *testing.T, s *Server) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	if s.Logger == nil {
		s.Logger = log.New(io.Discard, "", 0)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		s.handleConn(context.Background(), conn)
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("SMTP session did not end")
		}
	})
	return ln.Addr().String()
}

// dialText opens a raw session and consumes the greeting.
func dialText(t *testing.T, s *Server) *textproto.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", startSession(t, s))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	tc := textproto.NewConn(conn)
	t.Cleanup(func() { _ = tc.Close() })
	if _, _, err := tc.ReadResponse(220); err != nil {
		t.Fatalf("greeting: %v", err)
	}
	return tc
}

// command sends one line and returns the reply code and text.
func command(t *testing.T, tc *textproto.Conn, line string) (int, string) {
	t.Helper()
	if err := tc.PrintfLine("%s", line); err != nil {
		t.Fatalf("send %q: %v", line, err)
	}
	code, msg, err := tc.ReadResponse(0)
	if err != nil {
		t.Fatalf("reply to %q: %v", line, err)
	}
	return code, msg
}

func testServer() *Server {
	return &Server{Domain: "mx.sender.test", MaxMessageBytes: 1 << 20}
}

func TestEHLOAnnounces8BITMIME(t *testing.T) {
	tc := dialText(t, testServer())
	code, msg := command(t, tc, "EHLO client.example.org")
	if code != 250 {
		t.Fatalf("EHLO: %d %s", code, msg)
	}
	found := false
	for _, line := range strings.Split(msg, "\n") {
		if line == "8BITMIME" {
			found = true
		}
	}
	if !found {
		t.Fatalf("EHLO does not announce 8BITMIME: %q", msg)
	}
	command(t, tc, "QUIT")
}

func TestMailFromBodyParameter(t *testing.T) {
	cases := []struct {
		line string
		code int
	}{
		{"MAIL FROM:<a@example.org>", 250},
		{"MAIL FROM:<a@example.org> BODY=8BITMIME", 250},
		{"MAIL FROM:<a@example.org> BODY=7BIT", 250},
		{"mail from:<a@example.org> body=8bitmime", 250},
		{"MAIL FROM:<a@example.org> SIZE=120 BODY=8BITMIME", 250},
		{"MAIL FROM: a@example.org BODY=8BITMIME", 250},
		{"MAIL FROM:<a@example.org> BODY=BINARYMIME", 501},
		{"MAIL FROM:<a@example.org> BODY=", 501},
		{"MAIL FROM:<a@example.org> BODY", 501},
		{"MAIL FROM:<a@example.org> SIZE=120 BODY=9BIT", 501},
	}
	for _, tc := range cases {
		t.Run(tc.line, func(t *testing.T) {
			conn := dialText(t, testServer())
			command(t, conn, "EHLO client.example.org")
			code, msg := command(t, conn, tc.line)
			if code != tc.code {
				t.Fatalf("%q: got %d %s, want %d", tc.line, code, msg, tc.code)
			}
			if tc.code == 501 {
				for _, want := range []string{"5.5.4", "BODY=8BITMIME", "BODY=7BIT"} {
					if !strings.Contains(msg, want) {
						t.Errorf("reply does not name %q: %q", want, msg)
					}
				}
				// A rejected MAIL command opens no transaction.
				command(t, conn, "RCPT TO:<x@mx.sender.test>")
				if code, msg := command(t, conn, "DATA"); code != 503 {
					t.Errorf("DATA after rejected MAIL: %d %s, want 503", code, msg)
				}
			}
			command(t, conn, "QUIT")
		})
	}
}

// A DKIM signed message with 8-bit text has to reach the handler exactly as the
// sender signed it, so that the body hash still matches.
func TestEightBitDKIMMessageArrivesByteForByte(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("key: %v", err)
	}
	pub, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("public key: %v", err)
	}
	record := "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(pub)

	cases := []struct {
		name, charset, body string
	}{
		{"UTF-8", "utf-8", "Grüße aus Lübeck: ä ö ü ß €\r\n.Zeile mit Punkt am Anfang\r\n..zwei Punkte\r\n"},
		// "Grüße" in ISO-8859-1: single bytes above 127 that are no valid UTF-8.
		{"ISO-8859-1", "iso-8859-1", "Gr\xfc\xdfe aus L\xfcbeck\r\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			unsigned := "From: sender@example.org\r\n" +
				"To: x@mx.sender.test\r\n" +
				"Subject: 8bit\r\n" +
				"MIME-Version: 1.0\r\n" +
				"Content-Type: text/plain; charset=" + tc.charset + "\r\n" +
				"Content-Transfer-Encoding: 8bit\r\n" +
				"\r\n" + tc.body
			var signed bytes.Buffer
			if err := dkim.Sign(&signed, strings.NewReader(unsigned), &dkim.SignOptions{
				Domain: "example.org", Selector: "s1", Signer: key, Hash: crypto.SHA256,
			}); err != nil {
				t.Fatalf("sign: %v", err)
			}

			got := make(chan []byte, 1)
			s := testServer()
			s.HandleMail = func(_ context.Context, m ReceivedMail) error {
				got <- m.Data
				return nil
			}
			client, err := netsmtp.Dial(startSession(t, s))
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer client.Close()
			if err := client.Hello("client.example.org"); err != nil {
				t.Fatalf("EHLO: %v", err)
			}
			if ok, _ := client.Extension("8BITMIME"); !ok {
				t.Fatal("the server does not offer 8BITMIME, a sender would re-encode the signed body")
			}
			// net/smtp appends BODY=8BITMIME when the server offers the extension.
			if err := client.Mail("sender@example.org"); err != nil {
				t.Fatalf("MAIL: %v", err)
			}
			if err := client.Rcpt("x@mx.sender.test"); err != nil {
				t.Fatalf("RCPT: %v", err)
			}
			w, err := client.Data()
			if err != nil {
				t.Fatalf("DATA: %v", err)
			}
			if _, err := w.Write(signed.Bytes()); err != nil {
				t.Fatalf("write: %v", err)
			}
			if err := w.Close(); err != nil {
				t.Fatalf("end of data: %v", err)
			}
			if err := client.Quit(); err != nil {
				t.Fatalf("QUIT: %v", err)
			}

			var data []byte
			select {
			case data = <-got:
			case <-time.After(5 * time.Second):
				t.Fatal("no message reached the handler")
			}
			if !bytes.Equal(data, signed.Bytes()) {
				t.Fatalf("message changed on the way:\n got %q\nwant %q", data, signed.Bytes())
			}
			verifications, err := dkim.VerifyWithOptions(bytes.NewReader(data), &dkim.VerifyOptions{
				LookupTXT: func(string) ([]string, error) { return []string{record}, nil },
			})
			if err != nil || len(verifications) != 1 || verifications[0].Err != nil {
				t.Fatalf("DKIM verification failed: %v %+v", err, verifications)
			}
		})
	}
}
