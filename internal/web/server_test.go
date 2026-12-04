//go:build cgo
// +build cgo

package web

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/brightcolor/sender-report/internal/config"
	"github.com/brightcolor/sender-report/internal/db"
	"github.com/brightcolor/sender-report/internal/model"
	"github.com/brightcolor/sender-report/internal/ratelimit"
	"github.com/brightcolor/sender-report/internal/store"
)

func TestReportUsesTokenURLAndInlineRawAccordion(t *testing.T) {
	restoreWD := chdirToRepoRoot(t)
	defer restoreWD()

	srv, st, mb, msg, rep := prepareWebTestFixture(t)
	h := srv.Handler()

	msgRef := messageReference(mb.Token, msg.ID)
	req := httptest.NewRequest(http.MethodGet, "/report/"+mb.Token+"?msg="+msgRef, nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	body := rr.Body.String()
	if !strings.Contains(body, "rawAccordion") {
		t.Fatalf("expected inline raw accordion in report page")
	}
	if !strings.Contains(body, "Plaintext-Ansicht") || !strings.Contains(body, "HTML Quelltext") {
		t.Fatalf("expected plaintext/html sections in report page")
	}
	if !strings.Contains(body, msg.HeaderBlock) {
		t.Fatalf("expected header block in report page")
	}
	if !strings.Contains(body, msg.RawSource) {
		t.Fatalf("expected raw source in report page")
	}

	req = httptest.NewRequest(http.MethodGet, "/raw/"+mb.Token+"/"+msgRef+"/headers", nil)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK || !strings.Contains(rr.Body.String(), "Subject: Demo") {
		t.Fatalf("expected tokenized raw header download, code=%d body=%q", rr.Code, rr.Body.String())
	}

	// Numeric report IDs should no longer be directly routable.
	req = httptest.NewRequest(http.MethodGet, "/report/"+itoa(rep.ID), nil)
	rr = httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for numeric report URL, got %d", rr.Code)
	}

	_ = st
}

// TestHomeRendersWithoutServerSideMailbox verifies that since Phase 2 the home
// page no longer creates a mailbox server-side or sets a mailbox cookie.
// Mailbox creation is now delegated to the browser (client-side crypto).
func TestHomeRendersWithoutServerSideMailbox(t *testing.T) {
	restoreWD := chdirToRepoRoot(t)
	defer restoreWD()

	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "home.db")
	sqlDB, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })

	st := store.New(sqlDB)
	cfg := config.Config{
		AppName:              "Sender-Report",
		PublicBaseURL:        "http://localhost:8080",
		SMTPDomain:           "example.test",
		MailboxTTL:           time.Hour,
		MaxActivePerIP:       100,
		MaxActiveGlobal:      1000,
		WebRateLimitPerMin:   1000,
		WebBurstPer10Sec:     1000,
		SMTPRateLimitPerHour: 1000,
	}
	srv, err := New(cfg, st, nil, nil)
	if err != nil {
		t.Fatalf("new web server: %v", err)
	}
	h := srv.Handler()

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "203.0.113.10:12345"
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("home request expected 200, got %d", rr.Code)
	}
	// Phase 2: no server-side mailbox creation, so no mailbox cookie is set.
	for _, c := range rr.Result().Cookies() {
		if c.Name == "sr_mailbox" {
			t.Fatalf("unexpected mailbox cookie on home response (Phase 2 uses client-side creation)")
		}
	}
}

func TestCreateMailboxJSONReturnsNewAddressWithoutRedirect(t *testing.T) {
	restoreWD := chdirToRepoRoot(t)
	defer restoreWD()

	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "create-json.db")
	sqlDB, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })

	st := store.New(sqlDB)
	cfg := config.Config{
		AppName:              "Sender-Report",
		PublicBaseURL:        "http://localhost:8080",
		SMTPDomain:           "example.test",
		MailboxTTL:           time.Hour,
		MaxActivePerIP:       100,
		MaxActiveGlobal:      1000,
		WebRateLimitPerMin:   1000,
		WebBurstPer10Sec:     1000,
		SMTPRateLimitPerHour: 1000,
	}
	srv, err := New(cfg, st, nil, nil)
	if err != nil {
		t.Fatalf("new web server: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/mailboxes", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	req.RemoteAddr = "203.0.113.10:12345"
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)

	if rr.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d body=%q", rr.Code, rr.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid json payload: %v", err)
	}
	if payload["token"] == "" || payload["address"] == "" || payload["mailbox_url"] == "" {
		t.Fatalf("missing mailbox fields: %#v", payload)
	}
	// Phase 2: JSON API (legacy empty-body path) no longer sets a cookie.
	// Cookie is only set on the form-POST fallback path.
}

func TestMailboxStatusReturnsTokenizedReportPath(t *testing.T) {
	restoreWD := chdirToRepoRoot(t)
	defer restoreWD()

	srv, _, mb, msg, _ := prepareWebTestFixture(t)
	h := srv.Handler()

	req := httptest.NewRequest(http.MethodGet, "/api/mailboxes/"+mb.Token+"/status", nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}

	var payload map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid json payload: %v", err)
	}
	got, _ := payload["latest_report_path"].(string)
	want := "/report/" + mb.Token + "?msg=" + messageReference(mb.Token, msg.ID)
	if got != want {
		t.Fatalf("latest_report_path mismatch: got %q want %q", got, want)
	}
}

func TestReportAPIReturnsJSONForTokenizedMessageRef(t *testing.T) {
	restoreWD := chdirToRepoRoot(t)
	defer restoreWD()

	srv, _, mb, msg, _ := prepareWebTestFixture(t)
	h := srv.Handler()
	msgRef := messageReference(mb.Token, msg.ID)

	req := httptest.NewRequest(http.MethodGet, "/api/reports/"+mb.Token+"/"+msgRef, nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d body=%q", rr.Code, rr.Body.String())
	}
	var payload map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &payload); err != nil {
		t.Fatalf("invalid json payload: %v", err)
	}
	message, ok := payload["message"].(map[string]any)
	if !ok {
		t.Fatalf("expected message object in payload: %#v", payload)
	}
	if message["reference"] != msgRef || message["subject"] != "Demo" {
		t.Fatalf("unexpected message metadata: %#v", message)
	}
	report, ok := payload["report"].(map[string]any)
	if !ok {
		t.Fatalf("expected report object in payload: %#v", payload)
	}
	if report["score_label"] != "Good" {
		t.Fatalf("unexpected report payload: %#v", report)
	}
}

func TestMailboxPageRendersMessageList(t *testing.T) {
	restoreWD := chdirToRepoRoot(t)
	defer restoreWD()

	srv, _, mb, msg, rep := prepareWebTestFixture(t)
	h := srv.Handler()

	req := httptest.NewRequest(http.MethodGet, "/mailbox/"+mb.Token, nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	body := rr.Body.String()
	if !strings.Contains(body, mb.Address) {
		t.Fatalf("expected mailbox address in page")
	}
	if !strings.Contains(body, msg.Subject) {
		t.Fatalf("expected message subject in page")
	}
	msgRef := messageReference(mb.Token, msg.ID)
	if !strings.Contains(body, msgRef) {
		t.Fatalf("expected message reference link in page")
	}
	// The page must state the retention window, because it is no longer the same
	// as the mailbox's own expiry and the reader cannot infer it from the address.
	if !strings.Contains(body, "Reports stay retrievable for 30 days after delivery") {
		t.Fatalf("expected the retention notice in page")
	}
	if strings.Contains(body, "mp-extend") {
		t.Fatalf("extend control should be gone from the mailbox page")
	}
	_ = rep
}

func TestDeleteMailboxAPI(t *testing.T) {
	restoreWD := chdirToRepoRoot(t)
	defer restoreWD()

	srv, st, mb, _, _ := prepareWebTestFixture(t)
	h := srv.Handler()

	req := httptest.NewRequest(http.MethodPost, "/api/mailboxes/"+mb.Token+"/delete", nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200 on delete, got %d body=%q", rr.Code, rr.Body.String())
	}

	// Mailbox should be gone
	if _, err := st.GetMailboxByToken(context.Background(), mb.Token); err == nil {
		t.Fatal("expected mailbox to be deleted, but it still exists")
	}
}

func TestReportScoreHeroClassThreshold(t *testing.T) {
	restoreWD := chdirToRepoRoot(t)
	defer restoreWD()

	srv, _, mb, msg, _ := prepareWebTestFixture(t)
	h := srv.Handler()

	msgRef := messageReference(mb.Token, msg.ID)
	req := httptest.NewRequest(http.MethodGet, "/report/"+mb.Token+"?msg="+msgRef, nil)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	body := rr.Body.String()
	// fixture score is 8.8 which is ≥7.5 → "pass"
	if !strings.Contains(body, "status-pass") {
		t.Fatalf("expected status-pass class for score 8.8 (≥7.5), got body length %d", len(body))
	}
}

// TestPlacementTestAnswersOnlyForItsMailbox starts a placement test for one
// mailbox and asks for it through that mailbox and through another one. Both
// routes answer only for the mailbox that started the test.
func TestPlacementTestAnswersOnlyForItsMailbox(t *testing.T) {
	restoreWD := chdirToRepoRoot(t)
	defer restoreWD()

	srv, st, mb, _, _ := prepareWebTestFixture(t)
	ctx := context.Background()
	other, err := st.CreateMailbox(ctx, "q7wd2m4xp", "q7wd2m4xp@example.test", "", "127.0.0.1", time.Hour)
	if err != nil {
		t.Fatalf("create second mailbox: %v", err)
	}
	const ptToken = "a1b2c3"
	if err := st.CreatePlacementTest(ctx, mb.ID, ptToken, nil, time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("create placement test: %v", err)
	}

	// The events route streams until the test ends; the deadline closes the
	// stream, so a route that answers with it still returns its status here.
	status := func(path string) int {
		reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		req := httptest.NewRequest(http.MethodGet, path, nil).WithContext(reqCtx)
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr.Code
	}
	if got := status("/api/mailboxes/" + mb.Token + "/ipt/" + ptToken); got != http.StatusOK {
		t.Errorf("result through its own mailbox: status %d, want 200", got)
	}
	if got := status("/api/mailboxes/" + other.Token + "/ipt/" + ptToken); got != http.StatusNotFound {
		t.Errorf("result through another mailbox: status %d, want 404", got)
	}
	if got := status("/api/mailboxes/" + other.Token + "/ipt/" + ptToken + "/events"); got != http.StatusNotFound {
		t.Errorf("events through another mailbox: status %d, want 404", got)
	}
}

// TestReportScriptDataIsJSONEncoded renders a report whose message carries
// markup characters. html/template writes the values into the page script as
// JSON, with <, > and & as unicode escapes.
func TestReportScriptDataIsJSONEncoded(t *testing.T) {
	restoreWD := chdirToRepoRoot(t)
	defer restoreWD()

	srv, st, mb, _, _ := prepareWebTestFixture(t)
	ctx := context.Background()
	msg, err := st.SaveMessage(ctx, model.Message{
		MailboxID:   mb.ID,
		SMTPFrom:    "news@example.org",
		RCPTTo:      mb.Address,
		RemoteIP:    "203.0.113.20",
		HELO:        "mx.example.org",
		ReceivedAt:  time.Date(2026, 10, 1, 12, 0, 0, 0, time.UTC),
		RawSource:   "Subject: Angebot <b>Herbst</b> & mehr\r\n\r\n<p>Hallo</p>",
		HeaderBlock: "Subject: Angebot <b>Herbst</b> & mehr",
		Subject:     "Angebot <b>Herbst</b> & mehr",
		SizeBytes:   64,
	})
	if err != nil {
		t.Fatalf("save message: %v", err)
	}
	if _, err := st.SaveReport(ctx, model.AnalysisReport{
		MessageID: msg.ID,
		CreatedAt: time.Now().UTC(),
		Score:     8.1,
		Checks:    []model.CheckResult{{ID: "spf", Name: "SPF", Status: "pass", Summary: "ok"}},
	}); err != nil {
		t.Fatalf("save report: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/report/"+mb.Token+"?msg="+messageReference(mb.Token, msg.ID), nil)
	req.Header.Set("Accept-Language", "en")
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	body := rr.Body.String()
	scriptLine := func(prefix string) string {
		for _, line := range strings.Split(body, "\n") {
			if line = strings.TrimSpace(line); strings.HasPrefix(line, prefix) {
				return line
			}
		}
		return ""
	}
	// encoding/json writes <, > and & as unicode escapes, like html/template
	// in a script.
	subject, _ := json.Marshal(msg.Subject)
	rawSource, _ := json.Marshal(msg.RawSource)
	for prefix, want := range map[string]string{
		"var LANG =":      `var LANG = "en";`,
		"subject:":        `subject:    ` + string(subject) + `,`,
		"receivedAt:":     `receivedAt: "2026-10-01T12:00:00Z"`,
		"var rawSource =": `var rawSource = ` + string(rawSource) + `;`,
	} {
		got := scriptLine(prefix)
		if got != want {
			t.Errorf("script line %q, want %q", got, want)
		}
		if strings.ContainsAny(got, "<>&") {
			t.Errorf("script line %q carries markup characters as they are", got)
		}
	}
	if labels := scriptLine("window.__mpTechLabels ="); !strings.Contains(labels, `"remote_ip":"Sending IP"`) {
		t.Errorf("caption table %q lacks the English caption", labels)
	}
}

// TestFormFallbackSetsTheConfiguredMailboxCookie creates a mailbox through
// the form fallback with cookie settings other than the defaults.
func TestFormFallbackSetsTheConfiguredMailboxCookie(t *testing.T) {
	restoreWD := chdirToRepoRoot(t)
	defer restoreWD()

	sqlDB, err := db.Open(filepath.Join(t.TempDir(), "form.db"))
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })
	cfg := config.Config{
		AppName:            "Sender-Report",
		PublicBaseURL:      "https://sender.example",
		SMTPDomain:         "example.test",
		MailboxTTL:         time.Hour,
		MaxActivePerIP:     100,
		MaxActiveGlobal:    1000,
		WebRateLimitPerMin: 1000,
		WebBurstPer10Sec:   1000,
		CookieSecure:       "auto",
		LangCookieName:     "ui_language",
		LangCookieDays:     30,
		MailboxCookieName:  "box_token",
	}
	srv, err := New(cfg, store.New(sqlDB), nil, nil)
	if err != nil {
		t.Fatalf("new web server: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/api/mailboxes", strings.NewReader(""))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "203.0.113.10:12345"
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)

	if rr.Code != http.StatusSeeOther {
		t.Fatalf("expected 303, got %d body=%q", rr.Code, rr.Body.String())
	}
	var got *http.Cookie
	for _, c := range rr.Result().Cookies() {
		if c.Name == "box_token" {
			got = c
		}
	}
	if got == nil {
		t.Fatalf("no box_token cookie among %v", rr.Result().Cookies())
	}
	if got.Value == "" || got.MaxAge <= 0 || !got.HttpOnly || !got.Secure || got.SameSite != http.SameSiteLaxMode {
		t.Errorf("cookie %+v, want a token with lifetime, HttpOnly, Secure (https public URL) and SameSite=Lax", got)
	}
}

func prepareWebTestFixture(t *testing.T) (*Server, *store.Store, model.Mailbox, model.Message, model.AnalysisReport) {
	t.Helper()

	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "test.db")
	sqlDB, err := db.Open(dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = sqlDB.Close() })

	st := store.New(sqlDB)
	ctx := context.Background()

	mb, err := st.CreateMailbox(ctx, "rk3ee85g6", "rk3ee85g6@example.test", "", "127.0.0.1", time.Hour)
	if err != nil {
		t.Fatalf("create mailbox: %v", err)
	}

	msg, err := st.SaveMessage(ctx, model.Message{
		MailboxID:   mb.ID,
		SMTPFrom:    "sender@example.org",
		RCPTTo:      mb.Address,
		RemoteIP:    "203.0.113.20",
		HELO:        "mx.example.org",
		ReceivedAt:  time.Now().UTC(),
		RawSource:   "From: sender@example.org\r\nSubject: Demo\r\n\r\nHello world",
		HeaderBlock: "From: sender@example.org\r\nSubject: Demo",
		Subject:     "Demo",
		SizeBytes:   64,
	})
	if err != nil {
		t.Fatalf("save message: %v", err)
	}

	rep, err := st.SaveReport(ctx, model.AnalysisReport{
		MessageID:  msg.ID,
		CreatedAt:  time.Now().UTC(),
		Score:      8.8,
		ScoreLabel: "Good",
		Checks: []model.CheckResult{
			{ID: "spf", Name: "SPF", Status: "pass", ScoreDelta: 0.4, Summary: "ok"},
			{ID: "dkim", Name: "DKIM", Status: "warn", ScoreDelta: -0.4, Summary: "warn"},
		},
		RawHeaders: map[string][]string{"From": {"sender@example.org"}},
	})
	if err != nil {
		t.Fatalf("save report: %v", err)
	}

	cfg := config.Config{
		AppName:            "Sender-Report",
		PublicBaseURL:      "http://localhost:8080",
		SMTPDomain:         "example.test",
		MailboxTTL:         time.Hour,
		RetentionTTL:       30 * 24 * time.Hour,
		WebRateLimitPerMin: 1000,
		WebBurstPer10Sec:   1000,
	}
	srv, err := New(cfg, st, nil, nil)
	if err != nil {
		t.Fatalf("new web server: %v", err)
	}

	return srv, st, mb, msg, rep
}

func chdirToRepoRoot(t *testing.T) func() {
	t.Helper()
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	repoRoot := filepath.Clean(filepath.Join(filepath.Dir(thisFile), "..", ".."))
	prevWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	if err := os.Chdir(repoRoot); err != nil {
		t.Fatalf("chdir to repo root: %v", err)
	}
	return func() {
		_ = os.Chdir(prevWD)
	}
}

func itoa(v int64) string {
	return strconv.FormatInt(v, 10)
}

// Der SpamAssassin-Befund zeigt die Regeln, aus denen sich sein Wert
// zusammensetzt, als Tabelle. Die Rohdaten führen sie nicht ein zweites Mal auf.
func TestReportShowsSpamAssassinRules(t *testing.T) {
	restoreWD := chdirToRepoRoot(t)
	defer restoreWD()

	srv, st, mb, _, _ := prepareWebTestFixture(t)
	ctx := context.Background()
	msg, err := st.SaveMessage(ctx, model.Message{
		MailboxID: mb.ID, SMTPFrom: "a@example.org", RCPTTo: mb.Address, RemoteIP: "203.0.113.20",
		HELO: "mx.example.org", ReceivedAt: time.Now().UTC(), RawSource: "Subject: x\r\n\r\nHallo",
		HeaderBlock: "Subject: x", Subject: "x", SizeBytes: 20,
	})
	if err != nil {
		t.Fatalf("save message: %v", err)
	}
	if _, err := st.SaveReport(ctx, model.AnalysisReport{
		MessageID: msg.ID, CreatedAt: time.Now().UTC(), Score: 8.5,
		Checks: []model.CheckResult{{
			ID: "spamassassin", Name: "SpamAssassin", Status: "warn", Summary: "Spam: False ; 3.5 / 5.0",
			TechnicalDetails: map[string]string{
				"spam_line":           "Spam: False ; 3.5 / 5.0",
				"sym:MISSING_SUBJECT": "+2.00|Missing Subject: header|",
				"sym:URIBL_BLOCKED":   "+1.50|URIBL query blocked|",
			},
		}},
	}); err != nil {
		t.Fatalf("save report: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/report/"+mb.Token+"?msg="+messageReference(mb.Token, msg.ID), nil)
	req.Header.Set("Accept-Language", "de")
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr.Code)
	}
	body := rr.Body.String()
	for _, want := range []string{
		"Regeln <span", "MISSING_SUBJECT</code>", "+2.00", "Missing Subject: header", "URIBL_BLOCKED</code>",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("Bericht zeigt %q nicht", want)
		}
	}
	if strings.Contains(body, "<dt>sym:") || strings.Contains(body, "sym:MISSING_SUBJECT</dt>") {
		t.Error("die Rohdaten führen die Regeln ein zweites Mal auf")
	}
}

// Ein Quelltext mit Bytes außerhalb von UTF-8 kommt als raw_source_b64 an und
// geht Byte für Byte in die Neuprüfung und zurück an den Browser.
func TestReanalyzeKeepsEightBitBytes(t *testing.T) {
	restoreWD := chdirToRepoRoot(t)
	defer restoreWD()

	srv, st, mb, _, _ := prepareWebTestFixture(t)
	msg, err := st.SaveMessage(context.Background(), model.Message{
		MailboxID: mb.ID, RCPTTo: mb.Address, ReceivedAt: time.Now().UTC(), RawSource: "[encrypted]",
	})
	if err != nil {
		t.Fatalf("save message: %v", err)
	}
	srv.payloadLimiter = ratelimit.New(time.Minute, 100)
	var checked string
	srv.SetAuthReverifier(func(_ context.Context, _, _, _, _ string, _ bool, raw string) string {
		checked = raw
		return raw
	})

	post := func(body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, "/api/reanalyze/"+mb.Token+"/"+messageReference(mb.Token, msg.ID), strings.NewReader(body))
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}
	const raw = "From: a@example.org\r\nSubject: Test\r\n\r\nGr\xfc\xdfe\r\n"
	rr := post(`{"raw_source_b64":"` + base64.StdEncoding.EncodeToString([]byte(raw)) + `"}`)
	if rr.Code != http.StatusOK {
		t.Fatalf("Status %d: %s", rr.Code, rr.Body.String())
	}
	if checked != raw {
		t.Errorf("die Neuprüfung bekam veränderte Bytes: %q", checked)
	}
	var out struct {
		RawSourceB64 string `json:"raw_source_b64"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("Antwort lesbar: %v", err)
	}
	if back, err := base64.StdEncoding.DecodeString(out.RawSourceB64); err != nil || string(back) != raw {
		t.Errorf("die Antwort liefert die Bytes nicht zurück: %v %q", err, back)
	}

	rr = post(`{"raw_source_b64":"kein base64!"}`)
	if rr.Code != http.StatusBadRequest || !strings.Contains(rr.Body.String(), "Quelltext") {
		t.Errorf("unlesbares raw_source_b64: Status %d %s", rr.Code, rr.Body.String())
	}
}

// /api/reanalyze fragt DNS neu ab und liefert den neu berechneten Bericht samt
// Quelltext mit den frischen Kopfzeilen des Empfängers zurück.
func TestReanalyzeReturnsAFreshReport(t *testing.T) {
	restoreWD := chdirToRepoRoot(t)
	defer restoreWD()

	srv, st, mb, _, _ := prepareWebTestFixture(t)
	ctx := context.Background()
	msg, err := st.SaveMessage(ctx, model.Message{
		MailboxID: mb.ID, SMTPFrom: "a@example.org", RCPTTo: mb.Address, RemoteIP: "203.0.113.20",
		HELO: "mx.example.org", ReceivedAt: time.Now().UTC(), RawSource: "Subject: x\r\n\r\nHallo",
		HeaderBlock: "Subject: x", Subject: "x", SizeBytes: 20,
	})
	if err != nil {
		t.Fatalf("save message: %v", err)
	}
	srv.payloadLimiter = ratelimit.New(time.Minute, 100)
	var seen struct{ ip, helo, from, rcpt string }
	srv.SetAuthReverifier(func(_ context.Context, ip, helo, from, rcpt string, _ bool, raw string) string {
		seen.ip, seen.helo, seen.from, seen.rcpt = ip, helo, from, rcpt
		return "X-Neu: geprueft\r\n" + raw
	})

	post := func(path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		rr := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rr, req)
		return rr
	}
	path := "/api/reanalyze/" + mb.Token + "/" + messageReference(mb.Token, msg.ID)
	payload := `{"raw_source":"From: a@example.org\r\nSubject: Test\r\n\r\nHallo\r\n","remote_ip":"203.0.113.20","helo":"mx.example.org","smtp_from":"a@example.org"}`

	rr := post(path, payload)
	if rr.Code != http.StatusOK {
		t.Fatalf("Status %d: %s", rr.Code, rr.Body.String())
	}
	var out struct {
		Report      model.AnalysisReport `json:"report"`
		RawSource   string               `json:"raw_source"`
		HeaderBlock string               `json:"header_block"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatalf("Antwort lesbar: %v", err)
	}
	if len(out.Report.Checks) == 0 || out.Report.ScoreLabel == "" {
		t.Errorf("neuer Bericht ohne Prüfungen oder Bewertung: %d Prüfungen, Label %q", len(out.Report.Checks), out.Report.ScoreLabel)
	}
	if !strings.HasPrefix(out.RawSource, "X-Neu: geprueft\r\n") || !strings.Contains(out.HeaderBlock, "X-Neu: geprueft") || strings.Contains(out.HeaderBlock, "Hallo") {
		t.Errorf("Quelltext und Kopfblock müssen die neuen Kopfzeilen tragen, der Kopfblock ohne Text: %q | %q", out.RawSource, out.HeaderBlock)
	}
	if seen.ip != "203.0.113.20" || seen.helo != "mx.example.org" || seen.from != "a@example.org" || seen.rcpt != mb.Address {
		t.Errorf("Neuprüfung bekam %+v", seen)
	}

	if rr := post("/api/reanalyze/"+mb.Token+"/unbekannt", payload); rr.Code != http.StatusNotFound {
		t.Errorf("unbekannte Nachricht: Status %d, erwartet 404", rr.Code)
	}
	if rr := post("/api/reanalyze/kein-token/"+messageReference(mb.Token, msg.ID), payload); rr.Code != http.StatusNotFound {
		t.Errorf("unbekannte Mailbox: Status %d, erwartet 404", rr.Code)
	}
	if rr := post(path, `{"raw_source":"  "}`); rr.Code != http.StatusBadRequest {
		t.Errorf("leerer Quelltext: Status %d, erwartet 400", rr.Code)
	}
	req := httptest.NewRequest(http.MethodGet, path, nil)
	get := httptest.NewRecorder()
	srv.Handler().ServeHTTP(get, req)
	if get.Code != http.StatusMethodNotAllowed {
		t.Errorf("GET: Status %d, erwartet 405", get.Code)
	}
}
