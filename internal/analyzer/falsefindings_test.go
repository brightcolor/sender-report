package analyzer

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/brightcolor/sender-report/internal/model"
)

func analyzeRaw(t *testing.T, opts Options, raw string) map[string]model.CheckResult {
	t.Helper()
	report := New(opts).Analyze(context.Background(), Input{
		Message:    model.Message{SMTPFrom: "a@sender.test", HELO: "mail.sender.test", RemoteIP: "203.0.113.10", RawSource: raw},
		SMTPDomain: "example.test",
	})
	out := map[string]model.CheckResult{}
	for _, c := range report.Checks {
		out[c.ID] = c
	}
	return out
}

func expectStatus(t *testing.T, label string, checks map[string]model.CheckResult, id, want string) {
	t.Helper()
	got := checks[id].Status
	if want == "" {
		if got != "" && got != "pass" {
			t.Errorf("%s: %s is %s (%s), want no finding", label, id, got, checks[id].Summary)
		}
		return
	}
	if got != want {
		t.Errorf("%s: %s is %q (%s), want %q", label, id, got, checks[id].Summary, want)
	}
}

// The subject is judged as the reader sees it, with encoded words decoded.
func TestEncodedSubjectsAreDecodedBeforeTheyAreJudged(t *testing.T) {
	fakeZone(t, nil)
	mail := func(subject string) map[string]model.CheckResult {
		return analyzeRaw(t, Options{}, "From: a@sender.test\r\nSubject: "+subject+"\r\n\r\nHallo")
	}
	for _, s := range []string{"=?UTF-8?Q?F=C3=BCr_=C3=96l?=", "=?UTF-8?Q?Gr=C3=BC=C3=9Fe?=", "=?windows-1252?Q?Gr=FC=DFe_zum_Fest?="} {
		expectStatus(t, s, mail(s), "subject_caps", "")
	}
	shouting := "=?UTF-8?B?" + base64.StdEncoding.EncodeToString([]byte("JETZT ALLES GRATIS SICHERN!!!")) + "?="
	got := mail(shouting)
	expectStatus(t, "shouting", got, "subject_caps", "warn")
	expectStatus(t, "shouting", got, "subject_exclaim", "warn")
	expectStatus(t, "reply without thread", mail("=?UTF-8?Q?AW=3A_R=C3=BCckfrage?="), "fake_reply", "warn")
}

func TestHiddenTextCountsOnlyRealHiding(t *testing.T) {
	fakeZone(t, nil)
	mail := func(opts Options, html string) map[string]model.CheckResult {
		return analyzeRaw(t, opts, "From: a@sender.test\r\nSubject: s\r\nList-ID: <l.sender.test>\r\nContent-Type: text/html\r\n\r\n<html><body>"+html+"</body></html>")
	}
	small := strings.Repeat(`<p style="font-size:0.9em">Text</p><p style="font-size: 0.875rem;">Text</p>`, 4)
	expectStatus(t, "small fonts", mail(Options{}, small), "hidden_html", "pass")

	hidden := `<i style="display: none">a</i><i style="font-size: 0px">b</i><i style="visibility : hidden">c</i><i style="font-size:0">d</i>`
	expectStatus(t, "hidden elements", mail(Options{}, hidden), "hidden_html", "warn")
	expectStatus(t, "higher limit", mail(Options{HiddenHTMLMax: 10}, hidden), "hidden_html", "pass")

	expectStatus(t, "preheader with a space", mail(Options{}, `<div style="display: none">Vorschau</div><p>Text</p>`), "preheader", "info")
}

// A single-part mail carries its transfer encoding in the main header.
func TestSinglePartQuotedPrintableIsDecoded(t *testing.T) {
	fakeZone(t, nil)
	got := analyzeRaw(t, Options{}, "From: a@sender.test\r\nSubject: s\r\nContent-Type: text/html; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n"+
		"<html><body><p>Hallo</p><a href=3D\"https://bit.l=\r\ny/abc\">hier</a></body></html>")
	expectStatus(t, "shortener across a soft line break", got, "shortener", "warn")
}

func TestDoctypeAndNamespacesAreNoLinks(t *testing.T) {
	in := `<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0//EN" "http://www.w3.org/TR/xhtml1/DTD/x.dtd"><html xmlns="http://www.w3.org/1999/xhtml" xmlns:v='http://x.test/vml'><a href="https://www.sender.test/a">a</a></html>`
	if got := extractLinks(in); len(got) != 1 || got[0] != "https://www.sender.test/a" {
		t.Errorf("links = %v", got)
	}
}

// RFC 7505: "MX 0 ." says that the domain accepts no mail.
func TestNullMXCannotReceive(t *testing.T) {
	fakeZone(t, map[string]map[uint16][]string{
		"null.test": {dns.TypeMX: {"0 ."}, dns.TypeA: {"203.0.113.7"}},
	})
	ctx := context.Background()
	for _, c := range []model.CheckResult{
		mxRecordCheck(ctx, "null.test"),
		envelopeBounceMXCheck(ctx, "null.test", "other.test"),
		fromDomainReceiveCheck(ctx, "null.test", "other.test"),
	} {
		if c.Status != "warn" || !strings.Contains(c.Summary, "Null-MX") {
			t.Errorf("%s: %s (%s)", c.ID, c.Status, c.Summary)
		}
	}
}

// A domain that cannot receive mail costs points once. The points of the
// finished report count, after the weighting by importance.
func TestAnUnreachableDomainCostsPointsOnce(t *testing.T) {
	fakeZone(t, map[string]map[uint16][]string{
		"null.test":      {dns.TypeMX: {"0 ."}},
		"onlya.test":     {dns.TypeA: {"203.0.113.7"}},
		"otherdead.test": {},
	})
	for _, tc := range []struct{ from, envelope string }{
		{"dead.test", "dead.test"},
		{"null.test", "null.test"},
		{"onlya.test", "onlya.test"},
		{"dead.test", "otherdead.test"},
	} {
		report := New(Options{}).Analyze(context.Background(), Input{
			Message:    model.Message{SMTPFrom: "b@" + tc.envelope, RawSource: "From: a@" + tc.from + "\r\nSubject: s\r\n\r\nHallo"},
			SMTPDomain: "example.test",
		})
		got := map[string]float64{}
		for _, c := range report.Checks {
			switch c.ID {
			case "mx_records", "address_records", "from_domain_rcv", "envelope_mx":
				got[c.ID] = c.ScoreDelta
			}
		}
		if got["mx_records"] >= 0 {
			t.Errorf("%v: mx_records carries the points, got %v", tc, got)
		}
		if got["address_records"] != 0 || got["from_domain_rcv"] != 0 {
			t.Errorf("%v: the same fact is scored again: %v", tc, got)
		}
		// Another bounce domain is a fact of its own.
		if same := tc.from == tc.envelope; same != (got["envelope_mx"] == 0) {
			t.Errorf("%v: envelope_mx %v", tc, got["envelope_mx"])
		}
	}
}

func TestRecheckKeepsTheSingleScore(t *testing.T) {
	fakeZone(t, nil)
	in := RecheckInput{FromDomain: "dead.test", EnvelopeDomain: "dead.test", ReturnDomain: "dead.test"}
	for id, scored := range map[string]bool{"mx_records": true, "address_records": false, "from_domain_rcv": false, "envelope_mx": false} {
		res, ok := New(Options{}).Recheck(context.Background(), id, in)
		if !ok || (res.ScoreDelta < 0) != scored {
			t.Errorf("%s: %v %v (%s)", id, ok, res.ScoreDelta, res.Summary)
		}
	}
}

func TestStrictDMARCAlignment(t *testing.T) {
	raw := "Authentication-Results: mx.example.test; spf=pass smtp.mailfrom=bounce.strict.test; dkim=pass header.d=mail.strict.test; dmarc=fail header.from=news.strict.test\r\n" +
		"From: a@news.strict.test\r\nSubject: s\r\n\r\nHallo"
	for record, want := range map[string]string{"v=DMARC1; p=reject": "pass", "v=DMARC1; p=reject; aspf=s; adkim=s": "fail"} {
		fakeZone(t, map[string]map[uint16][]string{"_dmarc.news.strict.test": {dns.TypeTXT: {`"` + record + `"`}}})
		report := New(Options{}).Analyze(context.Background(), Input{
			Message:    model.Message{SMTPFrom: "b@bounce.strict.test", RawSource: raw},
			SMTPDomain: "example.test",
		})
		for _, c := range report.Checks {
			switch c.ID {
			case "dmarc_alignment":
				if c.Status != want {
					t.Errorf("%s: dmarc_alignment %s (%s)", record, c.Status, c.Summary)
				}
			case "spf_alignment", "dkim_alignment":
				if (c.Status == "pass") != (want == "pass") {
					t.Errorf("%s: %s %s (%s)", record, c.ID, c.Status, c.Summary)
				}
			}
		}
	}
}

func TestDKIMKeyLengthOfEverySignature(t *testing.T) {
	record := func(bits int, spaced bool) string {
		key, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
		p := base64.StdEncoding.EncodeToString(der)
		if spaced {
			// RFC 6376 allows folding whitespace inside p=.
			p = p[:60] + " " + p[60:]
		}
		full := "v=DKIM1; k=rsa; p=" + p
		var chunks []string
		for len(full) > 200 {
			chunks, full = append(chunks, `"`+full[:200]+`"`), full[200:]
		}
		return strings.Join(append(chunks, `"`+full+`"`), " ")
	}
	fakeZone(t, map[string]map[uint16][]string{
		"s._domainkey.strong.test": {dns.TypeTXT: {record(2048, true)}},
		"s._domainkey.weak.test":   {dns.TypeTXT: {record(1024, false)}},
	})
	strong, weak := "v=1; d=strong.test; s=s", "v=1; d=weak.test; s=s"
	if c := dkimKeyLengthCheck(context.Background(), strong); c.Status != "pass" {
		t.Errorf("spaced key: %s (%s)", c.Status, c.Summary)
	}
	c := dkimKeyLengthCheck(context.Background(), strong+"\n"+weak)
	if c.Status != "warn" || c.TechnicalDetails["domain"] != "weak.test" {
		t.Errorf("second signature: %s %v (%s)", c.Status, c.TechnicalDetails, c.Summary)
	}
}

func TestSPFVersionIsMatchedExactly(t *testing.T) {
	for record, want := range map[string]bool{"v=spf1": true, "V=SPF1 -all": true, "v=spf10 -all": false, "v=spf1-all": false} {
		if IsSPFRecord(record) != want {
			t.Errorf("%q: %v", record, !want)
		}
	}
}
