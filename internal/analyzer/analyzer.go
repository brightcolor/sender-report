package analyzer

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/mail"
	"net/textproto"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/miekg/dns"
	"golang.org/x/net/html"
	"golang.org/x/net/html/charset"
	"golang.org/x/net/publicsuffix"

	"github.com/brightcolor/sender-report/internal/config"
	"github.com/brightcolor/sender-report/internal/dnsfallback"
	"github.com/brightcolor/sender-report/internal/model"
)

type Options struct {
	EnableRBLChecks      bool
	RBLProviders         []string
	EnableSpamAssassin   bool
	SpamAssassinHostPort string
	// HiddenHTMLMax ist die Zahl versteckter Elemente, bis zu der kein Befund
	// entsteht; 0 nimmt die Vorgabe aus config.
	HiddenHTMLMax int
	// SpamAssassinWarnRatio is the share of the spam limit from which the finding warns.
	SpamAssassinWarnRatio float64
	// SpamAssassinTimeout und RspamdTimeout begrenzen den Aufruf des Filters;
	// 0 nimmt die Vorgabe aus config.
	SpamAssassinTimeout time.Duration
	RspamdTimeout       time.Duration
	EnableRspamd        bool
	RspamdURL           string
	RspamdPassword      string
	// Group C — opt-in third-party reputation checks (off by default).
	EnableDomainAge          bool
	EnableDomainBlocklist    bool
	DomainBlocklistProviders []string
	EnableBrokenLinks        bool
}

type Input struct {
	Message    model.Message
	SMTPDomain string
	// Per-request opt-in for third-party reputation checks (group C). These are
	// chosen by the individual user on the home page and stored on the mailbox.
	// They are OR-combined with the operator-level Options defaults, so an
	// operator can force a check on globally while users can additionally enable
	// it for their own mailbox.
	EnableDomainAge       bool
	EnableDomainBlocklist bool
	EnableBrokenLinks     bool
	// SimulationMode skips Group B (DNS/network) and Group C (opt-in) checks,
	// replacing them with placeholder info results. Group A content checks run
	// as normal. Individual DNS checks can be triggered on-demand via recheck.
	SimulationMode bool
}

type Engine struct {
	opts Options
}

func New(opts Options) *Engine {
	return &Engine{opts: opts}
}

// RecheckInput carries the minimal, externally-observable data a single check
// needs to be re-run on demand (after the operator fixed a DNS record), without
// re-sending a mail. It is supplied by the client from the decrypted report.
type RecheckInput struct {
	FromDomain     string
	EnvelopeDomain string
	ReturnDomain   string
	RemoteIP       string
	HELO           string
	DKIMSignature  string
	Links          []string

	// PrevStatus and PrevDelta carry the finding this recheck is replacing.
	// A recheck runs without a new test mail, so for SPF and DMARC it can only
	// confirm that a record exists — never that the check now passes. Keeping
	// the original penalty until a real message proves otherwise is what stops
	// a click from clearing a verdict it never re-verified. An empty PrevStatus
	// means the caller did not send them (older clients).
	PrevStatus string
	PrevDelta  float64
}

// pendingDelta returns the score delta a recheck must keep when it could only
// establish that a record exists.
//
// Clearing the penalty here would hand out points for nothing: an SPF fail
// means the sending IP is not authorised, which a DNS lookup cannot refute, and
// the same holds for DMARC alignment. Both are rated "Kritisch", so the pair was
// worth 5.2 points per click. Where the previous status is unknown, the check
// falls back to the warn-level penalty for its importance rather than to zero —
// an unknown previous state must not be read as "was fine".
func (in RecheckInput) pendingDelta(id string) float64 {
	if in.PrevStatus == "" {
		return scoreFor(checkImportance(id), "warn")
	}
	return in.PrevDelta
}

// Recheckable reports whether a check ID can be re-run live. These are the
// DNS/RDAP/blocklist-based checks. The core SPF/DKIM/DMARC *verdicts* verify the
// original message and can't be re-derived without it, so only their DNS-record
// aspects (SPF/DMARC record presence) are offered for recheck; DKIM falls back to
// its key-length check.
func Recheckable(id string) bool {
	switch id {
	case "spf", "spf_strictness", "dmarc", "dmarc_policy", "mx_records", "address_records", "dkim_keylength",
		"envelope_mx", "mta_sts", "tls_rpt", "bimi", "dnssec", "dane_tlsa",
		"ptr", "ptr_pattern", "domain_age", "domain_blocklist", "link_blocklist",
		"from_domain_rcv", "broken_links":
		return true
	}
	return false
}

// Recheck re-runs a single external-dependent check and returns the fresh,
// enriched result. ok=false for unsupported IDs.
func (e *Engine) Recheck(ctx context.Context, id string, in RecheckInput) (res model.CheckResult, ok bool) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	defer func() {
		if r := recover(); r != nil {
			res, ok = errorCheck(id, fmt.Sprintf("%v", r)), true
		}
	}()

	primary := firstNonEmpty(in.FromDomain, in.EnvelopeDomain)
	switch id {
	case "spf":
		res = spfRecordRecheck(ctx, firstNonEmpty(in.EnvelopeDomain, in.FromDomain), in)
	case "spf_strictness":
		res = spfStrictnessRecheck(ctx, firstNonEmpty(in.EnvelopeDomain, in.FromDomain))
	case "dmarc":
		res = dmarcRecordRecheck(ctx, in.FromDomain, in)
	case "dmarc_policy":
		res = dmarcPolicyRecheck(ctx, in.FromDomain)
	case "mx_records":
		res = mxRecordCheck(ctx, primary)
	case "address_records":
		res = addressRecordCheck(ctx, primary)
	case "dkim_keylength":
		res = dkimKeyLengthCheck(ctx, in.DKIMSignature)
	case "envelope_mx":
		res = envelopeBounceMXCheck(ctx, firstNonEmpty(in.ReturnDomain, in.EnvelopeDomain), primary)
	case "mta_sts":
		res = mtaStsCheck(ctx, primary)
	case "tls_rpt":
		res = tlsRptCheck(ctx, primary)
	case "bimi":
		res = bimiCheck(ctx, primary)
	case "dnssec":
		res = dnssecCheck(ctx, primary)
	case "dane_tlsa":
		res = daneCheck(ctx, primary)
	case "ptr":
		res = ptrPlausibility(ctx, in.RemoteIP, in.HELO)
	case "ptr_pattern":
		res = ptrPatternCheck(ctx, in.RemoteIP)
	case "domain_age":
		res = domainAgeCheck(ctx, primary)
	case "domain_blocklist":
		res = domainBlocklistCheck(ctx, primary, e.opts.DomainBlocklistProviders)
	case "link_blocklist":
		res = linkBlocklistCheck(ctx, in.Links, e.opts.DomainBlocklistProviders)
	case "from_domain_rcv":
		res = fromDomainReceiveCheck(ctx, in.FromDomain, firstNonEmpty(in.ReturnDomain, in.EnvelopeDomain))
	case "broken_links":
		res = brokenLinksCheck(ctx, in.Links)
	default:
		return model.CheckResult{}, false
	}
	res = enrichCheckResult(res, checkContext{
		FromDomain:     in.FromDomain,
		EnvelopeDomain: in.EnvelopeDomain,
		ReturnDomain:   in.ReturnDomain,
		Links:          in.Links,
		Message:        model.Message{RemoteIP: in.RemoteIP, HELO: in.HELO},
	})
	return res, true
}

// recheckPendingDetailKey marks a recheck result that could establish only that
// a record exists, without being able to confirm the check itself.
const recheckPendingDetailKey = "recheck_pending"

// scoredElsewhereDetailKey markiert einen Befund, dessen Punkte schon bei einer
// anderen Prüfung zählen. enrichCheckResult setzt die Punkte dann auf 0; ein
// ScoreDelta aus der Prüffunktion selbst würde dort überschrieben.
const scoredElsewhereDetailKey = "scored_in"

// scoredByMXCheck: Dieselbe Domain bewertet bereits die Prüfung "MX-Records".
func scoredByMXCheck(c model.CheckResult) model.CheckResult {
	if c.TechnicalDetails == nil {
		c.TechnicalDetails = map[string]string{}
	}
	c.TechnicalDetails[scoredElsewhereDetailKey] = "MX-Records"
	return c
}

// recheckUnconfirmed builds that result: informational in tone, but carrying the
// score delta of the finding it replaces.
//
// A recheck runs on DNS alone, without a new test mail. It can see that an SPF
// record now exists — not whether the sending IP is authorised by it, which is
// what an SPF fail actually means. Reporting "pass" there cleared a penalty
// nothing had re-verified; across SPF and DMARC, both rated "Kritisch", that was
// 5.2 points for one click, and it also lifted the 9.5 cap because
// essentialsAllPass only looks at the status.
func recheckUnconfirmed(id, name string, in RecheckInput, summary string) model.CheckResult {
	c := info(id, name, in.pendingDelta(id), summary,
		"Klicke im Bericht auf „DNS neu abfragen & neu bewerten“: Das prüft die gespeicherte Mail gegen den neuen Eintrag. Alternativ schicke eine neue Testmail an diese Adresse. Bis dahin bleibt die bisherige Bewertung stehen.")
	// Ein Befund, der Punkte kostet, ist eine Warnung. Als „Info“ mit Abzug (-1,3)
	// widersprach er sich selbst.
	if c.ScoreDelta < 0 {
		c.Status = "warn"
	}
	return withDetails(c, map[string]string{
		recheckPendingDetailKey: "Eintrag vorhanden, Ergebnis noch nicht durch eine echte Zustellung bestätigt",
	})
}

// spfRecordRecheck re-looks up the SPF TXT record (used after a DNS fix). It
// reports record presence/strictness; the actual SPF pass against the sending IP
// is only verified when a real mail is received.
func spfRecordRecheck(ctx context.Context, domain string, in RecheckInput) model.CheckResult {
	domain = normDomain(domain)
	if domain == "" {
		return info("spf", "SPF", 0, "Keine Domain für den SPF-Recheck ermittelbar.", "")
	}
	recs, st := lookupTXT(ctx, domain)
	if st == dnsUnavailable {
		return unresolved("spf", "SPF", "Der SPF-Eintrag")
	}
	spf := ""
	for _, r := range recs {
		if IsSPFRecord(r) {
			spf = strings.TrimSpace(r)
		}
	}
	if spf == "" {
		// A missing record is a real negative and keeps its full weight. Reporting
		// it as "info" used to hand back 1.3 points for a domain that still had no
		// SPF record at all.
		return warn("spf", "SPF", 0, fmt.Sprintf("Kein SPF-Record (v=spf1) für %s gefunden.", domain), "TXT-Record mit v=spf1 auf der Envelope-From-Domain veröffentlichen.")
	}
	return recheckUnconfirmed("spf", "SPF", in, fmt.Sprintf("SPF-Record für %s ist vorhanden: %s. Ob eine Mail damit tatsächlich besteht, entscheidet sich an der sendenden IP-Adresse — und die lässt sich nur an einer echten Zustellung prüfen, nicht am DNS-Eintrag allein.", domain, spf))
}

// spfStrictnessRecheck re-fetches the SPF TXT record and re-evaluates its
// strictness (the trailing `all` qualifier + lookup count) after a DNS fix.
func spfStrictnessRecheck(ctx context.Context, domain string) model.CheckResult {
	domain = normDomain(domain)
	if domain == "" {
		return info("spf_strictness", "SPF-Strenge", 0, "Keine Domain für den SPF-Strenge-Recheck ermittelbar.", "")
	}
	recs, st := lookupTXT(ctx, domain)
	if st == dnsUnavailable {
		return unresolved("spf_strictness", "SPF-Strenge", "Der SPF-Eintrag")
	}
	spf := make([]string, 0, 1)
	for _, r := range recs {
		if IsSPFRecord(r) {
			spf = append(spf, strings.TrimSpace(r))
		}
	}
	return spfStrictnessCheck(ctx, spf)
}

// dmarcRecordRecheck re-looks up the _dmarc TXT record (used after a DNS fix).
func dmarcRecordRecheck(ctx context.Context, fromDomain string, in RecheckInput) model.CheckResult {
	fromDomain = normDomain(fromDomain)
	if fromDomain == "" {
		return info("dmarc", "DMARC", 0, "Keine From-Domain für den DMARC-Recheck ermittelbar.", "")
	}
	dm := lookupDMARCRecord(ctx, fromDomain)
	if dm.Status == dnsUnavailable {
		return unresolved("dmarc", "DMARC", "Der DMARC-Eintrag")
	}
	if len(dm.Records) == 0 {
		return fail("dmarc", "DMARC", 0, fmt.Sprintf("Kein DMARC-Record für %s gefunden.", fromDomain), "_dmarc."+fromDomain+" TXT mit v=DMARC1 veröffentlichen.")
	}
	where := fmt.Sprintf("für %s", fromDomain)
	if dm.ViaOrg {
		where = fmt.Sprintf("für %s (geerbt von der Hauptdomain %s)", fromDomain, dm.Domain)
	}
	return recheckUnconfirmed("dmarc", "DMARC", in, fmt.Sprintf("DMARC-Record %s ist vorhanden (p=%s). Ob DMARC tatsächlich besteht, hängt zusätzlich am Alignment — also daran, ob die per SPF oder DKIM geprüfte Domain zur sichtbaren Absenderdomain passt. Das zeigt sich erst an einer echten Zustellung.", where, emptyFallback(dm.Policy, "none")))
}

// dmarcPolicyRecheck re-fetches the DMARC record and re-evaluates the policy
// strength (p= tag). Used after updating the DMARC policy in DNS.
func dmarcPolicyRecheck(ctx context.Context, fromDomain string) model.CheckResult {
	fromDomain = normDomain(fromDomain)
	if fromDomain == "" {
		return info("dmarc_policy", "DMARC-Policy-Stärke", 0, "Keine From-Domain für den Recheck ermittelbar.", "")
	}
	dm := lookupDMARCRecord(ctx, fromDomain)
	if dm.Status == dnsUnavailable {
		return unresolved("dmarc_policy", "DMARC-Policy-Stärke", "Der DMARC-Eintrag")
	}
	return dmarcPolicyCheck(dm.Records, dm.Policy)
}

func (e *Engine) Analyze(ctx context.Context, in Input) (report model.AnalysisReport) {
	report = model.AnalysisReport{
		MessageID:  in.Message.ID,
		CreatedAt:  time.Now().UTC(),
		Score:      10.0,
		RawHeaders: map[string][]string{},
	}

	// Bound the whole analysis so a slow or unreachable DNS / third-party service
	// can never hang the SMTP worker indefinitely.
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	// Safety net: a panic in any single check (e.g. an unexpected parse edge case)
	// must never crash the process or drop the message. Recover, record an error
	// check, and finalise a valid (partial) report.
	defer func() {
		if r := recover(); r != nil {
			report.Checks = append(report.Checks, errorCheck("analyze", fmt.Sprintf("%v", r)))
			report.Score = 10.0
			for _, c := range report.Checks {
				report.Score += c.ScoreDelta
			}
			report.Score = clampScore(report.Score)
			assignLabel(&report)
		}
	}()

	parsed, parseErr := mail.ReadMessage(strings.NewReader(in.Message.RawSource))
	if parseErr != nil {
		parseCheck := fail("mime_parse", "MIME/Message Parsing", -2.0, "Rohmail konnte nicht korrekt geparst werden.", "Sende eine RFC-konforme MIME-Mail und prüfe den Mailer.")
		parseCheck.Category = "Header und Rohdaten"
		parseCheck.Severity = "high"
		parseCheck.TechnicalDetails = map[string]string{
			"remote_ip":   emptyFallback(in.Message.RemoteIP, "unknown"),
			"helo_ehlo":   emptyFallback(in.Message.HELO, "unknown"),
			"raw_bytes":   strconv.Itoa(len(in.Message.RawSource)),
			"parse_error": parseErr.Error(),
		}
		parseCheck.Explanation = "Eine RFC-konforme Message-Struktur ist Voraussetzung für alle weiteren Authentifizierungs-, Header- und Inhaltsprüfungen. Kaputte Rohmails werden von Providern schlechter bewertet oder direkt abgelehnt."
		parseCheck.Recommendation = "Versandsoftware oder MTA so konfigurieren, dass Header und Body strikt RFC-konform erzeugt werden: gültige Header-Zeilen, leere Zeile vor Body, korrekte CRLF-Zeilenenden und saubere MIME-Boundaries."
		report.Checks = append(report.Checks, parseCheck)
		report.Warnings = append(report.Warnings, parseErr.Error())
		report.Score += parseCheck.ScoreDelta
		report.Score = clampScore(report.Score)
		assignLabel(&report)
		return report
	}
	headers := parsed.Header
	for k, v := range headers {
		report.RawHeaders[k] = append([]string(nil), v...)
	}

	bodyBytes, bodyErr := readLimited(parsed.Body, 4*1024*1024)
	if bodyErr != nil {
		report.Checks = append(report.Checks, warn("body_read", "Body Readability", -0.5, "Body konnte nicht vollständig gelesen werden.", "Nachrichtengröße und Encoding prüfen."))
	}

	fromDomain, _ := headerFromDomain(headers.Get("From"))
	envelopeDomain := domainPart(in.Message.SMTPFrom)
	returnPathDomain := domainPart(headers.Get("Return-Path"))
	// MAIL FROM:<> (Bounces, Abwesenheitsnotizen): SPF und DMARC rechnen dann mit
	// dem HELO-Namen (RFC 7208 §2.4), eine Bounce-Adresse hat die Mail nicht.
	nullSender := strings.TrimSpace(in.Message.SMTPFrom) == "" && strings.TrimSpace(headers.Get("Return-Path")) == "<>"
	if nullSender {
		envelopeDomain = heloDomain(in.Message.HELO)
	}
	authHeaderValues := headerValues(headers, "Authentication-Results")

	// Detect mail type early (header-only, no body needed) so type-dependent
	// checks can be gated/replaced with N/A results before scoring.
	mailType := detectMailType(headers)
	report.MailType = mailType
	authResults := strings.ToLower(strings.Join(authHeaderValues, " ; "))

	spfResult := parseAuthResult(authResults, "spf")
	dkimResult := parseAuthResult(authResults, "dkim")
	dmarcResult := parseAuthResult(authResults, "dmarc")

	// Detect forwarding before evaluating SPF. When a mail is forwarded, the
	// forwarding server's IP is not listed in the original sender's SPF record,
	// so SPF always fails — this is not a sender misconfiguration.
	isForwarded := isForwardedMail(headers, authResults)

	// SPF
	spfRecords := make([]string, 0)
	spfLookup := dnsOK
	if envelopeDomain != "" {
		recs, st := lookupTXT(ctx, envelopeDomain)
		spfLookup = st
		for _, rec := range recs {
			if IsSPFRecord(rec) {
				spfRecords = append(spfRecords, strings.TrimSpace(rec))
			}
		}
	}
	switch spfResult {
	case "pass":
		report.Checks = append(report.Checks, pass("spf", "SPF", 0.4, "SPF laut Authentication-Results bestanden.", ""))
	case "fail", "softfail":
		if isForwarded {
			// SPF fail on forwarded mail is expected — the forwarding server's IP
			// is not listed in the original sender's SPF record.
			report.Checks = append(report.Checks, warn("spf", "SPF", -0.3,
				fmt.Sprintf("SPF meldet %s, aber Weiterleitungs-Indikatoren erkannt (ARC/Resent). Bei Weiterleitungen schlägt SPF an der empfangenden IP erwartungsgemäß fehl — kein Konfigurationsfehler des Absenders.", spfResult),
				"ARC (RFC 8617) sichert die Authentizität bei Weiterleitungen. Für maximale Kompatibilität DKIM sicherstellen — DKIM-Signaturen bleiben bei Weiterleitungen erhalten, SPF nicht."))
		} else {
			report.Checks = append(report.Checks, fail("spf", "SPF", -1.4, fmt.Sprintf("SPF meldet %s.", spfResult), "Envelope-From-Domain und SPF-Record korrigieren."))
		}
	default:
		if len(spfRecords) > 0 {
			report.Checks = append(report.Checks, info("spf", "SPF", 0.0, "SPF-Record vorhanden, kein eindeutiges SPF-Ergebnis im Header.", ""))
		} else if spfLookup == dnsUnavailable {
			report.Checks = append(report.Checks, unresolved("spf", "SPF", "Der SPF-Eintrag der Domain "+envelopeDomain))
		} else {
			report.Checks = append(report.Checks, warn("spf", "SPF", -0.8, "Kein SPF-Record erkannt oder Ergebnis fehlt.", "TXT-Record mit v=spf1 auf der Envelope-From-Domain setzen."))
		}
	}

	// DKIM
	hasDKIMSig := headers.Get("DKIM-Signature") != ""
	// The receiver-side verification (go-msgauth, done at SMTP ingest) records the
	// precise reason here — e.g. "…=dkim: hash algorithm too weak: sha1". Without
	// it, a strict-but-explainable rejection would surface as a generic
	// "DKIM meldet permerror", which looks like broken DKIM even though the
	// signature is cryptographically fine and only trips a policy rule.
	dkimDetail := strings.TrimSpace(headers.Get("X-Sender-Report-DKIM-Detail"))
	var keyDiag dkimKeyDiag
	if hasDKIMSig && dkimDetailIsKeyProblem(strings.ToLower(dkimDetail)) {
		keyDiag = diagnoseDKIMKey(ctx, headers.Get("DKIM-Signature"))
	}
	switch dkimResult {
	case "pass":
		report.Checks = append(report.Checks, pass("dkim", "DKIM", 0.4, "DKIM laut Authentication-Results bestanden.", ""))
	case "fail", "temperror", "permerror":
		f := classifyDKIMFailure(dkimResult, dkimDetail, report.CreatedAt, keyDiag)
		var c model.CheckResult
		if f.status == "warn" {
			c = warn("dkim", "DKIM", f.delta, f.summaryDE, f.suggestDE)
		} else {
			c = fail("dkim", "DKIM", f.delta, f.summaryDE, f.suggestDE)
		}
		if dkimDetail != "" && dkimDetail != "none" {
			c = withDetails(c, map[string]string{"verifier_detail": dkimDetail, "dkim_result": dkimResult})
		}
		report.Checks = append(report.Checks, c)
	default:
		if hasDKIMSig {
			msg := "DKIM-Signatur vorhanden, aber kein valides Ergebnis erkennbar."
			if dkimDetail != "" && dkimDetail != "none" {
				msg = "DKIM-Signatur vorhanden, aber nicht verifizierbar: " + dkimDetail
			}
			report.Checks = append(report.Checks, warn("dkim", "DKIM", -0.5, msg, "Verifizierbarkeit der DKIM-Signatur sicherstellen."))
		} else {
			report.Checks = append(report.Checks, fail("dkim", "DKIM", -1.0, "Keine DKIM-Signatur gefunden.", "Ausgehenden MTA so konfigurieren, dass DKIM signiert wird."))
		}
	}

	// DMARC
	dmarcRecords := make([]string, 0)
	dmarcPolicy := ""
	dmarcLookup := dnsOK
	dmarcViaOrg := false
	dmarcAt := fromDomain
	if fromDomain != "" {
		dm := lookupDMARCRecord(ctx, fromDomain)
		dmarcRecords = dm.Records
		dmarcPolicy = dm.Policy
		dmarcLookup = dm.Status
		dmarcViaOrg = dm.ViaOrg
		if dm.Domain != "" {
			dmarcAt = dm.Domain
		}
	}
	// aspf=s und adkim=s verlangen exakt gleiche Domains.
	strictSPF, strictDKIM := false, false
	if len(dmarcRecords) > 0 {
		record := strings.ToLower(dmarcRecords[0])
		strictSPF = extractTagValue(record, "aspf") == "s"
		strictDKIM = extractTagValue(record, "adkim") == "s"
	}
	aligned := func(domain string, strict bool) bool {
		if strict {
			return domain != "" && normDomain(domain) == normDomain(fromDomain)
		}
		return RelaxedAligned(domain, fromDomain)
	}
	alignedSPF := aligned(envelopeDomain, strictSPF)
	dkimDomains := dkimSigningDomains(headers)
	// Der Empfänger nennt die Domains mit gültiger Signatur; nur sie zählen für
	// das Alignment.
	if dkimResult == "pass" {
		if passed := passedDKIMDomains(authHeaderValues); len(passed) > 0 {
			dkimDomains = passed
		}
	}
	dkimDomain := firstNonEmpty(dkimDomains...)
	alignedDKIM := false
	for _, d := range dkimDomains {
		if aligned(d, strictDKIM) {
			alignedDKIM = true
			// Report the aligned signature, not merely the first one.
			dkimDomain = d
			break
		}
	}

	// When the policy comes from the organisational domain, say so: the reader
	// would otherwise look for a record on the subdomain and not find one.
	dmarcOrigin := ""
	if dmarcViaOrg {
		dmarcOrigin = fmt.Sprintf(" Der Eintrag steht nicht auf %s selbst, sondern auf der Hauptdomain %s und gilt von dort aus mit.", fromDomain, dmarcAt)
	}
	if dmarcResult == "pass" {
		report.Checks = append(report.Checks, pass("dmarc", "DMARC", 0.4, "DMARC laut Authentication-Results bestanden."+dmarcOrigin, ""))
	} else if len(dmarcRecords) > 0 {
		if alignedSPF || alignedDKIM {
			if isForwarded && !alignedSPF && alignedDKIM {
				// Forwarded mail: SPF alignment breaks at the forwarder, but DKIM
				// alignment is intact. DMARC should pass via DKIM.
				report.Checks = append(report.Checks, warn("dmarc", "DMARC", -0.2,
					fmt.Sprintf("DMARC-Record vorhanden (p=%s). Weiterleitung erkannt: SPF-Alignment bricht beim Forwarder, DKIM-Alignment vorhanden – DMARC sollte via DKIM passieren.", emptyFallback(dmarcPolicy, "none")),
					"DKIM-Signatur sicherstellen; bei Weiterleitungen ist DKIM die zuverlässigere DMARC-Grundlage als SPF."))
			} else {
				report.Checks = append(report.Checks, warn("dmarc", "DMARC", -0.3, fmt.Sprintf("DMARC-Record vorhanden (p=%s), Alignment teilweise plausibel, aber kein eindeutiges pass im Header.", emptyFallback(dmarcPolicy, "none")), "DMARC-Alignment und Reporting prüfen."))
			}
		} else if isForwarded {
			// Forwarding with no alignment at all — still less severe than a genuine misconfiguration.
			report.Checks = append(report.Checks, warn("dmarc", "DMARC", -0.5,
				fmt.Sprintf("DMARC-Record vorhanden (p=%s). Weiterleitung erkannt: SPF-Alignment bricht beim Forwarder, kein DKIM-Alignment gefunden.", emptyFallback(dmarcPolicy, "none")),
				"DKIM mit korrektem d=-Alignment zur From-Domain konfigurieren — DKIM-Signaturen überleben Weiterleitungen, SPF nicht."))
		} else {
			report.Checks = append(report.Checks, fail("dmarc", "DMARC", -1.0, fmt.Sprintf("DMARC-Record vorhanden (p=%s), aber kein SPF/DKIM-Alignment.", emptyFallback(dmarcPolicy, "none")), "From-Domain-Alignment mit SPF oder DKIM sicherstellen."))
		}
	} else if dmarcLookup == dnsUnavailable {
		report.Checks = append(report.Checks, unresolved("dmarc", "DMARC", "Der DMARC-Eintrag der Domain "+fromDomain))
	} else {
		// Name both places that were checked, so nobody publishes a second record
		// on the subdomain when one on the main domain would do.
		searched := "_dmarc." + fromDomain
		if org := RegistrableDomain(fromDomain); org != "" && org != fromDomain {
			searched += " und _dmarc." + org
		}
		report.Checks = append(report.Checks, fail("dmarc", "DMARC", -1.2,
			fmt.Sprintf("Kein DMARC-Record gefunden. Gesucht wurde unter %s.", searched),
			fmt.Sprintf("Einen TXT-Eintrag `_dmarc.%s` mit `v=DMARC1; p=none; rua=mailto:dmarc@%s` anlegen. Auf der Hauptdomain angelegt gilt er auch für alle Subdomains.", emptyFallback(RegistrableDomain(fromDomain), "ihre-domain.de"), emptyFallback(RegistrableDomain(fromDomain), "ihre-domain.de"))))
	}

	primaryDomain := firstNonEmpty(fromDomain, envelopeDomain)
	spfAlign := spfAlignmentCheck(fromDomain, envelopeDomain, spfResult, alignedSPF)
	if strictSPF && !alignedSPF && RelaxedAligned(envelopeDomain, fromDomain) {
		spfAlign.Summary += " Der DMARC-Eintrag verlangt mit aspf=s exakt gleiche Domains."
	}
	dkimAlign := dkimAlignmentCheck(fromDomain, dkimDomain, dkimResult, alignedDKIM)
	if strictDKIM && !alignedDKIM && RelaxedAligned(dkimDomain, fromDomain) {
		dkimAlign.Summary += " Der DMARC-Eintrag verlangt mit adkim=s exakt gleiche Domains."
	}
	report.Checks = append(report.Checks, spfAlign, dkimAlign)
	report.Checks = append(report.Checks, dmarcAlignmentCheck(fromDomain, spfResult, dkimResult, alignedSPF, alignedDKIM))

	// Auth depth (Group A) — local, header-derived checks.
	report.Checks = append(report.Checks, dmarcPolicyCheck(dmarcRecords, dmarcPolicy))
	report.Checks = append(report.Checks, spfStrictnessCheck(ctx, spfRecords))
	report.Checks = append(report.Checks, displayNameCheck(headers.Get("From"), fromDomain))

	// NOTE: all network-bound checks (DNS, RBL, RDAP, SpamAssassin/Rspamd) are
	// collected and executed concurrently further below, so the report is not
	// gated on dozens of sequential lookups.

	// HELO/EHLO
	helo := strings.TrimSpace(in.Message.HELO)
	if helo == "" {
		report.Checks = append(report.Checks, fail("helo", "HELO/EHLO", -0.8, "HELO/EHLO fehlt.", "MTA sollte einen validen FQDN als EHLO senden."))
	} else if isIPLiteralHELO(helo) {
		// RFC 5321 §4.1.3 requires the bracketed form for an IP literal, and the
		// bracketed form used to slip past this branch entirely: ParseIP rejects
		// "[203.0.113.5]", the name contains no dot outside the brackets either,
		// so a correctly formatted IP literal came out as "looks plausible" and
		// earned a bonus point, while the bare form was flagged.
		report.Checks = append(report.Checks, warn("helo", "HELO/EHLO", -0.4, "HELO/EHLO ist eine IP-Adresse statt eines Hostnamens.", "Im Mailserver einen vollständigen Hostnamen als EHLO eintragen, der zum PTR-Eintrag der sendenden IP passt — zum Beispiel mail.ihre-domain.de."))
	} else if strings.Count(helo, ".") < 1 {
		report.Checks = append(report.Checks, warn("helo", "HELO/EHLO", -0.3, "HELO/EHLO wirkt nicht wie ein FQDN.", "FQDN mit PTR-bezogener Hostkennung verwenden."))
	} else {
		report.Checks = append(report.Checks, pass("helo", "HELO/EHLO", 0.1, "HELO/EHLO sieht plausibel aus.", ""))
	}

	// Envelope/Header alignment
	if nullSender {
		report.Checks = append(report.Checks, info("from_alignment", "Envelope-From / Header-From", 0.0, "Leerer Envelope-Absender (<>), wie bei Unzustellbarkeitsmeldungen üblich. Der Abgleich mit der From-Domain entfällt.", ""))
	} else if fromDomain == "" || envelopeDomain == "" {
		report.Checks = append(report.Checks, warn("from_alignment", "Envelope-From / Header-From", -0.4, "From oder Envelope-From konnte nicht sicher ermittelt werden.", "Absenderfelder konsistent setzen."))
	} else if fromDomain == envelopeDomain || RelaxedAligned(envelopeDomain, fromDomain) {
		report.Checks = append(report.Checks, pass("from_alignment", "Envelope-From / Header-From", 0.2, "Envelope-From und Header-From sind konsistent.", ""))
	} else {
		report.Checks = append(report.Checks, warn("from_alignment", "Envelope-From / Header-From", -0.7, "Envelope-From und Header-From sind nicht aligned.", "Bounce-Domain und sichtbare From-Domain besser angleichen."))
	}

	// Return-Path — only relevant for bulk/newsletter and unknown-type mails.
	// For personal/transactional single messages it is not expected and carries
	// no quality signal, so we mark it N/A to avoid misleading warnings.
	if mailType == "personal" || mailType == "transactional" {
		report.Checks = append(report.Checks, na("return_path", "Return-Path", mailType))
	} else if nullSender {
		report.Checks = append(report.Checks, info("return_path", "Return-Path", 0.0, "Return-Path ist <>: Die Mail kam mit leerem Envelope-Absender an, wie bei Unzustellbarkeitsmeldungen üblich.", ""))
	} else if headers.Get("Return-Path") == "" {
		report.Checks = append(report.Checks, warn("return_path", "Return-Path", -0.5, "Kein Return-Path Header sichtbar.", "Envelope-From und Return-Path klar setzen."))
	} else if returnPathDomain != "" {
		report.Checks = append(report.Checks, pass("return_path", "Return-Path", 0.1, "Return-Path ist vorhanden.", ""))
	}

	if replyTo := strings.TrimSpace(headers.Get("Reply-To")); replyTo == "" {
		report.Checks = append(report.Checks, info("reply_to", "Reply-To", 0.0, "Kein Reply-To-Header gesetzt.", "Wenn Antworten an eine andere Adresse gehen sollen, Reply-To bewusst setzen."))
	} else {
		report.Checks = append(report.Checks, pass("reply_to", "Reply-To", 0.0, "Reply-To-Header ist vorhanden.", ""))
	}

	receivedLines := headerValues(headers, "Received")
	if len(receivedLines) == 0 {
		report.Checks = append(report.Checks, fail("received_chain", "Received-Header-Kette", -1.2, "Keine Received-Header vorhanden.", "Transportpfad muss Received-Header enthalten."))
	} else {
		report.Checks = append(report.Checks, info("received_chain", "Received-Header-Kette", 0.0, fmt.Sprintf("%d Received-Header erkannt.", len(receivedLines)), ""))
	}
	report.Checks = append(report.Checks, tlsTransportCheck(receivedLines))

	arcResult := parseAuthResult(authResults, "arc")
	hasARCHeaders := headers.Get("ARC-Seal") != "" || headers.Get("ARC-Message-Signature") != ""
	switch {
	case arcResult == "pass":
		report.Checks = append(report.Checks, info("arc", "ARC", 0.0, "ARC-Kette verifiziert – weitergeleitet und korrekt authentifiziert.", ""))
	case arcResult == "fail":
		report.Checks = append(report.Checks, warn("arc", "ARC", -0.2, "ARC-Kette gebrochen – Weiterleitungskette möglicherweise manipuliert oder fehlerhaft konfiguriert.", "Weiterleitungs-Setup auf ARC-Signierung prüfen."))
	case hasARCHeaders:
		report.Checks = append(report.Checks, info("arc", "ARC", 0.0, "ARC-Header vorhanden, Ergebnis nicht auswertbar.", ""))
	default:
		report.Checks = append(report.Checks, info("arc", "ARC", 0.0, "Keine ARC-Header vorhanden.", "Nur relevant bei Weiterleitungs-Szenarien."))
	}

	xGoogleDKIM := parseAuthResult(authResults, "x-google-dkim")
	switch xGoogleDKIM {
	case "pass":
		report.Checks = append(report.Checks, info("x_google_dkim", "X-Google-DKIM", 0.0, "Google-internes DKIM-Verification-Signal: pass.", ""))
	case "fail":
		report.Checks = append(report.Checks, warn("x_google_dkim", "X-Google-DKIM", -0.2, "Google-internes DKIM-Verification-Signal: fail – Mail könnte durch Googles Infrastruktur als verdächtig eingestuft werden.", "DKIM-Signatur korrekt konfigurieren."))
	default:
		report.Checks = append(report.Checks, info("x_google_dkim", "X-Google-DKIM", 0.0, "Kein X-Google-DKIM-Signal in Authentication-Results.", "Nur relevant bei Routing über Google-Infrastruktur."))
	}

	mimeFindings, parsedBody := inspectBody(headers, bodyBytes)
	report.Checks = append(report.Checks, mimeFindings...)

	links := extractLinks(parsedBody.AllText + "\n" + parsedBody.HTML)
	report.Links = dedupeSorted(links)
	urlFindings, spamSignals := evaluateURLs(report.Links)
	report.Checks = append(report.Checks, urlFindings...)
	report.SpamSignals = append(report.SpamSignals, spamSignals...)
	report.Checks = append(report.Checks, templateURLCheck(report.Links, mailType))
	report.Checks = append(report.Checks, linkDomainMismatchCheck(parsedBody.HTML, fromDomain))
	if e.opts.EnableBrokenLinks || in.EnableBrokenLinks {
		report.Checks = append(report.Checks, brokenLinksCheck(ctx, report.Links))
	} else {
		report.Checks = append(report.Checks, info("broken_links", "Broken-Link-Check (HTTP)", 0.0, "Broken-Link-Check deaktiviert – Opt-in erforderlich.", ""))
	}

	htmlFindings := htmlHeuristics(parsedBody.HTML, e.opts.HiddenHTMLMax)
	report.Checks = append(report.Checks, htmlFindings...)

	subjectChecks, subjectSignals := subjectHeuristics(decodeHeaderText(headers.Get("Subject")))
	report.Checks = append(report.Checks, subjectChecks...)
	report.SpamSignals = append(report.SpamSignals, subjectSignals...)

	headChecks, headWarnings := headerHeuristics(headers)
	report.Checks = append(report.Checks, headChecks...)
	report.Warnings = append(report.Warnings, headWarnings...)

	unicodeCheck, unicodeSignal := unicodeObfuscationCheck(parsedBody.AllText)
	report.Checks = append(report.Checks, unicodeCheck)
	if unicodeSignal != "" {
		report.SpamSignals = append(report.SpamSignals, unicodeSignal)
	}

	// The mail type is derived from headers alone, and every bulk signal it looks
	// for is a List-* or Feedback-ID header. A newsletter that forgot those is
	// therefore classified as personal — and the List-Unsubscribe check is then
	// skipped as "not applicable" for exactly the mail that needs it. Once the
	// body is parsed, its content can say otherwise.
	if mailType == "personal" && looksLikeBulkContent(headers, parsedBody) {
		mailType = "bulk"
		report.Warnings = append(report.Warnings, "Diese Nachricht sieht inhaltlich nach einem Newsletter aus, trägt aber keine der Kopfzeilen, an denen Mailprogramme das erkennen (List-Unsubscribe, List-Id). Sie wird deshalb wie eine Massensendung bewertet.")
	}
	report.MailType = mailType

	newsletterChecks := newsletterHeuristics(headers, parsedBody, mailType)
	report.Checks = append(report.Checks, newsletterChecks...)

	// enrichCtx is used both by the simulation placeholder path and the normal
	// enrichment loop below, so it is declared before the network-check branch.
	enrichCtx := checkContext{
		Now:            report.CreatedAt,
		Message:        in.Message,
		SMTPDomain:     in.SMTPDomain,
		Headers:        headers,
		FromDomain:     fromDomain,
		EnvelopeDomain: envelopeDomain,
		ReturnPath:     headers.Get("Return-Path"),
		ReturnDomain:   returnPathDomain,
		AuthHeaders:    authHeaderValues,
		SPFResult:      spfResult,
		SPFRecords:     spfRecords,
		DKIMResult:     dkimResult,
		DKIMDomain:     dkimDomain,
		DKIMDetail:     dkimDetail,
		DKIMKey:        keyDiag,
		DMARCResult:    dmarcResult,
		DMARCRecords:   dmarcRecords,
		DMARCPolicy:    dmarcPolicy,
		AlignedSPF:     alignedSPF,
		AlignedDKIM:    alignedDKIM,
		ReceivedLines:  receivedLines,
		ParsedBody:     parsedBody,
		Links:          report.Links,
	}

	// ── Network-bound checks: executed concurrently ────────────────────────────
	// Each does DNS / HTTP / TCP lookups and is independent of the others. Running
	// them in parallel (each panic-isolated) keeps the report fast, and a single
	// failing lookup can never abort the whole analysis.
	//
	// In SimulationMode all Group B/C network checks are replaced with placeholder
	// info results; individual checks can be triggered on-demand via the recheck API.
	// Note: "spf" and "dmarc" are Group A (parsed from Authentication-Results headers)
	// and must NOT appear here — they already run above. Including them would add a
	// second info-status entry that breaks essentialsAllPass and caps the score.
	if in.SimulationMode {
		simGroupBIDs := []string{
			// Note: spf, dmarc, spf_strictness, dmarc_policy are Group A (run above
			// from Authentication-Results / parsed headers) — do NOT list them here.
			"mx_records", "address_records", "dkim_keylength", "envelope_mx",
			"mta_sts", "tls_rpt", "bimi", "dnssec", "dane_tlsa",
			"ptr", "ptr_pattern", "link_blocklist", "rbl", "from_domain_rcv",
		}
		// Group B placeholders (DNS/network)
		for _, id := range simGroupBIDs {
			ph := info(id, checkNameDE(id), 0, simPlaceholderText(id), "")
			ph = enrichCheckResult(ph, enrichCtx)
			if ph.TechnicalDetails == nil {
				ph.TechnicalDetails = map[string]string{}
			}
			ph.TechnicalDetails[simulatorSkippedMarker] = "ja"
			report.Checks = append(report.Checks, ph)
		}
		// Group C placeholders (opt-in). Note: broken_links is handled in Group A
		// (lines 483-487) and must NOT appear here — it would create a duplicate.
		for _, id := range []string{"domain_age", "domain_blocklist"} {
			ph := info(id, checkNameDE(id), 0, simPlaceholderText(id), "")
			ph = enrichCheckResult(ph, enrichCtx)
			if ph.TechnicalDetails == nil {
				ph.TechnicalDetails = map[string]string{}
			}
			ph.TechnicalDetails[simulatorSkippedMarker] = "ja"
			report.Checks = append(report.Checks, ph)
		}
		// SPF, DKIM and DMARC were read out of the pasted Authentication-Results
		// header, not measured. On a real delivery this server runs those checks
		// itself against the connecting IP; here it can only repeat what the
		// pasted text asserts — and pasted text can assert anything. Saying so is
		// the difference between a simulation and a false claim.
		markSimulatedAuthResults(report.Checks)
		if n := countSimulatorSkipped(report.Checks); n > 0 {
			report.Warnings = append(report.Warnings, fmt.Sprintf("Dies ist ein Teilergebnis: %d Prüfungen laufen im Simulator nicht, weil sie eine echte Zustellung voraussetzen. Der Wert lässt sich deshalb nicht mit dem einer versendeten Testmail vergleichen.", n))
		}
	} else {
		netTasks := []checkTask{
			{"mx_records", func(c context.Context) []model.CheckResult { return one(mxRecordCheck(c, primaryDomain)) }},
			{"address_records", func(c context.Context) []model.CheckResult { return one(addressRecordCheck(c, primaryDomain)) }},
			{"dkim_keylength", func(c context.Context) []model.CheckResult {
				return one(dkimKeyLengthCheck(c, strings.Join(headers["Dkim-Signature"], "\n")))
			}},
			{"envelope_mx", func(c context.Context) []model.CheckResult {
				if nullSender {
					return one(info("envelope_mx", "Bounce-Empfang (Envelope-MX)", 0.0, "Leerer Envelope-Absender (<>): Auf diese Mail folgen keine Bounces, die Prüfung der Bounce-Domain entfällt.", ""))
				}
				return one(envelopeBounceMXCheck(c, firstNonEmpty(returnPathDomain, envelopeDomain), primaryDomain))
			}},
			{"mta_sts", func(c context.Context) []model.CheckResult { return one(mtaStsCheck(c, primaryDomain)) }},
			{"tls_rpt", func(c context.Context) []model.CheckResult { return one(tlsRptCheck(c, primaryDomain)) }},
			{"bimi", func(c context.Context) []model.CheckResult { return one(bimiCheck(c, primaryDomain)) }},
			{"dnssec", func(c context.Context) []model.CheckResult { return one(dnssecCheck(c, primaryDomain)) }},
			{"dane_tlsa", func(c context.Context) []model.CheckResult { return one(daneCheck(c, primaryDomain)) }},
			{"ptr", func(c context.Context) []model.CheckResult {
				return one(ptrPlausibility(c, in.Message.RemoteIP, in.Message.HELO))
			}},
			{"ptr_pattern", func(c context.Context) []model.CheckResult { return one(ptrPatternCheck(c, in.Message.RemoteIP)) }},
			{"from_domain_rcv", func(c context.Context) []model.CheckResult {
				bounceDomain := firstNonEmpty(returnPathDomain, envelopeDomain)
				if nullSender {
					bounceDomain = ""
				}
				return one(fromDomainReceiveCheck(c, fromDomain, bounceDomain))
			}},
		}
		if e.opts.EnableRBLChecks {
			netTasks = append(netTasks, checkTask{"rbl", func(c context.Context) []model.CheckResult {
				return rblHeuristics(c, in.Message.RemoteIP, e.opts.RBLProviders)
			}})
		}
		if e.opts.EnableSpamAssassin && strings.TrimSpace(e.opts.SpamAssassinHostPort) != "" {
			netTasks = append(netTasks, checkTask{"spamassassin", func(c context.Context) []model.CheckResult {
				return one(spamAssassinHeuristic(c, e.opts.SpamAssassinHostPort, in.Message.RawSource, e.opts.SpamAssassinWarnRatio, e.opts.SpamAssassinTimeout))
			}})
		}
		if e.opts.EnableRspamd && strings.TrimSpace(e.opts.RspamdURL) != "" {
			netTasks = append(netTasks, checkTask{"rspamd", func(c context.Context) []model.CheckResult {
				return one(rspamdHeuristic(c, e.opts.RspamdURL, e.opts.RspamdPassword, in.Message, e.opts.RspamdTimeout))
			}})
		}
		// Group C — opt-in third-party reputation checks (off by default). Enabled
		// either globally by the operator (e.opts) or per-mailbox by the user (in.*).
		if e.opts.EnableDomainAge || in.EnableDomainAge {
			netTasks = append(netTasks, checkTask{"domain_age", func(c context.Context) []model.CheckResult { return one(domainAgeCheck(c, primaryDomain)) }})
		}
		if e.opts.EnableDomainBlocklist || in.EnableDomainBlocklist {
			netTasks = append(netTasks, checkTask{"domain_blocklist", func(c context.Context) []model.CheckResult {
				return one(domainBlocklistCheck(c, primaryDomain, e.opts.DomainBlocklistProviders))
			}})
			netTasks = append(netTasks, checkTask{"link_blocklist", func(c context.Context) []model.CheckResult {
				return one(linkBlocklistCheck(c, report.Links, e.opts.DomainBlocklistProviders))
			}})
		}
		report.Checks = append(report.Checks, runChecksConcurrently(ctx, netTasks, 8)...)
	}

	for i := range report.Checks {
		report.Checks[i] = enrichCheckResult(report.Checks[i], enrichCtx)
	}

	for _, c := range report.Checks {
		report.Score += c.ScoreDelta
	}

	// Collect advice worst-first so the sidebar leads with what actually costs
	// the sender delivery, not with whatever sorts first alphabetically.
	sortedForAdvice := make([]model.CheckResult, len(report.Checks))
	copy(sortedForAdvice, report.Checks)
	sort.SliceStable(sortedForAdvice, func(i, j int) bool {
		return sortedForAdvice[i].ScoreDelta < sortedForAdvice[j].ScoreDelta
	})
	for _, c := range sortedForAdvice {
		if c.Status == "fail" || c.Status == "warn" {
			if c.Recommendation != "" {
				report.Suggestions = append(report.Suggestions, c.Recommendation)
			} else if c.Suggestion != "" {
				report.Suggestions = append(report.Suggestions, c.Suggestion)
			}
		}
	}

	report.Score = clampScore(report.Score)
	// A perfect 10 must be earned: it requires every essential check to actually
	// pass (a clean SPF, DKIM, DMARC and PTR), not merely "not fail". This closes
	// the loophole where an unconfirmed/neutral essential (e.g. an ambiguous SPF
	// result, score delta 0) could still leave the score at a full 10.
	// In SimulationMode ptr is always a placeholder (info, not pass) so we skip
	// the gate — otherwise the score would always be capped regardless of content.
	if !in.SimulationMode && report.Score > essentialPerfectCap && !essentialsAllPass(report.Checks) {
		report.Score = essentialPerfectCap
	}
	// A report that could not ask DNS is incomplete, not clean. Say so at the
	// top so the score is not mistaken for a finished verdict.
	if n := countUnresolved(report.Checks); n > 0 {
		report.Warnings = append(report.Warnings, unresolvedWarning(n))
	}
	// Deduplicate but keep the order the checks produced, which runs from the
	// most severe finding downwards. Sorting alphabetically put whichever advice
	// happened to start with an early letter at the top of the sidebar, so the
	// reader met a cosmetic tip before the reason their mail lands in spam.
	report.Suggestions = dedupeKeepOrder(report.Suggestions)
	report.Warnings = dedupeSorted(report.Warnings)
	report.SpamSignals = dedupeSorted(report.SpamSignals)
	assignLabel(&report)
	return report
}

func pass(id, name string, delta float64, summary, suggestion string) model.CheckResult {
	return model.CheckResult{ID: id, Name: name, Status: "pass", ScoreDelta: delta, Summary: summary, Suggestion: suggestion}
}
func warn(id, name string, delta float64, summary, suggestion string) model.CheckResult {
	return model.CheckResult{ID: id, Name: name, Status: "warn", ScoreDelta: delta, Summary: summary, Suggestion: suggestion}
}
func fail(id, name string, delta float64, summary, suggestion string) model.CheckResult {
	return model.CheckResult{ID: id, Name: name, Status: "fail", ScoreDelta: delta, Summary: summary, Suggestion: suggestion}
}
func info(id, name string, delta float64, summary, suggestion string) model.CheckResult {
	return model.CheckResult{ID: id, Name: name, Status: "info", ScoreDelta: delta, Summary: summary, Suggestion: suggestion}
}

// na returns a "not applicable" check result for checks that are irrelevant for
// a detected mail type (e.g. Return-Path for personal mails). N/A checks carry
// no score delta and are shown greyed-out in the report.
func na(id, name, mailType string) model.CheckResult {
	return model.CheckResult{
		ID:      id,
		Name:    name,
		Status:  "na",
		Summary: "Nicht zutreffend für " + MailTypeLabel(mailType) + "-Mails – kein Einfluss auf den Score.",
	}
}

// detectMailType inspects the message headers and returns one of
// "personal", "transactional", "bulk", or "unknown".
// isIPLiteralHELO reports whether a HELO/EHLO argument is an IP address, in
// either the bare form or the bracketed form RFC 5321 §4.1.3 prescribes
// (including the "IPv6:" prefix it requires for v6 literals).
func isIPLiteralHELO(helo string) bool {
	h := strings.TrimSpace(helo)
	if net.ParseIP(h) != nil {
		return true
	}
	if !strings.HasPrefix(h, "[") || !strings.HasSuffix(h, "]") {
		return false
	}
	inner := strings.TrimSuffix(strings.TrimPrefix(h, "["), "]")
	inner = strings.TrimPrefix(inner, "IPv6:")
	inner = strings.TrimPrefix(inner, "ipv6:")
	return net.ParseIP(inner) != nil
}

// bulkContentPattern matches the wording a newsletter carries even when its
// headers do not: the unsubscribe line every bulk sender is legally required to
// include somewhere in the body.
var bulkContentPattern = regexp.MustCompile(`(?i)(abmelden|abbestellen|austragen|unsubscribe|newsletter abbestellen|aus dem verteiler|vom newsletter|opt.?out|abmeldelink)`)

// looksLikeBulkContent reports whether a message reads like a bulk mailing even
// though it carries none of the headers detectMailType looks for.
//
// Without this, the classification was circular: the only bulk signals were the
// List-* headers, so a newsletter missing them counted as personal, and the
// List-Unsubscribe check was then reported as "not applicable" — silently
// excusing the one mail that actually had the problem.
//
// The test is deliberately conservative: an unsubscribe phrase alone is not
// enough, since a personal mail can mention one. It must coincide with the
// shape of a mailing — HTML with a fair number of links.
func looksLikeBulkContent(headers mail.Header, body parsedBody) bool {
	if !bulkContentPattern.MatchString(body.AllText) {
		return false
	}
	if !body.HasHTMLPart {
		return false
	}
	// A personal message rarely carries this many links.
	if strings.Count(strings.ToLower(body.HTML), "<a ") < 5 {
		return false
	}
	// A reply or forward in a running conversation is not a mailing.
	if strings.TrimSpace(headers.Get("In-Reply-To")) != "" || strings.TrimSpace(headers.Get("References")) != "" {
		return false
	}
	return true
}

func detectMailType(headers mail.Header) string {
	// ── Bulk / Newsletter signals ──────────────────────────────────────────────
	prec := strings.ToLower(strings.TrimSpace(headers.Get("Precedence")))
	if prec == "bulk" || prec == "list" || prec == "junk" {
		return "bulk"
	}
	for _, h := range []string{
		"List-Unsubscribe", "List-ID", "List-Id",
		"List-Archive", "List-Post",
		"Feedback-ID", "X-Feedback-ID",
	} {
		if strings.TrimSpace(headers.Get(h)) != "" {
			return "bulk"
		}
	}

	// ── Transactional signals ──────────────────────────────────────────────────
	autoSub := strings.ToLower(strings.TrimSpace(headers.Get("Auto-Submitted")))
	if autoSub != "" && autoSub != "no" {
		return "transactional"
	}

	// ── Personal MUA signals ───────────────────────────────────────────────────
	mua := strings.ToLower(strings.TrimSpace(headers.Get("X-Mailer"))) +
		" " + strings.ToLower(strings.TrimSpace(headers.Get("User-Agent")))
	for _, kw := range []string{
		"outlook", "thunderbird", "apple mail", "airmail", "evolution",
		"lotus notes", "the bat", "mutt", "emclient", "yahoo mail", "gmail",
	} {
		if strings.Contains(mua, kw) {
			return "personal"
		}
	}

	// ── Consumer webmail provider (no X-Mailer set by web UI) ─────────────────
	fromAddr := strings.ToLower(strings.TrimSpace(headers.Get("From")))
	if isConsumerWebmail(fromAddr) {
		return "personal"
	}

	// ── Default: no bulk signals present → treat as personal ──────────────────
	// Bulk mailers always carry at least one of Precedence/List-*/Feedback-ID.
	// If none of those are present, the mail is most likely a human-sent
	// message (custom domain, Workspace, self-hosted, etc.) and bulk-only
	// checks (Return-Path, List-Unsubscribe) should not penalise it.
	return "personal"
}

// isConsumerWebmail reports whether the From-header address belongs to a
// well-known consumer webmail provider (as opposed to a business or ESP domain).
func isConsumerWebmail(fromHeader string) bool {
	// Extract the domain part from the address (handle "Name <user@domain>" form).
	at := strings.LastIndex(fromHeader, "@")
	if at < 0 {
		return false
	}
	domain := fromHeader[at+1:]
	// Strip trailing ">" and whitespace that may follow the domain.
	domain = strings.TrimRight(domain, "> \t\r\n")

	// Remove any subdomain prefix so mail.yahoo.de → yahoo.de still matches.
	// We keep one level of TLD so e.g. googlemail.com works directly.
	parts := strings.Split(domain, ".")
	if len(parts) >= 2 {
		// Use last two labels as the registrable domain for lookup.
		domain = parts[len(parts)-2] + "." + parts[len(parts)-1]
	}

	switch domain {
	case
		// Google
		"gmail.com", "googlemail.com",
		// Microsoft
		"outlook.com", "hotmail.com", "hotmail.de", "hotmail.fr",
		"live.com", "live.de", "live.fr", "msn.com",
		// Yahoo
		"yahoo.com", "yahoo.de", "yahoo.fr", "yahoo.co.uk",
		"yahoo.es", "yahoo.it", "ymail.com",
		// Apple
		"icloud.com", "me.com", "mac.com",
		// German providers
		"gmx.de", "gmx.net", "gmx.com", "gmx.at", "gmx.ch",
		"web.de", "t-online.de", "freenet.de", "arcor.de",
		// Privacy / encrypted
		"protonmail.com", "proton.me", "tutanota.com", "tutanota.de",
		"tuta.io", "skiff.com",
		// Other popular consumer providers
		"fastmail.com", "fastmail.fm", "pm.me",
		"aol.com", "aol.de", "aim.com",
		"zoho.com", "mail.com",
		"yandex.com", "yandex.ru":
		return true
	}
	return false
}

// MailTypeLabel returns a human-readable German label for a mail type.
func MailTypeLabel(t string) string {
	switch t {
	case "bulk":
		return "Newsletter/Bulk"
	case "transactional":
		return "Transactional"
	case "personal":
		return "Persönlich"
	default:
		return "Unbekannt"
	}
}

// MailTypeIcon returns the emoji icon for a mail type.
func MailTypeIcon(t string) string {
	switch t {
	case "bulk":
		return "📬"
	case "transactional":
		return "⚙️"
	case "personal":
		return "🧑"
	default:
		return "❓"
	}
}

// errorCheck represents a check that could not be completed internally (panic or
// unexpected error). It is informational and never penalises the score.
func errorCheck(id, msg string) model.CheckResult {
	return model.CheckResult{
		ID:               id,
		Name:             "Prüfung nicht abgeschlossen",
		Status:           "info",
		ScoreDelta:       0,
		Summary:          "Diese Prüfung konnte intern nicht abgeschlossen werden und wurde übersprungen.",
		TechnicalDetails: map[string]string{"error": msg},
		Category:         "Header und Rohdaten",
	}
}

// one wraps a single CheckResult into a slice for the concurrent task runner.
func one(c model.CheckResult) []model.CheckResult { return []model.CheckResult{c} }

// checkTask is a named, network-bound check executed by runChecksConcurrently.
type checkTask struct {
	name string
	fn   func(context.Context) []model.CheckResult
}

// runChecksConcurrently runs tasks in parallel (bounded by limit), isolating each
// from panics, and returns their results in deterministic task order.
func runChecksConcurrently(ctx context.Context, tasks []checkTask, limit int) []model.CheckResult {
	if limit <= 0 {
		limit = 8
	}
	results := make([][]model.CheckResult, len(tasks))
	sem := make(chan struct{}, limit)
	var wg sync.WaitGroup
	for i, t := range tasks {
		wg.Add(1)
		sem <- struct{}{}
		go func(i int, t checkTask) {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() {
				if r := recover(); r != nil {
					results[i] = []model.CheckResult{errorCheck(t.name, fmt.Sprintf("%v", r))}
				}
			}()
			results[i] = t.fn(ctx)
		}(i, t)
	}
	wg.Wait()
	out := make([]model.CheckResult, 0, len(tasks))
	for _, r := range results {
		out = append(out, r...)
	}
	return out
}

type checkContext struct {
	Now            time.Time
	Message        model.Message
	SMTPDomain     string
	Headers        mail.Header
	FromDomain     string
	EnvelopeDomain string
	ReturnPath     string
	ReturnDomain   string
	AuthHeaders    []string
	SPFResult      string
	SPFRecords     []string
	DKIMResult     string
	DKIMDomain     string
	DKIMDetail     string
	DKIMKey        dkimKeyDiag
	DMARCResult    string
	DMARCRecords   []string
	DMARCPolicy    string
	AlignedSPF     bool
	AlignedDKIM    bool
	ReceivedLines  []string
	ParsedBody     parsedBody
	Links          []string
}

func mxRecordCheck(ctx context.Context, domain string) model.CheckResult {
	domain = strings.TrimSpace(strings.TrimSuffix(domain, "."))
	if domain == "" {
		return info("mx_records", "MX-Records", 0.0, "Keine Domain für den MX-Check ermittelbar.", "Header-From oder Envelope-From sauber setzen.")
	}
	mxs, st := lookupMX(ctx, domain)
	if st == dnsUnavailable {
		return unresolved("mx_records", "MX-Records", "Die MX-Einträge")
	}
	if st == dnsAbsent {
		if _, ipSt := lookupIPAddr(ctx, domain); ipSt == dnsAbsent {
			return warn("mx_records", "MX-Records", -0.3, fmt.Sprintf("Für %s wurde kein MX-Record gefunden und auch kein A/AAAA-Record. Antworten und Rückläufer an diese Domain haben kein Ziel.", domain), fmt.Sprintf("Falls %s E-Mails empfangen soll, in der DNS-Zone einen MX-Record setzen, z. B. %s. MX 10 mail.%s.", domain, domain, domain))
		}
		return warn("mx_records", "MX-Records", -0.3, fmt.Sprintf("Für %s wurde kein MX-Record gefunden.", domain), fmt.Sprintf("Falls %s E-Mails empfangen soll, in der DNS-Zone einen MX-Record setzen, z. B. %s. MX 10 mail.%s.", domain, domain, domain))
	}
	if isNullMX(mxs) {
		return warn("mx_records", "MX-Records", -0.3, fmt.Sprintf("%s nimmt laut Null-MX (MX 0 .) keine Mail an.", domain), fmt.Sprintf("Soll %s Antworten und Rückläufer empfangen, den Null-MX durch einen MX-Record auf einen Mailserver ersetzen.", domain))
	}
	values := make([]string, 0, len(mxs))
	for _, mx := range mxs {
		values = append(values, fmt.Sprintf("%s MX %d %s", domain, mx.Pref, strings.TrimSuffix(mx.Host, ".")))
	}
	return withDetails(pass("mx_records", "MX-Records", 0.1, fmt.Sprintf("Für %s sind %d MX-Record(s) vorhanden.", domain, len(mxs)), ""), map[string]string{
		"domain":     domain,
		"mx_records": strings.Join(values, "\n"),
	})
}

func addressRecordCheck(ctx context.Context, domain string) model.CheckResult {
	domain = strings.TrimSpace(strings.TrimSuffix(domain, "."))
	if domain == "" {
		return info("address_records", "A/AAAA-Records", 0.0, "Keine Domain für A/AAAA-Check ermittelbar.", "Header-From oder Envelope-From sauber setzen.")
	}
	ips, st := lookupIPAddr(ctx, domain)
	if st == dnsUnavailable {
		return unresolved("address_records", "A/AAAA-Records", "Die A/AAAA-Einträge")
	}
	if st == dnsAbsent {
		// Eine Maildomain braucht keine A/AAAA-Records, wenn MX-Records auf die
		// Mailserver zeigen. Das ist der übliche Aufbau: die Hauptdomain trägt nur
		// MX, SPF und DMARC, der Server heißt mail.<domain>.
		mxs, mxSt := lookupMX(ctx, domain)
		det := map[string]string{"domain": domain}
		switch {
		case mxSt == dnsOK && len(mxs) > 0 && !isNullMX(mxs):
			hosts := make([]string, 0, len(mxs))
			for _, mx := range mxs {
				hosts = append(hosts, strings.TrimSuffix(mx.Host, "."))
			}
			det["mx_hosts"] = strings.Join(hosts, "\n")
			return withDetails(info("address_records", "A/AAAA-Records", 0.0,
				fmt.Sprintf("%s hat keine A/AAAA-Records. Mail läuft über die MX-Records (%d) und braucht sie nicht.", domain, len(mxs)), ""), det)
		case mxSt == dnsUnavailable:
			return unresolved("address_records", "A/AAAA-Records", "Die MX- und A/AAAA-Einträge von "+domain)
		}
		return scoredByMXCheck(withDetails(warn("address_records", "A/AAAA-Records", 0.0,
			fmt.Sprintf("%s hat weder A/AAAA- noch MX-Records. Antworten und Rückläufer an diese Domain haben kein Ziel.", domain),
			fmt.Sprintf("MX-Record für %s auf den Mailserver setzen (oder A/AAAA, wenn die Domain selbst der Mailserver ist).", domain)), det))
	}
	values := make([]string, 0, len(ips))
	for _, ip := range ips {
		values = append(values, ip.IP.String())
	}
	return withDetails(pass("address_records", "A/AAAA-Records", 0.1, fmt.Sprintf("%s löst auf %d Adresse(n) auf.", domain, len(ips)), ""), map[string]string{
		"domain":         domain,
		"a_aaaa_records": strings.Join(values, "\n"),
	})
}

func spfAlignmentCheck(fromDomain, envelopeDomain, spfResult string, aligned bool) model.CheckResult {
	if fromDomain == "" || envelopeDomain == "" {
		return warn("spf_alignment", "SPF Alignment", -0.4, "SPF-Alignment konnte nicht vollstaendig bewertet werden.", "Header-From und Envelope-From mit klaren Domains setzen.")
	}
	if spfResult == "pass" && aligned {
		return pass("spf_alignment", "SPF Alignment", 0.2, "SPF besteht und ist mit der sichtbaren From-Domain aligned.", "")
	}
	if spfResult == "pass" {
		return warn("spf_alignment", "SPF Alignment", -0.4, "SPF besteht, ist aber nicht mit der sichtbaren From-Domain aligned.", "Envelope-From/Bounce-Domain auf eine Subdomain der sichtbaren From-Domain umstellen oder DKIM Alignment sicherstellen.")
	}
	return warn("spf_alignment", "SPF Alignment", -0.5, "SPF liefert kein pass; dadurch kann SPF nicht für DMARC-Alignment zählen.", "SPF für die Envelope-From-Domain korrigieren.")
}

func dkimAlignmentCheck(fromDomain, dkimDomain, dkimResult string, aligned bool) model.CheckResult {
	if dkimResult != "pass" {
		return warn("dkim_alignment", "DKIM Alignment", -0.5, "DKIM liefert kein pass; DKIM kann nicht für DMARC-Alignment zählen.", "DKIM-Signatur für die sichtbare From-Domain oder eine passende Subdomain aktivieren.")
	}
	if aligned {
		return pass("dkim_alignment", "DKIM Alignment", 0.2, "DKIM besteht und ist mit der sichtbaren From-Domain aligned.", "")
	}
	return warn("dkim_alignment", "DKIM Alignment", -0.4, "DKIM besteht, aber die Signaturdomain passt nicht zur sichtbaren From-Domain.", "DKIM d= auf die From-Domain oder eine erlaubte Subdomain setzen.")
}

func dmarcAlignmentCheck(fromDomain, spfResult, dkimResult string, alignedSPF, alignedDKIM bool) model.CheckResult {
	if fromDomain == "" {
		return warn("dmarc_alignment", "DMARC Alignment", -0.5, "DMARC-Alignment konnte ohne From-Domain nicht bewertet werden.", "Einen gueltigen From-Header mit Domain setzen.")
	}
	if (spfResult == "pass" && alignedSPF) || (dkimResult == "pass" && alignedDKIM) {
		return pass("dmarc_alignment", "DMARC Alignment", 0.2, "Mindestens SPF oder DKIM ist aligned und kann DMARC tragen.", "")
	}
	return fail("dmarc_alignment", "DMARC Alignment", -0.9, "Weder SPF noch DKIM sind aligned; DMARC kann dadurch scheitern.", "SPF oder DKIM so konfigurieren, dass die authentifizierte Domain zur Header-From-Domain passt.")
}

func tlsTransportCheck(received []string) model.CheckResult {
	// The first Received line is the most recent hop: the delivery to this
	// server, whose TLS state this server established itself. Every line below
	// it was written by a system we cannot verify, and a "TLS" somewhere down
	// the chain says nothing about whether the final leg was encrypted — which
	// is the leg the check is about. Scanning all of them at once meant the
	// verdict was inherited from a stranger's header.
	if len(received) > 0 {
		first := strings.ToLower(received[0])
		switch {
		case strings.Contains(first, "esmtps") || strings.Contains(first, "with tls") || strings.Contains(first, "cipher"):
			return pass("tls_transport", "TLS Transport", 0.1, "Die Nachricht wurde verschlüsselt (STARTTLS) an diesen Server übergeben.", "")
		case strings.Contains(first, "esmtp") || strings.Contains(first, " smtp"):
			return warn("tls_transport", "TLS Transport", -0.2, "Die Nachricht wurde unverschlüsselt an diesen Server übergeben. Mitlesen ist auf dem Transportweg damit möglich.", "Im Versandsystem STARTTLS für ausgehende Verbindungen aktivieren. Fast alle Empfänger bieten es an; ohne es geht die Nachricht im Klartext über fremde Netze.")
		}
	}
	raw := strings.ToLower(strings.Join(received, "\n"))
	if strings.Contains(raw, "tls") || strings.Contains(raw, "esmtps") || strings.Contains(raw, "cipher") {
		return info("tls_transport", "TLS Transport", 0.0, "Verschlüsselter Transport ist an einer früheren Station belegt, für die Übergabe an diesen Server aber nicht eindeutig.", "")
	}
	return warn("tls_transport", "TLS Transport", -0.2, "Kein klarer Nachweis für verschlüsselten Transport in den Received-Headern.", "Im Versandsystem STARTTLS für ausgehende SMTP-Verbindungen aktivieren.")
}

// ── Group A: deeper checks derived from already-available data ──────────────

// dmarcPolicyCheck evaluates the strength of the published DMARC policy (p=).
func dmarcPolicyCheck(records []string, policy string) model.CheckResult {
	if len(records) == 0 {
		return info("dmarc_policy", "DMARC-Policy-Stärke", 0.0, "Keine DMARC-Policy auswertbar (kein DMARC-Record).", "Zuerst einen DMARC-Record veröffentlichen.")
	}
	p := strings.ToLower(strings.TrimSpace(policy))
	hasRUA := strings.Contains(strings.ToLower(strings.Join(records, " ")), "rua=")
	ruaNote := ""
	if !hasRUA {
		ruaNote = " Es ist keine rua=-Reporting-Adresse gesetzt – ohne Reports sehen Sie nicht, wer in Ihrem Namen sendet."
	}
	joined := strings.ToLower(strings.Join(records, " "))
	// pct= says what share of failing mail the policy is actually applied to.
	// It defaults to 100, but "p=reject; pct=1" means one message in a hundred —
	// which was being reported as the strongest possible protection.
	pct := 100
	if v := extractTagValue(joined, "pct"); v != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 && n <= 100 {
			pct = n
		}
	}
	sp := extractTagValue(joined, "sp")
	det := map[string]string{"policy": emptyFallback(p, "none"), "rua_present": strconv.FormatBool(hasRUA), "dmarc_records": strings.Join(records, "\n"), "pct": strconv.Itoa(pct), "subdomain_policy": emptyFallback(sp, "wie p=")}

	pctNote := ""
	if pct < 100 {
		pctNote = fmt.Sprintf(" Achtung: pct=%d bedeutet, dass die Regel nur auf %d %% der betroffenen Nachrichten angewendet wird — der Schutz gilt also nur zu einem Bruchteil.", pct, pct)
	}
	// A weaker sp= overrides p= for every subdomain, which is where spoofing
	// attempts usually aim.
	spNote := ""
	if sp != "" && sp != p {
		spNote = fmt.Sprintf(" Für Subdomains gilt abweichend sp=%s.", sp)
		if (p == "reject" || p == "quarantine") && sp == "none" {
			spNote += " Damit sind alle Subdomains ungeschützt — genau dort setzen Fälschungsversuche meist an."
		}
	}
	ruaNote += pctNote + spNote

	switch p {
	case "reject":
		if pct < 100 || sp == "none" {
			return withDetails(warn("dmarc_policy", "DMARC-Policy-Stärke", -0.2, "DMARC p=reject ist gesetzt, greift aber nicht vollständig."+ruaNote, dmarcWeakPolicyFix("reject", pct, sp)), det)
		}
		return withDetails(pass("dmarc_policy", "DMARC-Policy-Stärke", 0.3, "DMARC p=reject – stärkster Schutz gegen Domain-Spoofing."+ruaNote, ruaOnlyRec(hasRUA)), det)
	case "quarantine":
		if pct < 100 || sp == "none" {
			return withDetails(warn("dmarc_policy", "DMARC-Policy-Stärke", -0.2, "DMARC p=quarantine ist gesetzt, greift aber nicht vollständig."+ruaNote, dmarcWeakPolicyFix("quarantine", pct, sp)), det)
		}
		return withDetails(pass("dmarc_policy", "DMARC-Policy-Stärke", 0.1, "DMARC p=quarantine – mittlerer Schutz; verdächtige Mails landen im Spam."+ruaNote, "Sobald die Reports sauber sind, auf p=reject erhöhen."), det)
	case "none":
		return withDetails(warn("dmarc_policy", "DMARC-Policy-Stärke", -0.3, "DMARC p=none – nur Monitoring, kein aktiver Schutz vor Domain-Spoofing."+ruaNote, "Nach einer Monitoring-Phase auf p=quarantine und später p=reject erhöhen."), det)
	default:
		return withDetails(warn("dmarc_policy", "DMARC-Policy-Stärke", -0.2, "DMARC-Record vorhanden, aber keine gültige p=-Policy erkannt.", "Gültige Policy setzen: p=none, p=quarantine oder p=reject."), det)
	}
}

// dmarcWeakPolicyFix nennt nur die Schritte, die der veröffentlichte Record
// wirklich braucht. Ein pct= wird nur empfohlen zu entfernen, wenn es gesetzt
// ist, und sp= nur, wenn es die Subdomains schwächer stellt als p=.
func dmarcWeakPolicyFix(p string, pct int, sp string) string {
	steps := make([]string, 0, 2)
	if pct < 100 {
		steps = append(steps, "pct= entfernen (dann gilt der Standardwert 100)")
	}
	if sp == "none" {
		steps = append(steps, "sp= weglassen (dann gilt für Subdomains dieselbe Policy wie für die Hauptdomain) oder mindestens auf "+p+" setzen")
	}
	if len(steps) == 0 {
		return "Policy und Subdomain-Policy prüfen und auf " + p + " angleichen."
	}
	return strings.Join(steps, " und ") + "."
}

func ruaOnlyRec(hasRUA bool) string {
	if hasRUA {
		return ""
	}
	return "rua=mailto:dmarc@ihre-domain für aggregierte Reports ergänzen, um Versandquellen zu überwachen."
}

// spfStrictnessCheck evaluates the SPF 'all' qualifier and the top-level DNS
// lookup count (RFC 7208 limits SPF to 10 DNS-querying mechanisms).
// When the record uses redirect= without an all mechanism, the redirect target
// is resolved (one additional DNS lookup) and its all qualifier is evaluated.
func spfStrictnessCheck(ctx context.Context, records []string) model.CheckResult {
	if len(records) == 0 {
		return info("spf_strictness", "SPF-Strenge", 0.0, "Kein SPF-Record auswertbar.", "Zuerst einen SPF-Record (v=spf1 …) veröffentlichen.")
	}
	rec := strings.ToLower(strings.TrimSpace(records[0]))
	lookups := 0
	redirectTarget := ""
	for _, tok := range strings.Fields(rec) {
		t := strings.TrimLeft(tok, "+-~?")
		if strings.HasPrefix(t, "include:") || t == "a" || strings.HasPrefix(t, "a:") ||
			t == "mx" || strings.HasPrefix(t, "mx:") || strings.HasPrefix(t, "ptr") ||
			strings.HasPrefix(t, "exists:") {
			lookups++
		}
		if strings.HasPrefix(t, "redirect=") {
			lookups++ // redirect itself counts as one lookup
			redirectTarget = strings.TrimPrefix(t, "redirect=")
		}
	}
	all := spfAllQualifier(rec)

	// RFC 7208 §6.1: when redirect= is present and there is no all mechanism,
	// the redirect target's policy (including its all) is authoritative.
	// Follow the redirect one level deep so we can evaluate the effective all.
	effectiveRecord := records[0]
	if all == "" && redirectTarget != "" {
		targetRec := spfLookupRedirect(ctx, redirectTarget)
		if targetRec != "" {
			effectiveRecord = records[0] + " → redirect→ " + targetRec
			all = spfAllQualifier(strings.ToLower(targetRec))
		}
	}

	det := map[string]string{
		"spf_record":                records[0],
		"spf_effective_record":      effectiveRecord,
		"all_mechanism":             emptyFallback(all, "none"),
		"lookup_mechanisms_toplevel": strconv.Itoa(lookups),
	}
	if all == "+all" {
		return withDetails(fail("spf_strictness", "SPF-Strenge", -1.5, "SPF endet auf +all – das erlaubt JEDEM Server, in Ihrem Namen zu senden (gefährlich).", "Sofort auf -all (hardfail) oder mindestens ~all (softfail) ändern."), det)
	}
	if lookups > 10 {
		return withDetails(warn("spf_strictness", "SPF-Strenge", -0.6, fmt.Sprintf("SPF hat schon %d Lookup-Mechanismen auf oberster Ebene – das 10-Lookup-Limit (RFC 7208) droht überschritten zu werden (PermError).", lookups), "include-Ketten reduzieren oder per SPF-Flattening zusammenfassen."), det)
	}

	redirectNote := ""
	if redirectTarget != "" {
		redirectNote = fmt.Sprintf(" (via redirect=%s)", redirectTarget)
	}
	switch all {
	case "-all":
		return withDetails(pass("spf_strictness", "SPF-Strenge", 0.0, fmt.Sprintf("SPF endet auf -all (hardfail)%s – strengste und empfohlene Einstellung.", redirectNote), ""), det)
	case "~all":
		return withDetails(warn("spf_strictness", "SPF-Strenge", 0.0, fmt.Sprintf("SPF endet auf ~all (softfail)%s – akzeptabel, -all bietet aber stärkeren Schutz.", redirectNote), "Wenn alle legitimen Sendequellen erfasst sind, auf -all umstellen."), det)
	case "?all":
		return withDetails(warn("spf_strictness", "SPF-Strenge", -0.3, fmt.Sprintf("SPF endet auf ?all (neutral)%s – bietet praktisch keinen Schutz.", redirectNote), "Auf -all oder ~all umstellen."), det)
	default:
		if redirectTarget != "" {
			return withDetails(warn("spf_strictness", "SPF-Strenge", -0.2,
				fmt.Sprintf("SPF delegiert via redirect=%s, Redirect-Ziel hat keinen auswertbaren all-Mechanismus.", redirectTarget),
				"Sicherstellen, dass das Redirect-Ziel einen SPF-Record mit -all oder ~all hat."), det)
		}
		return withDetails(warn("spf_strictness", "SPF-Strenge", -0.3, "SPF-Record hat keinen abschließenden all-Mechanismus.", "Den Record mit -all (oder ~all) abschließen."), det)
	}
}

// spfAllQualifier extracts the all qualifier from a lowercase SPF record string.
func spfAllQualifier(rec string) string {
	switch {
	case strings.Contains(rec, "-all"):
		return "-all"
	case strings.Contains(rec, "~all"):
		return "~all"
	case strings.Contains(rec, "?all"):
		return "?all"
	case strings.Contains(rec, "+all"):
		return "+all"
	}
	return ""
}

// spfLookupRedirect fetches the SPF TXT record for the redirect target domain.
// Returns the raw record string or "" on failure.
func spfLookupRedirect(ctx context.Context, domain string) string {
	if domain == "" {
		return ""
	}
	recs, err := dnsfallback.LookupTXT(ctx, domain)
	if err != nil {
		return ""
	}
	for _, r := range recs {
		if IsSPFRecord(r) {
			return strings.TrimSpace(r)
		}
	}
	return ""
}

// dkimKeyLengthCheck fetches the DKIM public key via DNS and evaluates its strength.
// Mehrere Signaturen stehen je in einer Zeile; der Befund nennt die schwächste.
func dkimKeyLengthCheck(ctx context.Context, dkimSigs string) model.CheckResult {
	var worst model.CheckResult
	found := false
	for _, sig := range strings.Split(dkimSigs, "\n") {
		if strings.TrimSpace(sig) == "" {
			continue
		}
		if res := dkimSignatureKeyCheck(ctx, sig); !found || res.ScoreDelta < worst.ScoreDelta {
			worst, found = res, true
		}
	}
	if !found {
		return dkimSignatureKeyCheck(ctx, "")
	}
	return worst
}

func dkimSignatureKeyCheck(ctx context.Context, dkimSig string) model.CheckResult {
	if strings.TrimSpace(dkimSig) == "" {
		return info("dkim_keylength", "DKIM-Schlüssellänge", 0.0, "Keine DKIM-Signatur vorhanden – Schlüssellänge nicht prüfbar.", "DKIM-Signierung im ausgehenden MTA aktivieren.")
	}
	selector := extractTagValue(dkimSig, "s")
	domain := extractTagValue(dkimSig, "d")
	if selector == "" || domain == "" {
		return info("dkim_keylength", "DKIM-Schlüssellänge", 0.0, "DKIM-Signatur ohne s=/d=-Tag – Schlüssel nicht auffindbar.", "DKIM-Signatur muss s= (Selector) und d= (Domain) enthalten.")
	}
	dnsName := selector + "._domainkey." + domain
	det := map[string]string{"selector": selector, "domain": domain, "dns_name": dnsName}
	txt, st := lookupTXT(ctx, dnsName)
	if st == dnsUnavailable {
		return withDetails(unresolved("dkim_keylength", "DKIM-Schlüssellänge", "Der DKIM-Schlüssel unter "+dnsName), det)
	}
	if st == dnsAbsent {
		return withDetails(warn("dkim_keylength", "DKIM-Schlüssellänge", -0.3, "DKIM-Public-Key konnte per DNS nicht abgerufen werden.", "Prüfen, ob der DKIM-Record unter "+dnsName+" existiert."), det)
	}
	joined := strings.Join(txt, "")
	keyType := emptyFallback(extractTagValue(joined, "k"), "rsa")
	det["key_type"] = keyType
	if keyType == "ed25519" {
		return withDetails(pass("dkim_keylength", "DKIM-Schlüssellänge", 0.1, "DKIM nutzt Ed25519 – modern und sicher.", ""), det)
	}
	// RFC 6376 erlaubt Leerraum innerhalb von p=.
	der, derr := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(extractTagValue(joined, "p")), ""))
	if derr != nil || len(der) == 0 {
		return withDetails(warn("dkim_keylength", "DKIM-Schlüssellänge", -0.3, "DKIM-Public-Key (p=) konnte nicht dekodiert werden.", "DKIM-Record auf gültiges Base64 prüfen."), det)
	}
	pub, perr := x509.ParsePKIXPublicKey(der)
	if perr != nil {
		return withDetails(warn("dkim_keylength", "DKIM-Schlüssellänge", -0.2, "DKIM-Public-Key konnte nicht geparst werden.", "Gültigen RSA- oder Ed25519-Schlüssel veröffentlichen."), det)
	}
	rsaPub, ok := pub.(*rsa.PublicKey)
	if !ok {
		return withDetails(info("dkim_keylength", "DKIM-Schlüssellänge", 0.0, "DKIM-Schlüsseltyp ist kein RSA – Bit-Länge nicht bewertet.", ""), det)
	}
	bits := rsaPub.N.BitLen()
	det["key_bits"] = strconv.Itoa(bits)
	switch {
	case bits < 1024:
		return withDetails(fail("dkim_keylength", "DKIM-Schlüssellänge", -1.0, fmt.Sprintf("DKIM-RSA-Schlüssel hat nur %d Bit – unsicher und von vielen Providern abgelehnt.", bits), "Auf mindestens 2048-Bit-RSA umstellen und Selector rotieren."), det)
	case bits < 2048:
		return withDetails(warn("dkim_keylength", "DKIM-Schlüssellänge", -0.4, fmt.Sprintf("DKIM-RSA-Schlüssel hat %d Bit – Gmail & Co. empfehlen mindestens 2048 Bit.", bits), "Neuen 2048-Bit-DKIM-Schlüssel erzeugen und Selector rotieren."), det)
	default:
		return withDetails(pass("dkim_keylength", "DKIM-Schlüssellänge", 0.1, fmt.Sprintf("DKIM-RSA-Schlüssel hat %d Bit – ausreichend stark.", bits), ""), det)
	}
}

var dynamicPTRPattern = regexp.MustCompile(`(?i)(\bdynamic\b|\bdyn\b|dhcp|dialup|dial-up|broadband|\bdsl\b|\bpppoe\b|\bcable\b|\bpool\b|\bclient\b|customer|\bcpe\b|\bres\b|residential|static-?ip|\bip[\.-]?\d|\d{1,3}[.-]\d{1,3}[.-]\d{1,3}[.-]\d{1,3})`)

// ptrPatternCheck flags reverse-DNS hostnames that look generic/dynamic (a
// strong spam signal even when forward-confirmed rDNS technically passes).
func ptrPatternCheck(ctx context.Context, ip string) model.CheckResult {
	ip = strings.TrimSpace(ip)
	if ip == "" || net.ParseIP(ip) == nil {
		return info("ptr_pattern", "PTR-Hostname-Muster", 0.0, "Keine sendende IP für die PTR-Mustererkennung verfügbar.", "")
	}
	names, st := lookupAddr(ctx, ip)
	if st == dnsUnavailable {
		return unresolved("ptr_pattern", "PTR-Hostname-Muster", "Der PTR-Hostname der IP "+ip)
	}
	if st == dnsAbsent {
		return info("ptr_pattern", "PTR-Hostname-Muster", 0.0, "Kein PTR-Hostname auflösbar – Muster nicht bewertbar (siehe PTR/rDNS-Check).", "")
	}
	host := strings.TrimSuffix(strings.ToLower(names[0]), ".")
	det := map[string]string{"remote_ip": ip, "ptr_hostname": host}
	if dynamicPTRPattern.MatchString(host) {
		return withDetails(warn("ptr_pattern", "PTR-Hostname-Muster", -0.6, fmt.Sprintf("PTR-Hostname %q wirkt generisch/dynamisch (Endkunden-/Dynamic-IP-Muster) – ein verbreitetes Spam-Signal.", host), "Beim Hosting-Provider einen dedizierten, sprechenden Mailserver-PTR setzen, z. B. mail.ihre-domain – nicht den automatischen Vorgabenamen des Anbieters."), det)
	}
	return withDetails(pass("ptr_pattern", "PTR-Hostname-Muster", 0.1, fmt.Sprintf("PTR-Hostname %q sieht nach einem dedizierten Mailserver aus.", host), ""), det)
}

var embeddedEmailPattern = regexp.MustCompile(`[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})`)

var impersonationBrands = []string{
	"paypal", "amazon", "microsoft", "office365", "apple", "icloud", "google", "gmail",
	"netflix", "paypal", "dhl", "fedex", "ups", "deutsche post", "telekom", "vodafone",
	"sparkasse", "volksbank", "postbank", "commerzbank", "deutsche bank", "ing-diba", "ing diba",
	"dkb", "n26", "klarna", "shopify", "facebook", "instagram", "whatsapp", "linkedin",
}

// displayNameCheck flags From display names that impersonate another brand or
// embed a foreign e-mail address (classic phishing pattern).
func displayNameCheck(fromHeader, fromDomain string) model.CheckResult {
	fromHeader = strings.TrimSpace(fromHeader)
	if fromHeader == "" {
		return info("display_name", "From-Anzeigename", 0.0, "Kein From-Header zur Bewertung des Anzeigenamens.", "Gültigen From-Header setzen.")
	}
	addr, perr := mail.ParseAddress(fromHeader)
	display := ""
	if perr == nil {
		display = addr.Name
	}
	if display == "" {
		return info("display_name", "From-Anzeigename", 0.0, "Kein Anzeigename im From-Header gesetzt.", "")
	}
	dlow := strings.ToLower(display)
	rdom := strings.ToLower(strings.TrimSpace(fromDomain))
	det := map[string]string{"display_name": display, "from_domain": emptyFallback(rdom, "none")}

	// (1) Embedded e-mail address with a different domain.
	if m := embeddedEmailPattern.FindStringSubmatch(display); m != nil {
		embDom := strings.ToLower(m[1])
		if rdom != "" && embDom != rdom && !RelaxedAligned(embDom, rdom) {
			det["embedded_domain"] = embDom
			return withDetails(warn("display_name", "From-Anzeigename", -0.7, fmt.Sprintf("Anzeigename enthält eine fremde E-Mail-Adresse (%s), während tatsächlich von %s gesendet wird – klassisches Phishing-Muster.", m[0], rdom), "Anzeigename ohne fremde E-Mail-Adressen verwenden; Anzeigename und tatsächliche Absenderdomain konsistent halten."), det)
		}
	}
	// (2) Brand impersonation: brand word in the display name but not in the domain.
	for _, brand := range impersonationBrands {
		if strings.Contains(dlow, brand) && (rdom == "" || !strings.Contains(rdom, strings.ReplaceAll(brand, " ", ""))) {
			det["impersonated_brand"] = brand
			return withDetails(warn("display_name", "From-Anzeigename", -0.6, fmt.Sprintf("Anzeigename nennt die Marke %q, die Absenderdomain (%s) gehört aber nicht dazu – wirkt wie Markenimitation.", brand, emptyFallback(rdom, "unbekannt")), "Markennamen im Anzeigenamen nur verwenden, wenn von der passenden Domain gesendet wird."), det)
		}
	}
	return withDetails(pass("display_name", "From-Anzeigename", 0.0, "From-Anzeigename zeigt keine Spoofing-/Imitationsmuster.", ""), det)
}

// envelopeBounceMXCheck verifies the bounce (Return-Path/Envelope-From) domain
// can actually receive delivery status notifications. mxDomain ist die Domain
// der Prüfung "MX-Records"; ist es dieselbe, zählen die Punkte dort.
func envelopeBounceMXCheck(ctx context.Context, bounceDomain, mxDomain string) model.CheckResult {
	bounceDomain = strings.TrimSpace(strings.TrimSuffix(strings.ToLower(bounceDomain), "."))
	if bounceDomain == "" {
		return info("envelope_mx", "Bounce-Empfang (Envelope-MX)", 0.0, "Keine Envelope-/Return-Path-Domain für den Bounce-MX-Check ermittelbar.", "Envelope-From/Return-Path mit einer eigenen Domain setzen.")
	}
	det := map[string]string{"bounce_domain": bounceDomain}
	unreachable := func(c model.CheckResult) model.CheckResult {
		c = withDetails(c, det)
		if bounceDomain == normDomain(mxDomain) {
			return scoredByMXCheck(c)
		}
		return c
	}
	mxs, mxSt := lookupMX(ctx, bounceDomain)
	if mxSt == dnsUnavailable {
		return withDetails(unresolved("envelope_mx", "Bounce-Empfang (Envelope-MX)", "Die MX-Einträge der Bounce-Domain "+bounceDomain), det)
	}
	if mxSt == dnsAbsent {
		// Fall back to A/AAAA — RFC 5321 allows implicit MX.
		_, ipSt := lookupIPAddr(ctx, bounceDomain)
		if ipSt == dnsUnavailable {
			return withDetails(unresolved("envelope_mx", "Bounce-Empfang (Envelope-MX)", "Die DNS-Einträge der Bounce-Domain "+bounceDomain), det)
		}
		if ipSt == dnsOK {
			return withDetails(info("envelope_mx", "Bounce-Empfang (Envelope-MX)", 0.0, fmt.Sprintf("Bounce-Domain %s hat keinen MX, aber A/AAAA (impliziter MX) – Bounces sind grenzwertig zustellbar.", bounceDomain), "Für sauberes Bounce-Handling einen MX-Record auf der Bounce-Domain setzen."), det)
		}
		return unreachable(warn("envelope_mx", "Bounce-Empfang (Envelope-MX)", -0.5, fmt.Sprintf("Bounce-Domain %s hat weder MX noch A/AAAA – Unzustellbarkeits-Benachrichtigungen (Bounces) können nicht zugestellt werden.", bounceDomain), "MX-Record für die Envelope-From/Return-Path-Domain setzen, damit Bounces ankommen."))
	}
	if isNullMX(mxs) {
		return unreachable(warn("envelope_mx", "Bounce-Empfang (Envelope-MX)", -0.5, fmt.Sprintf("Bounce-Domain %s nimmt laut Null-MX (MX 0 .) keine Mail an – Bounces können nicht zugestellt werden.", bounceDomain), "Für die Envelope-From/Return-Path-Domain einen MX-Record auf einen Mailserver setzen."))
	}
	return withDetails(pass("envelope_mx", "Bounce-Empfang (Envelope-MX)", 0.1, fmt.Sprintf("Bounce-Domain %s kann Bounces empfangen (%d MX-Record(s)).", bounceDomain, len(mxs)), ""), det)
}

func fromDomainReceiveCheck(ctx context.Context, fromDomain, bounceDomain string) model.CheckResult {
	if fromDomain == "" {
		return info("from_domain_rcv", "From-Domain Empfangsfähigkeit", 0.0, "Keine From-Domain für Empfangs-Check ermittelbar.", "")
	}
	if fromDomain == bounceDomain {
		return info("from_domain_rcv", "From-Domain Empfangsfähigkeit", 0.0, "From-Domain identisch mit Bounce-Domain – bereits durch Bounce-MX-Check abgedeckt.", "")
	}
	mxs, mxSt := lookupMX(ctx, fromDomain)
	if mxSt == dnsOK && isNullMX(mxs) {
		return scoredByMXCheck(warn("from_domain_rcv", "From-Domain Empfangsfähigkeit", -0.4, "From-Domain nimmt laut Null-MX (MX 0 .) keine E-Mails an. Antworten an den Absender gehen verloren.", "MX-Record für die From-Domain setzen oder eine antwortfähige From-Adresse verwenden."))
	}
	if mxSt == dnsOK {
		return pass("from_domain_rcv", "From-Domain Empfangsfähigkeit", 0.0, "From-Domain hat MX-Record(s) – Antworten und Bounces sind zustellbar.", "")
	}
	if mxSt == dnsUnavailable {
		return unresolved("from_domain_rcv", "From-Domain Empfangsfähigkeit", "Die MX-Einträge der From-Domain "+fromDomain)
	}
	_, ipSt := lookupIPAddr(ctx, fromDomain)
	if ipSt == dnsUnavailable {
		return unresolved("from_domain_rcv", "From-Domain Empfangsfähigkeit", "Die DNS-Einträge der From-Domain "+fromDomain)
	}
	if ipSt == dnsOK {
		return info("from_domain_rcv", "From-Domain Empfangsfähigkeit", 0.0, "From-Domain hat keinen MX, aber A/AAAA-Record (impliziter Fallback).", "Für sauberes Handling einen MX-Record auf der From-Domain setzen.")
	}
	return scoredByMXCheck(warn("from_domain_rcv", "From-Domain Empfangsfähigkeit", -0.4, "From-Domain kann keine E-Mails empfangen (kein MX, kein A/AAAA). Antworten an den Absender gehen verloren.", "MX-Record für die From-Domain setzen oder eine antwortfähige From-Adresse verwenden."))
}

// ── Group B: DNS maturity signals (extra lookups in the sender's own zone) ──

// isNullMX erkennt "MX 0 .": Die Domain erklärt damit, keine Mail anzunehmen
// (RFC 7505).
func isNullMX(mxs []*net.MX) bool {
	return len(mxs) == 1 && strings.Trim(mxs[0].Host, ".") == ""
}

func normDomain(d string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(d)), ".")
}

// txtHasPrefix reports whether any TXT record at name starts with prefix.
//
// The third return value separates "there is no such record" from "the lookup
// did not answer". Without it these optional checks would claim a missing
// policy after a resolver failure and silently withhold the bonus points.
func txtHasPrefix(ctx context.Context, name, prefix string) (bool, []string, dnsStatus) {
	recs, st := lookupTXT(ctx, name)
	if st != dnsOK {
		return false, nil, st
	}
	lp := strings.ToLower(prefix)
	for _, r := range recs {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r)), lp) {
			return true, recs, dnsOK
		}
	}
	return false, recs, dnsOK
}

func mtaStsCheck(ctx context.Context, domain string) model.CheckResult {
	domain = normDomain(domain)
	if domain == "" {
		return info("mta_sts", "MTA-STS", 0.0, "Keine Domain für den MTA-STS-Check ermittelbar.", "")
	}
	name := "_mta-sts." + domain
	ok, recs, st := txtHasPrefix(ctx, name, "v=STSv1")
	det := map[string]string{"dns_name": name, "txt": joinOrNone(recs)}
	if st == dnsUnavailable {
		return withDetails(unresolved("mta_sts", "MTA-STS", "Die MTA-STS-Policy unter "+name), det)
	}
	if ok {
		return withDetails(pass("mta_sts", "MTA-STS", 0.15, "MTA-STS-Policy veröffentlicht – erzwingt verschlüsselten (TLS) Transport zum Mailserver.", ""), det)
	}
	return withDetails(info("mta_sts", "MTA-STS", 0.0, "Keine MTA-STS-Policy gefunden (optional, aber ein Reifesignal für sicheren Transport).", "Optional: _mta-sts-TXT-Record plus Policy unter https://mta-sts.<domain>/.well-known/mta-sts.txt veröffentlichen."), det)
}

func tlsRptCheck(ctx context.Context, domain string) model.CheckResult {
	domain = normDomain(domain)
	if domain == "" {
		return info("tls_rpt", "TLS-RPT", 0.0, "Keine Domain für den TLS-RPT-Check ermittelbar.", "")
	}
	name := "_smtp._tls." + domain
	ok, recs, st := txtHasPrefix(ctx, name, "v=TLSRPTv1")
	det := map[string]string{"dns_name": name, "txt": joinOrNone(recs)}
	if st == dnsUnavailable {
		return withDetails(unresolved("tls_rpt", "TLS-RPT", "Der TLS-RPT-Eintrag unter "+name), det)
	}
	if ok {
		return withDetails(pass("tls_rpt", "TLS-RPT", 0.1, "TLS-RPT-Reporting konfiguriert – Sie erhalten Berichte über fehlgeschlagene TLS-Verbindungen.", ""), det)
	}
	return withDetails(info("tls_rpt", "TLS-RPT", 0.0, "Kein TLS-RPT-Record gefunden (optional; sinnvoll zusammen mit MTA-STS).", "Optional: _smtp._tls-TXT mit v=TLSRPTv1 und rua-Reporting-Adresse setzen."), det)
}

func bimiCheck(ctx context.Context, domain string) model.CheckResult {
	domain = normDomain(domain)
	if domain == "" {
		return info("bimi", "BIMI", 0.0, "Keine Domain für den BIMI-Check ermittelbar.", "")
	}
	name := "default._bimi." + domain
	ok, recs, st := txtHasPrefix(ctx, name, "v=BIMI1")
	det := map[string]string{"dns_name": name, "txt": joinOrNone(recs)}
	if st == dnsUnavailable {
		return withDetails(unresolved("bimi", "BIMI", "Der BIMI-Eintrag unter "+name), det)
	}
	if ok {
		return withDetails(pass("bimi", "BIMI", 0.1, "BIMI-Record veröffentlicht – Logo-Anzeige bei unterstützenden Providern (setzt durchgesetztes DMARC voraus).", ""), det)
	}
	return withDetails(info("bimi", "BIMI", 0.0, "Kein BIMI-Record gefunden (optional; erfordert DMARC p=quarantine/reject und ein SVG-Logo).", "Optional: nach DMARC-Enforcement einen default._bimi-Record mit Logo-URL veröffentlichen."), det)
}

// resolverServer returns the first system DNS server as host:port, or "" if
// none is configured. Uses only the operator's own resolver (no public
// fallback) so DNSSEC/DANE queries stay privacy-consistent with the rest.
func resolverServer() string {
	cfg, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil || len(cfg.Servers) == 0 {
		return ""
	}
	port := cfg.Port
	if port == "" {
		port = "53"
	}
	return net.JoinHostPort(cfg.Servers[0], port)
}

// dnsRecords queries a specific record type via the system resolver using
// miekg/dns (needed for DNSKEY/TLSA, which net.Resolver cannot request).
// dnsRecords asks server for a name's records and reports whether the answer
// can be trusted.
//
// Two failure modes are invisible to the transport layer and were previously
// read as "no such record": SERVFAIL comes back with err == nil and an empty
// answer section, and a truncated response does the same. The DO bit set below
// regularly pushes DNSKEY and RRSIG answers past 512 bytes, so truncation is
// the normal case here rather than an exotic one — it must be retried over TCP.
func dnsRecords(ctx context.Context, server, name string, qtype uint16) ([]dns.RR, dnsStatus) {
	ascii, err := asciiDomain(name)
	if err != nil {
		return nil, dnsAbsent
	}
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(ascii), qtype)
	m.SetEdns0(4096, true)
	c := &dns.Client{Timeout: 4 * time.Second}
	resp, _, err := c.ExchangeContext(ctx, m, server)
	if err != nil || resp == nil {
		return nil, dnsUnavailable
	}
	if resp.Truncated {
		tcp := &dns.Client{Timeout: 4 * time.Second, Net: "tcp"}
		tcpResp, _, tcpErr := tcp.ExchangeContext(ctx, m, server)
		if tcpErr != nil || tcpResp == nil {
			return nil, dnsUnavailable
		}
		resp = tcpResp
	}
	switch resp.Rcode {
	case dns.RcodeSuccess:
		if len(resp.Answer) == 0 {
			return nil, dnsAbsent
		}
		return resp.Answer, dnsOK
	case dns.RcodeNameError:
		// NXDOMAIN is the one authoritative negative answer.
		return nil, dnsAbsent
	default:
		return nil, dnsUnavailable
	}
}

func dnssecCheck(ctx context.Context, domain string) model.CheckResult {
	domain = normDomain(domain)
	if domain == "" {
		return info("dnssec", "DNSSEC", 0.0, "Keine Domain für den DNSSEC-Check ermittelbar.", "")
	}
	server := resolverServer()
	if server == "" {
		return info("dnssec", "DNSSEC", 0.0, "DNSSEC nicht prüfbar (kein DNS-Resolver konfiguriert).", "")
	}
	ans, st := dnsRecords(ctx, server, domain, dns.TypeDNSKEY)
	if st == dnsUnavailable {
		return unresolved("dnssec", "DNSSEC", "Die DNSSEC-Schlüssel (DNSKEY) der Domain "+domain)
	}
	has := false
	for _, rr := range ans {
		if _, ok := rr.(*dns.DNSKEY); ok {
			has = true
			break
		}
	}
	det := map[string]string{"domain": domain, "dnskey_records": strconv.Itoa(len(ans))}
	if has {
		return withDetails(pass("dnssec", "DNSSEC", 0.1, "Domain ist DNSSEC-signiert (DNSKEY vorhanden) – schützt DNS-Antworten vor Manipulation.", ""), det)
	}
	return withDetails(info("dnssec", "DNSSEC", 0.0, "Keine DNSSEC-Signierung erkannt (optional; erhöht die DNS-Integrität und ist Voraussetzung für DANE).", "Optional: DNSSEC bei Ihrem DNS-Anbieter oder Registrar aktivieren."), det)
}

func daneCheck(ctx context.Context, domain string) model.CheckResult {
	domain = normDomain(domain)
	if domain == "" {
		return info("dane_tlsa", "DANE/TLSA", 0.0, "Keine Domain für den DANE-Check ermittelbar.", "")
	}
	server := resolverServer()
	if server == "" {
		return info("dane_tlsa", "DANE/TLSA", 0.0, "DANE nicht prüfbar (kein DNS-Resolver konfiguriert).", "")
	}
	mxs, mxSt := lookupMX(ctx, domain)
	if mxSt == dnsUnavailable {
		return unresolved("dane_tlsa", "DANE/TLSA", "Die MX-Einträge der Domain "+domain)
	}
	if mxSt == dnsAbsent {
		return withDetails(info("dane_tlsa", "DANE/TLSA", 0.0, "Kein MX vorhanden – DANE/TLSA nicht anwendbar.", ""), map[string]string{"domain": domain})
	}
	host := strings.TrimSuffix(mxs[0].Host, ".")
	name := "_25._tcp." + host
	ans, st := dnsRecords(ctx, server, name, dns.TypeTLSA)
	if st == dnsUnavailable {
		return unresolved("dane_tlsa", "DANE/TLSA", "Der TLSA-Eintrag unter "+name)
	}
	has := false
	for _, rr := range ans {
		if _, ok := rr.(*dns.TLSA); ok {
			has = true
			break
		}
	}
	det := map[string]string{"mx_host": host, "tlsa_name": name, "tlsa_records": strconv.Itoa(len(ans))}
	if has {
		return withDetails(pass("dane_tlsa", "DANE/TLSA", 0.1, fmt.Sprintf("DANE aktiv: TLSA-Record für %s vorhanden – authentifiziertes TLS beim Transport.", host), ""), det)
	}
	return withDetails(info("dane_tlsa", "DANE/TLSA", 0.0, "Kein DANE/TLSA-Record auf dem MX gefunden (optional; erfordert DNSSEC).", "Optional: nach DNSSEC TLSA-Records für die MX-Hosts veröffentlichen."), det)
}

// ── Group C: opt-in third-party reputation checks (off by default) ──────────

// RegistrableDomain returns the eTLD+1 (e.g. example.co.uk) for a hostname.
// RelaxedAligned reports whether an authenticated domain aligns with the From
// domain under DMARC's relaxed mode (RFC 7489 §3.1.1): both must share the same
// organisational domain.
//
// The previous test was a pair of HasSuffix comparisons, which got two things
// wrong in opposite directions. It missed the common case — bounce domain
// bounce.example.org against From domain mail.example.org, siblings under the
// same organisation — and it accepted "notexample.org" as aligned with
// "example.org", because that string does end in the other one.
func RelaxedAligned(authDomain, fromDomain string) bool {
	a := RegistrableDomain(authDomain)
	f := RegistrableDomain(fromDomain)
	return a != "" && f != "" && a == f
}

var dkimPassedDomain = regexp.MustCompile(`(?i)\bdkim=pass\s+header\.d=([^\s;]+)`)

// passedDKIMDomains liest die Domains mit gültiger Signatur aus der obersten
// Authentication-Results-Zeile, also aus der des Empfängers.
func passedDKIMDomains(authHeaders []string) []string {
	if len(authHeaders) == 0 {
		return nil
	}
	var out []string
	for _, m := range dkimPassedDomain.FindAllStringSubmatch(authHeaders[0], -1) {
		if d := strings.ToLower(m[1]); d != "unknown" {
			out = append(out, d)
		}
	}
	return out
}

// IsSPFRecord erkennt einen SPF-Eintrag: "v=spf1" allein oder gefolgt von einem
// Leerzeichen (RFC 7208 §4.5).
func IsSPFRecord(record string) bool {
	r := strings.ToLower(strings.TrimSpace(record))
	return r == "v=spf1" || strings.HasPrefix(r, "v=spf1 ")
}

// decodeHeaderText löst kodierte Wörter (RFC 2047) auf, damit Prüfungen den Text
// sehen, den der Empfänger liest.
func decodeHeaderText(v string) string {
	decoded, err := headerWords.DecodeHeader(v)
	if err != nil {
		return v
	}
	return decoded
}

var headerWords = &mime.WordDecoder{CharsetReader: charset.NewReaderLabel}

// dkimSigningDomains returns the d= domain of every DKIM-Signature header.
//
// mail.Header.Get returns only the first, so a mail signed by both the sending
// platform and the customer's own domain — the standard setup at every ESP —
// was judged on whichever signature happened to come first. When that was the
// platform's, the report claimed no DKIM alignment while DMARC passed two lines
// above it.
func dkimSigningDomains(headers mail.Header) []string {
	var out []string
	seen := map[string]bool{}
	for _, sig := range headers["Dkim-Signature"] {
		d := domainFromDKIM(sig)
		if d != "" && !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

func RegistrableDomain(domain string) string {
	d := normDomain(domain)
	if d == "" {
		return ""
	}
	if e, err := publicsuffix.EffectiveTLDPlusOne(d); err == nil {
		return e
	}
	return d
}

// rdapRegistrationDate fetches the domain registration date via RDAP (rdap.org
// bootstrap → registry). This contacts a third-party service.
func rdapRegistrationDate(ctx context.Context, domain string) (time.Time, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://rdap.org/domain/"+domain, nil)
	if err != nil {
		return time.Time{}, err
	}
	req.Header.Set("Accept", "application/rdap+json")
	cl := &http.Client{Timeout: 6 * time.Second}
	resp, err := cl.Do(req)
	if err != nil {
		return time.Time{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return time.Time{}, fmt.Errorf("rdap status %d", resp.StatusCode)
	}
	body, _ := readLimited(resp.Body, 1*1024*1024)
	var data struct {
		Events []struct {
			Action string `json:"eventAction"`
			Date   string `json:"eventDate"`
		} `json:"events"`
	}
	if err := json.Unmarshal(body, &data); err != nil {
		return time.Time{}, err
	}
	for _, e := range data.Events {
		if strings.EqualFold(e.Action, "registration") {
			if t, perr := time.Parse(time.RFC3339, e.Date); perr == nil {
				return t, nil
			}
		}
	}
	return time.Time{}, fmt.Errorf("no registration event")
}

func domainAgeCheck(ctx context.Context, domain string) model.CheckResult {
	reg := RegistrableDomain(domain)
	if reg == "" {
		return info("domain_age", "Domain-Alter", 0.0, "Keine Domain für die Altersprüfung ermittelbar.", "")
	}
	det := map[string]string{"domain": reg}
	created, err := rdapRegistrationDate(ctx, reg)
	if err != nil || created.IsZero() {
		if err != nil {
			det["rdap_error"] = err.Error()
		}
		return withDetails(info("domain_age", "Domain-Alter", 0.0, fmt.Sprintf("Domain-Alter für %s nicht ermittelbar (RDAP lieferte kein Registrierungsdatum).", reg), "Bei Bedarf manuell per WHOIS/RDAP prüfen."), det)
	}
	ageDays := int(time.Since(created).Hours() / 24)
	det["registered"] = created.Format("2006-01-02")
	det["age_days"] = strconv.Itoa(ageDays)

	// Continuous penalty: a brand-new domain is a strong spam/phishing signal that
	// fades smoothly to zero as the domain matures (≈ 1 year). Quadratic so very
	// young domains are hit hard while the curve flattens out for older ones.
	delta := 0.0
	if ageDays < 365 {
		f := 1 - float64(ageDays)/365.0 // 1.0 at 0 days → 0.0 at one year
		delta = -2.0 * f * f
		delta = float64(int(delta*100)) / 100 // 2 decimals, no math import
	}
	status := "pass"
	switch {
	case delta <= -1.0:
		status = "fail"
	case delta < 0:
		status = "warn"
	}
	det["age_penalty"] = fmt.Sprintf("%.2f", delta)

	var summary, sugg string
	switch status {
	case "fail":
		summary = fmt.Sprintf("Domain %s ist erst %d Tage alt (registriert %s) – sehr junge Domains sind ein starkes Spam-/Phishing-Signal; der Einfluss sinkt, je älter die Domain wird.", reg, ageDays, created.Format("2006-01-02"))
		sugg = "Junge Domains langsam 'warmlaufen' (geringe Volumina, saubere Empfängerlisten) und SPF/DKIM/DMARC vollständig konfigurieren."
	case "warn":
		summary = fmt.Sprintf("Domain %s ist %d Tage alt (registriert %s) – noch relativ jung; viele Filter sind im ersten Jahr vorsichtiger.", reg, ageDays, created.Format("2006-01-02"))
		sugg = "Reputation weiter aufbauen und konstantes, sauberes Sendeverhalten beibehalten."
	default:
		summary = fmt.Sprintf("Domain %s ist %d Tage alt (registriert %s) – etabliertes Domain-Alter.", reg, ageDays, created.Format("2006-01-02"))
	}
	return withDetails(model.CheckResult{ID: "domain_age", Name: "Domain-Alter", Status: status, ScoreDelta: delta, Summary: summary, Suggestion: sugg}, det)
}

// dnsblListed reports whether <name>.<provider> returns a 127.0.0.x listing
// (real hit), ignoring 127.255.255.x error/blocked responses.
// dnsblListed asks one blocklist about a name. The second return value says
// whether the provider answered at all: a discarded error made "the list said
// no" and "the list did not answer" indistinguishable, and the caller then
// reported a clean domain plus a bonus point for a check that never ran.
func dnsblListed(ctx context.Context, name, provider string) (bool, dnsStatus) {
	ips, st := lookupHost(ctx, name+"."+provider)
	switch st {
	case dnsAbsent:
		// NXDOMAIN is how a blocklist says "not listed" — a real answer.
		return false, dnsOK
	case dnsUnavailable:
		return false, dnsUnavailable
	}
	if rblQueryRefusal(ips) {
		return false, dnsUnavailable
	}
	for _, ip := range ips {
		if strings.HasPrefix(ip, "127.0.") {
			return true, dnsOK
		}
	}
	return false, dnsOK
}

func domainBlocklistCheck(ctx context.Context, domain string, providers []string) model.CheckResult {
	reg := RegistrableDomain(domain)
	if reg == "" || len(providers) == 0 {
		return info("domain_blocklist", "Domain-Blocklist", 0.0, "Keine Domain/Provider für die Domain-Blocklist-Prüfung.", "")
	}
	listed := []string{}
	checked := []string{}
	answered := 0
	for _, p := range providers {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		checked = append(checked, p)
		hit, st := dnsblListed(ctx, reg, p)
		if st != dnsOK {
			continue
		}
		answered++
		if hit {
			listed = append(listed, p)
		}
	}
	det := map[string]string{"domain": reg, "checked_providers": strings.Join(checked, "\n"), "listed_on": joinOrNone(listed), "beantwortet": fmt.Sprintf("%d von %d", answered, len(checked))}
	if len(listed) > 0 {
		return withDetails(fail("domain_blocklist", "Domain-Blocklist", -1.5, fmt.Sprintf("Domain %s ist auf %d Domain-Blocklist(en) gelistet: %s.", reg, len(listed), strings.Join(listed, ", ")), "Delisting bei den jeweiligen Anbietern beantragen und die Ursache (kompromittierte Inhalte, Spam-Historie) beheben."), det)
	}
	if answered == 0 {
		return withDetails(info("domain_blocklist", "Domain-Blocklist", 0,
			fmt.Sprintf("Die Domain-Blocklisten konnten nicht abgefragt werden — keiner der %d Anbieter hat geantwortet. Ob %s gelistet ist, bleibt damit offen.", len(checked), reg),
			"Das liegt an der Namensauflösung dieses Prüfservers, nicht an Ihrer Domain. Später erneut prüfen."), det)
	}
	return withDetails(pass("domain_blocklist", "Domain-Blocklist", 0.2, fmt.Sprintf("Domain %s steht auf keiner der %d Blocklisten, die geantwortet haben.", reg, answered), ""), det)
}

func linkBlocklistCheck(ctx context.Context, links []string, providers []string) model.CheckResult {
	if len(providers) == 0 {
		return info("link_blocklist", "Link-Domain-Blocklist", 0.0, "Keine Provider für die Link-Blocklist-Prüfung.", "")
	}
	doms := map[string]struct{}{}
	for _, l := range links {
		if u, err := url.Parse(l); err == nil {
			if rd := RegistrableDomain(u.Hostname()); rd != "" {
				doms[rd] = struct{}{}
			}
		}
	}
	if len(doms) == 0 {
		return info("link_blocklist", "Link-Domain-Blocklist", 0.0, "Keine Link-Domains zum Prüfen gefunden.", "")
	}
	listed := []string{}
	answered := 0
	n := 0
	for d := range doms {
		n++
		if n > 20 { // safety cap on third-party lookups
			break
		}
		for _, p := range providers {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			hit, st := dnsblListed(ctx, d, p)
			if st != dnsOK {
				continue
			}
			answered++
			if hit {
				listed = append(listed, d+" ("+p+")")
			}
		}
	}
	det := map[string]string{"link_domains_checked": strconv.Itoa(len(doms)), "listed": joinOrNone(listed), "beantwortete_abfragen": strconv.Itoa(answered)}
	if len(listed) > 0 {
		return withDetails(fail("link_blocklist", "Link-Domain-Blocklist", -1.2, fmt.Sprintf("%d verlinkte Domain(s) sind auf URI-Blocklists gelistet: %s.", len(listed), strings.Join(listed, ", ")), "Verlinkte Domains bereinigen oder ersetzen; gelistete Domains beim Anbieter delisten lassen."), det)
	}
	if answered == 0 {
		return withDetails(info("link_blocklist", "Link-Domain-Blocklist", 0,
			"Die Link-Blocklisten konnten nicht abgefragt werden — kein Anbieter hat geantwortet. Ob die verlinkten Domains gelistet sind, bleibt offen.",
			"Das liegt an der Namensauflösung dieses Prüfservers, nicht an Ihren Links. Später erneut prüfen."), det)
	}
	return withDetails(pass("link_blocklist", "Link-Domain-Blocklist", 0.1, fmt.Sprintf("Alle %d geprüften Link-Domain(s) sind sauber (keine URI-Blocklist-Treffer).", len(doms)), ""), det)
}

func withDetails(c model.CheckResult, details map[string]string) model.CheckResult {
	c.TechnicalDetails = details
	return c
}

// dkimFinding is the classified verdict for a non-passing DKIM result.
type dkimFinding struct {
	status               string  // "warn" (signature valid but weak/policy) or "fail"
	delta                float64 // score impact
	summaryDE, summaryEN string
	suggestDE, suggestEN string
	specific             bool // matched a known reason (vs. generic fallback)
}

// dkimSHA1HardFailFrom is the cutover after which rsa-sha1 DKIM is scored as a
// hard failure instead of a warning. RFC 8301 already forbids verifiers from
// accepting rsa-sha1; this grace period gives senders time to migrate to
// rsa-sha256 before it costs them the full DKIM penalty here.
var dkimSHA1HardFailFrom = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)

// classifyDKIMFailure turns the raw verifier detail (produced at SMTP ingest by
// go-msgauth and carried in X-Sender-Report-DKIM-Detail) into an accurate,
// actionable finding. sender.report verifies DKIM strictly per RFC 8301/6376 —
// stricter than many lenient online checkers (mail-tester & co.). A signature
// those tools show as green can therefore still be rejected here; the job of
// this mapping is to say *precisely why*, instead of a generic
// "DKIM meldet permerror" that reads like the DKIM is broken or missing.
//
// Cases where the signature is cryptographically valid and only trips a policy
// rule (rsa-sha1, insecure l= tag) are reported as a warning, not a hard fail —
// they are a deliverability risk to flag, not broken DKIM.
func classifyDKIMFailure(result, detail string, now time.Time, diag dkimKeyDiag) dkimFinding {
	d := strings.ToLower(detail)
	switch {
	case strings.Contains(d, "hash algorithm too weak") || strings.Contains(d, "sha1"):
		if now.Before(dkimSHA1HardFailFrom) {
			return dkimFinding{
				status: "warn", delta: -0.6, specific: true,
				summaryDE: "DKIM ist mit dem veralteten Algorithmus rsa-sha1 signiert. Die Signatur ist kryptografisch gültig, aber rsa-sha1 ist laut RFC 8301 unzulässig — Gmail, Yahoo und Outlook lehnen es zunehmend ab. Ab dem 01.01.2027 wird das hier als Fehler gewertet.",
				summaryEN: "DKIM is signed with the deprecated rsa-sha1 algorithm. The signature is cryptographically valid, but RFC 8301 disallows rsa-sha1 — Gmail, Yahoo and Outlook increasingly reject it. From 2027-01-01 this will be scored as an error here.",
				suggestDE: "Beim Signieren auf rsa-sha256 umstellen (a=rsa-sha256). Bei OpenDKIM: SignatureAlgorithm rsa-sha256; ggf. neuen Schlüssel veröffentlichen.",
				suggestEN: "Switch signing to rsa-sha256 (a=rsa-sha256). OpenDKIM: SignatureAlgorithm rsa-sha256; republish the key if needed.",
			}
		}
		return dkimFinding{
			status: "fail", delta: -1.0, specific: true,
			summaryDE: "DKIM ist mit dem veralteten Algorithmus rsa-sha1 signiert, der laut RFC 8301 unzulässig ist. Gmail, Yahoo und Outlook lehnen rsa-sha1 ab — die Signatur zählt dort nicht.",
			summaryEN: "DKIM is signed with the deprecated rsa-sha1 algorithm, which RFC 8301 disallows. Gmail, Yahoo and Outlook reject rsa-sha1 — the signature does not count there.",
			suggestDE: "Beim Signieren auf rsa-sha256 umstellen (a=rsa-sha256). Bei OpenDKIM: SignatureAlgorithm rsa-sha256; ggf. neuen Schlüssel veröffentlichen.",
			suggestEN: "Switch signing to rsa-sha256 (a=rsa-sha256). OpenDKIM: SignatureAlgorithm rsa-sha256; republish the key if needed.",
		}
	case strings.Contains(d, "body length"):
		return dkimFinding{
			status: "warn", delta: -0.5, specific: true,
			summaryDE: "Die DKIM-Signatur nutzt das unsichere l=-Tag (Body-Length). Die Signatur ist gültig, aber damit lässt sich Inhalt anhängen, ohne die Signatur zu brechen — strikte Verifier lehnen das ab.",
			summaryEN: "The DKIM signature uses the insecure l= (body length) tag. The signature is valid, but content can be appended without breaking it — strict verifiers reject this.",
			suggestDE: "Das l=-Tag in der Signer-Konfiguration entfernen.",
			suggestEN: "Remove the l= tag from the signer configuration.",
		}
	case strings.Contains(d, "too short"):
		return dkimFinding{
			status: "fail", delta: -1.2, specific: true,
			summaryDE: "Der DKIM-Schlüssel ist zu kurz (< 1024 Bit) und wird laut RFC 8301 nicht als gültig akzeptiert.",
			summaryEN: "The DKIM key is too short (< 1024 bits) and is not accepted as valid per RFC 8301.",
			suggestDE: "Neuen DKIM-Schlüssel mit mindestens 2048 Bit erzeugen und im Selector veröffentlichen.",
			suggestEN: "Generate a new DKIM key of at least 2048 bits and publish it in the selector.",
		}
	case strings.Contains(d, "expired"):
		return dkimFinding{
			status: "fail", delta: -1.0, specific: true,
			summaryDE: "Die DKIM-Signatur ist abgelaufen (x=-Tag liegt in der Vergangenheit).",
			summaryEN: "The DKIM signature has expired (x= tag is in the past).",
			suggestDE: "Signatur-Lebensdauer (x=) verlängern oder x= weglassen; Systemuhr des Signers prüfen.",
			suggestEN: "Extend the signature lifetime (x=) or omit x=; check the signer's system clock.",
		}
	case strings.Contains(d, "body hash did not verify"):
		return dkimFinding{
			status: "fail", delta: -1.4, specific: true,
			summaryDE: "Der DKIM-Body-Hash stimmt nicht — der Mail-Inhalt wurde nach dem Signieren verändert (z. B. durch eine Mailingliste, einen Footer-/Disclaimer-Injektor oder ein Gateway).",
			summaryEN: "DKIM body hash mismatch — the message was modified after signing (mailing list, footer/disclaimer injector or gateway).",
			suggestDE: "Signierung als letzten Schritt vor dem Versand ausführen; nachgelagerte Content-Änderungen vermeiden oder danach neu signieren.",
			suggestEN: "Sign as the last step before sending; avoid post-signing content changes or re-sign afterwards.",
		}
	case dkimDetailIsKeyProblem(d):
		return dkimMissingKeyFinding(detail, diag)
	case strings.Contains(d, "multiple txt"):
		return dkimFinding{
			status: "fail", delta: -1.2, specific: true,
			summaryDE: "Für den DKIM-Selector existieren mehrere TXT-Records — das Ergebnis ist damit undefiniert (RFC 6376) und wird abgelehnt.",
			summaryEN: "Multiple TXT records exist for the DKIM selector — the result is undefined (RFC 6376) and rejected.",
			suggestDE: "Pro Selector genau einen TXT-Record veröffentlichen.",
			suggestEN: "Publish exactly one TXT record per selector.",
		}
	case strings.Contains(d, "domain mismatch"), strings.Contains(d, "from field not signed"):
		return dkimFinding{
			status: "fail", delta: -1.2, specific: true,
			summaryDE: "Die DKIM-Signatur ist formal ungültig (From-Feld nicht signiert oder i=/d=-Domain passt nicht).",
			summaryEN: "The DKIM signature is formally invalid (From field not signed or i=/d= domain mismatch).",
			suggestDE: "Signer so konfigurieren, dass das From-Feld signiert wird und i= zur d=-Domain passt.",
			suggestEN: "Configure the signer to sign the From field and align i= with the d= domain.",
		}
	}
	// Unknown reason — still surface the raw detail so it stays diagnosable.
	if strings.TrimSpace(detail) != "" && detail != "none" && detail != "no signature" {
		return dkimFinding{
			status: "fail", delta: -1.4, specific: false,
			summaryDE: fmt.Sprintf("DKIM-Prüfung fehlgeschlagen (%s): %s", result, detail),
			summaryEN: fmt.Sprintf("DKIM verification failed (%s): %s", result, detail),
			suggestDE: "Selector, Canonicalization und Signatur prüfen.",
			suggestEN: "Check selector, canonicalization and signature.",
		}
	}
	return dkimFinding{
		status: "fail", delta: -1.4, specific: false,
		summaryDE: fmt.Sprintf("DKIM meldet %s.", result),
		summaryEN: fmt.Sprintf("DKIM reports %s.", result),
		suggestDE: "Selector, Canonicalization und Signatur prüfen.",
		suggestEN: "Check selector, canonicalization and signature.",
	}
}

func enrichCheckResult(c model.CheckResult, ctx checkContext) model.CheckResult {
	// N/A checks: only set category (for correct section grouping) and exit early.
	// No scoring override, no importance badge, no recommendations.
	if c.Status == "na" {
		c.Category = checkCategory(c.ID)
		c.Severity = "none"
		c.ScoreDelta = 0
		if c.Explanation == "" {
			c.Explanation = naExplanation(c.ID)
		}
		c.NameEN = checkNameEN(c.ID)
		c.SummaryEN = "Not applicable for this mail type – no impact on score."
		c.ExplanationEN = naExplanationEN(c.ID)
		return c
	}

	c.Category = checkCategory(c.ID)
	c.Severity = checkSeverity(c.Status)
	c.Importance = checkImportance(c.ID)

	// Centralised, importance-weighted scoring. The score starts at 10 and only
	// goes down for problems (no inflation from "expected" passes). Most checks
	// derive their impact purely from (importance × status) so the weighting is
	// consistent and realistic; a few checks compute their own continuous or
	// reputation-based magnitude and keep it.
	switch {
	case c.TechnicalDetails[scoredElsewhereDetailKey] != "":
		c.ScoreDelta = 0
	case c.TechnicalDetails[recheckPendingDetailKey] != "":
		// A recheck that could only confirm a record exists carries the delta of
		// the finding it replaces (see RecheckInput.pendingDelta). Re-deriving it
		// from (importance × status) would zero it out — which is precisely the
		// loophole this state closes.
	case c.ID == "domain_age" || c.ID == "rbl" || c.ID == "spamassassin" ||
		c.ID == "rspamd" || c.ID == "spf_strictness":
		// keep the self-computed ScoreDelta (nuanced per-case values)
	default:
		c.ScoreDelta = scoreFor(c.Importance, c.Status)
	}
	if c.TechnicalDetails == nil {
		c.TechnicalDetails = map[string]string{}
	}
	addCheckSpecificDetails(c.TechnicalDetails, c.ID, ctx)
	switch c.ID {
	case "spf":
		c.Name = "SPF für " + emptyFallback(ctx.EnvelopeDomain, "Envelope-From")
		c.TechnicalDetails["remote_ip"] = emptyFallback(ctx.Message.RemoteIP, "unknown")
		c.TechnicalDetails["helo_ehlo"] = emptyFallback(ctx.Message.HELO, "unknown")
		c.TechnicalDetails["envelope_from_domain"] = emptyFallback(ctx.EnvelopeDomain, "none")
		c.TechnicalDetails["header_from_domain"] = emptyFallback(ctx.FromDomain, "none")
		c.TechnicalDetails["spf_result"] = emptyFallback(ctx.SPFResult, "none")
		c.TechnicalDetails["spf_records"] = joinOrNone(ctx.SPFRecords)
		c.Explanation = "SPF (Sender Policy Framework) ist eine öffentliche Liste in Ihrer Domain-Verwaltung, die festhält, welche Server E-Mails in Ihrem Namen verschicken dürfen. Der empfangende Mailserver sieht dort nach, ob die Adresse, von der die Nachricht kam, in dieser Liste steht. Steht sie nicht darin, wirkt die Mail wie eine Fälschung. Gmail, Outlook und Yahoo gewichten das besonders stark, solange Ihre Absenderadresse noch keinen langen guten Ruf hat. Bedeutung: hoch – ohne bestandenes SPF greift auch DMARC nicht, und viele Anbieter verschieben die Nachricht in den Spam-Ordner oder lehnen sie ganz ab."
		c.Recommendation = spfRecommendation(ctx)
		c.DocLinks = spfDocLinks()
	case "dkim":
		c.TechnicalDetails["header_from_domain"] = emptyFallback(ctx.FromDomain, "none")
		c.TechnicalDetails["dkim_result"] = emptyFallback(ctx.DKIMResult, "none")
		c.TechnicalDetails["dkim_domain"] = emptyFallback(ctx.DKIMDomain, "none")
		// Alle Signaturen, eine je Zeile: die Neuprüfung der Schlüssellänge liest sie.
		c.TechnicalDetails["dkim_signature"] = emptyFallback(strings.Join(ctx.Headers["Dkim-Signature"], "\n"), "none")
		c.Explanation = "DKIM (DomainKeys Identified Mail) versieht jede Ihrer Nachrichten beim Versand mit einer Art unsichtbarem Siegel. Den passenden Prüfschlüssel hinterlegen Sie öffentlich in Ihrer Domain-Verwaltung. Der empfangende Server holt ihn dort ab und stellt damit zweierlei fest: dass die Nachricht wirklich aus Ihrem Haus stammt und dass unterwegs niemand daran etwas verändert hat. Bedeutung: sehr hoch – DKIM ist neben SPF die zweite Säule von DMARC. Anders als SPF übersteht es Weiterleitungen, weil das Siegel an der Nachricht hängt und nicht am versendenden Server. Ohne DKIM landen Nachrichten deutlich häufiger im Spam-Ordner."
		c.Recommendation = dkimRecommendation(ctx)
		c.DocLinks = dkimDocLinks()
	case "dmarc":
		c.TechnicalDetails["header_from_domain"] = emptyFallback(ctx.FromDomain, "none")
		c.TechnicalDetails["spf_result"] = emptyFallback(ctx.SPFResult, "none")
		c.TechnicalDetails["dkim_result"] = emptyFallback(ctx.DKIMResult, "none")
		c.TechnicalDetails["spf_aligned"] = strconv.FormatBool(ctx.AlignedSPF)
		c.TechnicalDetails["dkim_aligned"] = strconv.FormatBool(ctx.AlignedDKIM)
		c.TechnicalDetails["dmarc_result"] = emptyFallback(ctx.DMARCResult, "none")
		c.TechnicalDetails["dmarc_records"] = joinOrNone(ctx.DMARCRecords)
		c.TechnicalDetails["policy"] = emptyFallback(ctx.DMARCPolicy, "none")
		c.Explanation = "DMARC ist die Anweisung, was ein Empfänger mit Nachrichten tun soll, die vorgeben, von Ihnen zu stammen, aber weder die SPF- noch die DKIM-Prüfung bestehen: durchlassen, in den Spam-Ordner legen oder ablehnen. Damit eine Nachricht DMARC besteht, reicht eine der beiden Prüfungen — sie muss aber zu genau der Absenderadresse gehören, die der Empfänger im Postfach sieht. Diese Zusammengehörigkeit heißt Alignment. Bedeutung: kritisch – ohne DMARC kann jeder Fremde in Ihrem Namen schreiben, und seit 2024 verlangen Gmail und Yahoo es von allen, die größere Mengen versenden."
		c.Recommendation = dmarcRecommendation(ctx)
		c.DocLinks = dmarcDocLinks()
	case "ptr":
		c.TechnicalDetails["remote_ip"] = emptyFallback(ctx.Message.RemoteIP, "unknown")
		c.TechnicalDetails["helo_ehlo"] = emptyFallback(ctx.Message.HELO, "unknown")
		c.TechnicalDetails["expected"] = fmt.Sprintf("IP %s -> PTR %s -> A/AAAA %s", emptyFallback(ctx.Message.RemoteIP, "unknown"), emptyFallback(ctx.Message.HELO, "mail.example.tld"), emptyFallback(ctx.Message.RemoteIP, "sender-ip"))
		c.Explanation = "Reverse DNS (PTR/rDNS) zeigt, welcher Hostname zu einer sendenden IP gehört. Empfänger prüfen typischerweise: (1) Hat die IP einen gültigen PTR-Eintrag? (2) Löst dieser PTR-Name per Forward-DNS wieder auf die gleiche IP auf (Forward-Confirmed rDNS)? (3) Stimmt der PTR-Name plausibel mit HELO/EHLO überein? Outlook/Exchange, Barracuda, Mimecast und Unternehmens-Gateways lehnen bei fehlendem PTR direkt ab. Gmail und Yahoo nutzen es als Qualitätssignal. Wichtigkeit: sehr hoch – fehlender oder inkonsistenter PTR-Record ist einer der häufigsten Gründe für direkte Ablehnung durch Unternehmens-Mailgateways. PTR-Records werden beim IP-Hosting-Provider gesetzt, nicht im eigenen DNS."
		c.Recommendation = fmt.Sprintf("PTR-Record für IP %s setzen (beim IP-/Hosting-Provider, nicht im eigenen DNS).\n\nZielzustand:\n  %s -> PTR -> %s\n  %s -> A   -> %s\n\nPostfix: myhostname = %s\nExim:    primary_hostname = %s\n\nBei Hetzner: Server > Networking > Reverse DNS\nBei DigitalOcean: Networking > Floating IP > Edit PTR\nPrüfen: dig -x %s +short", emptyFallback(ctx.Message.RemoteIP, "<sender-ip>"), emptyFallback(ctx.Message.RemoteIP, "<sender-ip>"), emptyFallback(ctx.Message.HELO, "mail.example.tld"), emptyFallback(ctx.Message.HELO, "mail.example.tld"), emptyFallback(ctx.Message.RemoteIP, "<sender-ip>"), emptyFallback(ctx.Message.HELO, "mail.example.tld"), emptyFallback(ctx.Message.HELO, "mail.example.tld"), emptyFallback(ctx.Message.RemoteIP, "<sender-ip>"))
		c.DocLinks = []model.DocLink{
			{Title: "PTR/rDNS Lookup – MXToolbox", URL: "https://mxtoolbox.com/ReverseLookup.aspx"},
			{Title: "Forward-confirmed rDNS – Wikipedia", URL: "https://en.wikipedia.org/wiki/Forward-confirmed_reverse_DNS"},
			{Title: "Outlook Sender Requirements", URL: "https://sendersupport.olc.protection.outlook.com/pm/policies.aspx"},
		}
	case "helo":
		c.TechnicalDetails["helo_ehlo"] = emptyFallback(ctx.Message.HELO, "unknown")
		c.TechnicalDetails["remote_ip"] = emptyFallback(ctx.Message.RemoteIP, "unknown")
		c.Explanation = "HELO/EHLO ist der Hostname, mit dem sich der sendende MTA beim Empfänger-SMTP anmeldet. Er sollte ein stabiler, vollqualifizierter Domainname (FQDN) sein – kein 'localhost', keine rohe IP-Adresse ([203.0.113.1]) und kein zufälliger Container-Name. Empfangende Systeme prüfen: Ist der HELO-Name ein gültiger FQDN? Stimmt er mit dem PTR/rDNS der sendenden IP überein? Hat er einen A/AAAA-Record? Wichtigkeit: hoch – SpamAssassin wertet HELO_DYNAMIC, HELO_NO_DOMAIN, HELO_IP_4_5_6 mit negativen Scores; viele kommerzielle Gateways lehnen bei inkonsistentem HELO/PTR ab. Der HELO-Name wird dauerhaft im Server konfiguriert (nicht per Mail änderbar)."
		c.Recommendation = fmt.Sprintf("HELO/EHLO-Hostname auf stabilen FQDN setzen, der zu IP %s und PTR passt.\n\nPostfix (/etc/postfix/main.cf):\n  myhostname = %s\n\nExim (/etc/exim4/exim4.conf):\n  primary_hostname = %s\n\nSendmail:\n  Djmailhost.example.org (in sendmail.mc)\n\nPrüfen: telnet %s 25 -> EHLO senden -> Antwort vergleichen", emptyFallback(ctx.Message.RemoteIP, "<sender-ip>"), emptyFallback(ctx.Message.HELO, "mail.example.tld"), emptyFallback(ctx.Message.HELO, "mail.example.tld"), emptyFallback(ctx.Message.RemoteIP, "<sender-ip>"))
		c.DocLinks = []model.DocLink{
			{Title: "RFC 5321 – SMTP EHLO", URL: "https://www.rfc-editor.org/rfc/rfc5321#section-4.1.1.1"},
			{Title: "SpamAssassin HELO-Tests", URL: "https://spamassassin.apache.org/tests_3_4_x.html"},
		}
	case "mx_records":
		c.Explanation = "MX-Records definieren, welcher Mailserver E-Mails für eine Domain empfängt. Für reine Versanddomains ist ein MX technisch nicht zwingend, aber Domains ohne MX werden von vielen Spamfiltern misstrauischer eingestuft – weil wegwerf-artige oder kompromittierte Domains oft keinen MX haben. Außerdem setzen Bounce-Handling, DMARC-Forensik-Reports (ruf=) und Reply-To-Routing Empfangbarkeit voraus. Wichtigkeit: mittel – für transaktionale Mails nicht kritisch, aber für professionelles Domain-Setup empfohlen."
		if c.Recommendation == "" {
			c.Recommendation = fmt.Sprintf("MX-Record für %s setzen:\n\n  Name: %s\n  Typ:  MX 10\n  Wert: mail.%s\n\nDann A/AAAA für mail.%s setzen.\nRedundanz: zweiten MX mit Priorität 20 empfohlen.\nPrüfen: dig MX %s +short", emptyFallback(ctx.FromDomain, ctx.EnvelopeDomain), emptyFallback(ctx.FromDomain, ctx.EnvelopeDomain), emptyFallback(ctx.FromDomain, ctx.EnvelopeDomain), emptyFallback(ctx.FromDomain, ctx.EnvelopeDomain), emptyFallback(ctx.FromDomain, ctx.EnvelopeDomain))
		}
		c.DocLinks = []model.DocLink{
			{Title: "MX-Record prüfen – MXToolbox", URL: "https://mxtoolbox.com/MXLookup.aspx"},
			{Title: "RFC 5321 – MX-Record Semantik", URL: "https://www.rfc-editor.org/rfc/rfc5321#section-5"},
		}
	case "address_records":
		c.Explanation = "A/AAAA-Records zeigen, auf welche IPs ein Hostname zeigt. Mailserver-Hostnamen aus HELO/EHLO und MX-Einträgen müssen sauber auflösen. Ein HELO-Name ohne gültigen A/AAAA-Record erhöht Spam-Scores und signalisiert schlechte DNS-Hygiene. Tracking-Subdomains und Bounce-Domains sollten ebenfalls konsistent auflösen. Wichtigkeit: hoch – inkonsistente DNS-Auflösung ist ein verlässliches Zeichen für schlechte Infrastruktur-Qualität und erhöht den Spam-Score bei fast allen Filtersystemen."
		if c.Recommendation == "" && c.Suggestion != "" && c.TechnicalDetails["domain"] != "" {
			// Der Befund nennt die Domain, die er geprüft hat. Die allgemeine
			// Anleitung unten bezieht sich auf den HELO-Namen und passt dann nicht.
			d := c.TechnicalDetails["domain"]
			c.Recommendation = fmt.Sprintf("%s\n\nPrüfen:\n  dig MX %s +short\n  dig A %s +short\n  dig AAAA %s +short", c.Suggestion, d, d, d)
		}
		if c.Recommendation == "" {
			c.Recommendation = fmt.Sprintf("A-Record setzen:\n\n  Name: %s\n  Typ:  A\n  Wert: %s\n\nBei IPv6: zusätzlich AAAA und PTR für IPv6.\nPrüfen: dig A %s +short", emptyFallback(ctx.Message.HELO, "mail.example.org"), emptyFallback(ctx.Message.RemoteIP, "203.0.113.10"), emptyFallback(ctx.Message.HELO, "mail.example.org"))
		}
		c.DocLinks = []model.DocLink{
			{Title: "DNS A-Record erklärt – Cloudflare", URL: "https://www.cloudflare.com/learning/dns/dns-records/dns-a-record/"},
			{Title: "DNS-Diagnose – MXToolbox", URL: "https://mxtoolbox.com/DNSLookup.aspx"},
		}
	case "spamassassin":
		c.Explanation = "SpamAssassin bewertet Nachrichten mit einem gewichteten Regelsystem aus mehreren hundert Tests: Authentifizierung, IP-Reputation, Header-Konsistenz, Inhaltsmuster, MIME-Struktur, URLs und Bayes-Filter. Ab einem Schwellwert (typisch 5.0) gilt eine Mail als Spam. SpamAssassin ist bei ISPs, Unternehmens-Gateways, Postfix/Dovecot-Setups und cPanel-Hosting weit verbreitet. Wichtigkeit: hoch – hohe SA-Scores sind ein verlässlicher Indikator für reale Zustellprobleme. Die einzelnen Regeln zeigen genau, wo die Probleme liegen; jede Regel sollte einzeln nachgeschlagen und behoben werden."
		if c.Recommendation == "" {
			c.Recommendation = "SA-Regeln nach Gewicht priorisieren – nicht Text verschleiern:\n\n1. Authentifizierung: SPF/DKIM/DMARC ohne pass verschlechtern SA-Score signifikant\n2. IP-Reputation: RBL-Listings (RCVD_IN_*) sofort beheben\n3. Header: Date, Message-ID, From, Return-Path korrekt setzen\n4. Inhalt: Trigger-Wörter, ALL CAPS, excessive Ausrufezeichen\n5. Links: URL-Shortener, fremde Redirect-Ketten\n\nJede Regel nachschlagen: https://spamassassin.apache.org/tests_3_4_x.html"
		}
		c.DocLinks = []model.DocLink{
			{Title: "SpamAssassin Regelwerk", URL: "https://spamassassin.apache.org/tests_3_4_x.html"},
			{Title: "SA Score-Konfiguration", URL: "https://wiki.apache.org/spamassassin/WritingRules"},
		}
	case "rbl":
		c.Explanation = "RBLs/DNSBLs listen IPs, die Spam-, Abuse-, Botnet-, Proxy- oder Angriffssignale ausgelöst haben. Die bekanntesten Listen (Spamhaus SBL/XBL/PBL, Barracuda, SpamCop) werden von großen Mailbox-Providern, kommerziellen Gateways und selbst betriebenen Mailservern aktiv genutzt. Wichtigkeit: sehr hoch – ein Spamhaus-Listing führt bei Gmail, Outlook und Yahoo nahezu sicher zur Ablehnung oder Spam-Einstufung. Die richtige Reihenfolge: erst Ursache stoppen (offenes Relay, kompromittiertes Konto, Botnet), dann Infrastruktur sichern, dann Delisting beantragen. Delisting ohne Ursachenbehebung führt zur Wiederlisting."
		if c.Recommendation == "" {
			c.Recommendation = rblGenericRecommendation(ctx.Message.RemoteIP)
		}
		c.DocLinks = []model.DocLink{
			{Title: "Spamhaus Check & Delist", URL: "https://check.spamhaus.org/"},
			{Title: "MXToolbox Blacklist Check", URL: "https://mxtoolbox.com/blacklists.aspx"},
			{Title: "MultiRBL – mehrere Listen prüfen", URL: "https://multirbl.valli.org/"},
			{Title: "Barracuda Reputation Lookup", URL: "https://www.barracudacentral.org/lookups"},
		}
	default:
		c.Explanation = defaultExplanation(c.ID)
		if c.Recommendation == "" {
			c.Recommendation = defaultRecommendation(c, ctx)
		}
		if len(c.DocLinks) == 0 {
			c.DocLinks = defaultDocLinks(c.ID)
		}
	}
	if c.Recommendation == "" {
		c.Recommendation = c.Suggestion
	}
	// Populate English variants for i18n report rendering.
	enrichEnglish(&c, ctx)
	return c
}

func addCheckSpecificDetails(details map[string]string, id string, ctx checkContext) {
	body := ctx.ParsedBody
	switch id {
	case "from_alignment":
		details["header_from"] = emptyFallback(ctx.Headers.Get("From"), "none")
		details["smtp_mail_from"] = emptyFallback(ctx.Message.SMTPFrom, "none")
		details["header_from_domain"] = emptyFallback(ctx.FromDomain, "none")
		details["envelope_from_domain"] = emptyFallback(ctx.EnvelopeDomain, "none")
	case "return_path":
		details["return_path"] = emptyFallback(ctx.ReturnPath, "none")
		details["return_path_domain"] = emptyFallback(ctx.ReturnDomain, "none")
		details["smtp_mail_from"] = emptyFallback(ctx.Message.SMTPFrom, "none")
	case "reply_to":
		details["header_from"] = emptyFallback(ctx.Headers.Get("From"), "none")
		details["reply_to"] = emptyFallback(ctx.Headers.Get("Reply-To"), "none")
	case "spf_alignment":
		details["header_from_domain"] = emptyFallback(ctx.FromDomain, "none")
		details["envelope_from_domain"] = emptyFallback(ctx.EnvelopeDomain, "none")
		details["spf_result"] = emptyFallback(ctx.SPFResult, "none")
		details["spf_aligned"] = strconv.FormatBool(ctx.AlignedSPF)
	case "dkim_alignment":
		details["header_from_domain"] = emptyFallback(ctx.FromDomain, "none")
		details["dkim_result"] = emptyFallback(ctx.DKIMResult, "none")
		details["dkim_domain"] = emptyFallback(ctx.DKIMDomain, "none")
		details["dkim_aligned"] = strconv.FormatBool(ctx.AlignedDKIM)
	case "dmarc_alignment":
		details["header_from_domain"] = emptyFallback(ctx.FromDomain, "none")
		details["spf_result"] = emptyFallback(ctx.SPFResult, "none")
		details["dkim_result"] = emptyFallback(ctx.DKIMResult, "none")
		details["spf_aligned"] = strconv.FormatBool(ctx.AlignedSPF)
		details["dkim_aligned"] = strconv.FormatBool(ctx.AlignedDKIM)
	case "received_chain", "tls_transport":
		details["remote_ip"] = emptyFallback(ctx.Message.RemoteIP, "unknown")
		details["helo_ehlo"] = emptyFallback(ctx.Message.HELO, "unknown")
		details["received_count"] = strconv.Itoa(len(ctx.ReceivedLines))
		details["received_headers"] = joinOrNone(ctx.ReceivedLines)
	case "arc":
		details["arc_seal"] = emptyFallback(ctx.Headers.Get("ARC-Seal"), "none")
		details["arc_message_signature"] = emptyFallback(ctx.Headers.Get("ARC-Message-Signature"), "none")
	case "mime_ct", "mime_boundary", "multipart_alt", "plain_text", "attachments", "image_text_ratio", "charset":
		addBodyDetails(details, ctx)
	case "links", "shortener", "tracking_links":
		details["link_count"] = strconv.Itoa(len(ctx.Links))
		details["links"] = joinOrNone(ctx.Links)
	case "html", "hidden_html", "html_validity":
		addBodyDetails(details, ctx)
		details["html_chars"] = strconv.Itoa(len([]rune(body.HTML)))
	case "subject", "subject_exclaim", "subject_caps":
		subject := decodeHeaderText(ctx.Headers.Get("Subject"))
		details["subject"] = emptyFallback(subject, "none")
		details["subject_chars"] = strconv.Itoa(len([]rune(subject)))
		details["exclamation_count"] = strconv.Itoa(strings.Count(subject, "!"))
	case "date", "date_skew":
		details["date_header"] = emptyFallback(ctx.Headers.Get("Date"), "none")
	case "message_id":
		details["message_id"] = firstNonEmpty(ctx.Headers.Get("Message-ID"), ctx.Headers.Get("Message-Id"), "none")
	case "list_unsub":
		details["list_unsubscribe"] = emptyFallback(ctx.Headers.Get("List-Unsubscribe"), "none")
		details["list_id"] = emptyFallback(ctx.Headers.Get("List-ID"), "none")
		details["precedence"] = emptyFallback(ctx.Headers.Get("Precedence"), "none")
	case "preheader":
		addBodyDetails(details, ctx)
	case "unicode":
		details["text_chars"] = strconv.Itoa(len([]rune(body.AllText)))
	}
}

func addBodyDetails(details map[string]string, ctx checkContext) {
	body := ctx.ParsedBody
	details["content_type"] = emptyFallback(ctx.Headers.Get("Content-Type"), "none")
	details["content_transfer_encoding"] = emptyFallback(ctx.Headers.Get("Content-Transfer-Encoding"), "none")
	details["part_count"] = strconv.Itoa(body.PartCount)
	details["has_text_part"] = strconv.FormatBool(body.HasTextPart)
	details["has_html_part"] = strconv.FormatBool(body.HasHTMLPart)
	details["text_chars"] = strconv.Itoa(len([]rune(body.Text)))
	details["html_chars"] = strconv.Itoa(len([]rune(body.HTML)))
	details["attachment_count"] = strconv.Itoa(body.Attachments)
	details["image_count"] = strconv.Itoa(body.Images)
	details["charset"] = emptyFallback(body.Charset, "none")
}

func checkCategory(id string) string {
	switch id {
	case "spf", "dkim", "dmarc", "spf_alignment", "dkim_alignment", "dmarc_alignment", "from_alignment", "return_path", "reply_to",
		"dmarc_policy", "spf_strictness", "dkim_keylength", "display_name", "x_google_dkim":
		return "Authentifizierung"
	case "ptr", "helo", "mx_records", "address_records", "tls_transport", "received_chain", "rbl",
		"ptr_pattern", "envelope_mx", "mta_sts", "tls_rpt", "bimi", "dnssec", "dane_tlsa", "domain_age",
		"from_domain_rcv":
		return "DNS und Infrastruktur"
	case "spamassassin", "rspamd", "domain_blocklist", "link_blocklist":
		return "Spamfilter"
	case "mime_ct", "mime_boundary", "plain_text", "multipart_alt", "attachments", "image_text_ratio", "image_alt", "charset", "links", "shortener", "tracking_links", "html", "hidden_html", "html_validity", "harmful_html", "subject", "subject_exclaim", "subject_caps", "unicode", "list_unsub", "preheader",
		"one_click_unsub", "template_urls", "too_many_links", "link_domain_mismatch", "broken_links":
		return "Format und Inhalt"
	default:
		return "Header und Rohdaten"
	}
}

// checkImportance classifies how much a check matters for deliverability, mirroring
// the reference on the /about page: Kritisch | Wichtig | Empfohlen | Optional.
func checkImportance(id string) string {
	switch id {
	case "spf", "dkim", "dmarc", "ptr", "rbl", "domain_blocklist", "link_blocklist":
		// Authentication + reputation: failing these is what really blocks mail.
		return "Kritisch"
	case "spf_strictness", "dkim_keylength", "dmarc_policy",
		"spf_alignment", "dkim_alignment", "dmarc_alignment", "from_alignment",
		"helo", "mx_records", "tls_transport",
		"spamassassin", "rspamd", "display_name",
		"list_unsub", "mime_parse", "mime_ct", "mime_boundary", "message_id", "received_chain",
		"one_click_unsub", "harmful_html":
		return "Wichtig"
	case "mta_sts", "tls_rpt", "bimi", "dnssec", "dane_tlsa", "arc", "preheader", "x_google_dkim":
		return "Optional"
	case "link_domain_mismatch":
		return "Kritisch"
	case "from_domain_rcv", "template_urls", "too_many_links", "broken_links", "no_reply_reply_to":
		return "Empfohlen"
	default:
		return "Empfohlen"
	}
}

// essentialPerfectCap is the highest score a message can get when one of the
// essential checks is not a clean pass.
const essentialPerfectCap = 9.5

// ComputeScore re-derives the overall score and label from a set of checks using
// the same rules as a full analysis (start at 10, sum deltas, clamp, essential
// gate). Used to keep the stored score authoritative after a single-check recheck.
func ComputeScore(checks []model.CheckResult) (float64, string) {
	score := 10.0
	for _, c := range checks {
		score += c.ScoreDelta
	}
	score = clampScore(score)
	if score > essentialPerfectCap && !essentialsAllPass(checks) {
		score = essentialPerfectCap
	}
	r := model.AnalysisReport{Score: score}
	assignLabel(&r)
	return score, r.ScoreLabel
}

// essentialsAllPass reports whether every essential, always-present check
// (SPF, DKIM, DMARC, PTR) actually passed. Checks that aren't present in the
// report (e.g. behind a disabled feature) are not required.
func essentialsAllPass(checks []model.CheckResult) bool {
	essential := map[string]bool{"spf": true, "dkim": true, "dmarc": true, "ptr": true}
	for _, c := range checks {
		if essential[c.ID] && c.Status != "pass" {
			return false
		}
	}
	return true
}

// scoreFor returns a check's contribution to the score from its importance tier
// and status. Deductions only — passes/infos are neutral (10 = clean baseline);
// optional/advanced signals never penalise. Tuned to mirror how real mail systems
// weight things: authentication and reputation dominate, content nits are minor.
func scoreFor(importance, status string) float64 {
	switch status {
	case "fail":
		switch importance {
		case "Kritisch":
			return -2.6
		case "Wichtig":
			return -1.3
		case "Optional":
			return 0
		default: // Empfohlen
			return -0.5
		}
	case "warn":
		switch importance {
		case "Kritisch":
			return -1.3
		case "Wichtig":
			return -0.6
		case "Optional":
			return 0
		default: // Empfohlen
			return -0.25
		}
	default: // pass / info → no reward, no penalty
		return 0
	}
}

func checkSeverity(status string) string {
	switch status {
	case "fail":
		return "high"
	case "warn":
		return "medium"
	case "pass":
		return "low"
	case "na":
		return "none"
	default:
		return "info"
	}
}

func defaultExplanation(id string) string {
	switch id {
	case "dmarc_policy":
		return "Die DMARC-Policy (p=) bestimmt, was Empfänger mit Mails tun, die DMARC nicht bestehen. p=none = nur Monitoring (kein Schutz), p=quarantine = ab in den Spam, p=reject = komplett ablehnen. Wichtigkeit: hoch – nur quarantine/reject schützen Ihre Domain aktiv vor Spoofing/Phishing. Gmail & Yahoo erwarten von Bulk-Sendern zunehmend mindestens eine durchgesetzte Policy. Vorgehen: mit p=none + rua-Reporting starten, Quellen sauber konfigurieren, dann schrittweise auf quarantine und reject erhöhen."
	case "spf_strictness":
		return "Der abschließende all-Mechanismus eines SPF-Records legt fest, wie streng nicht-autorisierte Server behandelt werden: -all = hardfail (empfohlen), ~all = softfail, ?all = neutral (wirkungslos), +all = erlaubt alle (gefährlich). Außerdem begrenzt RFC 7208 SPF auf 10 DNS-Lookups – wird das überschritten, schlägt SPF mit PermError fehl. Wichtigkeit: hoch – ein zu lascher oder kaputter SPF-Record untergräbt SPF und damit DMARC."
	case "dkim_keylength":
		return "Die Stärke des DKIM-Schlüssels bestimmt die Fälschungssicherheit der Signatur. 512/768-Bit-RSA gilt als gebrochen, 1024 Bit als veraltet; empfohlen sind mindestens 2048-Bit-RSA oder Ed25519. Wichtigkeit: mittel bis hoch – große Provider werten schwache Schlüssel ab oder ignorieren sie, wodurch DKIM (und damit DMARC) effektiv ausfällt. Bei Schlüsselwechsel den Selector rotieren."
	case "ptr_pattern":
		return "Selbst wenn Forward-confirmed rDNS technisch besteht, achten Spamfilter auf das Muster des PTR-Hostnamens. Namen wie '203-0-113-5.dynamic.isp.net', 'dsl-…', 'pool-…' oder 'customer-…' signalisieren Endkunden-/Dynamic-IPs, von denen seriöse Mailserver normalerweise nicht direkt senden. Wichtigkeit: hoch – SpamAssassin (RDNS_DYNAMIC) und viele Gateways werten solche Muster stark negativ. Lösung: dedizierten, sprechenden Mailserver-PTR beim Hoster setzen."
	case "display_name":
		return "Der Anzeigename im From-Header ('Friendly From') ist frei wählbar und wird von Phishing stark missbraucht: ein vertrauter Marken- oder Personenname als Anzeige, während die echte Absenderdomain eine ganz andere ist. Wichtigkeit: hoch – Provider und Security-Gateways erkennen Display-Name-Spoofing und Marken-Imitation und stufen solche Mails als Phishing ein. Anzeigename und tatsächliche Absenderdomain konsistent halten."
	case "envelope_mx":
		return "Der Return-Path/Envelope-From ist die Bounce-Adresse: dorthin gehen Unzustellbarkeits-Meldungen (DSN/NDR). Kann diese Domain keine Mail empfangen (kein MX, kein A/AAAA), gehen Bounces verloren – schlecht fürs Listen-Hygiene-Management und ein Qualitätssignal für Filter. Wichtigkeit: mittel – eine empfangsfähige Bounce-Domain gehört zu einem professionellen Versand-Setup."
	case "mta_sts":
		return "MTA-STS (RFC 8461) erlaubt einer Domain, verschlüsselten SMTP-Transport (TLS) verbindlich zu verlangen, statt ihn nur opportunistisch zu nutzen. Sendende Server prüfen die per HTTPS veröffentlichte Policy und brechen ab, wenn kein gültiges TLS möglich ist – das schützt vor Downgrade-/Man-in-the-Middle-Angriffen. Wichtigkeit: mittel – kein direkter Inbox-Platzierungsfaktor, aber ein klares Reifesignal und zunehmend Standard bei seriösen Absendern."
	case "tls_rpt":
		return "TLS-RPT (RFC 8460) lässt empfangende Server aggregierte Berichte über fehlgeschlagene oder herabgestufte TLS-Verbindungen an eine Reporting-Adresse schicken. So bemerken Sie TLS-/MTA-STS-Probleme, bevor sie zu Zustellausfällen führen. Wichtigkeit: gering bis mittel – ein Monitoring-/Reifesignal, sinnvoll in Kombination mit MTA-STS."
	case "bimi":
		return "BIMI (Brand Indicators for Message Identification) zeigt bei unterstützenden Anbietern (Gmail, Apple Mail, Yahoo) Ihr Markenlogo neben der Nachricht an. Voraussetzung ist eine durchgesetzte DMARC-Policy (quarantine/reject) und ein SVG-Logo (bei manchen Providern zusätzlich ein VMC-Zertifikat). Wichtigkeit: gering für die Zustellung selbst, aber ein starkes Vertrauens-/Reifesignal und Beleg für ein vollständig konfiguriertes Authentifizierungs-Setup."
	case "dnssec":
		return "DNSSEC signiert DNS-Antworten kryptografisch und schützt vor DNS-Manipulation (Cache-Poisoning, Spoofing). Eine signierte Absenderzone ist ein Reifesignal und Voraussetzung für DANE. Wichtigkeit: gering bis mittel für die reine Inbox-Platzierung, aber relevant für die Gesamtintegrität der Mail-Infrastruktur."
	case "dane_tlsa":
		return "DANE (TLSA-Records, RFC 7672) bindet das TLS-Zertifikat des Mailservers per DNSSEC an die Domain und erzwingt so authentifiziertes TLS beim SMTP-Transport – eine Alternative/Ergänzung zu MTA-STS. Voraussetzung ist DNSSEC. Wichtigkeit: gering für Inbox-Platzierung, aber ein hohes Sicherheits-/Reifesignal, v. a. im europäischen/Behörden-Umfeld."
	case "domain_age":
		return "Das Registrierungsalter der Absenderdomain ist ein starkes Reputationssignal. Frisch registrierte Domains werden von Gmail, Outlook und Spamhaus mit großem Misstrauen behandelt – Domains unter 30 Tagen sind ein klassisches Spam-/Phishing-Muster. Wichtigkeit: hoch für neue Domains – ältere, etablierte Domains genießen Vertrauensvorschuss. Hinweis: weiches Signal (alte Domains können gekapert, neue legitim sein); wird per RDAP bei einem Dritt-Dienst abgefragt und ist daher opt-in."
	case "domain_blocklist":
		return "Domain-Blocklists (z. B. Spamhaus DBL) listen Domains, die in Spam/Phishing auftauchen – unabhängig von der sendenden IP. Eine gelistete Absenderdomain führt bei vielen Providern direkt zu Ablehnung oder Spam-Einordnung. Wichtigkeit: sehr hoch, falls gelistet. Hinweis: DNS-Abfrage beim Blocklist-Anbieter (Dritt-Dienst), daher opt-in; öffentliche Resolver werden von Spamhaus geblockt – eigenen Resolver verwenden."
	case "link_blocklist":
		return "URI-/Domain-Blocklists (URIBL, SURBL, Spamhaus DBL) prüfen die in der Mail verlinkten Domains gegen bekannte Spam-/Malware-Domains. Da Spam fast immer einen Link enthält, ist das eines der wirksamsten Filtersignale überhaupt. Wichtigkeit: sehr hoch, falls eine verlinkte Domain gelistet ist. Hinweis: DNS-Abfrage beim Blocklist-Anbieter (Dritt-Dienst), daher opt-in."
	case "from_alignment":
		return "From-Alignment prüft, ob Envelope-From (SMTP MAIL FROM) und Header-From (sichtbare Absenderadresse) zur gleichen Domain gehören. Abweichungen sind technisch möglich (z. B. ESP-Bounce-Adressen), können aber DMARC-Alignment gefährden und Spamfiltern Muster für Spoofing-Versuche liefern. Wichtigkeit: mittel – viele Nutzer prüfen die sichtbare From-Adresse; Mismatch kann Vertrauen kosten und DMARC-SPF-Alignment brechen. Tipp: Bounce-Domains als Subdomain der From-Domain konfigurieren."
	case "spf_alignment":
		return "SPF-Alignment prüft, ob die Envelope-From-Domain (MAIL FROM) und die sichtbare Header-From-Domain zusammenpassen. Für DMARC muss SPF-Alignment stimmen – andernfalls kann SPF zwar bestehen, aber DMARC trotzdem scheitern. Wichtigkeit: hoch – ESPs nutzen oft eigene Bounce-Domains; diese müssen als Subdomain der From-Domain konfiguriert sein oder DKIM muss DMARC alleine tragen. Tipp: entweder Bounce-Domain angleichen oder sicherstellen, dass DKIM-Alignment funktioniert."
	case "dkim_alignment":
		return "DKIM-Alignment prüft, ob die Domain im d=-Tag der DKIM-Signatur zur sichtbaren Header-From-Domain passt. Nur aligned bestandenes DKIM zählt für DMARC. Wichtigkeit: hoch – ohne korrekt aligntes DKIM kann DMARC scheitern, selbst wenn die Signatur technisch gültig ist. Tipp: Signing-Keys von ESPs (Mailchimp, Sendgrid etc.) müssen auf der eigenen Domain oder einer autorisierten Subdomain konfiguriert sein, nicht auf der ESP-Domain."
	case "dmarc_alignment":
		return "DMARC-Alignment ist der Gesamtcheck: Besteht SPF oder DKIM, UND ist die jeweilige Domain zur sichtbaren From-Domain aligned? Nur wenn mindestens einer dieser beiden Pfade stimmt, zählt DMARC als bestanden. Wichtigkeit: kritisch – Gmail, Yahoo, Apple Mail und Outlook setzen für Bulk-Sender DMARC-Alignment voraus; ohne aligned Pass scheitert DMARC-Enforcement und die Domain ist offen für Spoofing."
	case "return_path":
		return "Return-Path enthält die Bounce-Adresse (Envelope-From / SMTP MAIL FROM). Hierhin gehen Delivery Status Notifications (DSN/NDR) bei Zustellfehlern. Wichtigkeit: mittel – Return-Path sollte zur SPF-Domain passen und mit dem SMTP-Envelope-From konsistent sein. Viele Spamfilter prüfen Return-Path auf Domain-Alignment, fehlende MX-Records und Blacklist-Status. Tipp: Bounce-Adressen auf einer eigenen Subdomain (z. B. bounce.example.org) betreiben und SPF dafür pflegen."
	case "reply_to":
		return "Reply-To steuert, wohin Antworten gehen, wenn Nutzer auf 'Antworten' klicken. Wichtigkeit: gering bis mittel – eine Abweichung zur From-Adresse kann legitim sein (Support-Alias, Teampostfach), ist aber auch ein bekanntes Phishing-Signal. Einige Spamfilter bewerten Reply-To-Domain gegen From-Domain und melden bei starker Abweichung (z. B. andere TLD oder kostenloser Webmailer) einen Verdacht. Tipp: Reply-To nur setzen wenn nötig und dann zur eigenen Domain passend."
	case "mime_ct":
		return "Content-Type beschreibt den Medientyp der Nachricht. Wichtigkeit: hoch – ein fehlerhafter oder fehlender Content-Type verhindert korrektes Rendering in Mailclients und führt zu erhöhten Spam-Scores bei SpamAssassin und Rspamd. RFC 2045 schreibt vor, dass jede MIME-Nachricht einen gültigen Content-Type-Header enthalten muss. Tipp: Mailversand-Bibliothek oder MTA erzeugt diesen Header in der Regel automatisch – prüfen ob der MTA korrekt konfiguriert ist."
	case "mime_boundary":
		return "Multipart-Nachrichten benötigen eine eindeutige Boundary-Zeichenkette, die alle Teile trennt. Wichtigkeit: hoch – eine fehlende oder kollidierende Boundary macht die Nachricht unparsbar. SpamAssassin, Rspamd und viele Gateway-Scanner werten kaputte MIME-Strukturen stark negativ. Tipp: Boundary-String darf in keinem der MIME-Parts vorkommen; eine zufällige UUID als Boundary ist bewährt."
	case "multipart_alt":
		return "Multipart/alternative ist das empfohlene Format für HTML-Mails: ein text/plain-Part und ein text/html-Part. Wichtigkeit: mittel – der Empfänger-Client wählt den am besten geeigneten Part. Fehlt der text/plain-Part, können Mails in Text-only-Clients unlesbar werden, und Spamfilter sehen reines HTML als Spam-Signal. Tipp: Plaintext-Version immer mitschicken, auch wenn sie nur eine Kurzversion des HTML-Inhalts ist."
	case "plain_text":
		return "Ein text/plain-Part erhöht Kompatibilität mit Text-Clients, Screen-Readern und Archivierungssystemen erheblich. Wichtigkeit: mittel – reine HTML-Mails ohne Plaintext-Äquivalent erzielen bei SpamAssassin (MIME_HTML_ONLY) und Rspamd negative Scores. Gmail und Outlook rendern Plaintext-Parts separat und nutzen sie für Suche und Preheader-Erkennung. Tipp: Auch eine einfache Text-Version reicht – einfach den HTML-Inhalt ohne Tags darstellen."
	case "attachments":
		return "Anhänge erhöhen Größe, Risiko und Scanaufwand. Wichtigkeit: situationsabhängig – ausführbare Dateitypen (exe, js, vbs, bat) werden von den meisten Providern blockiert. Archive (zip, rar) werden auf Malware gescannt. Große Anhänge reduzieren Zustellwahrscheinlichkeit und erhöhen Bounce-Risiko durch Quotas. Tipp: Dateien besser extern verlinken (Cloud-Speicher, eigene Download-URL); Office-Dateien mit Makros sind besonders problematisch."
	case "image_text_ratio":
		return "Mails mit vielen Bildern und wenig Text sind ein klassisches Spam-Signal, weil Spammer früh lernten, Text in Bilder zu verlagern, um Textfilter zu umgehen. Wichtigkeit: mittel – SpamAssassin (HTML_IMAGE_RATIO_*) und Rspamd bewerten ein ungünstiges Bild/Text-Verhältnis negativ. Tipp: zentrale Aussage immer auch als Text ausdrücken, Bilder mit Alt-Text versehen, kein Bild-only-Layout verwenden."
	case "links":
		return "Links werden von Mailprovidern und Gateways intensiv geprüft: Domain-Reputation, Blacklist-Status, Redirect-Ketten, Homoglyph-Domains und Phishing-Muster. Wichtigkeit: hoch – viele Domains in einer Mail, Mismatch zwischen angezeigtem und tatsächlichem Linkziel oder Links auf verdächtige TLDs erhöhen Spam-Scores erheblich. Tipp: Nur notwendige Links verwenden, eigene saubere Tracking-Domain einsetzen, HTTPS überall sicherstellen."
	case "shortener":
		return "URL-Shortener (bit.ly, t.co, tinyurl etc.) verbergen das tatsächliche Ziel und können nicht geprüft werden. Wichtigkeit: hoch – Spamfilter, Security-Gateways und Virenscanner lehnen Shortener-Links oft pauschal ab oder erhöhen den Spam-Score stark. Tipp: Eigene Tracking-Domains (z. B. go.example.org) mit eigenem Redirect-Service sind die professionelle Alternative zu öffentlichen Shortenern."
	case "tracking_links":
		return "Tracking-Links mit fremden Redirect-Domains (ESP-Domains wie click.mailchimp.com, r.sendgrid.net) oder aggressiven UTM-Parametern werden von Spamfiltern und Security-Gateways geprüft. Wichtigkeit: mittel – die Tracking-Domain sollte sauber (nicht gelistet) und HTTPS-fähig sein. Tipp: Eigene Tracking-Subdomains (z. B. click.example.org) signalisieren professionellen Betrieb und sind unabhängig von der ESP-Reputation."
	case "html":
		return "HTML-Inhalt wird von Mailclients restriktiv gerendert (kein JavaScript, eingeschränktes CSS) und von Spamfiltern auf Phishing-Muster, versteckte Texte, kaputte Struktur und verdächtige Tags geprüft. Wichtigkeit: mittel – komplexes HTML, inline Styles in übermäßigen Mengen und defekte Tags erhöhen Spam-Scores. Tipp: Einfaches, tabellen-basiertes Layout verwenden, CSS nur inline und sparsam, keine externen Ressourcen einbinden."
	case "hidden_html":
		return "Versteckte HTML-Elemente (display:none, font-size:0, color:white auf weißem Hintergrund, overflow:hidden mit height:0) sind eine bekannte Spam-Taktik. Wichtigkeit: hoch – SpamAssassin, Rspamd und Gmail erkennen diese Muster explizit und erhöhen den Spam-Score erheblich. Tipp: Preheader-Text darf versteckt sein, aber sparsam und ohne aggressives Hiding; alle anderen Inhalte sichtbar halten."
	case "html_validity":
		return "Valides HTML verbessert Rendering-Konsistenz über alle Mailclients und wird von Spamfiltern als Qualitätssignal gewertet. Wichtigkeit: mittel – kaputte Tags, unkorrekt geschachtelte Elemente und fehlende Pflicht-Attribute können zu inkonsistenter Darstellung und erhöhten Spam-Scores führen. Tipp: HTML mit dem W3C Validator oder einem Mail-spezifischen Tester prüfen; Litmus und Email on Acid zeigen Rendering in echten Clients."
	case "subject":
		return "Der Betreff ist eines der stärksten Nutzer- und Filterbewertungs-Signale. Wichtigkeit: hoch – ein leerer oder generischer Betreff, fehlender Bezug zum Absender oder betrügerische Muster (Re:, Fwd: ohne Kontext) werden von Spamfiltern und Nutzern negativ bewertet. Tipp: Betreff klar, konkret und zum Inhalt passend formulieren; keine Großschreibung, keine Ausrufezeichen-Häufungen, keine spamverdächtigen Wörter wie 'kostenlos', 'gratis', 'Gewinn'."
	case "subject_exclaim":
		return "Mehrfache Ausrufezeichen und andere Sonderzeichen-Häufungen im Betreff sind klassische Spam-Signale. Wichtigkeit: mittel – SpamAssassin prüft SUBJECT_ENDS_IN_EXCLAIM, SUBJ_MULT_EXCLAIM und ähnliche Muster explizit. Tipp: Professionelle Transaktionsmails nutzen maximal ein Ausrufezeichen, wenn überhaupt. Dringlichkeit besser durch klare Formulierung als durch Sonderzeichen ausdrücken."
	case "subject_caps":
		return "Durchgehende Großschreibung (ALL CAPS) im Betreff ist ein sehr starkes Spam-Signal. Wichtigkeit: hoch – wird von SpamAssassin (SUBJ_ALL_CAPS), Rspamd und manuellen Nutzern sofort als aufdringlich wahrgenommen. Tipp: Nur dort Großbuchstaben nutzen, wo grammatikalisch korrekt – Produktnamen, Abkürzungen. Niemals komplette Wörter oder Sätze in Großbuchstaben schreiben."
	case "message_id":
		return "Message-ID ist ein RFC-Pflichtfeld (RFC 5322) und identifiziert jede Nachricht eindeutig. Wichtigkeit: hoch – sie wird für E-Mail-Threading (In-Reply-To, References), Duplikaterkennung und Reputationsverfolgung genutzt. Fehlende oder generische Message-IDs (z. B. mit lokalem Hostnamen wie localhost) erhöhen Spam-Scores und stören Client-Threading. Tipp: Format wie <unique-uuid@mail.example.org> verwenden; niemals localhost oder interne IP-Adressen in der Message-ID."
	case "date":
		return "Der Date-Header muss ein gültiges RFC 2822-Datum enthalten, das plausibel zur tatsächlichen Versandzeit passt. Wichtigkeit: mittel – falsches Datum signalisiert falsch gestellte Serverzeit, manipulierte Nachrichten oder Software-Fehler. Manche Spamfilter lehnen Mails ab, die weit in der Zukunft oder Vergangenheit datiert sind. Tipp: NTP auf dem Mailserver aktivieren und sicherstellen, dass der MTA keinen manuell manipulierten Date-Header erzeugt."
	case "date_skew":
		return "Starke Zeitabweichung zwischen Date-Header und tatsächlichem Empfangszeitpunkt ist ein Spam-Signal. Wichtigkeit: mittel – erlaubt sind typischerweise ±24 h für Zeitzonendifferenzen und Netzwerkverzögerungen. Tipp: Serverzeit per NTP synchronisieren (ntpd oder systemd-timesyncd), Zeitzone korrekt konfigurieren und sicherstellen, dass der MTA keine manipulierten Date-Header erzeugt."
	case "tls_transport":
		return "TLS (STARTTLS oder SMTPS) schützt den SMTP-Transport vor Abhören und Manipulation. Wichtigkeit: hoch – viele Provider (Gmail, Outlook, Yahoo) bevorzugen oder erzwingen TLS-verschlüsselten Empfang. Opportunistisches STARTTLS ist heute Minimalstandard. Tipp: DANE (DNSSEC + TLSA-Records) ist der nächste Härtungsschritt für kritische Infrastruktur; MTA-STS bietet eine einfachere Alternative für erzwungenes TLS."
	case "received_chain":
		return "Received-Header dokumentieren den kompletten Transportweg der Nachricht. Jeder MTA trägt seinen Received-Header ein. Wichtigkeit: mittel – empfangende Systeme nutzen die Kette für IP-Reputation, Routing-Analyse und Forensik. Tipp: Fehlende Header können durch falsch konfigurierte Proxies entstehen; zu viele Hops können auf Fehlkonfiguration oder Mailloops hinweisen. Mindestens ein Received-Header sollte vorhanden sein."
	case "arc":
		return "ARC (Authenticated Received Chain) erhält Authentifizierungs-Ergebnisse (SPF, DKIM, DMARC) über Weiterleitungs-Hops hinweg. Wichtigkeit: mittel bis hoch für weitergeleitete Mails – wenn eine Mail weitergeleitet wird, können SPF/DKIM-Signaturen brechen. ARC-Header dokumentieren den Originalzustand. Tipp: Besonders relevant bei Mailing-Listen, Alumni-Weiterleitungen und Catchall-Setups; der weiterleitende Mailserver muss ARC unterstützen."
	case "list_unsub":
		return "List-Unsubscribe ist seit 2024 von Gmail und Yahoo für Bulk-Sender (>5.000 Mails/Tag) verpflichtend. Wichtigkeit: kritisch für Bulk-Sender – der Header ermöglicht Providern, einen 'Abmelden'-Button direkt in der UI anzubieten. List-Unsubscribe-Post (One-Click) muss RFC 8058 entsprechen: POST-Anfrage an eine HTTPS-URL, die sofortige Abmeldung ausführt. Tipp: Fehlender Header führt bei Gmail zu Spam-Einstufung für Bulk-Sender; auch für kleinere Versandmengen ist er Best Practice."
	case "preheader":
		return "Der Preheader-Text ist der erste sichtbare Text im Mail-Body und wird von Mailclients (Gmail, Outlook, Apple Mail, iOS Mail) als Vorschau-Snippet neben dem Betreff angezeigt. Wichtigkeit: mittel – ohne expliziten Preheader ziehen Clients oft unpassenden Text (Links, Abmeldehinweise, HTML-Code). Tipp: Einen kurzen, ansprechenden Satz (40–90 Zeichen) als versteckten Preheader-Text einfügen, der den Betreff ergänzt und zum Öffnen animiert."
	case "unicode":
		return "Zero-Width-Zeichen (U+200B, U+FEFF etc.), Bidi-Override-Zeichen und Unicode-Homoglyphen-Substitutionen sind bekannte Techniken, um Spamfilter zu umgehen und Nutzer zu täuschen. Wichtigkeit: hoch wenn vorhanden – SpamAssassin, Rspamd und Gmail erkennen gängige Unicode-Obfuskationsmuster explizit. Tipp: Normale Sonderzeichen für Sprache (Umlaute, Akzente) sind unproblematisch; nur Zero-Width- und Steuerzeichen vermeiden."
	case "from_domain_rcv":
		return "Prüft, ob die From-Domain tatsächlich E-Mails empfangen kann (MX- oder A/AAAA-Records). Wenn Antworten und Bounces nicht zustellbar sind, wertet das viele Spamfilter als Zeichen einer No-Reply- oder Wegwerf-Absenderkonfiguration. Eine From-Domain ohne E-Mail-Infrastruktur signalisiert auch, dass der Sender keine Zwei-Wege-Kommunikation erwartet."
	case "one_click_unsub":
		return "RFC 8058 definiert One-Click-Abmeldung: der Header List-Unsubscribe-Post mit dem Wert 'List-Unsubscribe=One-Click' kombiniert mit einer HTTPS-URL in List-Unsubscribe, die HTTP-POST verarbeitet und den Nutzer sofort abmeldet – ohne Bestätigungsseite oder Login. Google und Yahoo haben dies ab Februar 2024 für Bulk-Sender (>5.000 Mails/Tag) verpflichtend gemacht."
	case "template_urls":
		return "Erkennt nicht ersetzte Merge-Tag-Platzhalter in E-Mail-Links – Muster wie {abmelde_url}, {{email}}, *|UNSUB|* oder ${tracking_id}. Dies sind Fehler in der Bulk-Mail-Template-Rendering-Pipeline: ESP oder Versandsystem haben eine Variable nicht ersetzt. Betroffene Links sind für Empfänger kaputt und können Spamfilter auslösen sowie Abmelde- und Tracking-Flows unterbrechen."
	case "image_alt":
		return "Das alt-Attribut an <img>-Tags hat zwei Funktionen für die Zustellbarkeit: Erstens liefert es Fallback-Text, wenn Bilder blockiert sind (die meisten E-Mail-Clients blockieren Bilder beim ersten Öffnen standardmäßig), zweitens verbessert es das Bild/Text-Verhältnis, das Spamfilter auswerten. Eine Mail aus lauter Bildern ohne Alt-Text wirkt wie ein Spam-Template – der Empfänger sieht nichts, und Filter haben keinen Textinhalt zum Auswerten. Alt-Texte sollten das Bild prägnant beschreiben."
	case "harmful_html":
		return "E-Mail-HTML wird in stark eingeschränkten Umgebungen gerendert: kein JavaScript, keine Meta-Redirects, kein externes CSS. <script>-Tags oder <meta http-equiv=refresh>-Redirects im Mail-Body sind ein starkes Spam-Signal – kein seriöser Absender braucht sie, denn sie werden von keinem Mail-Client ausgeführt. Viele Spamfilter geben bei deren Fund hohe Penalty-Scores oder lehnen die Mail direkt ab."
	case "fake_reply":
		return "Einige Spam-Kampagnen stellen dem Betreff 'Re:' oder 'Fwd:' voran, um den Eindruck eines laufenden Gesprächs zu erwecken und Empfänger zum Öffnen zu verleiten. Eine echte Antwort oder Weiterleitung enthält immer In-Reply-To- und/oder References-Header mit der Message-ID der Originalnachricht. Fehlen diese Thread-Header, ist das Re:/Fwd:-Präfix mit hoher Wahrscheinlichkeit gefälscht – eine Technik, die viele Spamfilter explizit erkennen."
	case "message_id_format":
		return "Der Message-ID-Header muss dem RFC-5322-Format entsprechen: ein in spitze Klammern eingeschlossener Identifier mit einem lokalen Teil und einer Domain, getrennt durch '@', z. B. <unique-id@sending-domain.com>. Eine fehlerhafte Message-ID ist ein Spam-Signal, da seriöse Mailserver immer korrekt formatierte Message-IDs erzeugen. Manche Provider (Outlook, Gmail) nutzen das Format auch zur Erkennung von Bulk-Mail aus schlecht konfigurierten Systemen."
	case "x_google_dkim":
		return "X-Google-DKIM ist ein Google-internes DKIM-Verification-Signal, das in Authentication-Results eingefügt wird, wenn E-Mails über Google-Infrastruktur (Gmail, Google Workspace) geleitet werden. Ein fail-Wert bedeutet, dass Googles interne Verifikation die DKIM-Signatur abgelehnt hat – das kann die Zustellbarkeit an Gmail-Empfänger negativ beeinflussen, auch wenn der Standard-DKIM-Check bestanden wurde. Nur relevant für Mails, die über Google-Infrastruktur geroutet werden."
	case "too_many_links":
		return "Mehr als 30 Links in einer einzelnen E-Mail ist ein anerkanntes Spam-Signal, das von SpamAssassin, Rspamd und Googles Filtern ausgewertet wird. Legitime Mails benötigen selten Dutzende von Links. Kampagnen mit übermäßig vielen Links deuten oft auf Link-Farming, Tracker-Injection oder Template-Fehler hin."
	case "no_reply_reply_to":
		return "Wenn die From-Adresse eine Noreply-Adresse ist (noreply@, no-reply@, donotreply@) und kein Reply-To-Header gesetzt ist, landet jede Antwort ins Leere. Reply-To auf ein überwachtes Postfach zu setzen ist Best Practice und verbessert das Vertrauen der Empfänger. Einige Spamfilter bewerten Noreply-Absender ohne Reply-To negativer."
	case "link_domain_mismatch":
		return "Erkennt Links, bei denen der sichtbare Anzeigetext eine andere Domain zeigt als das tatsächliche href-Ziel – ein klassisches Phishing-Muster. Spamfilter und Anti-Phishing-Systeme prüfen dieses Muster explizit. Legitime Mails müssen Linkziele nie verschleiern."
	case "broken_links":
		return "Stellt HTTP-GET-Anfragen an alle Links in der Mail und prüft, ob sie mit einem Fehler-Status (4xx/5xx) antworten oder einen Timeout verursachen. Defekte Links schaden dem Vertrauen der Empfänger und können die Zustellbarkeit negativ beeinflussen. Datenschutzhinweis: Dieser Check kontaktiert externe Server. Die Zielserver erhalten eine HTTP-Anfrage von sender.reports Server. Nur aktivieren, wenn Sie damit einverstanden sind."
	default:
		return "Dieser Check bewertet ein technisches Signal, das Mailprovider für Zustellbarkeit, Missbrauchserkennung oder Nutzervertrauen heranziehen."
	}
}

// ── English content enrichment ────────────────────────────────────────────────

// enrichEnglish fills the *EN fields on a check result with English text so
// reports can be rendered in English without re-analysis. English names,
// summaries, explanations and recommendations are stored alongside the German
// originals in the encrypted payload.
//
//nolint:cyclop,funlen
func enrichEnglish(c *model.CheckResult, ctx checkContext) {
	c.NameEN = checkNameEN(c.ID)
	// A check that ended in the "could not ask DNS" state must not inherit the
	// English phrase of the ordinary info case: those assert that a record is
	// present or absent, which is precisely what this state cannot claim. The
	// explanation stays — it teaches what the record does and is true either way.
	if _, ok := c.TechnicalDetails[unresolvedDetailKey]; ok {
		c.SummaryEN = unresolvedSummaryEN
		c.ExplanationEN = explanationEN(c.ID)
		c.RecommendationEN = unresolvedRecommendationEN
		return
	}
	c.SummaryEN = summaryEN(c.ID, c.Status, c.Summary, ctx)
	c.ExplanationEN = explanationEN(c.ID)
	c.RecommendationEN = recommendationEN(c.ID, c.Status, ctx)
}

// simulatorSkippedMarker labels a check the simulator could not run.
const simulatorSkippedMarker = "simulator_uebersprungen"

// markSimulatedAuthResults appends a note to the authentication findings in
// simulator mode, where they are taken from the pasted header instead of being
// verified.
func markSimulatedAuthResults(checks []model.CheckResult) {
	const note = " Hinweis: Im Simulator wird dieses Ergebnis aus der eingefügten Authentication-Results-Kopfzeile übernommen und nicht selbst nachgeprüft. Was dort steht, hat der empfangende Server der eingefügten Nachricht festgestellt — nicht dieser Simulator."
	for i := range checks {
		switch checks[i].ID {
		case "spf", "dkim", "dmarc", "spf_alignment", "dkim_alignment", "dmarc_alignment":
			checks[i].Summary += note
			if checks[i].TechnicalDetails == nil {
				checks[i].TechnicalDetails = map[string]string{}
			}
			checks[i].TechnicalDetails["herkunft"] = "aus der eingefügten Kopfzeile übernommen, nicht verifiziert"
		}
	}
}

// countSimulatorSkipped counts the checks that did not run in simulator mode.
func countSimulatorSkipped(checks []model.CheckResult) int {
	n := 0
	for _, c := range checks {
		if _, ok := c.TechnicalDetails[simulatorSkippedMarker]; ok {
			n++
		}
	}
	return n
}

// checkNameDE returns the German check name for an ID.
//
// The simulator built its placeholders with the raw ID as the title, so sixteen
// entries appeared in the report as "dane_tlsa" or "ptr_pattern" — readable to
// whoever wrote the code and to nobody else. Everywhere else the name is passed
// in at the call site; this table covers the one place that has only an ID.
func checkNameDE(id string) string {
	names := map[string]string{
		"spf": "SPF", "dkim": "DKIM", "dmarc": "DMARC",
		"spf_strictness": "SPF-Strenge", "dmarc_policy": "DMARC-Policy-Stärke",
		"dkim_keylength": "DKIM-Schlüssellänge",
		"mx_records":     "MX-Records", "address_records": "A/AAAA-Records",
		"envelope_mx": "Bounce-Empfang (Envelope-MX)", "from_domain_rcv": "From-Domain Empfangsfähigkeit",
		"mta_sts": "MTA-STS", "tls_rpt": "TLS-RPT", "bimi": "BIMI",
		"dnssec": "DNSSEC", "dane_tlsa": "DANE/TLSA",
		"ptr": "PTR/rDNS", "ptr_pattern": "PTR-Hostname-Muster",
		"rbl": "DNSBL/RBL", "domain_blocklist": "Domain-Blocklist",
		"link_blocklist": "Link-Domain-Blocklist", "domain_age": "Domain-Alter",
		"broken_links": "Erreichbarkeit der Links",
	}
	if n, ok := names[id]; ok {
		return n
	}
	return id
}

// simPlaceholderText explains why a check did not run in the simulator.
//
// The single sentence it replaces promised "per ↻ einzeln abrufbar" for every
// placeholder, including `rbl`, which Recheckable does not list — so the report
// pointed at a button that does not exist. Checks needing a sending IP cannot
// run in the simulator at all, because a pasted message has no connecting IP.
func simPlaceholderText(id string) string {
	switch id {
	case "rbl", "ptr", "ptr_pattern":
		return "Im Simulator nicht prüfbar: Dafür wird die IP-Adresse des sendenden Servers gebraucht, und die entsteht erst, wenn eine Nachricht wirklich zugestellt wird. Schicken Sie eine Testmail, um diesen Punkt zu prüfen."
	default:
		if Recheckable(id) {
			return "Im Simulator nicht ausgeführt – mit dem Knopf ↻ einzeln abrufbar."
		}
		return "Im Simulator nicht ausgeführt."
	}
}

// checkNameEN returns the English check name for a given ID.
func checkNameEN(id string) string {
	names := map[string]string{
		"spf": "SPF", "dkim": "DKIM", "dmarc": "DMARC",
		"spf_alignment": "SPF Alignment", "dkim_alignment": "DKIM Alignment",
		"dmarc_alignment": "DMARC Alignment", "dmarc_policy": "DMARC Policy Strength",
		"spf_strictness": "SPF Strictness", "dkim_keylength": "DKIM Key Strength",
		"from_alignment": "Envelope-From / Header-From", "return_path": "Return-Path",
		"reply_to": "Reply-To", "display_name": "Display Name",
		"ptr": "Reverse DNS (PTR)", "ptr_pattern": "PTR Pattern",
		"helo": "HELO/EHLO", "mx_records": "MX Records",
		"address_records": "Address Records (A/AAAA)", "tls_transport": "TLS Transport",
		"received_chain": "Received Header Chain", "arc": "ARC",
		"envelope_mx": "Bounce MX", "mta_sts": "MTA-STS",
		"tls_rpt": "TLS-RPT", "bimi": "BIMI",
		"dnssec": "DNSSEC", "dane_tlsa": "DANE/TLSA",
		"domain_age": "Domain Age", "rbl": "DNSBL/RBL",
		"domain_blocklist": "Domain Blocklist", "link_blocklist": "Link Blocklist",
		"spamassassin": "SpamAssassin", "rspamd": "Rspamd",
		"mime_parse": "MIME Parsing", "mime_ct": "MIME Content-Type",
		"mime_boundary": "MIME Boundary", "plain_text": "Plain Text Part",
		"multipart_alt": "Multipart Alternative", "attachments": "Attachments",
		"image_text_ratio": "Image/Text Ratio", "charset": "Character Set",
		"links": "Links", "shortener": "Link Shorteners",
		"tracking_links": "Tracking Links", "html": "HTML Structure",
		"hidden_html": "Hidden HTML", "html_validity": "HTML Validity",
		"subject": "Subject", "subject_exclaim": "Subject Exclamation Marks",
		"subject_caps": "Subject ALL-CAPS", "unicode": "Unicode/Obfuscation",
		"list_unsub": "List-Unsubscribe", "preheader": "Preheader",
		"date": "Date Header", "date_skew": "Date Plausibility",
		"message_id": "Message-ID", "body_read": "Body Readability",
		"from_domain_rcv":      "From Domain Reachability",
		"one_click_unsub":      "One-Click Unsubscribe (RFC 8058)",
		"template_urls":        "Template Placeholders in Links",
		"image_alt":            "Image Alt Text",
		"harmful_html":         "Harmful HTML Elements",
		"fake_reply":           "Fake Reply Prefix",
		"message_id_format":    "Message-ID Format",
		"x_google_dkim":        "X-Google DKIM",
		"too_many_links":       "Too Many Links",
		"no_reply_reply_to":    "No-Reply Without Reply-To",
		"link_domain_mismatch": "Link Domain Mismatch",
		"broken_links":         "Broken Link Check (HTTP)",
	}
	if n, ok := names[id]; ok {
		return n
	}
	return id
}

// explanationEN returns the English explanation for a check ID.
//
//nolint:funlen
func explanationEN(id string) string {
	switch id {
	case "spf":
		return "SPF (Sender Policy Framework) defines which servers are authorised to send email on behalf of a domain. Receiving servers check the sending IP against the SPF TXT record of the envelope-from domain. Gmail, Outlook, Yahoo and most gateways weight SPF heavily, especially when DMARC is active. Without an SPF pass, DMARC cannot be satisfied and many providers increase the spam score or reject the message outright."
	case "dkim":
		return "DKIM (DomainKeys Identified Mail) cryptographically signs relevant headers and body content. The receiving server fetches the public key via DNS using the selector in the DKIM-Signature header. Gmail, Outlook, Yahoo and Apple Mail use DKIM heavily to detect tampering, forwarding issues and domain spoofing. DKIM is the second pillar of DMARC and strongly influences domain reputation. Without a DKIM signature emails land in spam far more often."
	case "dmarc":
		return "DMARC ties SPF and DKIM to the visible From domain. A message passes DMARC if SPF or DKIM succeeds AND the respective domain aligns with the From domain. Modern providers expect at least a DMARC policy for reputable sending domains; for bulk mail it has been practically mandatory since the 2024 Gmail/Yahoo requirements. Without DMARC, other providers can abuse your domain for phishing (domain spoofing), and large providers classify non-DMARC-authenticated bulk mail as spam."
	case "ptr":
		return "Reverse DNS (PTR/rDNS) shows which hostname belongs to a sending IP. Receivers typically check: (1) does the IP have a valid PTR record? (2) does that PTR hostname resolve back to the same IP (forward-confirmed rDNS)? (3) does the PTR name plausibly match HELO/EHLO? Outlook/Exchange, Barracuda, Mimecast and enterprise gateways reject directly when PTR is missing. Gmail and Yahoo use it as a quality signal. A missing or inconsistent PTR record is one of the most common reasons for direct rejection by enterprise mail gateways. PTR records are set at your IP/hosting provider, not in your own DNS."
	case "dmarc_policy":
		return "The DMARC policy (p=) tells receivers what to do with mail that fails DMARC. p=none = monitoring only (no protection), p=quarantine = send to spam, p=reject = reject entirely. Only quarantine/reject actively protect your domain against spoofing/phishing. Gmail and Yahoo increasingly expect at least an enforced policy from bulk senders. Recommended approach: start with p=none + rua reporting, clean up sources, then gradually raise to quarantine and reject."
	case "spf_strictness":
		return "The trailing 'all' mechanism of an SPF record determines how strictly unauthorised servers are treated: -all = hardfail (recommended), ~all = softfail, ?all = neutral (ineffective), +all = allows everyone (dangerous). RFC 7208 also limits SPF to 10 DNS lookups — exceeding this causes a PermError. A too-permissive or broken SPF record undermines SPF and therefore DMARC."
	case "dkim_keylength":
		return "The DKIM key strength determines how tamper-proof the signature is. 512/768-bit RSA is considered broken, 1024-bit is outdated; at least 2048-bit RSA or Ed25519 is recommended. Large providers downgrade or ignore weak keys, effectively disabling DKIM (and therefore DMARC). Rotate the selector when changing keys."
	case "spf_alignment":
		return "SPF alignment checks whether the envelope-from domain (MAIL FROM) matches the visible header-from domain. For DMARC, SPF alignment must hold — otherwise SPF may pass but DMARC still fails. ESPs often use their own bounce domains; these must be configured as a subdomain of the from domain, or DKIM must carry DMARC on its own."
	case "dkim_alignment":
		return "DKIM alignment checks whether the domain in the d= tag of the DKIM signature matches the visible header-from domain. Only aligned DKIM passes count for DMARC. Without correct DKIM alignment, DMARC can fail even if the signature itself is technically valid."
	case "dmarc_alignment":
		return "DMARC alignment is the overall check: does SPF or DKIM pass AND is the respective domain aligned with the visible From domain? Only if at least one of these two paths holds does DMARC count as passed. Gmail, Yahoo, Apple Mail and Outlook require DMARC alignment for bulk senders; without an aligned pass, DMARC enforcement fails and the domain is open to spoofing."
	case "rbl":
		return "DNS-based blocklists (DNSBL/RBL) list IPs known for spam, malware or botnet activity. A single listing on a major list like Spamhaus ZEN causes direct rejection at Gmail, Outlook, Yahoo and most enterprise gateways. Multiple listings signal a serious infrastructure problem that must be fixed before further sending."
	case "domain_age":
		return "The registration age of the sending domain is a strong reputation signal. Freshly registered domains are treated with great suspicion by Gmail, Outlook and Spamhaus — domains under 30 days are a classic spam/phishing pattern. Older, established domains enjoy a trust advantage. Note: soft signal (old domains can be hijacked, new ones can be legitimate); fetched via RDAP from a third-party service, therefore opt-in."
	case "ptr_pattern":
		return "Even when forward-confirmed rDNS technically passes, spam filters examine the pattern of the PTR hostname. Names like '203-0-113-5.dynamic.isp.net', 'dsl-…', 'pool-…' or 'customer-…' signal residential/dynamic IPs from which legitimate mail servers do not normally send. SpamAssassin (RDNS_DYNAMIC) and many gateways score such patterns very negatively. Solution: set a dedicated, meaningful mail server PTR at your hosting provider."
	case "helo":
		return "HELO/EHLO is the hostname an MTA presents when opening an SMTP connection. Many filters check that it is a valid FQDN and that it plausibly matches the PTR hostname of the sending IP. An IP literal or single-label name is a strong spam signal."
	case "mx_records":
		return "MX records define which servers receive email for a domain. Correct MX records are a sign of a properly configured mail infrastructure and are checked by some filters as a plausibility signal."
	case "tls_transport":
		return "TLS transport encrypts the SMTP connection between mail servers. Modern mail delivery requires TLS (STARTTLS or SMTPS). Without TLS, message content can be read or manipulated in transit. Gmail, Outlook and Yahoo require TLS from bulk senders."
	case "from_alignment":
		return "From alignment checks whether the envelope-from (SMTP MAIL FROM) and the visible header-from address belong to the same domain. Deviations are technically possible (e.g. ESP bounce addresses) but can endanger DMARC alignment and give spam filters a spoofing signal."
	case "return_path":
		return "Return-Path contains the bounce address (envelope-from / SMTP MAIL FROM). Delivery status notifications (DSN/NDR) go here when delivery fails. Return-Path should match the SPF domain and be consistent with the SMTP envelope-from. Many spam filters check Return-Path for domain alignment, missing MX records and blacklist status."
	case "reply_to":
		return "The Reply-To header redirects replies to a different address than the From. Absent is normal; present should be intentional. A Reply-To pointing to a completely different domain is a classic phishing signal and is flagged by many filters."
	case "display_name":
		return "The display name in the From header ('Friendly From') is freely chosen and heavily abused in phishing: a familiar brand or person name as display, while the actual sending domain is entirely different. Providers and security gateways detect display name spoofing and brand impersonation and classify such mail as phishing."
	case "envelope_mx":
		return "The Return-Path/envelope-from is the bounce address: undeliverable mail (DSN/NDR) goes there. If this domain cannot receive mail (no MX, no A/AAAA), bounces are lost — bad for list hygiene management and a quality signal for filters."
	case "mta_sts":
		return "MTA-STS (RFC 8461) allows a domain to mandate encrypted SMTP transport (TLS) rather than just using it opportunistically. Sending servers check the policy published via HTTPS and abort if valid TLS is not possible — protecting against downgrade/man-in-the-middle attacks."
	case "tls_rpt":
		return "TLS-RPT (RFC 8460) lets receiving servers send aggregate reports about failed or downgraded TLS connections to a reporting address. This way you notice TLS/MTA-STS problems before they cause delivery failures."
	case "bimi":
		return "BIMI (Brand Indicators for Message Identification) displays your brand logo next to the message at supporting providers (Gmail, Apple Mail, Yahoo). Requires an enforced DMARC policy (quarantine/reject) and an SVG logo (some providers also require a VMC certificate)."
	case "dnssec":
		return "DNSSEC cryptographically signs DNS responses and protects against DNS manipulation (cache poisoning, spoofing). A signed sender zone is a maturity signal and a prerequisite for DANE."
	case "dane_tlsa":
		return "DANE (TLSA records, RFC 7672) binds the mail server's TLS certificate to the domain via DNSSEC, enforcing authenticated TLS for SMTP transport — an alternative/complement to MTA-STS. Requires DNSSEC."
	case "arc":
		return "ARC (Authenticated Received Chain) preserves authentication results (SPF, DKIM, DMARC) across forwarding hops. Particularly relevant for mailing lists, alumni forwarding and catch-all setups where SPF/DKIM signatures can break."
	case "from_domain_rcv":
		return "Checks whether the From: header domain can actually receive email (has MX or A/AAAA records). If replies or bounces sent to the From address cannot be delivered — because the domain has no mail infrastructure — it signals a no-reply or disposable sender pattern that many spam filters flag. A From domain that cannot receive mail also breaks the expectation that email is a two-way communication channel."
	case "one_click_unsub":
		return "RFC 8058 defines one-click unsubscribe: a List-Unsubscribe-Post header with the value 'List-Unsubscribe=One-Click', combined with an HTTPS URL in the List-Unsubscribe header that processes an HTTP POST and immediately unsubscribes the user — no confirmation page, no login required. Google and Yahoo made this mandatory for bulk senders (>5,000 emails/day) in February 2024. Without it, Gmail shows a manual unsubscribe link instead of the integrated button, which hurts engagement metrics and can trigger spam classification."
	case "template_urls":
		return "Detects unreplaced merge-tag placeholders in email links — patterns like {unsubscribe_url}, {{email}}, *|UNSUB|*, or ${tracking_id}. These are bugs in the bulk-mail template rendering pipeline: the ESP or sending tool failed to substitute a variable before delivery. Affected links are broken (clicking them opens a 404 or a URL with literal braces), which damages sender reputation, triggers spam filters, and breaks tracking and unsubscribe flows."
	case "list_unsub":
		return "List-Unsubscribe is mandatory for newsletters and bulk mail (required by Gmail and Yahoo since 2024 for senders of more than 5,000 emails/day). For personal and transactional individual messages it is not required."
	case "preheader":
		return "The preheader text is the first visible text in the mail body and is shown by mail clients (Gmail, Outlook, Apple Mail, iOS Mail) as a preview snippet next to the subject. Without an explicit preheader, clients often pull unsuitable text (links, unsubscribe notices, HTML code)."
	case "unicode":
		return "Zero-width characters (U+200B, U+FEFF etc.), bidi override characters and Unicode homoglyph substitutions are known techniques to bypass spam filters and deceive users. SpamAssassin, Rspamd and Gmail explicitly detect common Unicode obfuscation patterns."
	case "subject":
		return "The email subject is evaluated for spam signals: excessive exclamation marks, ALL-CAPS, common spam phrases and suspicious patterns that trigger spam filter rules."
	case "domain_blocklist":
		return "Domain blocklists (e.g. Spamhaus DBL) list domains that appear in spam/phishing — independent of the sending IP. A listed sending domain leads to direct rejection or spam classification at many providers."
	case "link_blocklist":
		return "URI/domain blocklists (URIBL, SURBL, Spamhaus DBL) check the domains linked in the email against known spam/malware domains. Since spam almost always contains a link, this is one of the most effective filter signals."
	case "spamassassin":
		return "SpamAssassin is a widely used open-source spam filter that scores emails using hundreds of rules (header patterns, content analysis, RBL checks, Bayes). A score above the threshold (typically 5.0) causes the mail to be classified as spam."
	case "rspamd":
		return "Rspamd is a modern, high-performance spam filter used by many mail servers. It analyses mail using statistical methods, machine learning and rule-based checks. The action (greylist/add_header/rewrite_subject/reject) depends on the total score."
	case "mime_parse":
		return "A correctly structured MIME message is a prerequisite for all further authentication, header and content checks. Malformed raw messages are scored lower or rejected directly by providers."
	case "message_id":
		return "Every email should have a stable, globally unique Message-ID. Missing or malformed Message-IDs are a classic spam signal and can also cause problems with threading in mail clients."
	case "message_id_format":
		return "The Message-ID header must follow the format defined in RFC 5322: an angle-bracket-enclosed identifier with a local part and a domain separated by '@', e.g. <unique-id@sending-domain.com>. A malformed Message-ID is a spam signal many filters flag because legitimate mail servers always generate properly formatted Message-IDs. Some providers (Outlook, Gmail) also use Message-ID format to detect bulk mail from badly configured senders."
	case "received_chain":
		return "Received headers document the complete transport path of the message. Each MTA adds its Received header. Receiving systems use the chain for IP reputation analysis, routing analysis and forensics."
	case "image_alt":
		return "The alt attribute on <img> tags serves two purposes for email deliverability: it provides fallback text when images are blocked (most email clients block images by default on first open), and it reduces the image-to-text ratio that spam filters use. A message consisting entirely of images with no alt text looks like a spam or phishing template — the recipient sees nothing, and filters see no text content to evaluate. Alt text should describe the image concisely."
	case "harmful_html":
		return "Email HTML is rendered in highly restricted environments: no JavaScript, no meta-redirects, no external CSS. Finding <script> tags or <meta http-equiv=refresh> redirects in an email body is a strong spam signal because no legitimate sender needs them — they are never executed by mail clients but are commonly used by malicious bulk mail to obscure intent. Most spam filters apply heavy penalties or reject such messages outright."
	case "fake_reply":
		return "Some spam campaigns prefix their subject line with 'Re:' or 'Fwd:' to make messages appear part of an existing conversation and trick recipients into opening them. A genuine reply or forward always includes In-Reply-To and/or References headers referencing the original message's Message-ID. When these thread headers are absent, the Re:/Fwd: prefix is almost certainly fabricated — a technique known as 'fake-reply spam'. Many spam filters detect this pattern."
	case "x_google_dkim":
		return "Google's internal DKIM verification signal added to Authentication-Results when email is routed through Google infrastructure (Gmail, Google Workspace). A 'fail' value means Google's internal verification rejected the DKIM signature, which can negatively impact deliverability to Gmail recipients even if the standard DKIM check passed."
	case "too_many_links":
		return "Having more than 30 links in a single email is a recognised spam signal used by SpamAssassin, Rspamd and Gmail's filters. Legitimate emails rarely need dozens of links. Bulk campaigns with excessive link counts often indicate link-farming, tracker injection or templating errors."
	case "no_reply_reply_to":
		return "When the From address is a no-reply address (noreply@, no-reply@, donotreply@) and no Reply-To header is set, any recipient who hits 'Reply' will compose a message that bounces or is silently discarded. Setting Reply-To to a monitored inbox is a best practice that improves recipient trust and ensures replies reach the right team. Some spam filters also rate no-reply senders without Reply-To more negatively."
	case "link_domain_mismatch":
		return "Detects links where the visible anchor text shows a different domain than the actual href target — a classic phishing technique. For example, showing 'paypal.com' as the link text while the href points to 'evil-example.com'. Spam filters and anti-phishing engines check for this pattern explicitly. Legitimate email never needs to disguise link destinations."
	case "broken_links":
		return "Makes HTTP GET requests to all links in the email and checks if they return an error status (4xx/5xx) or time out. Broken links damage recipient trust and can negatively affect deliverability — some spam filters flag emails with non-reachable links. Privacy note: this check contacts external servers. The destination servers will receive an HTTP request from sender.report's server. Enable only if you accept this."
	default:
		return "This check evaluates a technical signal that mail providers use for deliverability, abuse detection or user trust."
	}
}

// summaryEN returns an English summary for a check result. Where the summary
// contains domain names or IPs extracted from the original German summary, we
// re-use the German summary for brevity (it is still understandable as-is).
func summaryEN(id, status, deSummary string, ctx checkContext) string {
	// For most checks the summary contains dynamic values (domain, IP, score)
	// that are already language-neutral. We translate the fixed-phrase cases
	// and fall back to the German summary for the dynamic ones.
	switch id + ":" + status {
	// SPF
	case "spf:pass":
		return "SPF passed according to Authentication-Results."
	case "spf:fail":
		return "SPF reports a fail or softfail."
	case "spf:warn":
		return "SPF record present but no clear result in the header."
	case "spf:info":
		return "SPF record present, no definitive result."
	// DKIM
	case "dkim:pass":
		return "DKIM passed according to Authentication-Results."
	case "dkim:fail", "dkim:warn":
		if f := classifyDKIMFailure(ctx.DKIMResult, ctx.DKIMDetail, ctx.Now, ctx.DKIMKey); f.specific {
			return f.summaryEN
		}
		if status == "warn" {
			return "DKIM signature present but no valid result detectable."
		}
		return "DKIM reports a failure."
	case "dkim:info":
		return "No DKIM signature found."
	// DMARC
	case "dmarc:pass":
		return "DMARC passed according to Authentication-Results."
	case "dmarc:fail":
		if ctx.FromDomain != "" {
			return "No DMARC record found for " + ctx.FromDomain + "."
		}
		return "DMARC failed or no record found."
	case "dmarc:warn":
		return "DMARC record present but no clear pass in the header."
	// DMARC policy
	case "dmarc_policy:pass":
		return "DMARC p=reject – strongest protection against domain spoofing."
	case "dmarc_policy:warn":
		return "DMARC p=none – monitoring only, no active protection against domain spoofing."
	// PTR
	case "ptr:pass":
		return "Reverse DNS is correctly set up (forward-confirmed rDNS)."
	case "ptr:fail":
		return "Reverse DNS (PTR) is missing or not forward-confirmed."
	case "ptr:warn":
		return "Reverse DNS is present but inconsistent."
	// SPF strictness
	case "spf_strictness:pass":
		return "SPF ends with -all (hardfail) – strictest and recommended setting."
	case "spf_strictness:warn":
		return "SPF ends with ~all (softfail) – acceptable, but -all provides stronger protection."
	case "spf_strictness:fail":
		return "SPF ends with +all – allows ANYONE to send on your behalf (dangerous)."
	case "spf_strictness:info":
		return "No SPF record evaluable."
	// RBL
	case "rbl:pass":
		return "No hits in the configured blocklists."
	case "rbl:fail":
		return "Sending IP is listed on one or more blocklists."
	case "rbl:info":
		return "RBL check active but no providers configured."
	// TLS
	case "tls_transport:pass":
		return "Email was transmitted with TLS encryption."
	case "tls_transport:warn":
		return "No clear TLS transport signal found."
	case "tls_transport:fail":
		return "Email appears to have been transmitted without TLS."
	// MX
	case "mx_records:pass":
		return "MX records found for the sending domain."
	case "mx_records:fail":
		return "No MX records found for the sending domain."
	// Display name
	case "display_name:pass":
		return "Display name is consistent with the actual sender domain."
	case "display_name:fail":
		return "Display name contains a domain different from the actual sender – phishing signal."
	// HELO
	case "helo:pass":
		return "HELO/EHLO looks plausible."
	case "helo:fail":
		return "HELO/EHLO is missing."
	case "helo:warn":
		return "HELO/EHLO does not look like a valid FQDN."
	// Alignments
	case "spf_alignment:pass":
		return "Envelope-from and header-from domains are SPF-aligned."
	case "spf_alignment:fail":
		return "Envelope-from and header-from domains are not aligned for SPF."
	case "dkim_alignment:pass":
		return "DKIM d= domain matches the header-from domain."
	case "dkim_alignment:fail":
		return "DKIM d= domain does not match the header-from domain."
	case "dmarc_alignment:pass":
		return "DMARC alignment check passed (SPF or DKIM aligned)."
	case "dmarc_alignment:fail":
		return "DMARC alignment failed: neither SPF nor DKIM aligns with the From domain."
	// Message-ID
	case "message_id:pass":
		return "Message-ID present."
	case "message_id:fail":
		return "Message-ID is missing."
	// List-Unsubscribe
	case "list_unsub:pass":
		return "List-Unsubscribe header present."
	case "list_unsub:warn":
		return "Bulk mail detected but List-Unsubscribe is missing (Gmail/Yahoo requirement since 2024)."
	case "list_unsub:na":
		return "Not applicable for this mail type – no impact on score."
	// Leerer Envelope-Absender
	case "from_alignment:info":
		return "Empty envelope sender (<>), as usual for delivery status notifications. No comparison with the From domain applies."
	case "envelope_mx:info":
		if strings.Contains(deSummary, "(<>)") {
			return "Empty envelope sender (<>): no bounces follow this mail, so there is no bounce domain to check."
		}
	// Return-Path
	case "return_path:info":
		return "Return-Path is <>: the mail arrived with an empty envelope sender, as usual for delivery status notifications."
	case "return_path:pass":
		return "Return-Path header is present."
	case "return_path:warn":
		return "No Return-Path header visible."
	case "return_path:na":
		return "Not applicable for this mail type – no impact on score."
	// BIMI
	case "bimi:pass":
		return "BIMI record published – logo display at supporting providers (requires enforced DMARC)."
	case "bimi:info":
		return "No BIMI record found (optional; requires DMARC p=quarantine/reject and an SVG logo)."
	// MTA-STS
	case "mta_sts:pass":
		return "MTA-STS policy published."
	case "mta_sts:info":
		return "No MTA-STS policy found (optional but recommended)."
	// DNSSEC
	case "dnssec:pass":
		return "DNSSEC is enabled for the sending domain."
	case "dnssec:info":
		return "DNSSEC not detected (optional)."
	// ARC
	case "arc:info":
		if strings.Contains(deSummary, "vorhanden") {
			return "ARC headers present."
		}
		return "No ARC headers present (only relevant for forwarding scenarios)."
	case "arc:warn":
		return "ARC chain broken – forwarding chain may be manipulated or misconfigured."
	// From domain reachability
	case "from_domain_rcv:pass":
		return "From domain can receive email (MX records present)."
	case "from_domain_rcv:warn":
		return "From domain cannot receive email — replies and bounces will be lost."
	case "from_domain_rcv:info":
		return deSummary
	// One-Click Unsubscribe
	case "one_click_unsub:pass":
		return "One-Click Unsubscribe present (RFC 8058 compliant) — maximum compatibility with Gmail and Yahoo."
	case "one_click_unsub:warn":
		return "List-Unsubscribe present but One-Click Unsubscribe (RFC 8058) missing — Gmail/Yahoo compliance gap."
	case "one_click_unsub:na":
		return "Not applicable for this mail type."
	// Template URLs
	case "template_urls:pass":
		return "No obvious template placeholders found in links."
	case "template_urls:fail":
		return strings.ReplaceAll(strings.ReplaceAll(deSummary, "Nicht ersetzte Template-Variablen", "Unreplaced template variables"), "Link(s) gefunden:", "link(s) found:")
	case "template_urls:info":
		return "No links present — template placeholder check not applicable."
	case "template_urls:na":
		return "Not applicable for this mail type."
	// Received chain
	case "received_chain:fail":
		return "No Received headers present."
	case "received_chain:info":
		return deSummary // contains count, language-neutral
	// Reply-To
	case "reply_to:info":
		return "No Reply-To header set."
	case "reply_to:pass":
		return "Reply-To header is present."
	// Domain age
	case "domain_age:pass":
		return "Domain is established – good reputation signal."
	case "domain_age:fail":
		return "Sending domain is very young – strong spam/phishing signal."
	case "domain_age:warn":
		return "Sending domain is relatively young – some reputation impact."
	// Image alt text
	case "image_alt:pass":
		return "All images have an alt attribute."
	case "image_alt:warn":
		if strings.Contains(deSummary, "Allen") {
			return "All images are missing the alt attribute."
		}
		return deSummary // contains counts, language-neutral
	case "image_alt:info":
		return "No images in HTML part – alt text check not applicable."
	// Harmful HTML
	case "harmful_html:pass":
		return "No obvious harmful HTML elements detected."
	case "harmful_html:fail":
		return "Script tags found in HTML body – strong spam signal, blocked by all email clients."
	case "harmful_html:warn":
		return "Meta-refresh redirect detected in HTML – some spam filters penalise this."
	// Fake reply prefix
	case "fake_reply:warn":
		return deSummary // contains the detected prefix, language-neutral enough
	// Message-ID format
	case "message_id_format:pass":
		return "Message-ID has correct RFC format (<id@domain>)."
	case "message_id_format:warn":
		return deSummary // contains the actual value, language-neutral
	// X-Google DKIM
	case "x_google_dkim:pass", "x_google_dkim:info":
		if strings.Contains(deSummary, "Kein X-Google-DKIM") {
			return "No X-Google-DKIM signal (only relevant for Google-routed mail)."
		}
		return "Google internal DKIM signal: pass."
	case "x_google_dkim:warn":
		return "Google internal DKIM signal: fail – mail may be flagged by Google's infrastructure."
	// Too many links
	case "too_many_links:warn":
		return strings.Replace(deSummary, "Links erkannt – mehr als 30 Links in einer Mail ist ein Spam-Signal.", " links detected – more than 30 links is a spam signal.", 1)
	case "too_many_links:info":
		return deSummary // contains count, language-neutral
	// No-Reply without Reply-To
	case "no_reply_reply_to:warn":
		return "From is a no-reply address but Reply-To is missing — replies will be lost."
	// Link domain mismatch
	case "link_domain_mismatch:fail":
		return strings.Replace(deSummary, "Link(s) mit irreführendem Anzeigetext erkannt: der sichtbare Domainname weicht vom tatsächlichen Ziel ab – klassisches Phishing-Muster.", " link(s) with misleading display text detected — visible domain does not match actual destination (phishing pattern).", 1)
	case "link_domain_mismatch:pass":
		return "No obvious link domain mismatches detected."
	case "link_domain_mismatch:info":
		return deSummary
	// Broken links
	case "broken_links:pass":
		return strings.Replace(deSummary, "Alle ", "All ", 1)
	case "broken_links:warn":
		return deSummary // contains counts, language-neutral enough
	case "broken_links:info":
		if strings.Contains(deSummary, "deaktiviert") {
			return "Broken link check disabled — opt-in required."
		}
		return deSummary
	}
	// For remaining dynamic summaries, return German (language-neutral content).
	return ""
}

// recommendationEN returns an English recommendation for a check.
func recommendationEN(id, status string, ctx checkContext) string {
	primary := firstNonEmpty(ctx.FromDomain, ctx.EnvelopeDomain)
	ip := emptyFallback(ctx.Message.RemoteIP, "203.0.113.10")
	_ = ip
	switch id {
	case "spf":
		if status == "fail" || status == "warn" {
			return fmt.Sprintf("Publish an SPF TXT record for %s, e.g.: v=spf1 ip4:%s ~all\nThen tighten to -all once all sending IPs are covered.", emptyFallback(ctx.EnvelopeDomain, "example.org"), ip)
		}
	case "dkim":
		if status == "fail" || status == "warn" {
			if f := classifyDKIMFailure(ctx.DKIMResult, ctx.DKIMDetail, ctx.Now, ctx.DKIMKey); f.specific {
				return f.suggestEN
			}
			return fmt.Sprintf("Generate a 2048-bit RSA or Ed25519 DKIM key pair, publish the public key as a TXT record at <selector>._domainkey.%s, and configure your MTA to sign all outgoing mail.", emptyFallback(ctx.FromDomain, "example.org"))
		}
	case "dmarc":
		if status == "fail" {
			return fmt.Sprintf("Publish a DMARC record: _dmarc.%s TXT \"v=DMARC1; p=none; rua=mailto:dmarc@%s\"\nMonitor aggregate reports, then raise to p=quarantine and p=reject.", emptyFallback(ctx.FromDomain, "example.org"), emptyFallback(ctx.FromDomain, "example.org"))
		}
	case "ptr":
		if status == "fail" || status == "warn" {
			return fmt.Sprintf("Set a PTR record for %s at your IP/hosting provider (NOT in your own DNS).\nTarget: %s → PTR → %s → A → %s\nCheck with: dig -x %s +short", ip, ip, emptyFallback(ctx.Message.HELO, "mail.example.org"), ip, ip)
		}
	case "dmarc_policy":
		if status == "warn" {
			return fmt.Sprintf("Raise the DMARC policy to at least p=quarantine: _dmarc.%s TXT \"v=DMARC1; p=quarantine; rua=mailto:dmarc@%s\"\nCheck DMARC aggregate reports for a few weeks first to make sure all legitimate sources are covered.", primary, primary)
		}
	case "spf_strictness":
		if status == "warn" {
			return fmt.Sprintf("Once all legitimate sending sources are covered in your SPF record, change ~all to -all for maximum protection: v=spf1 ... -all")
		}
		if status == "fail" {
			return "Immediately change +all to -all or at minimum ~all. +all authorises every server in the world to send on your behalf."
		}
	case "rbl":
		if status == "fail" {
			return fmt.Sprintf("1. Temporarily stop or throttle sending from %s.\n2. Check mail queue, auth logs, bounce logs and web forms for spam waves.\n3. Fix compromised accounts, open relays, open proxies, malware and misdirected bounces.\n4. Make SPF, DKIM, DMARC, PTR/rDNS and HELO consistent.\n5. Only then request delisting at each provider and document the fix.", ip)
		}
	case "helo":
		if status == "fail" || status == "warn" {
			return "Configure the MTA to use a fully qualified domain name (FQDN) as EHLO, e.g. mail.example.org. The FQDN should ideally match the PTR hostname of the sending IP."
		}
	case "list_unsub":
		if status == "warn" {
			return fmt.Sprintf("Add a List-Unsubscribe header, e.g.:\nList-Unsubscribe: <mailto:unsubscribe@%s>, <https://%s/unsubscribe/...>\nList-Unsubscribe-Post: List-Unsubscribe=One-Click", emptyFallback(ctx.FromDomain, "example.org"), emptyFallback(ctx.FromDomain, "example.org"))
		}
	case "return_path":
		if status == "warn" {
			return fmt.Sprintf("Set a valid envelope-from/bounce address in your MTA or ESP.\nExample: bounce@%s with an SPF record authorising the sending IP.", emptyFallback(ctx.FromDomain, "example.org"))
		}
	case "display_name":
		if status == "fail" || status == "warn" {
			return "Make the display name consistent with the actual sending domain. Do not use third-party brand names or person names that differ from your domain."
		}
	case "tls_transport":
		if status == "warn" || status == "fail" {
			return "Enable STARTTLS on your outgoing MTA and ensure the certificate and hostname are valid."
		}
	case "from_domain_rcv":
		return "Set an MX record on the From domain, or use a From address on a domain that can receive email. If this is intentionally a no-reply address, consider using a Reply-To header pointing to a reachable address instead."
	case "one_click_unsub":
		return "Add a 'List-Unsubscribe-Post: List-Unsubscribe=One-Click' header alongside your List-Unsubscribe header. The HTTPS URL in List-Unsubscribe must handle a POST request and immediately unsubscribe the recipient without requiring any further interaction."
	case "template_urls":
		return "Check your bulk-mail template for unsubstituted variables before sending. Ensure all ESP merge tags are fully populated. Test with a real recipient address before deploying a campaign."
	case "image_alt":
		if status == "warn" {
			return "Add a meaningful alt attribute to every <img> tag. Example: <img src=\"banner.jpg\" alt=\"Summer sale – 20% off all products\">. For purely decorative images use alt=\"\" (empty string) to signal to screen readers and filters that no text description is needed."
		}
	case "harmful_html":
		if status == "fail" {
			return "Remove all <script> tags from the email HTML. JavaScript is never executed in email clients and is a strong spam signal. Move any dynamic behaviour to your sending infrastructure or landing pages."
		}
		if status == "warn" {
			return "Remove the <meta http-equiv=\"refresh\"> tag from the email HTML. Use a regular hyperlink if you want to direct recipients to a URL."
		}
	case "fake_reply":
		if status == "warn" {
			return "Remove the Re:/Fwd: prefix from the subject line. If this is a genuine reply, ensure the In-Reply-To and References headers are set correctly with the original message's Message-ID."
		}
	case "message_id_format":
		if status == "warn" {
			return fmt.Sprintf("Configure your mail server or sending software to generate a properly formatted Message-ID. Required format: <unique-id@%s>. The identifier before @ should be unique per message (e.g. a UUID or timestamp).", emptyFallback(ctx.FromDomain, "sending-domain.com"))
		}
	case "no_reply_reply_to":
		if status == "warn" {
			return "Set a Reply-To header pointing to a monitored inbox, e.g. Reply-To: support@your-domain.com. This ensures replies from recipients are routed correctly even though the From address is a no-reply address."
		}
	case "link_domain_mismatch":
		if status == "fail" {
			return "Ensure the visible link text always reflects the actual destination domain. Never display one domain while linking to another."
		}
	case "broken_links":
		if status == "warn" {
			return "Fix or remove the broken links. Test all links before sending a campaign."
		}
	case "too_many_links":
		if status == "warn" {
			return "Reduce the number of links in the email. More than 30 links is a recognised spam signal."
		}
	}
	return ""
}

// naExplanation returns the explanation text for a check that is not applicable
// for the detected mail type.
func naExplanation(id string) string {
	switch id {
	case "return_path":
		return "Return-Path (Bounce-Adresse) ist primär für Massen- und Newsletter-Mails relevant, damit Unzustellbarkeitsmeldungen (NDR/DSN) automatisch verarbeitet werden können. Für persönliche und transaktionale Einzelmails wird kein gesonderter Return-Path erwartet – der Absender ist über den From-Header eindeutig. Dieser Check hat keinen Einfluss auf den Score für diese Mail."
	case "list_unsub":
		return "List-Unsubscribe ist ein Pflichtfeld für Newsletter und Bulk-Mails (seit 2024 von Gmail und Yahoo für Versender über 5.000 Mails/Tag vorgeschrieben). Für persönliche und transaktionale Einzelmails ist er nicht erforderlich und würde im Kontext sogar befremdlich wirken. Kein Einfluss auf den Score für diese Mail."
	case "one_click_unsub":
		return "One-Click-Abmeldung (RFC 8058) ist nur für Bulk-/Newsletter-Mails relevant. Gmail und Yahoo verlangen dies erst ab 5.000 E-Mails/Tag. Für persönliche und transaktionale E-Mails ist es weder erwartet noch sinnvoll."
	case "template_urls":
		return "Template-Platzhalter-Prüfung ist nur für Bulk-Mail relevant, bei der Templates mit Merge-Tags genutzt werden."
	default:
		return "Dieser Check ist für den erkannten Mail-Typ nicht zutreffend und hat keinen Einfluss auf den Score."
	}
}

// naExplanationEN is the English equivalent of naExplanation.
func naExplanationEN(id string) string {
	switch id {
	case "return_path":
		return "Return-Path (bounce address) is primarily relevant for bulk/newsletter mail so that undeliverable mail notifications (NDR/DSN) can be processed automatically. For personal and transactional individual messages no Return-Path is expected – the sender is clearly identified via the From header. This check has no impact on the score for this mail."
	case "list_unsub":
		return "List-Unsubscribe is mandatory for newsletters and bulk mail (required by Gmail and Yahoo since 2024 for senders of more than 5,000 emails/day). For personal and transactional individual messages it is not required and would actually be out of place. No impact on the score for this mail."
	case "one_click_unsub":
		return "One-Click Unsubscribe (RFC 8058) is only required for bulk/newsletter mail. Google and Yahoo mandate it for senders of more than 5,000 emails per day. For personal and transactional mail it is neither expected nor appropriate."
	case "template_urls":
		return "Template placeholder checks only apply to bulk mail where merge-tag templates are used."
	default:
		return "This check is not applicable for the detected mail type and has no impact on the score."
	}
}

// defaultRecommendation returns the worked-out advice for a check — the version
// that names the reader's own domain, IP and selector instead of describing the
// fix in the abstract.
//
// These texts used to be unreachable. The function began by returning
// c.Suggestion whenever it was set, and every check sets it: pass, warn, fail
// and info all take a suggestion argument. So for roughly two dozen checks the
// detailed text below was dead code and the reader only ever saw the one-line
// version. The specific text now wins, and the check's own suggestion serves as
// the fallback for everything not listed here.
func defaultRecommendation(c model.CheckResult, ctx checkContext) string {
	switch c.ID {
	case "from_alignment":
		return fmt.Sprintf("Envelope-From/Bounce-Domain und sichtbare From-Domain angleichen. Aktuell: Header-From `%s`, Envelope-From-Domain `%s`. Empfehlenswert ist z. B. Bounce-Adresse `bounce@%s` oder eine Subdomain wie `bounce.%s`, die per SPF autorisiert ist.", emptyFallback(ctx.Headers.Get("From"), "none"), emptyFallback(ctx.EnvelopeDomain, "none"), emptyFallback(ctx.FromDomain, "example.org"), emptyFallback(ctx.FromDomain, "example.org"))
	case "return_path":
		return fmt.Sprintf("Im Versand-MTA oder ESP eine gültige Envelope-From/Bounce-Adresse setzen. Beispiel für die DNS-/MTA-Konfiguration: `bounce@%s` mit SPF-Record für die sendende IP %s.", emptyFallback(ctx.FromDomain, "example.org"), emptyFallback(ctx.Message.RemoteIP, "203.0.113.10"))
	case "reply_to":
		return "Wenn Antworten an eine andere Adresse gehen sollen, Reply-To bewusst setzen, z. B. `Reply-To: support@example.org`. Wenn nicht, Reply-To weglassen oder zur sichtbaren From-Domain passend halten."
	case "spf_alignment":
		return fmt.Sprintf("SPF für die Envelope-From-Domain `%s` so konfigurieren, dass die sendende IP %s erlaubt ist, und die Bounce-Domain als gleiche Domain oder Subdomain von `%s` verwenden.", emptyFallback(ctx.EnvelopeDomain, "none"), emptyFallback(ctx.Message.RemoteIP, "<sender-ip>"), emptyFallback(ctx.FromDomain, "example.org"))
	case "dkim_alignment":
		return fmt.Sprintf("DKIM mit einer Domain signieren, die zur sichtbaren From-Domain passt. Beispiel: `d=%s` oder eine erlaubte Subdomain; DNS-Record unter `selector._domainkey.%s` setzen.", emptyFallback(ctx.FromDomain, "example.org"), emptyFallback(ctx.FromDomain, "example.org"))
	case "dmarc_alignment":
		return fmt.Sprintf("Mindestens SPF oder DKIM muss aligned bestehen. Praktisch: DKIM-Signatur mit `d=%s` aktivieren und SPF für `%s` korrigieren; DMARC-Record unter `_dmarc.%s` pflegen.", emptyFallback(ctx.FromDomain, "example.org"), emptyFallback(ctx.EnvelopeDomain, "example.org"), emptyFallback(ctx.FromDomain, "example.org"))
	case "received_chain":
		return "Der empfangende SMTP-Server sollte mindestens einen Received-Header schreiben. Wenn vorgeschaltete Relays Header entfernen, deren Konfiguration prüfen und RFC-konforme Received-Zeilen erhalten."
	case "message_id":
		return "Mailserver oder Versandsoftware so konfigurieren, dass jede Nachricht eine eindeutige Message-ID erzeugt, z. B. `<unique-id@" + emptyFallback(ctx.FromDomain, "example.org") + ">`."
	case "mime_ct", "mime_boundary", "multipart_alt":
		return "Das Template als RFC-konforme MIME-Mail erzeugen. Für HTML-Mails empfohlen: `multipart/alternative` mit `text/plain` und `text/html`, sauberer Boundary und `Content-Type: multipart/alternative; boundary=...`."
	case "plain_text":
		return "Im Versandtemplate einen text/plain-Part zusätzlich zum HTML-Part ausliefern."
	case "attachments":
		return "Anhänge nur verwenden, wenn noetig. Große Dateien extern verlinken, Dateinamen klar halten und riskante Dateitypen wie ausführbare Dateien vermeiden."
	case "image_text_ratio":
		return "Mehr echten Text in die Mail aufnehmen und Bild-only-Layouts vermeiden. Richtwert: zentrale Aussage als Text ausgeben, Bilder mit Alt-Text versehen und nicht mehr als wenige Hero-/Produktbilder verwenden."
	case "charset":
		return "UTF-8 als Charset verwenden und Content-Type korrekt setzen, z. B. `Content-Type: text/html; charset=UTF-8`."
	case "links":
		return "Nur notwendige Links verwenden und sichtbare Link-Domain, Ziel-Domain und Absenderdomain plausibel zusammenhalten. Kritische Links mit der eigenen Domain oder einer sauber eingerichteten Tracking-Domain ausliefern."
	case "shortener":
		return "URL-Shortener entfernen. Stattdessen direkte HTTPS-URLs oder eine eigene Tracking-Domain mit passendem CNAME/A-Record und TLS verwenden."
	case "tracking_links":
		return "Tracking-Parameter reduzieren. Wenn Tracking notwendig ist, eine eigene Subdomain wie `click." + emptyFallback(ctx.FromDomain, "example.org") + "` verwenden und diese sauber per DNS/TLS konfigurieren."
	case "html", "hidden_html", "html_validity":
		return "HTML-Template validieren, versteckte Elemente minimieren und kritische Inhalte nicht per `display:none`, `font-size:0` oder komplexem CSS verstecken. Lange CSS-Blöcke und kaputte Tags bereinigen."
	case "subject":
		return "Einen konkreten, normalen Betreff setzen, der Inhalt und Absender widerspiegelt. Beispiel: `Ihre Buchungsbestätigung für Veranstaltung XY` statt leerer oder generischer Betreffzeile."
	case "subject_exclaim", "subject_caps":
		return "Betreff normalisieren: wenige Satzzeichen, keine durchgehende Großschreibung, keine aggressiven Triggerwörter. Beispiel: `Aktualisierung zu Ihrer Bestellung`."
	case "date", "date_skew":
		return "Serverzeit per NTP synchronisieren und Date-Header vom MTA korrekt erzeugen lassen. Bei Postfix/Exim keine manuell manipulierten Date-Header aus der Anwendung erzwingen."
	case "tls_transport":
		return "STARTTLS am ausgehenden MTA aktivieren und Zertifikat/Hostname prüfen."
	case "list_unsub":
		return "Für Newsletter einen RFC-konformen Header setzen, z. B. `List-Unsubscribe: <mailto:unsubscribe@" + emptyFallback(ctx.FromDomain, "example.org") + ">, <https://" + emptyFallback(ctx.FromDomain, "example.org") + "/unsubscribe/...>` und optional `List-Unsubscribe-Post: List-Unsubscribe=One-Click`."
	case "preheader":
		return "Im HTML-Template einen kurzen Preheader direkt am Anfang des Body platzieren. Beispiel: ein 80–120 Zeichen langer Vorschautext, visuell dezent versteckt, aber nicht missbräuchlich obfuskiert."
	case "unicode":
		return "Zero-Width-Zeichen und unnötige Unicode-Obfuskation aus Betreff und Body entfernen. Normale Sonderzeichen für Sprache sind ok; versteckte Steuerzeichen sollten vermieden werden."
	default:
		// The check's own suggestion is more specific than any generic sentence,
		// so it comes first; the generic line is the last resort.
		if c.Suggestion != "" {
			return c.Suggestion
		}
		return "Den genannten Wert im Mailserver, DNS oder Versandtemplate korrigieren und danach erneut testen."
	}
}

func defaultDocLinks(id string) []model.DocLink {
	switch id {
	case "from_alignment", "spf_alignment", "dkim_alignment", "dmarc_alignment":
		return []model.DocLink{
			{Title: "DMARC Alignment erklärt – dmarcian", URL: "https://dmarcian.com/alignment/"},
			{Title: "RFC 7489 – DMARC Alignment", URL: "https://www.rfc-editor.org/rfc/rfc7489#section-3.1"},
		}
	case "return_path":
		return []model.DocLink{
			{Title: "Return-Path vs. From – Postmark", URL: "https://postmarkapp.com/blog/what-is-the-return-path"},
			{Title: "RFC 5321 – SMTP Reverse-Path", URL: "https://www.rfc-editor.org/rfc/rfc5321#section-4.1.1.2"},
		}
	case "reply_to":
		return []model.DocLink{
			{Title: "RFC 5322 – Reply-To Header", URL: "https://www.rfc-editor.org/rfc/rfc5322#section-3.6.2"},
		}
	case "tls_transport":
		return []model.DocLink{
			{Title: "STARTTLS erklärt – Fastmail", URL: "https://www.fastmail.help/hc/en-us/articles/1500000278321"},
			{Title: "DANE für SMTP – IETF RFC 7672", URL: "https://www.rfc-editor.org/rfc/rfc7672"},
			{Title: "TLS-Check – internet.nl", URL: "https://internet.nl/mail/"},
		}
	case "received_chain":
		return []model.DocLink{
			{Title: "RFC 5321 – Received Header", URL: "https://www.rfc-editor.org/rfc/rfc5321#section-4.4"},
			{Title: "E-Mail-Header analysieren – MXToolbox", URL: "https://mxtoolbox.com/EmailHeaders.aspx"},
		}
	case "arc":
		return []model.DocLink{
			{Title: "ARC erklärt – arc-spec.org", URL: "https://arc-spec.org/"},
			{Title: "RFC 8617 – ARC", URL: "https://www.rfc-editor.org/rfc/rfc8617"},
		}
	case "mime_ct", "mime_boundary", "multipart_alt":
		return []model.DocLink{
			{Title: "RFC 2045 – MIME Part One", URL: "https://www.rfc-editor.org/rfc/rfc2045"},
			{Title: "MIME-Typen – MDN", URL: "https://developer.mozilla.org/en-US/docs/Web/HTTP/Basics_of_HTTP/MIME_types"},
		}
	case "plain_text":
		return []model.DocLink{
			{Title: "Multipart/Alternative Best Practices", URL: "https://www.litmus.com/blog/best-practices-multipart-alternative-emails/"},
		}
	case "html", "hidden_html", "html_validity":
		return []model.DocLink{
			{Title: "HTML E-Mail Guide – Campaign Monitor", URL: "https://www.campaignmonitor.com/dev-resources/guides/html-email-best-practices/"},
			{Title: "E-Mail-Kompatibilitätstests – Can I Email", URL: "https://www.caniemail.com/"},
		}
	case "links", "shortener", "tracking_links":
		return []model.DocLink{
			{Title: "Link-Tracking Best Practices – Postmark", URL: "https://postmarkapp.com/blog/link-tracking-in-email"},
			{Title: "URL-Reputation prüfen – Google", URL: "https://transparencyreport.google.com/safe-browsing/search"},
			{Title: "URL-Reputation – VirusTotal", URL: "https://www.virustotal.com/gui/home/url"},
		}
	case "subject", "subject_exclaim", "subject_caps":
		return []model.DocLink{
			{Title: "Betreff Best Practices – Mailchimp", URL: "https://mailchimp.com/resources/email-subject-line-best-practices/"},
			{Title: "SpamAssassin Subject-Regeln", URL: "https://spamassassin.apache.org/tests_3_4_x.html"},
		}
	case "message_id":
		return []model.DocLink{
			{Title: "RFC 5322 – Message-ID", URL: "https://www.rfc-editor.org/rfc/rfc5322#section-3.6.4"},
		}
	case "date", "date_skew":
		return []model.DocLink{
			{Title: "RFC 5322 – Date Header", URL: "https://www.rfc-editor.org/rfc/rfc5322#section-3.6.1"},
			{Title: "NTP-Synchronisierung – pool.ntp.org", URL: "https://www.ntppool.org/en/"},
		}
	case "attachments", "image_text_ratio":
		return []model.DocLink{
			{Title: "Attachment Best Practices – Postmark", URL: "https://postmarkapp.com/developer/user-guide/send-email-with-attachments"},
			{Title: "Bild/Text-Verhältnis – Validity", URL: "https://www.validity.com/resource-center/image-to-text-ratio/"},
		}
	case "list_unsub":
		return []model.DocLink{
			{Title: "Gmail Bulk-Sender Anforderungen", URL: "https://support.google.com/mail/answer/81126"},
			{Title: "Yahoo Sender Best Practices", URL: "https://senders.yahooinc.com/best-practices/"},
			{Title: "RFC 8058 – One-Click Unsubscribe", URL: "https://www.rfc-editor.org/rfc/rfc8058"},
			{Title: "RFC 2369 – List-Unsubscribe Header", URL: "https://www.rfc-editor.org/rfc/rfc2369"},
		}
	case "preheader":
		return []model.DocLink{
			{Title: "Preheader Best Practices – Litmus", URL: "https://www.litmus.com/blog/the-ultimate-guide-to-preview-text-support/"},
		}
	case "unicode":
		return []model.DocLink{
			{Title: "Unicode-Zeichen prüfen – Unicode Inspector", URL: "https://apps.timwhitlock.info/unicode/inspect"},
			{Title: "IDN Homograph Attack erklärt", URL: "https://www.xudongz.com/blog/2017/idn-phishing/"},
		}
	case "from_domain_rcv":
		return []model.DocLink{{Title: "RFC 5321 – SMTP", URL: "https://www.rfc-editor.org/rfc/rfc5321"}}
	case "one_click_unsub":
		return []model.DocLink{
			{Title: "RFC 8058 – One-Click Unsubscribe", URL: "https://www.rfc-editor.org/rfc/rfc8058"},
			{Title: "Google Bulk Sender Guidelines", URL: "https://support.google.com/mail/answer/81126"},
		}
	default:
		return nil
	}
}

func spfRecommendation(ctx checkContext) string {
	domain := emptyFallback(ctx.EnvelopeDomain, "example.org")
	ip := emptyFallback(ctx.Message.RemoteIP, "203.0.113.10")
	if len(ctx.SPFRecords) == 0 {
		return fmt.Sprintf(`Keinen SPF-Record auf der Envelope-From-Domain gefunden. DNS-TXT-Record anlegen:

  Name:  %s   (oder @ im DNS-Manager)
  Typ:   TXT
  Wert:  "v=spf1 ip4:%s -all"

Wenn ein Versanddienst genutzt wird (Google Workspace, Mailchimp, SendGrid…):
  "v=spf1 include:_spf.google.com -all"
  "v=spf1 include:sendgrid.net -all"

Qualifier:
  -all  → Hard Fail  (empfohlen für Produktion)
  ~all  → Soft Fail  (toleranter; für den Einstieg geeignet)

Prüfen: dig TXT %s +short`, domain, ip, domain)
	}
	return fmt.Sprintf(`SPF-Record für %s vorhanden, aber die sendende IP %s ist nicht berechtigt.

Aktueller Record: %s

Häufige Ursachen:
  • IP nicht in ip4:/ip6:-Mechanismus gelistet
  • Kein passendes include: für den Versanddienst
  • SPF-Lookup-Limit überschritten (max. 10 DNS-Lookups pro Prüfung)

Fix: IP oder include: ergänzen, bei zu vielen Lookups ein SPF-Flattening-Tool nutzen.
Prüfen: dig TXT %s +short`, domain, ip, strings.Join(ctx.SPFRecords, " | "), domain)
}

func spfDocLinks() []model.DocLink {
	return []model.DocLink{
		{Title: "RFC 7208 – Sender Policy Framework", URL: "https://www.rfc-editor.org/rfc/rfc7208"},
		{Title: "SPF-Record prüfen – MXToolbox", URL: "https://mxtoolbox.com/spf.aspx"},
		{Title: "SPF-Wizard – dmarcian", URL: "https://dmarcian.com/spf-wizard/"},
		{Title: "SPF-Lookup-Limit erklären – Google", URL: "https://support.google.com/a/answer/10684623"},
	}
}

func dkimRecommendation(ctx checkContext) string {
	// A specific verifier reason (rsa-sha1, l= tag, expired, …) gets targeted
	// advice — the sender already has DKIM, so the generic "generate a new key
	// pair" text below would be wrong for them.
	if f := classifyDKIMFailure(ctx.DKIMResult, ctx.DKIMDetail, ctx.Now, ctx.DKIMKey); f.specific {
		return f.suggestDE
	}
	domain := emptyFallback(ctx.FromDomain, "example.org")
	return fmt.Sprintf(`DKIM-Schlüsselpaar erzeugen und DNS-TXT-Record anlegen.

1. Schlüssel erzeugen (2048 Bit empfohlen):
   openssl genrsa -out dkim_private.pem 2048
   openssl rsa -in dkim_private.pem -pubout -out dkim_public.pem

2. DNS-Eintrag:
   Name:  mail._domainkey.%s
   Typ:   TXT
   Wert:  "v=DKIM1; k=rsa; p=<Base64-Inhalt von dkim_public.pem ohne Header>"

3. MTA konfigurieren – Beispiel Postfix + OpenDKIM (/etc/opendkim.conf):
   Domain         %s
   Selector       mail
   KeyFile        /etc/dkim/dkim_private.pem

4. Prüfen: dig TXT mail._domainkey.%s +short`, domain, domain, domain)
}

func dkimDocLinks() []model.DocLink {
	return []model.DocLink{
		{Title: "RFC 6376 – DomainKeys Identified Mail", URL: "https://www.rfc-editor.org/rfc/rfc6376"},
		{Title: "DKIM-Record prüfen – MXToolbox", URL: "https://mxtoolbox.com/dkim.aspx"},
		{Title: "DKIM-Schlüssel generieren – EasyDMARC", URL: "https://easydmarc.com/tools/dkim-record-generator"},
		{Title: "OpenDKIM Installationsanleitung", URL: "https://www.opendkim.org/"},
	}
}

func dmarcRecommendation(ctx checkContext) string {
	domain := emptyFallback(ctx.FromDomain, "example.org")
	if len(ctx.DMARCRecords) == 0 {
		return fmt.Sprintf(`Keinen DMARC-Record für %s gefunden. DNS-TXT-Record anlegen:

  Name:  _dmarc.%s
  Typ:   TXT

Einstieg (p=none – nur Monitoring, kein Einfluss auf Zustellung):
  "v=DMARC1; p=none; rua=mailto:dmarc@%s"

Empfohlen für Produktion (Quarantäne):
  "v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@%s"

Streng (Ablehnung – nur wenn SPF + DKIM stabil laufen):
  "v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@%s"

Voraussetzungen: SPF und DKIM müssen aligned bestehen.
Vorgehen: p=none → Berichte analysieren → p=quarantine → p=reject`, domain, domain, domain, domain, domain)
	}
	return fmt.Sprintf(`DMARC für %s ist gesetzt (Policy: %s), aber SPF oder DKIM besteht nicht aligned.

Checkliste:
  ✓ SPF muss für die Envelope-From-Domain bestehen und aligned zur From-Domain sein
  ✓ DKIM muss mit d=%s signieren
  ✓ Beide Mechanismen separat mit dig und Mail-Tests prüfen

Aktuelle Records: %s`, domain, emptyFallback(ctx.DMARCPolicy, "none"), domain, strings.Join(ctx.DMARCRecords, " | "))
}

func dmarcDocLinks() []model.DocLink {
	return []model.DocLink{
		{Title: "RFC 7489 – DMARC", URL: "https://www.rfc-editor.org/rfc/rfc7489"},
		{Title: "DMARC-Einstiegsguide – dmarc.org", URL: "https://dmarc.org/overview/"},
		{Title: "DMARC-Record prüfen – MXToolbox", URL: "https://mxtoolbox.com/dmarc.aspx"},
		{Title: "DMARC-Analyzer – dmarcian", URL: "https://dmarcian.com/dmarc-inspector/"},
	}
}

func joinOrNone(values []string) string {
	if len(values) == 0 {
		return "none"
	}
	return strings.Join(values, "\n")
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func clampScore(s float64) float64 {
	if s < 0 {
		return 0
	}
	if s > 10 {
		return 10
	}
	return float64(int(s*10+0.5)) / 10
}

func assignLabel(r *model.AnalysisReport) {
	switch {
	case r.Score >= 9:
		r.ScoreLabel = "Excellent"
	case r.Score >= 7.5:
		r.ScoreLabel = "Good"
	case r.Score >= 5.5:
		r.ScoreLabel = "Needs Work"
	default:
		r.ScoreLabel = "High Risk"
	}
}

// isForwardedMail returns true when the mail shows signs of having been
// forwarded by an intermediate MTA. When true, SPF fail/softfail is expected
// and should not be treated as a sender configuration error.
//
// Signals checked (in order of reliability):
//  1. arc=pass  — clean ARC forwarding chain; most reliable
//  2. arc=fail  — ARC attempted but broken; still indicates forwarding
//  3. ARC-Seal or ARC-Message-Signature headers — forwarding took place
//  4. Resent-From / Resent-To / Resent-Sender — RFC 5321 forward/redirect
//  5. X-Forwarded-To — common in simple alias/pipe forwarding setups
func isForwardedMail(headers mail.Header, authResults string) bool {
	arcResult := parseAuthResult(authResults, "arc")
	if arcResult == "pass" || arcResult == "fail" {
		return true
	}
	if headers.Get("ARC-Seal") != "" || headers.Get("ARC-Message-Signature") != "" {
		return true
	}
	if headers.Get("Resent-From") != "" || headers.Get("Resent-To") != "" || headers.Get("Resent-Sender") != "" {
		return true
	}
	if headers.Get("X-Forwarded-To") != "" {
		return true
	}
	return false
}

func parseAuthResult(s, key string) string {
	re := regexp.MustCompile(`(?:^|[;\s])` + regexp.QuoteMeta(key) + `=([a-zA-Z]+)`)
	m := re.FindStringSubmatch(s)
	if len(m) < 2 {
		return ""
	}
	return strings.ToLower(m[1])
}

func headerValues(h mail.Header, key string) []string {
	k := textproto.CanonicalMIMEHeaderKey(key)
	v, ok := h[k]
	if !ok {
		return nil
	}
	out := make([]string, len(v))
	copy(out, v)
	return out
}

func headerFromDomain(raw string) (domain, addr string) {
	if raw == "" {
		return "", ""
	}
	parsed, err := mail.ParseAddress(raw)
	if err != nil {
		return domainPart(raw), ""
	}
	return domainPart(parsed.Address), parsed.Address
}

func domainPart(v string) string {
	v = strings.TrimSpace(strings.Trim(v, "<>"))
	if v == "" {
		return ""
	}
	at := strings.LastIndex(v, "@")
	if at < 0 || at+1 >= len(v) {
		return ""
	}
	return strings.ToLower(v[at+1:])
}

// heloDomain liefert den HELO-Namen, wenn er ein Domainname ist. Adressliterale
// und Namen ohne Punkt zählen nicht.
func heloDomain(helo string) string {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(helo), "."))
	if !strings.Contains(h, ".") || strings.HasPrefix(h, "[") || net.ParseIP(h) != nil {
		return ""
	}
	return h
}

func ptrPlausibility(ctx context.Context, ip, helo string) model.CheckResult {
	parsed := net.ParseIP(strings.TrimSpace(ip))
	if parsed == nil {
		return warn("ptr", "PTR/rDNS", -0.4, "Remote-IP ist ungültig, PTR nicht prüfbar.", "SMTP-Quelle prüfen.")
	}
	ptr, ptrSt := lookupAddr(ctx, parsed.String())
	if ptrSt == dnsUnavailable {
		return unresolved("ptr", "PTR/rDNS", "Die Rückwärtsauflösung (PTR) der sendenden IP "+parsed.String())
	}
	if ptrSt == dnsAbsent {
		return fail("ptr", "PTR/rDNS", -1.0, "Kein PTR/rDNS für die sendende IP gefunden.", "PTR-Record für ausgehende Mail-IP setzen.")
	}
	host := strings.TrimSuffix(strings.ToLower(ptr[0]), ".")
	fwd, fwdSt := lookupHost(ctx, host)
	if fwdSt == dnsUnavailable {
		return unresolved("ptr", "PTR/rDNS", "Die Vorwärtsauflösung des PTR-Namens "+host)
	}
	if fwdSt == dnsAbsent {
		return warn("ptr", "PTR/rDNS", -0.5, "PTR vorhanden, aber Forward-Lookup liefert keine Adresse.", "Forward-confirmed reverse DNS einrichten.")
	}
	for _, candidate := range fwd {
		if candidate == parsed.String() {
			hostMatchesHELO := strings.EqualFold(host, strings.TrimSuffix(strings.ToLower(strings.TrimSpace(helo)), "."))
			if helo != "" && !hostMatchesHELO {
				return warn("ptr", "PTR/rDNS", -0.4, "PTR und Forward DNS sind konsistent, passen aber nicht zum HELO/EHLO.", "PTR/rDNS und HELO/EHLO auf denselben Mailserver-Hostnamen setzen.")
			}
			return pass("ptr", "PTR/rDNS", 0.2, "PTR und Forward DNS sind konsistent.", "")
		}
	}
	return warn("ptr", "PTR/rDNS", -0.4, "PTR vorhanden, aber nicht forward-consistent zur sendenden IP.", "PTR/FQDN und A/AAAA sauber angleichen.")
}

type parsedBody struct {
	Text        string
	HTML        string
	AllText     string
	PartCount   int
	HasTextPart bool
	HasHTMLPart bool
	Attachments int
	Images      int
	Charset     string
}

// maxMIMEDepth bounds the recursion in walkMIMEParts. Real mail nests three or
// four levels at most; the limit is there so a crafted message cannot drive the
// parser down indefinitely.
const maxMIMEDepth = 10

// walkMIMEParts descends through a multipart body and collects text, HTML,
// attachments and images from every level.
//
// The previous loop ran over the top level only: a part that was itself a
// multipart matched none of the branches and was dropped, along with everything
// inside it. That is not an exotic shape but the two most common ones there are —
// multipart/alternative wrapping a multipart/related (HTML with embedded images)
// and multipart/mixed wrapping a multipart/alternative (any mail with an
// attachment). For both, no HTML ever reached the checks, so every HTML-based
// check reported all-clear on an empty string and three checks disappeared from
// the report altogether.
func walkMIMEParts(pb *parsedBody, body []byte, boundary string, depth int) {
	if boundary == "" || depth > maxMIMEDepth {
		return
	}
	mr := multipart.NewReader(strings.NewReader(string(body)), boundary)
	for {
		part, perr := mr.NextPart()
		if perr != nil {
			return
		}
		pbytes, _ := readLimited(part, 2*1024*1024)
		ptype, pparams, _ := mime.ParseMediaType(part.Header.Get("Content-Type"))
		switch {
		case strings.HasPrefix(ptype, "multipart/"):
			// A container contributes nothing itself; its children do.
			walkMIMEParts(pb, pbytes, pparams["boundary"], depth+1)
		case ptype == "text/plain":
			pb.PartCount++
			pb.HasTextPart = true
			pb.Text += decodeBody(part.Header, pbytes)
			// The charset of a multipart mail lives on its parts, not on the
			// top-level header, so the first body part that declares one wins.
			if pb.Charset == "" {
				pb.Charset = strings.ToLower(pparams["charset"])
			}
		case ptype == "text/html":
			pb.PartCount++
			pb.HasHTMLPart = true
			h := decodeBody(part.Header, pbytes)
			pb.HTML += h
			pb.Images += strings.Count(strings.ToLower(h), "<img")
			if pb.Charset == "" {
				pb.Charset = strings.ToLower(pparams["charset"])
			}
		default:
			pb.PartCount++
			if pparams["name"] != "" || part.FileName() != "" {
				pb.Attachments++
			}
		}
		_ = part.Close()
	}
}

func inspectBody(headers mail.Header, body []byte) ([]model.CheckResult, parsedBody) {
	out := make([]model.CheckResult, 0)
	pb := parsedBody{AllText: string(body)}

	ct := headers.Get("Content-Type")
	mediatype, params, err := mime.ParseMediaType(ct)
	if err != nil {
		out = append(out, warn("mime_ct", "MIME Content-Type", -0.4, "Content-Type wirkt fehlerhaft.", "Content-Type Header korrigieren."))
		return out, pb
	}
	pb.Charset = strings.ToLower(params["charset"])

	if strings.HasPrefix(mediatype, "multipart/") {
		boundary := params["boundary"]
		if boundary == "" {
			out = append(out, fail("mime_boundary", "Multipart-Aufbau", -1.0, "Multipart ohne Boundary.", "MIME-Boundary korrekt setzen."))
			return out, pb
		}
		walkMIMEParts(&pb, body, boundary, 0)
	} else {
		if mediatype == "text/plain" {
			pb.HasTextPart = true
			pb.Text = decodeBody(textproto.MIMEHeader(headers), body)
		}
		if mediatype == "text/html" {
			pb.HasHTMLPart = true
			pb.HTML = decodeBody(textproto.MIMEHeader(headers), body)
			pb.Images = strings.Count(strings.ToLower(pb.HTML), "<img")
		}
		pb.PartCount = 1
	}

	if pb.Text == "" && pb.HTML != "" {
		out = append(out, warn("plain_text", "Plaintext-Part", -0.5, "Kein text/plain Part gefunden.", "Einen sauberen Plaintext-Part ergänzen."))
	} else if pb.Text != "" {
		out = append(out, pass("plain_text", "Plaintext-Part", 0.1, "Plaintext-Part vorhanden.", ""))
	}

	if pb.HasTextPart && pb.HasHTMLPart {
		out = append(out, pass("multipart_alt", "Multipart Struktur", 0.2, "Text und HTML sind vorhanden.", ""))
	} else if pb.HasHTMLPart || pb.HasTextPart {
		out = append(out, info("multipart_alt", "Multipart Struktur", 0.0, "Nur ein Body-Format vorhanden.", "Multipart/alternative verbessert Kompatibilität."))
	}

	if pb.Attachments > 0 {
		out = append(out, info("attachments", "Anhänge", 0.0, fmt.Sprintf("%d Anhang/Anhänge erkannt.", pb.Attachments), "Anhänge klein und vertrauenswürdig halten."))
	}

	{
		textLen := len([]rune(stripHTML(pb.HTML)))
		switch {
		case pb.Images > 0 && textLen < 80:
			out = append(out, fail("image_text_ratio", "Bild/Text-Verhältnis", -0.7, fmt.Sprintf("%d Bild(er) bei praktisch keinem Text erkannt – reine Bildmail.", pb.Images), "Relevanten Textinhalt ergänzen; Spamfilter stufen bildlastige Mails stark negativ."))
		case pb.Images >= 3 && textLen < 250:
			out = append(out, warn("image_text_ratio", "Bild/Text-Verhältnis", -0.4, fmt.Sprintf("%d Bilder bei wenig Text (%d Zeichen) erkannt.", pb.Images, textLen), "Mehr Text ergänzen für ein ausgewogenes Bild/Text-Verhältnis."))
		case pb.Images > 0 && textLen > 0 && float64(pb.Images)/(float64(textLen)/100.0+float64(pb.Images)) > 0.6:
			out = append(out, warn("image_text_ratio", "Bild/Text-Verhältnis", -0.3, fmt.Sprintf("Übergewicht bei Bildern (%d Bilder, %d Textzeichen).", pb.Images, textLen), "Textanteil erhöhen."))
		default:
			out = append(out, info("image_text_ratio", "Bild/Text-Verhältnis", 0.0, "Bild/Text-Verhältnis ohne grobe Auffälligkeit.", ""))
		}
	}

	if pb.HasHTMLPart {
		total, noAlt := countImgsWithoutAlt(pb.HTML)
		switch {
		case total == 0:
			out = append(out, info("image_alt", "Bild Alt-Text", 0.0, "Keine Bilder im HTML-Teil – Alt-Text-Check nicht anwendbar.", ""))
		case noAlt == 0:
			out = append(out, pass("image_alt", "Bild Alt-Text", 0.0, "Alle Bilder haben ein Alt-Attribut.", ""))
		case noAlt == total:
			out = append(out, warn("image_alt", "Bild Alt-Text", -0.4, fmt.Sprintf("Allen %d Bildern fehlt das Alt-Attribut.", total), "Jedem <img>-Tag ein sinnvolles alt-Attribut hinzufügen."))
		default:
			out = append(out, warn("image_alt", "Bild Alt-Text", -0.2, fmt.Sprintf("%d von %d Bildern fehlt das Alt-Attribut.", noAlt, total), "Allen <img>-Tags ein sinnvolles alt-Attribut hinzufügen."))
		}
	}

	all := strings.TrimSpace(pb.Text + "\n" + stripHTML(pb.HTML))
	if all != "" {
		pb.AllText = all
	}

	if pb.Charset != "" && pb.Charset != "utf-8" && pb.Charset != "us-ascii" {
		out = append(out, warn("charset", "Charset", -0.3, fmt.Sprintf("Ungewöhnlicher Charset erkannt: %s.", pb.Charset), "Nach Möglichkeit UTF-8 verwenden."))
	} else {
		out = append(out, pass("charset", "Charset", 0.1, "Charset wirkt unauffällig.", ""))
	}

	return out, pb
}

// countImgsWithoutAlt parses an HTML string and returns the total image count
// and how many of those are missing an alt attribute.
func countImgsWithoutAlt(htmlStr string) (total, noAlt int) {
	doc, err := html.Parse(strings.NewReader(htmlStr))
	if err != nil {
		return 0, 0
	}
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "img" {
			total++
			hasAlt := false
			for _, attr := range n.Attr {
				if attr.Key == "alt" {
					hasAlt = true
					break
				}
			}
			if !hasAlt {
				noAlt++
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	return
}

func decodeBody(headers textproto.MIMEHeader, body []byte) string {
	enc := strings.ToLower(strings.TrimSpace(headers.Get("Content-Transfer-Encoding")))
	switch enc {
	case "quoted-printable":
		// Teile einer Multipart-Mail dekodiert mime/multipart schon selbst; eine
		// einteilige Mail kommt hier an.
		if decoded, err := io.ReadAll(quotedprintable.NewReader(bytes.NewReader(body))); err == nil {
			return string(decoded)
		}
	case "base64":
		decoded, err := base64.StdEncoding.DecodeString(removeCRLF(string(body)))
		if err == nil {
			return string(decoded)
		}
	}
	return string(body)
}

func removeCRLF(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	return strings.ReplaceAll(s, "\n", "")
}

func stripHTML(in string) string {
	if strings.TrimSpace(in) == "" {
		return ""
	}
	node, err := html.Parse(strings.NewReader(in))
	if err != nil {
		return in
	}
	var b strings.Builder
	var walker func(*html.Node)
	walker = func(n *html.Node) {
		if n.Type == html.TextNode {
			b.WriteString(n.Data)
			b.WriteString(" ")
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walker(c)
		}
	}
	walker(node)
	return strings.TrimSpace(b.String())
}

// markupDeclarations trifft DOCTYPE und Namensräume; ihre Adressen sind keine
// Links der Mail.
var markupDeclarations = regexp.MustCompile(`(?is)<!DOCTYPE[^>]*>|\sxmlns(?::[\w-]+)?\s*=\s*(?:"[^"]*"|'[^']*')`)

func extractLinks(in string) []string {
	in = markupDeclarations.ReplaceAllString(in, " ")
	re := regexp.MustCompile(`https?://[^\s"'>)]+`)
	return re.FindAllString(in, -1)
}

func evaluateURLs(links []string) ([]model.CheckResult, []string) {
	if len(links) == 0 {
		return []model.CheckResult{info("links", "Link-Analyse", 0.0, "Keine Links erkannt.", "")}, nil
	}
	checks := []model.CheckResult{info("links", "Link-Analyse", 0.0, fmt.Sprintf("%d Links erkannt.", len(links)), "")}
	spamSignals := make([]string, 0)
	shorteners := map[string]bool{"bit.ly": true, "tinyurl.com": true, "t.co": true, "goo.gl": true, "is.gd": true, "ow.ly": true}
	tracking := 0
	shortCount := 0
	for _, raw := range links {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		host := strings.ToLower(strings.TrimPrefix(u.Hostname(), "www."))
		if shorteners[host] {
			shortCount++
		}
		for q := range u.Query() {
			lq := strings.ToLower(q)
			if strings.HasPrefix(lq, "utm_") || strings.Contains(lq, "track") || strings.Contains(lq, "mc_eid") {
				tracking++
				break
			}
		}
	}
	if shortCount > 0 {
		checks = append(checks, warn("shortener", "URL-Shortener", -0.6, fmt.Sprintf("%d verkürzte URL(s) erkannt.", shortCount), "Direkte, vertrauenswürdige Domains verwenden."))
		spamSignals = append(spamSignals, "URL-Shortener erkannt")
	}
	if tracking > 0 {
		checks = append(checks, info("tracking_links", "Tracking-Links", 0.0, fmt.Sprintf("%d Link(s) mit Tracking-Merkmalen.", tracking), "Tracking-Parameter minimieren erhöht Vertrauen."))
	}
	if len(links) > 30 {
		checks = append(checks, warn("too_many_links", "Zu viele Links", -0.3, fmt.Sprintf("%d Links erkannt – mehr als 30 Links in einer Mail ist ein Spam-Signal.", len(links)), "Anzahl der Links reduzieren."))
	} else if len(links) >= 5 {
		checks = append(checks, info("too_many_links", "Zu viele Links", 0.0, fmt.Sprintf("%d Links vorhanden.", len(links)), ""))
	}
	return checks, spamSignals
}

var templatePlaceholderRE = regexp.MustCompile(`(\{[^}\s]{1,50}\}|\*\|[^|]{1,30}\|\*|%7B[^%]{1,40}%7D|\$\{[^}\s]{1,30}\})`)

var metaRefreshRE = regexp.MustCompile(`(?i)<meta[^>]+http-equiv\s*=\s*["']?refresh`)

func templateURLCheck(links []string, mailType string) model.CheckResult {
	if mailType == "personal" || mailType == "transactional" {
		return na("template_urls", "Template-Platzhalter in Links", mailType)
	}
	if len(links) == 0 {
		return info("template_urls", "Template-Platzhalter in Links", 0.0, "Keine Links in der Mail – Template-Check nicht anwendbar.", "")
	}
	var found []string
	affected := 0
	seen := map[string]struct{}{}
	for _, link := range links {
		matches := templatePlaceholderRE.FindAllString(link, -1)
		if len(matches) > 0 {
			affected++
			for _, m := range matches {
				if _, ok := seen[m]; !ok && len(found) < 5 {
					found = append(found, m)
					seen[m] = struct{}{}
				}
			}
		}
	}
	if len(found) > 0 {
		examples := strings.Join(found, ", ")
		return fail("template_urls", "Template-Platzhalter in Links", -0.6,
			fmt.Sprintf("Nicht ersetzte Template-Variablen in %d Link(s) gefunden: %s. Diese Links sind für Empfänger ungültig.", affected, examples),
			"Bulk-Mail-Template vor dem Versand auf nicht ersetzte Variablen prüfen. ESP-Merge-Tags vollständig befüllen.")
	}
	return pass("template_urls", "Template-Platzhalter in Links", 0.0, "Keine offensichtlichen Template-Platzhalter in Links gefunden.", "")
}

func getOrgDomain(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	host = strings.Split(host, ":")[0] // remove port
	etld, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return host
	}
	return etld
}

// fileishTLDs are real ICANN top-level domains that appear in link texts almost
// exclusively as file extensions. Without them, "Angebot.zip" would be read as a
// domain name and reported as a disguised link.
var fileishTLDs = map[string]bool{"zip": true, "mov": true}

// looksLikeDomain reports whether a link's visible text can be read as a domain
// name at all, rather than as ordinary text that happens to contain a dot.
//
// The previous rule — "contains a dot and no space" — matched file names
// (Rechnung_2025_11.pdf), sentences ending in a period (Weiterlesen.), version
// numbers and reference codes. publicsuffix treats an unknown final label as a
// suffix in its own right, so all of those yielded an "org domain" and with it a
// phishing accusation worth -2.6. The ICANN flag is what separates a listed
// top-level domain from a guessed one.
func looksLikeDomain(s string) bool {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" || strings.Contains(s, " ") || strings.HasSuffix(s, ".") || !strings.Contains(s, ".") {
		return false
	}
	suffix, icann := publicsuffix.PublicSuffix(s)
	if !icann || suffix == "" || fileishTLDs[suffix] {
		return false
	}
	// Something has to precede the suffix: "de" on its own is a suffix, not a domain.
	return len(s) > len(suffix)+1
}

// linkDomainMismatchCheck flags links whose visible text names a different
// domain than the href actually points to.
//
// Two very different cases share that shape, and only one of them is a problem.
// A text naming a *foreign* domain is the classic phishing pattern. A text
// naming the *sender's own* domain over a tracking href is what every mailing
// provider does by default — the sender cannot change it and it is not a
// deception, so it must not be scored as one.
func linkDomainMismatchCheck(htmlBody, fromDomain string) model.CheckResult {
	if strings.TrimSpace(htmlBody) == "" {
		return info("link_domain_mismatch", "Link-Domain-Mismatch", 0.0, "Kein HTML-Body – Mismatch-Check nicht anwendbar.", "")
	}
	doc, err := html.Parse(strings.NewReader(htmlBody))
	if err != nil {
		return info("link_domain_mismatch", "Link-Domain-Mismatch", 0.0, "HTML nicht parsebar.", "")
	}
	senderOrg := getOrgDomain(normDomain(fromDomain))
	foreign, tracking := 0, 0
	var foreignExamples, trackingExamples []string
	var walk func(*html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode && n.Data == "a" {
			var href string
			for _, attr := range n.Attr {
				if attr.Key == "href" {
					href = attr.Val
					break
				}
			}
			if href != "" && (strings.HasPrefix(href, "http://") || strings.HasPrefix(href, "https://")) {
				hrefURL, err := url.Parse(href)
				if err == nil && hrefURL.Host != "" {
					var textBuf strings.Builder
					var getText func(*html.Node)
					getText = func(tn *html.Node) {
						if tn.Type == html.TextNode {
							textBuf.WriteString(tn.Data)
						}
						for c := tn.FirstChild; c != nil; c = c.NextSibling {
							getText(c)
						}
					}
					getText(n)
					linkText := strings.TrimSpace(textBuf.String())
					bare := strings.TrimPrefix(strings.TrimPrefix(linkText, "https://"), "http://")
					bare = strings.TrimSuffix(bare, "/")
					if looksLikeDomain(bare) {
						textURL, terr := url.Parse("https://" + bare)
						if terr == nil && textURL.Host != "" {
							hrefOrg := getOrgDomain(hrefURL.Host)
							textOrg := getOrgDomain(textURL.Host)
							if hrefOrg != "" && textOrg != "" && hrefOrg != textOrg {
								example := fmt.Sprintf("%q → %s", linkText, hrefURL.Host)
								if senderOrg != "" && textOrg == senderOrg {
									tracking++
									if len(trackingExamples) < 3 {
										trackingExamples = append(trackingExamples, example)
									}
								} else {
									foreign++
									if len(foreignExamples) < 3 {
										foreignExamples = append(foreignExamples, example)
									}
								}
							}
						}
					}
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)
	if foreign > 0 {
		return withDetails(fail("link_domain_mismatch", "Link-Domain-Mismatch", 0.0,
			fmt.Sprintf("%d Link(s) zeigen im sichtbaren Text eine fremde Domain an, führen aber woandershin. Genau so sehen Phishing-Mails aus, und Spamfilter prüfen dieses Muster gezielt.", foreign),
			"Den sichtbaren Linktext auf die Domain ändern, zu der der Link tatsächlich führt – oder statt einer Domain eine Beschriftung wie „Zum Angebot“ verwenden."),
			map[string]string{"betroffene_links": strings.Join(foreignExamples, "\n")})
	}
	if tracking > 0 {
		return withDetails(info("link_domain_mismatch", "Link-Domain-Mismatch", 0.0,
			fmt.Sprintf("%d Link(s) zeigen Ihre eigene Domain an, führen aber über eine Zähl-Adresse Ihres Versanddienstleisters. Das ist bei Newslettern der Normalfall und kein Fehler: so werden Klicks gezählt.", tracking),
			"Kein Handlungsbedarf. Wer es vermeiden möchte, kann beim Versanddienstleister eine eigene Zähl-Domain einrichten (z. B. links.ihre-domain.de) – dann steht auch im Linkziel Ihr eigener Name."),
			map[string]string{"betroffene_links": strings.Join(trackingExamples, "\n")})
	}
	return pass("link_domain_mismatch", "Link-Domain-Mismatch", 0.0, "Keine irreführenden Linktexte erkannt: sichtbarer Text und Linkziel passen zusammen.", "")
}

func brokenLinksCheck(ctx context.Context, links []string) model.CheckResult {
	if len(links) == 0 {
		return info("broken_links", "Broken-Link-Check (HTTP)", 0.0, "Keine Links in der Mail.", "")
	}
	client := &http.Client{
		Timeout: 8 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	type result struct {
		url    string
		ok     bool
		status int
		// unreachable marks a transport-level failure: DNS, TLS or timeout. That
		// is not evidence of a broken link — this server may simply not have got
		// through — so it must not be charged to the sender.
		unreachable bool
	}
	results := make([]result, 0, len(links))
	mu := sync.Mutex{}
	sem := make(chan struct{}, 5)
	var wg sync.WaitGroup
	seen := map[string]struct{}{}
	unique := make([]string, 0, len(links))
	skipped := make([]string, 0)
	for _, l := range links {
		if _, ok := seen[l]; !ok && (strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://")) {
			seen[l] = struct{}{}
			// Never open a link that acts on being opened. A newsletter footer
			// carries the unsubscribe link, and outside RFC 8058 one-click these
			// work on a plain GET — so checking it would unsubscribe the very
			// address under test, and then report the link as working.
			if isActionLink(l) {
				skipped = append(skipped, l)
				continue
			}
			unique = append(unique, l)
		}
	}
	for i, link := range unique {
		if i >= 50 {
			break
		}
		wg.Add(1)
		go func(u string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			// HEAD first: it asks whether the resource exists without fetching it,
			// which is both lighter on the target and less likely to trigger any
			// side effect. Some servers reject HEAD, hence the GET fallback below.
			status, err := probeLink(ctx, client, http.MethodHead, u)
			if err == nil && status == http.StatusMethodNotAllowed {
				status, err = probeLink(ctx, client, http.MethodGet, u)
			}
			if err != nil {
				mu.Lock()
				results = append(results, result{u, false, 0, true})
				mu.Unlock()
				return
			}
			// 401, 403 and 429 say the target refused this particular client —
			// exactly what Cloudflare and other WAFs answer an unknown user agent.
			// Reporting that as a broken link blamed the sender for a link that
			// works perfectly well in a browser.
			refused := status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusTooManyRequests
			ok := status < 400
			mu.Lock()
			results = append(results, result{u, ok, status, refused})
			mu.Unlock()
		}(link)
	}
	wg.Wait()

	broken := 0
	unreachable := 0
	brokenList := make([]string, 0)
	unreachableList := make([]string, 0)
	for _, r := range results {
		switch {
		case r.unreachable:
			unreachable++
			if len(unreachableList) < 5 {
				unreachableList = append(unreachableList, fmt.Sprintf("%s (%s)", r.url, statusNote(r.status)))
			}
		case !r.ok:
			broken++
			if len(brokenList) < 5 {
				brokenList = append(brokenList, fmt.Sprintf("%s (HTTP %d)", r.url, r.status))
			}
		}
	}
	total := len(results)
	det := map[string]string{
		"geprueft":              strconv.Itoa(total),
		"defekt":                joinOrNone(brokenList),
		"nicht_pruefbar":        joinOrNone(unreachableList),
		"nicht_abgerufen":       joinOrNone(skipped),
		"nicht_abgerufen_grund": "Abmelde- und Bestätigungslinks werden bewusst nicht geöffnet, weil ein Aufruf sie auslösen würde.",
	}

	if broken == 0 && unreachable == 0 {
		msg := fmt.Sprintf("Alle %d geprüften Links sind erreichbar.", total)
		if len(skipped) > 0 {
			msg += fmt.Sprintf(" %d Abmelde- oder Bestätigungslink(s) wurden absichtlich nicht geöffnet.", len(skipped))
		}
		return withDetails(pass("broken_links", "Erreichbarkeit der Links", 0.0, msg, ""), det)
	}
	if broken == 0 {
		// Only unreachable ones: nothing was established about the sender's links.
		return withDetails(info("broken_links", "Erreichbarkeit der Links", 0,
			fmt.Sprintf("%d von %d Links ließen sich von hier aus nicht abrufen (Zeitüberschreitung oder Abweisung durch einen Schutzdienst). Das ist kein Beleg für einen defekten Link — im Browser funktionieren solche Adressen meist einwandfrei.", unreachable, total),
			"Kein Handlungsbedarf. Wenn Sie sichergehen möchten, öffnen Sie die betroffenen Adressen einmal selbst im Browser."), det)
	}
	summary := fmt.Sprintf("%d von %d Links antworten mit einem Fehler und sind damit für Empfänger nicht erreichbar.", broken, total)
	if unreachable > 0 {
		summary += fmt.Sprintf(" Weitere %d ließen sich von hier aus nicht abrufen und sind nicht bewertet.", unreachable)
	}
	return withDetails(warn("broken_links", "Erreichbarkeit der Links", -0.4*float64(broken)/float64(total+1),
		summary,
		"Die betroffenen Adressen korrigieren oder aus der Nachricht entfernen. Die genauen Links und ihre Fehlercodes stehen unten in den technischen Details."), det)
}

// actionLinkPattern matches links that do something when opened rather than
// merely showing a page: unsubscribe, opt-out and confirmation links.
var actionLinkPattern = regexp.MustCompile(`(?i)(unsub|un-sub|abmeld|abbestell|optout|opt-out|austrag|confirm|bestaetig|bestätig|double-?opt|verify|activate|aktivier)`)

// isActionLink reports whether opening a link would trigger something.
//
// Checking a newsletter's links used to include its unsubscribe link, and
// outside RFC 8058 those act on a plain GET — the check unsubscribed the very
// address being tested and then reported the link as working.
func isActionLink(u string) bool {
	return actionLinkPattern.MatchString(u)
}

// probeLink performs one request and returns its status code.
func probeLink(ctx context.Context, client *http.Client, method, u string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, method, u, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; sender.report link-check/1.0)")
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

// statusNote turns a probe outcome into something a reader can act on.
func statusNote(status int) string {
	switch status {
	case 0:
		return "keine Antwort oder Zeitüberschreitung"
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Sprintf("HTTP %d – vom Schutzdienst der Zielseite abgewiesen, nicht defekt", status)
	case http.StatusTooManyRequests:
		return "HTTP 429 – Zugriffsgrenze der Zielseite erreicht"
	default:
		return fmt.Sprintf("HTTP %d", status)
	}
}

var (
	// Nur die Schriftgröße null versteckt Text, 0.9em ist gut lesbar.
	hiddenStylePattern = regexp.MustCompile(`(?i)display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(?:\.0+)?(?:px|pt|em|rem|ex|%)?\s*(?:!important\s*)?(?:[;"'}]|$)`)
	displayNonePattern = regexp.MustCompile(`(?i)display\s*:\s*none`)
)

func htmlHeuristics(htmlBody string, hiddenMax int) []model.CheckResult {
	if hiddenMax <= 0 {
		hiddenMax = config.DefaultHiddenHTMLMax
	}
	if strings.TrimSpace(htmlBody) == "" {
		return []model.CheckResult{info("html", "HTML-Analyse", 0.0, "Kein HTML-Body vorhanden.", "")}
	}
	checks := make([]model.CheckResult, 0, 3)
	if len(hiddenStylePattern.FindAllString(htmlBody, -1)) > hiddenMax {
		checks = append(checks, warn("hidden_html", "Versteckte HTML-Elemente", -0.4, "Mehrere versteckte HTML-Elemente erkannt.", "Versteckte Inhalte reduzieren."))
	} else {
		checks = append(checks, pass("hidden_html", "Versteckte HTML-Elemente", 0.1, "Keine auffällige Menge versteckter Elemente.", ""))
	}
	if _, err := html.Parse(strings.NewReader(htmlBody)); err != nil {
		checks = append(checks, warn("html_validity", "HTML-Grundvalidierung", -0.4, "HTML wirkt strukturell fehlerhaft.", "HTML-Template validieren."))
	} else {
		checks = append(checks, pass("html_validity", "HTML-Grundvalidierung", 0.1, "HTML ist parsebar.", ""))
	}
	htmlLowerFull := strings.ToLower(htmlBody)
	switch {
	case strings.Contains(htmlLowerFull, "<script"):
		checks = append(checks, fail("harmful_html", "Schädliche HTML-Elemente", -0.7, "Script-Tags im HTML-Body erkannt – starkes Spam-Signal und in E-Mail-Clients blockiert.", "Alle <script>-Tags aus dem E-Mail-HTML entfernen. JavaScript wird in E-Mail-Clients nicht ausgeführt und signalisiert Spam."))
	case metaRefreshRE.MatchString(htmlBody):
		checks = append(checks, warn("harmful_html", "Schädliche HTML-Elemente", -0.4, "Meta-Refresh-Redirect im HTML erkannt – manche Spam-Filter werten das negativ.", "Meta-Refresh aus dem E-Mail-HTML entfernen."))
	default:
		checks = append(checks, pass("harmful_html", "Schädliche HTML-Elemente", 0.1, "Keine offensichtlichen schädlichen HTML-Elemente erkannt.", ""))
	}
	return checks
}

func subjectHeuristics(subject string) ([]model.CheckResult, []string) {
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return []model.CheckResult{warn("subject", "Betreff", -0.7, "Betreff fehlt.", "Klaren, präzisen Betreff setzen.")}, nil
	}
	checks := []model.CheckResult{pass("subject", "Betreff", 0.1, "Betreff vorhanden.", "")}
	signals := make([]string, 0)
	ex := strings.Count(subject, "!")
	if ex >= 3 {
		checks = append(checks, warn("subject_exclaim", "Betreff-Zeichenstil", -0.4, "Viele Ausrufezeichen im Betreff.", "Weniger reißerische Zeichensetzung verwenden."))
		signals = append(signals, "Betreff mit vielen Ausrufezeichen")
	}
	letters := 0
	upper := 0
	for _, r := range subject {
		if unicode.IsLetter(r) {
			letters++
			if unicode.IsUpper(r) {
				upper++
			}
		}
	}
	if letters > 8 && float64(upper)/float64(letters) > 0.7 {
		checks = append(checks, warn("subject_caps", "Betreff-Großschreibung", -0.5, "Betreff ist überwiegend in Großbuchstaben.", "Gemischte Schreibweise nutzen."))
		signals = append(signals, "All-caps Betreff")
	}
	return checks, signals
}

func headerHeuristics(headers mail.Header) ([]model.CheckResult, []string) {
	checks := make([]model.CheckResult, 0)
	warnings := make([]string, 0)
	dateRaw := headers.Get("Date")
	if dateRaw == "" {
		checks = append(checks, warn("date", "Date-Header", -0.6, "Date-Header fehlt.", "Date-Header korrekt setzen."))
	} else if t, err := mail.ParseDate(dateRaw); err != nil {
		checks = append(checks, warn("date", "Date-Header", -0.5, "Date-Header ist nicht parsebar.", "RFC-kompatibles Datumsformat nutzen."))
	} else {
		delta := time.Since(t)
		if delta < -2*time.Hour || delta > 14*24*time.Hour {
			checks = append(checks, warn("date_skew", "Datumsplausibilität", -0.4, "Date-Header wirkt zeitlich inkonsistent.", "Serverzeit/NTP prüfen."))
			warnings = append(warnings, "Date-Header zeitlich auffällig")
		} else {
			checks = append(checks, pass("date", "Date-Header", 0.1, "Date-Header plausibel.", ""))
		}
	}
	msgID := strings.TrimSpace(firstNonEmpty(headers.Get("Message-Id"), headers.Get("Message-ID")))
	if msgID == "" {
		checks = append(checks, fail("message_id", "Message-ID", -0.8, "Message-ID fehlt.", "Jede Mail mit stabiler Message-ID versenden."))
	} else {
		checks = append(checks, pass("message_id", "Message-ID", 0.1, "Message-ID vorhanden.", ""))
		atIdx := strings.Index(msgID, "@")
		validFmt := strings.HasPrefix(msgID, "<") && strings.HasSuffix(msgID, ">") && atIdx > 1 && atIdx < len(msgID)-1
		if validFmt {
			checks = append(checks, pass("message_id_format", "Message-ID Format", 0.0, "Message-ID hat korrektes RFC-Format (<id@domain>).", ""))
		} else {
			checks = append(checks, warn("message_id_format", "Message-ID Format", -0.3, fmt.Sprintf("Message-ID hat ungültiges Format: %q. Erwartet: <id@domain>.", msgID), "Message-ID im Format <unique-id@domain> erzeugen lassen."))
			warnings = append(warnings, "Ungültiges Message-ID Format")
		}
	}
	subject := strings.TrimSpace(decodeHeaderText(headers.Get("Subject")))
	if subject != "" {
		subjectLower := strings.ToLower(subject)
		replyPrefixes := []string{"re:", "fwd:", "fw:", "aw:", "wg:", "sv:", "vs:", "ynt:", "odp:", "res:", "tr:", "ref:", "enc:"}
		for _, pfx := range replyPrefixes {
			if strings.HasPrefix(subjectLower, pfx) {
				hasThreadHeaders := headers.Get("In-Reply-To") != "" || headers.Get("References") != ""
				if !hasThreadHeaders {
					checks = append(checks, warn("fake_reply", "Fake-Antwort-Präfix", -0.4, fmt.Sprintf("Betreff beginnt mit Antwort-/Weiterleitungspräfix (%q), aber In-Reply-To- und References-Header fehlen.", strings.ToUpper(pfx)), "Re:/Fwd:-Präfix aus dem Betreff entfernen, oder In-Reply-To- und References-Header korrekt setzen."))
					warnings = append(warnings, "Fake-Antwort-Präfix im Betreff")
				}
				break
			}
		}
	}
	fromAddr := strings.ToLower(headers.Get("From"))
	isNoReply := strings.Contains(fromAddr, "noreply") || strings.Contains(fromAddr, "no-reply") ||
		strings.Contains(fromAddr, "donotreply") || strings.Contains(fromAddr, "do-not-reply")
	if isNoReply && strings.TrimSpace(headers.Get("Reply-To")) == "" {
		checks = append(checks, warn("no_reply_reply_to", "Noreply ohne Reply-To", -0.2,
			"From-Adresse ist eine Noreply-Adresse, aber Reply-To fehlt. Antworten landen ins Leere.",
			"Reply-To-Header auf eine funktionierende Adresse setzen, z. B. support@domain.com."))
	}
	return checks, warnings
}

func unicodeObfuscationCheck(text string) (model.CheckResult, string) {
	if text == "" {
		return info("unicode", "Unicode/Obfuscation", 0.0, "Kein Text für Unicode-Heuristik.", ""), ""
	}
	zwCount := strings.Count(text, "\u200b") + strings.Count(text, "\u200c") + strings.Count(text, "\u2060")
	nonASCII := 0
	for _, r := range text {
		if r > unicode.MaxASCII {
			nonASCII++
		}
	}
	if zwCount > 2 {
		return warn("unicode", "Unicode/Obfuscation", -0.6, "Mehrere Zero-Width Zeichen erkannt.", "Versteckte Unicode-Zeichen entfernen."), "Zero-width obfuscation erkannt"
	}
	if nonASCII > 0 && float64(nonASCII)/float64(len([]rune(text))) > 0.6 {
		return info("unicode", "Unicode/Obfuscation", 0.0, "Hoher Unicode-Anteil erkannt (evtl. sprachbedingt).", ""), ""
	}
	return pass("unicode", "Unicode/Obfuscation", 0.1, "Keine offensichtliche Unicode-Obfuscation erkannt.", ""), ""
}

func newsletterHeuristics(headers mail.Header, body parsedBody, mailType string) []model.CheckResult {
	checks := make([]model.CheckResult, 0)

	switch mailType {
	case "personal", "transactional":
		// List-Unsubscribe is irrelevant for these mail types.
		checks = append(checks, na("list_unsub", "List-Unsubscribe", mailType))
		checks = append(checks, na("one_click_unsub", "One-Click-Abmeldung (RFC 8058)", mailType))
		return checks
	case "bulk":
		// Bulk mail MUST have List-Unsubscribe (Gmail/Yahoo requirement since 2024).
		if headers.Get("List-Unsubscribe") == "" {
			checks = append(checks, warn("list_unsub", "List-Unsubscribe", -0.7, "Bulk-Mail erkannt, aber List-Unsubscribe fehlt (Gmail/Yahoo-Anforderung seit 2024).", "List-Unsubscribe Header ergänzen."))
		} else {
			checks = append(checks, pass("list_unsub", "List-Unsubscribe", 0.2, "List-Unsubscribe Header vorhanden.", ""))
		}
		// One-Click Unsubscribe (RFC 8058)
		listUnsub := headers.Get("List-Unsubscribe")
		if listUnsub == "" {
			// list_unsub already penalizes missing header; one_click_unsub is n/a
			checks = append(checks, na("one_click_unsub", "One-Click-Abmeldung (RFC 8058)", "no-list-unsub"))
		} else {
			listUnsubPost := headers.Get("List-Unsubscribe-Post")
			hasPost := strings.Contains(strings.ToLower(listUnsubPost), "list-unsubscribe=one-click")
			// RFC 8058 needs both halves: the Post header *and* an https: URI in
			// List-Unsubscribe for the POST to go to. Checking only the header let
			// a mailto:-only mailing count as fully conformant, while Gmail and
			// Yahoo — the reason to implement RFC 8058 at all — see nothing they
			// can use and treat the sender as if the header were absent.
			hasHTTPS := strings.Contains(strings.ToLower(listUnsub), "https://")
			if hasPost && !hasHTTPS {
				checks = append(checks, warn("one_click_unsub", "One-Click-Abmeldung (RFC 8058)", -0.3,
					"Die Kopfzeile für die Ein-Klick-Abmeldung ist gesetzt, aber im List-Unsubscribe fehlt eine https-Adresse — nur an eine solche kann der Abmeldeklick geschickt werden. In dieser Form bleibt die Ein-Klick-Abmeldung bei Gmail und Yahoo wirkungslos.",
					"Im List-Unsubscribe-Header zusätzlich zur mailto-Adresse eine https-Adresse angeben, die eine Abmeldung per HTTP-POST sofort ausführt — ohne Rückfrage und ohne Anmeldung."))
			} else if hasPost {
				checks = append(checks, pass("one_click_unsub", "One-Click-Abmeldung (RFC 8058)", 0.1, "Ein-Klick-Abmeldung nach RFC 8058 vollständig eingerichtet: Kopfzeile und https-Adresse sind vorhanden.", ""))
			} else {
				checks = append(checks, warn("one_click_unsub", "One-Click-Abmeldung (RFC 8058)", -0.3, "List-Unsubscribe vorhanden, aber One-Click-Abmeldung (RFC 8058) fehlt. Gmail und Yahoo werten Bulk-Sender ab.", "List-Unsubscribe-Post: List-Unsubscribe=One-Click Header ergänzen und eine HTTPS-URL bereitstellen, die sofortige Abmeldung via HTTP-POST ausführt."))
			}
		}
		// Fall through to preheader check below (relevant for bulk/newsletter).
	default:
		// Unknown mail type: fall back to heuristic (body/header hints).
		all := strings.ToLower(body.AllText)
		newsletterHint := strings.Contains(all, "unsubscribe") ||
			strings.Contains(strings.ToLower(headers.Get("Precedence")), "bulk") ||
			strings.TrimSpace(headers.Get("List-Id")) != ""
		if newsletterHint {
			if headers.Get("List-Unsubscribe") == "" {
				checks = append(checks, warn("list_unsub", "List-Unsubscribe", -0.7, "Newsletter-Hinweise vorhanden, aber List-Unsubscribe fehlt.", "List-Unsubscribe Header ergänzen."))
				checks = append(checks, na("one_click_unsub", "One-Click-Abmeldung (RFC 8058)", "no-list-unsub"))
			} else {
				checks = append(checks, pass("list_unsub", "List-Unsubscribe", 0.2, "List-Unsubscribe Header vorhanden.", ""))
				listUnsubPost2 := headers.Get("List-Unsubscribe-Post")
				if strings.Contains(strings.ToLower(listUnsubPost2), "list-unsubscribe=one-click") {
					checks = append(checks, pass("one_click_unsub", "One-Click-Abmeldung (RFC 8058)", 0.1, "List-Unsubscribe-Post One-Click vorhanden (RFC 8058 konform) – maximale Kompatibilität mit Gmail/Yahoo.", ""))
				} else {
					checks = append(checks, warn("one_click_unsub", "One-Click-Abmeldung (RFC 8058)", -0.3, "List-Unsubscribe vorhanden, aber One-Click-Abmeldung (RFC 8058) fehlt. Gmail und Yahoo werten Bulk-Sender ab.", "List-Unsubscribe-Post: List-Unsubscribe=One-Click Header ergänzen und eine HTTPS-URL bereitstellen, die sofortige Abmeldung via HTTP-POST ausführt."))
				}
			}
		}
	}

	htmlLower := strings.ToLower(body.HTML)
	if strings.Contains(htmlLower, "preheader") || displayNonePattern.MatchString(htmlLower) {
		checks = append(checks, info("preheader", "Preheader-Heuristik", 0.0, "Möglicher Preheader erkannt.", ""))
	} else if body.HasHTMLPart {
		checks = append(checks, warn("preheader", "Preheader-Heuristik", -0.2, "Kein klarer Preheader erkennbar.", "Optional kurzen Preheader ergänzen."))
	}
	return checks
}

func rblHeuristics(ctx context.Context, remoteIP string, providers []string) []model.CheckResult {
	if len(providers) == 0 {
		return []model.CheckResult{info("rbl", "DNSBL/RBL", 0.0, "RBL-Pruefung aktiv, aber keine Provider konfiguriert.", "")}
	}
	ip := net.ParseIP(remoteIP)
	if ip == nil || ip.To4() == nil {
		return []model.CheckResult{info("rbl", "DNSBL/RBL", 0.0, "RBL nur für IPv4 geprüft.", "")}
	}
	octets := strings.Split(ip.String(), ".")
	queryIP := fmt.Sprintf("%s.%s.%s.%s", octets[3], octets[2], octets[1], octets[0])
	listed := 0
	// answered counts providers that actually gave a usable answer — including
	// NXDOMAIN, which is how a blocklist says "not listed". Without it, a run in
	// which every provider refused or timed out ended in "not listed" plus a
	// bonus point: a clean bill of health for a check that never happened.
	answered := 0
	listedProviders := make([]string, 0)
	cleanProviders := make([]string, 0, len(providers))
	queryNames := make([]string, 0, len(providers))
	listingResponses := make([]string, 0)
	txtEvidence := make([]string, 0)
	lookupErrors := make([]string, 0)
	delistingSteps := make([]string, 0)
	delistingURLs := make([]string, 0)
	for _, p := range providers {
		provider := strings.TrimSpace(p)
		if provider == "" {
			continue
		}
		meta := rblProviderMeta(provider, remoteIP)
		cleanProviders = append(cleanProviders, fmt.Sprintf("%s (%s)|%s", provider, meta.Name, meta.Description))
		name := queryIP + "." + provider
		queryNames = append(queryNames, name)
		lookupCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		ips, err := net.DefaultResolver.LookupHost(lookupCtx, name)
		cancel()
		if err != nil {
			if dnsErr, ok := err.(*net.DNSError); ok && dnsErr.IsNotFound {
				// NXDOMAIN is this protocol's way of saying "not listed" — a real
				// answer, not a failure.
				answered++
				continue
			}
			lookupErrors = append(lookupErrors, fmt.Sprintf("%s: %v", provider, err))
			continue
		}
		answered++
		if len(ips) > 0 {
			// Query-Verweigerungen (z. B. Spamhaus 127.255.255.254 = Open Resolver)
			// sind kein echtes Listing — als Fehler behandeln, nicht als Treffer.
			if rblQueryRefusal(ips) {
				// A refusal means this provider did not answer the question, so it
				// must not count towards "checked and clean" either.
				answered--
				lookupErrors = append(lookupErrors, fmt.Sprintf("%s: Query verweigert (%s) — Open Resolver oder Rate Limit; kein echtes Listing", provider, strings.Join(ips, ", ")))
				continue
			}
			listed++
			listedProviders = append(listedProviders, fmt.Sprintf("%s (%s)", provider, meta.Name))
			meaning := rblResponseMeaning(provider, ips)
			listingResponses = append(listingResponses, fmt.Sprintf("%s → %s", provider, meaning))
			txtCtx, txtCancel := context.WithTimeout(ctx, 2*time.Second)
			txts, txtErr := net.DefaultResolver.LookupTXT(txtCtx, name)
			txtCancel()
			if txtErr == nil && len(txts) > 0 {
				txtEvidence = append(txtEvidence, provider+" TXT: "+strings.Join(txts, " | "))
			}
			delistingSteps = append(delistingSteps, fmt.Sprintf("%s: %s", provider, meta.Delisting))
			delistingURLs = append(delistingURLs, fmt.Sprintf("%s: %s", provider, meta.DelistURL))
		}
	}
	details := map[string]string{
		"remote_ip":             remoteIP,
		"rbl_query_prefix":      queryIP,
		"checked_providers":     strings.Join(cleanProviders, "\n"),
		"query_names":           strings.Join(queryNames, "\n"),
		"listed_providers":      emptyFallback(strings.Join(listedProviders, "\n"), "none"),
		"listing_responses":     emptyFallback(strings.Join(listingResponses, "\n"), "none"),
		"txt_evidence":          emptyFallback(strings.Join(txtEvidence, "\n"), "none"),
		"lookup_errors":         emptyFallback(strings.Join(lookupErrors, "\n"), "none"),
		"pre_delisting_checks":  rblPreDelistingChecklist(remoteIP),
		"provider_delisting":    emptyFallback(strings.Join(delistingSteps, "\n\n"), "none"),
		"provider_delist_urls":  emptyFallback(strings.Join(delistingURLs, "\n"), "none"),
		"deliverability_impact": rblImpactText(listed),
	}
	if listed > 0 {
		// Being on a blacklist is one of the strongest real-world deliverability
		// killers; scale with the number of lists hit.
		scoreDelta := -1.3
		status := "warn"
		if listed >= 2 {
			scoreDelta = -2.2
			status = "fail"
		}
		if listed >= 3 {
			scoreDelta = -3.0
		}
		summary := fmt.Sprintf("Die Absender-IP %s ist auf %d der geprüften RBL(s) gelistet: %s.", remoteIP, listed, strings.Join(listedProviders, ", "))
		rec := rblListedRecommendation(remoteIP, listedProviders)
		if status == "fail" {
			return []model.CheckResult{withDetails(fail("rbl", "DNSBL/RBL", scoreDelta, summary, rec), details)}
		}
		return []model.CheckResult{withDetails(warn("rbl", "DNSBL/RBL", scoreDelta, summary, rec), details)}
	}
	if answered == 0 {
		return []model.CheckResult{withDetails(info("rbl", "DNSBL/RBL", 0,
			fmt.Sprintf("Die Blocklisten konnten nicht abgefragt werden — keiner der %d Anbieter hat geantwortet. Ob die IP %s gelistet ist, ist damit offen. Das ist kein Hinweis auf ein Problem bei Ihnen: häufig lehnen Blocklisten Anfragen ab, die über öffentliche DNS-Server wie 8.8.8.8 laufen.", len(cleanProviders), remoteIP),
			"Beim Betreiber dieses Prüfservers nachfragen, ob ein eigener DNS-Resolver eingerichtet ist. Ihre eigene Konfiguration ist davon nicht betroffen."), details)}
	}
	summary := fmt.Sprintf("Die Absender-IP %s ist in den konfigurierten RBLs nicht gelistet.", remoteIP)
	if answered < len(cleanProviders) {
		summary = fmt.Sprintf("Die Absender-IP %s ist auf keiner der %d Blocklisten gelistet, die geantwortet haben. %d weitere konnten nicht abgefragt werden.", remoteIP, answered, len(cleanProviders)-answered)
	}
	return []model.CheckResult{withDetails(pass("rbl", "DNSBL/RBL", 0.1, summary, ""), details)}
}

type rblProvider struct {
	Name        string
	Description string // Was die Liste listet und wie sie genutzt wird
	DelistURL   string
	Delisting   string
}

// rblQueryRefusal gibt true zurück wenn die Antwort eine Spamhaus-spezifische
// Fehlermeldung ist (kein echtes Listing, sondern Query-Verweigerung).
func rblQueryRefusal(ips []string) bool {
	for _, ip := range ips {
		// Spamhaus answers anywhere in 127.255.255.0/24 for its error conditions:
		// query refused, open resolver, rate limit exceeded, account blocked.
		// Only two of those were recognised, so the others were counted as hits.
		if strings.HasPrefix(ip, "127.255.255.") {
			return true
		}
		// 127.0.0.1 is a test entry or "query blocked" at several lists, never a
		// real listing. Treating it as one sent senders off to request delisting
		// for something they were never listed on.
		if ip == "127.0.0.1" {
			return true
		}
	}
	return false
}

// rblResponseMeaning übersetzt bekannte DNS-Antwort-IPs in verständlichen Text.
func rblResponseMeaning(provider string, ips []string) string {
	p := strings.ToLower(provider)
	meanings := make([]string, 0, len(ips))
	for _, ip := range ips {
		switch {
		case ip == "127.255.255.254":
			meanings = append(meanings, ip+" (Query verweigert — Open Resolver; kein echtes Listing)")
		case ip == "127.255.255.255":
			meanings = append(meanings, ip+" (Query-Timeout; kein echtes Listing)")
		case strings.Contains(p, "spamhaus") || strings.HasSuffix(p, ".spamhaus.org"):
			switch ip {
			case "127.0.0.2":
				meanings = append(meanings, ip+" → SBL: bekannte Spam-Quelle")
			case "127.0.0.3":
				meanings = append(meanings, ip+" → SBL CSS: Snowshoe-Spam")
			case "127.0.0.4", "127.0.0.5", "127.0.0.6", "127.0.0.7":
				meanings = append(meanings, ip+" → XBL: Exploit/Botnet/kompromittierter Host")
			case "127.0.0.9":
				meanings = append(meanings, ip+" → DROP/EDROP: vollständig blockierter Adressbereich")
			case "127.0.0.10":
				meanings = append(meanings, ip+" → PBL: dynamische/Consumer-IP (ISP-Policy)")
			case "127.0.0.11":
				meanings = append(meanings, ip+" → PBL: dynamische IP (Nutzer-gemeldet)")
			default:
				meanings = append(meanings, ip+" → Spamhaus-Listing (unbekannter Subtyp)")
			}
		case strings.Contains(p, "barracuda"):
			meanings = append(meanings, ip+" → Barracuda BRBL: Spam-Reputationstreffer")
		case strings.Contains(p, "spamcop"):
			meanings = append(meanings, ip+" → SpamCop: von Nutzern gemeldete Spam-IP")
		case strings.Contains(p, "dronebl"):
			switch ip {
			case "127.0.0.3":
				meanings = append(meanings, ip+" → IRC-Drone")
			case "127.0.0.5":
				meanings = append(meanings, ip+" → Bottrap")
			case "127.0.0.6":
				meanings = append(meanings, ip+" → IRC-Spam-Bot")
			case "127.0.0.7":
				meanings = append(meanings, ip+" → HTTP-Proxy (Open Proxy)")
			case "127.0.0.8":
				meanings = append(meanings, ip+" → SOCKS-Proxy (Open Proxy)")
			case "127.0.0.9":
				meanings = append(meanings, ip+" → Proxy-Chain")
			case "127.0.0.13":
				meanings = append(meanings, ip+" → Brute-Force-Angreifer")
			case "127.0.0.14":
				meanings = append(meanings, ip+" → Open Resolver (missbraucht für DDoS)")
			case "127.0.0.17":
				meanings = append(meanings, ip+" → Automatischer E-Mail-Angriff")
			case "127.0.0.255":
				meanings = append(meanings, ip+" → Manuell gelistet")
			default:
				meanings = append(meanings, ip+" → DroneBL-Listing")
			}
		default:
			meanings = append(meanings, ip)
		}
	}
	return strings.Join(meanings, ", ")
}

func rblProviderMeta(provider, remoteIP string) rblProvider {
	p := strings.ToLower(strings.TrimSpace(provider))
	switch p {
	case "zen.spamhaus.org", "sbl.spamhaus.org", "xbl.spamhaus.org", "pbl.spamhaus.org", "sbl-xbl.spamhaus.org", "dbl.spamhaus.org":
		return rblProvider{
			Name:        "Spamhaus",
			Description: "Spamhaus betreibt die weltweit meistgenutzten DNSBLs. ZEN kombiniert SBL (bekannte Spam-Quellen), XBL (Exploits/Botnets) und PBL (Policy-Liste für dynamische IPs). Ein Spamhaus-Listing führt bei Gmail, Outlook, Yahoo und den meisten Enterprise-Gateways direkt zur Ablehnung. Antwort-Codes: 127.0.0.2=SBL, 127.0.0.3=SBL-CSS, 127.0.0.4=XBL, 127.0.0.10/11=PBL. Code 127.255.255.254 bedeutet Query-Verweigerung (kein echtes Listing).",
			DelistURL:   "https://check.spamhaus.org/",
			Delisting:   "Spamhaus Reputation Checker öffnen, IP/Domain prüfen und die angezeigte Liste beachten. Bei SBL muss in der Regel der ISP/Provider das Abuse-Problem bestätigt beheben und die Entfernung anstoßen; bei XBL/CSS erst Malware, Proxy oder kompromittierte Accounts entfernen; bei PBL nur delisten, wenn die IP wirklich ein legitimer Mailserver ist.",
		}
	case "bl.spamcop.net":
		return rblProvider{
			Name:        "SpamCop Blocking List",
			Description: "SpamCop listet IPs, von denen Nutzer aktiv Spam gemeldet haben. Das Listing ist zeitbasiert und läuft automatisch aus, wenn keine neuen Meldungen eingehen. Wird von vielen ISPs und selbst betriebenen Mailservern genutzt. Eher ein Warnsignal als ein hartes Blockierungswerkzeug.",
			DelistURL:   "https://www.spamcop.net/bl.shtml",
			Delisting:   "SpamCop ist zeitbasiert. Es gibt normalerweise kein manuelles Express-Delisting; nach Ende neuer Spam-Reports läuft das Listing automatisch aus. Prüfe SpamCop-Reports, kompromittierte Accounts, offene Relays, infizierte Hosts und fehlgeleitete Bounces.",
		}
	case "b.barracudacentral.org", "bb.barracudacentral.org":
		return rblProvider{
			Name:        "Barracuda Reputation Block List",
			Description: "Barracuda BRBL listet IPs mit schlechter Versandreputation basierend auf Spam-Beschwerden und Spam-Trap-Treffern. Wird von Barracuda-Gateways in Unternehmen weit verbreitet eingesetzt. Ein Listing kann direkte Ablehnungen bei Unternehmensempfängern verursachen. Delisting ist kostenlos über das Webformular möglich.",
			DelistURL:   "https://www.barracudacentral.org/rbl/removal-request",
			Delisting:   "Barracuda Removal Request mit IP, Kontaktadresse, Telefonnummer und nachvollziehbarer Ursache einreichen. Vorher Spamquelle stoppen, Queue prüfen und erklären, was konkret behoben wurde; Mehrfachanfragen ohne neue Informationen vermeiden.",
		}
	case "psbl.surriel.com":
		return rblProvider{
			Name:        "Passive Spam Block List",
			Description: "PSBL ist eine passive Liste — sie listet IPs, die Spam-Traps getroffen haben, ohne aktive Nutzer-Reports. Wird von kleineren Mailservern und einigen ISPs genutzt. Delisting ist self-service. Ein Listing deutet oft auf alte oder gekaufte Empfängerlisten hin.",
			DelistURL:   "https://www.psbl.org/remove",
			Delisting:   "PSBL-Remove-Seite mit der IP nutzen. PSBL listet typischerweise Spamtrap-Treffer; vor Delisting Listenherkunft, Empfängerlisten, kompromittierte Accounts und ungewollte Direktzustellung prüfen. Removal ist self-service, DNS-Propagation kann dauern.",
		}
	case "dnsbl.dronebl.org":
		return rblProvider{
			Name:        "DroneBL",
			Description: "DroneBL listet IPs die als offene Proxies, Botnets, IRC-Dronen oder Angreifer bekannt sind. Wird vor allem in IRC-Netzwerken und von selbst betriebenen Mailservern genutzt. Ein Listing deutet auf kompromittierte Infrastruktur oder Malware-Aktivität hin. Antwort-Codes zeigen den genauen Typ (Proxy, Bot, Brute-Force etc.).",
			DelistURL:   "https://www.dronebl.org/lookup",
			Delisting:   "DroneBL-Lookup ausführen und den dort angezeigten Instruktionen folgen. Häufige Ursachen sind offene Proxies, Botnet-/Malware-Verkehr oder kompromittierte Hosts; diese Ursache muss vor dem Delisting beseitigt sein.",
		}
	case "bl.blocklist.de":
		return rblProvider{
			Name:        "blocklist.de",
			Description: "blocklist.de ist eine deutschsprachige DNSBL die IPs listet, die durch Brute-Force-Angriffe (SSH, FTP, SMTP, HTTP) oder Spam auffällig geworden sind. Daten kommen aus Fail2Ban-Reports von teilnehmenden Servern. Listings laufen automatisch aus, können aber vorzeitig über das Delist-Formular entfernt werden.",
			DelistURL:   "https://www.blocklist.de/en/delist.html?ip=" + url.QueryEscape(remoteIP),
			Delisting:   "blocklist.de delistet Angreifer-IP-Adressen nach Behebung vorzeitig über die Delist-Seite; sonst läuft das Listing typischerweise automatisch aus. Vorher Logins, SSH/FTP/Web-/Mail-Bruteforce, kompromittierte Dienste und Fail2Ban-Meldungen prüfen.",
		}
	case "cbl.abuseat.org":
		return rblProvider{
			Name:        "Composite Blocking List",
			Description: "CBL listet IPs die durch Spam, offene Proxies oder Botnet-Aktivität auffällig geworden sind. Wird von Spamhaus XBL als Datenquelle genutzt — ein CBL-Listing führt daher oft auch zu einem XBL-Listing. Automatisches Delisting nach Behebung der Ursache.",
			DelistURL:   "https://www.abuseat.org/lookup.cgi?ip=" + url.QueryEscape(remoteIP),
			Delisting:   "CBL-Lookup mit der IP öffnen, Ursache lesen und erst nach Beseitigung von Malware, Proxy, Botnet-Verkehr oder kompromittierten SMTP-Zugangsdaten delisten.",
		}
	default:
		return rblProvider{
			Name:        "DNSBL",
			Description: "Diese DNSBL-Liste listet IPs basierend auf eigenem Regelwerk. Prüfe die Dokumentation des Providers für Details zu Listungskriterien und Delisting-Prozess.",
			DelistURL:   "https://" + provider,
			Delisting:   "Provider-Dokumentation der DNSBL öffnen, Listinggrund prüfen, Ursache technisch beheben und erst danach eine Entfernung beantragen. Falls keine Delisting-Seite existiert, Abuse-Kontakt des Providers oder automatische Expiry-Regeln beachten.",
		}
	}
}

func rblPreDelistingChecklist(remoteIP string) string {
	return strings.Join([]string{
		"1. Versand für die IP " + emptyFallback(remoteIP, "<sender-ip>") + " kurz stoppen oder stark drosseln.",
		"2. Mailqueue, Auth-Logs, Bounce-Logs und Webform-/Newsletter-Logs auf Spamwellen prüfen.",
		"3. Kompromittierte Accounts, offene Relays, offene Proxies, Malware und fehlgeleitete Bounces beheben.",
		"4. SPF, DKIM, DMARC, PTR/rDNS und HELO konsistent machen.",
		"5. Erst danach Delisting beim jeweiligen Provider beantragen und die konkrete Behebung dokumentieren.",
	}, "\n")
}

func rblImpactText(listed int) string {
	if listed == 0 {
		return "Keine Listing-Treffer in den konfigurierten RBLs. Das garantiert keine gute Inbox-Platzierung, reduziert aber ein wichtiges Infrastruktur-Risiko."
	}
	if listed == 1 {
		return "Ein einzelnes Listing ist ein Warnsignal. Je nach Liste kann es bei kleineren Providern direkt zu Ablehnungen führen und bei großen Providern die IP-Reputation indirekt belasten."
	}
	return "Mehrere Listings sind ein starkes Reputationsproblem. Vor weiterem Versand sollte die Ursache behoben werden, sonst drohen Ablehnungen, Spamfolder-Platzierung und schnelle Wiederlistings."
}

func rblListedRecommendation(remoteIP string, listedProviders []string) string {
	return fmt.Sprintf("Die IP %s ist gelistet. Beheben Sie zuerst die Ursache, bevor Sie ein Delisting beantragen; sonst wird die IP meist erneut gelistet. Prüfen Sie insbesondere kompromittierte SMTP-Accounts, offene Relay-/Proxy-Konfiguration, infizierte Webanwendungen, Spamtrap-Treffer durch alte Empfängerlisten und fehlgeleitete Bounces. Danach pro gelisteter RBL den Delisting-Link aus den technischen Details nutzen und in der Begründung konkret nennen, was behoben wurde. Betroffene Listen: %s.", emptyFallback(remoteIP, "<sender-ip>"), strings.Join(listedProviders, ", "))
}

func rblGenericRecommendation(remoteIP string) string {
	return fmt.Sprintf("Wenn ein RBL-Listing auftritt: Ursache für IP %s zuerst abstellen, Versand temporär stoppen, Logs und Queue prüfen, dann über die jeweilige Provider-Seite delisten. Ohne behobene Ursache führt Delisting fast immer zu erneutem Listing.", emptyFallback(remoteIP, "<sender-ip>"))
}

// isTimeout meldet, ob ein Netzwerkfehler vom abgelaufenen Zeitlimit kommt.
func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// spamFilterTimedOut ist der Befund, wenn ein Spamfilter zu lange braucht. Er
// zählt keine Punkte, denn über die Nachricht sagt er nichts aus.
func spamFilterTimedOut(id, name, setting string, timeout time.Duration) model.CheckResult {
	return info(id, name, 0.0,
		fmt.Sprintf("%s hat nicht rechtzeitig geantwortet (Zeitlimit %s).", name, config.FormatDuration(timeout)),
		fmt.Sprintf("Die Testmail erneut senden. Tritt das wiederholt auf, erhöht der Betreiber %s.", setting))
}

func spamAssassinHeuristic(ctx context.Context, hostport, raw string, warnRatio float64, timeout time.Duration) model.CheckResult {
	details := map[string]string{"spamd_hostport": hostport}
	if timeout <= 0 {
		timeout = config.DefaultSpamAssassinTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	timedOut := func(err error) model.CheckResult {
		details["error"] = err.Error()
		return withDetails(spamFilterTimedOut("spamassassin", "SpamAssassin", "SPAMASSASSIN_TIMEOUT", timeout), details)
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", hostport)
	if err != nil {
		if isTimeout(err) {
			return timedOut(err)
		}
		details["error"] = err.Error()
		return withDetails(info("spamassassin", "SpamAssassin", 0.0, "SpamAssassin nicht erreichbar.", "Optionalen spamd-Dienst prüfen oder Option deaktivieren."), details)
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)

	req := fmt.Sprintf("REPORT SPAMC/1.5\r\nContent-length: %d\r\n\r\n%s", len(raw), raw)
	if _, err := conn.Write([]byte(req)); err != nil {
		if isTimeout(err) {
			return timedOut(err)
		}
		details["error"] = err.Error()
		return withDetails(info("spamassassin", "SpamAssassin", 0.0, "SpamAssassin Anfrage fehlgeschlagen.", "spamd-Verbindung prüfen."), details)
	}

	resp, err := readLimited(conn, 64*1024)
	if err != nil {
		if isTimeout(err) {
			return timedOut(err)
		}
		details["error"] = err.Error()
		return withDetails(info("spamassassin", "SpamAssassin", 0.0, "SpamAssassin Antwort nicht lesbar.", "Die Testmail erneut senden. Bleibt es dabei, prüft der Betreiber den spamd-Dienst."), details)
	}
	lower := strings.ToLower(string(resp))
	spamLine := ""
	for _, line := range strings.Split(string(resp), "\n") {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "spam:") {
			spamLine = strings.TrimSpace(line)
			break
		}
	}
	details["spam_line"] = emptyFallback(spamLine, "none")
	// Die Regeln, aus denen sich der Wert zusammensetzt, damit der Bericht sagt,
	// was die Punkte auslöst.
	rules := parseSpamAssassinReport(string(resp))
	for _, r := range rules[:min(len(rules), spamAssassinRuleLimit)] {
		details["sym:"+r.Name] = fmt.Sprintf("%+.2f|%s|", r.Score, r.Description)
	}
	details["rule_count"] = strconv.Itoa(len(rules))
	if strings.Contains(lower, "spam: true") {
		return withDetails(fail("spamassassin", "SpamAssassin", -1.6, emptyFallback(spamLine, "SpamAssassin stuft Nachricht als Spam ein."), "SpamAssassin-Regeln/Symbole prüfen und Mailinhalt überarbeiten."), details)
	}
	if spamLine != "" {
		// The yes/no threshold alone hides how close a message came to it. A score
		// of 4.9 against a limit of 5.0 passed silently — yet every receiver runs
		// its own limit, and many are stricter, so that message is spam elsewhere.
		// SPAMASSASSIN_WARN_RATIO says how close counts as close.
		if warnRatio <= 0 {
			warnRatio = defaultSpamAssassinWarnRatio
		}
		if score, limit, ok := parseSpamAssassinScore(spamLine); ok && limit > 0 && score >= limit*warnRatio {
			return withDetails(warn("spamassassin", "SpamAssassin", -0.4,
				fmt.Sprintf("%s — der Wert liegt bei %.1f von %.1f und damit dicht an der Grenze. Diese Grenze setzt jeder Empfänger selbst; viele liegen niedriger, dort gilt diese Nachricht bereits als Spam.", spamLine, score, limit),
				spamAssassinAdvice(rules)), details)
		}
		return withDetails(pass("spamassassin", "SpamAssassin", 0.0, spamLine, ""), details)
	}
	return withDetails(info("spamassassin", "SpamAssassin", 0.0, "SpamAssassin Antwort ohne klassisches Spam-Headerformat erhalten.", ""), details)
}

// defaultSpamAssassinWarnRatio gilt, wenn die Optionen keinen Wert tragen (Tests).
const defaultSpamAssassinWarnRatio = 0.9

// spamAssassinRuleLimit begrenzt die Regeln, die der Bericht einzeln aufführt.
const spamAssassinRuleLimit = 30

var spamAssassinRuleLine = regexp.MustCompile(`^\s*\*?\s*(-?\d+(?:\.\d+)?)\s+([A-Z][A-Z0-9_]+)\s+(.*)$`)

// parseSpamAssassinReport liest die Tabelle „pts rule name description“ aus der
// REPORT-Antwort von spamd. Die Regeln kommen nach Gewicht sortiert zurück, die
// mit dem größten Betrag zuerst. Mehrzeilige Beschreibungen werden zusammengefügt.
func parseSpamAssassinReport(resp string) []rspamdSymbol {
	var rules []rspamdSymbol
	inTable := false
	for _, line := range strings.Split(strings.ReplaceAll(resp, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if !inTable {
			if strings.HasPrefix(trimmed, "pts") && strings.Contains(trimmed, "rule name") {
				inTable = true
			}
			continue
		}
		if trimmed == "" || strings.HasPrefix(trimmed, "---") {
			continue
		}
		if m := spamAssassinRuleLine.FindStringSubmatch(line); m != nil {
			score, _ := strconv.ParseFloat(m[1], 64)
			rules = append(rules, rspamdSymbol{Name: m[2], Score: score, Description: strings.TrimSpace(m[3])})
			continue
		}
		if n := len(rules); n > 0 && (strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")) {
			rules[n-1].Description = strings.TrimSpace(rules[n-1].Description + " " + trimmed)
		}
	}
	sort.SliceStable(rules, func(i, j int) bool {
		ai, aj := math.Abs(rules[i].Score), math.Abs(rules[j].Score)
		if ai != aj {
			return ai > aj
		}
		return rules[i].Name < rules[j].Name
	})
	return rules
}

// spamAssassinAdvice nennt als Empfehlung die Regeln, die am meisten Punkte
// geben. Ohne lesbare Regeln bleibt der allgemeine Hinweis.
func spamAssassinAdvice(rules []rspamdSymbol) string {
	var top []string
	for _, r := range rules {
		if r.Score >= 0.5 && len(top) < 3 {
			top = append(top, fmt.Sprintf("%s (%+.1f)", r.Name, r.Score))
		}
	}
	if len(top) == 0 {
		return "Die Regeln stehen in der Tabelle unter diesem Befund. Meist helfen: weniger Bilder im Verhältnis zum Text, keine Wörter in Großbuchstaben, keine verkürzten Links und ein sauberer Plaintext-Teil."
	}
	return "Die meisten Punkte kommen von " + strings.Join(top, ", ") + ". Die Beschreibung jeder Regel steht in der Tabelle unter diesem Befund; wer sie behebt, senkt den Wert. Jede Regel lässt sich unter https://spamassassin.apache.org/tests_3_4_x.html nachschlagen."
}

type rspamdCheckResult struct {
	Score         float64                    `json:"score"`
	RequiredScore float64                    `json:"required_score"`
	Action        string                     `json:"action"`
	Symbols       map[string]json.RawMessage `json:"symbols"`
}

// rspamdEnvelopeHeaders übergibt Rspamd die Daten der SMTP-Sitzung. Ohne sie
// kennt Rspamd weder die sendende IP noch Absender und Empfänger des Umschlags
// und kann SPF, DNS-Blocklisten und die Zuordnung der Authentifizierung nicht
// bewerten (Symbole wie AUTH_NA).
func rspamdEnvelopeHeaders(m model.Message) map[string]string {
	out := map[string]string{}
	if ip := strings.TrimSpace(m.RemoteIP); net.ParseIP(ip) != nil {
		out["IP"] = ip
	}
	if v := strings.TrimSpace(m.HELO); v != "" {
		out["Helo"] = v
	}
	if v := strings.TrimSpace(m.SMTPFrom); v != "" {
		out["From"] = v
	}
	if v := strings.TrimSpace(m.RCPTTo); v != "" {
		out["Rcpt"] = v
	}
	return out
}

func rspamdHeuristic(ctx context.Context, endpointURL, password string, msg model.Message, timeout time.Duration) model.CheckResult {
	if timeout <= 0 {
		timeout = config.DefaultRspamdTimeout
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpointURL, bytes.NewBufferString(msg.RawSource))
	if err != nil {
		return info("rspamd", "Rspamd", 0.0, "Die Anfrage an Rspamd ließ sich nicht aufbauen.", "Der Betreiber prüft RSPAMD_URL.")
	}
	req.Header.Set("Content-Type", "message/rfc822")
	for k, v := range rspamdEnvelopeHeaders(msg) {
		req.Header.Set(k, v)
	}
	if strings.TrimSpace(password) != "" {
		req.Header.Set("Password", password)
	}

	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(req)
	if err != nil {
		if isTimeout(err) {
			return spamFilterTimedOut("rspamd", "Rspamd", "RSPAMD_TIMEOUT", timeout)
		}
		return info("rspamd", "Rspamd", 0.0, "Rspamd ist nicht erreichbar.", "Der Betreiber prüft den Rspamd-Dienst oder schaltet ENABLE_RSPAMD ab.")
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	if isTimeout(err) {
		return spamFilterTimedOut("rspamd", "Rspamd", "RSPAMD_TIMEOUT", timeout)
	}

	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return info("rspamd", "Rspamd", 0.0, "Rspamd hat den Zugriff abgelehnt.", "Der Betreiber setzt das richtige RSPAMD_PASSWORD oder passt die Freigabe des Controllers an.")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return info("rspamd", "Rspamd", 0.0, fmt.Sprintf("Rspamd hat mit HTTP-Status %d geantwortet.", resp.StatusCode), "Der Betreiber prüft den Rspamd-Endpunkt in RSPAMD_URL.")
	}

	var parsed rspamdCheckResult
	if err := json.Unmarshal(body, &parsed); err != nil {
		return info("rspamd", "Rspamd", 0.0, "Die Antwort von Rspamd ist nicht lesbar.", "Der Betreiber prüft, ob RSPAMD_URL auf den Endpunkt checkv2 zeigt.")
	}

	action := strings.ToLower(strings.TrimSpace(parsed.Action))
	topSymbols := topRspamdSymbols(parsed.Symbols, 4) // kept for suggestion generation
	allSyms := allRspamdSymbols(parsed.Symbols)

	actionDisplay := emptyFallback(action, "unknown")
	summary := fmt.Sprintf("Score %.2f / %.2f · Aktion: %s · %d Symbole analysiert",
		parsed.Score, parsed.RequiredScore, actionDisplay, len(parsed.Symbols))
	suggestion := rspamdSuggestionFor(topSymbols, action)

	details := map[string]string{
		"action":         actionDisplay,
		"score":          fmt.Sprintf("%.2f", parsed.Score),
		"required_score": fmt.Sprintf("%.2f", parsed.RequiredScore),
		"symbol_count":   strconv.Itoa(len(parsed.Symbols)),
	}
	// Add top symbols (by absolute weight) for structured display in the UI.
	// Value format: "<score>|<description>|<explanation>" — both the Go template
	// and the client-side decrypted renderer split on "|" and use these parts.
	maxSyms := 15
	if len(allSyms) < maxSyms {
		maxSyms = len(allSyms)
	}
	for _, s := range allSyms[:maxSyms] {
		details["sym:"+s.Name] = fmt.Sprintf("%+.2f|%s|%s", s.Score, s.Description, rspamdSymbolExplain(s.Name))
	}

	switch action {
	case "reject":
		return withDetails(fail("rspamd", "Rspamd", -2.2, summary, suggestion), details)
	case "soft reject":
		return withDetails(fail("rspamd", "Rspamd", -1.5, summary, suggestion), details)
	case "add header", "rewrite subject", "greylist":
		return withDetails(warn("rspamd", "Rspamd", -0.8, summary, suggestion), details)
	case "no action":
		return withDetails(pass("rspamd", "Rspamd", 0.0, summary, ""), details)
	default:
		if parsed.RequiredScore > 0 && parsed.Score >= parsed.RequiredScore {
			return withDetails(warn("rspamd", "Rspamd", -0.8, summary, suggestion), details)
		}
		return withDetails(info("rspamd", "Rspamd", 0.0, summary, ""), details)
	}
}

type rspamdSymbol struct {
	Name        string
	Score       float64
	Description string
}

func topRspamdSymbols(raw map[string]json.RawMessage, n int) []rspamdSymbol {
	symbols := make([]rspamdSymbol, 0, len(raw))
	for name, payload := range raw {
		score, desc := parseRspamdSymbolPayload(payload)
		if score <= 0 {
			continue
		}
		symbols = append(symbols, rspamdSymbol{Name: name, Score: score, Description: desc})
	}
	sort.SliceStable(symbols, func(i, j int) bool {
		if symbols[i].Score == symbols[j].Score {
			return symbols[i].Name < symbols[j].Name
		}
		return symbols[i].Score > symbols[j].Score
	})
	if n > 0 && len(symbols) > n {
		return symbols[:n]
	}
	return symbols
}

// allRspamdSymbols returns every symbol sorted by absolute score descending,
// so the most impactful entries (positive spam signals and negative ham signals)
// appear first regardless of direction.
func allRspamdSymbols(raw map[string]json.RawMessage) []rspamdSymbol {
	symbols := make([]rspamdSymbol, 0, len(raw))
	for name, payload := range raw {
		score, desc := parseRspamdSymbolPayload(payload)
		symbols = append(symbols, rspamdSymbol{Name: name, Score: score, Description: desc})
	}
	sort.SliceStable(symbols, func(i, j int) bool {
		ai, aj := symbols[i].Score, symbols[j].Score
		if ai < 0 {
			ai = -ai
		}
		if aj < 0 {
			aj = -aj
		}
		if ai != aj {
			return ai > aj
		}
		return symbols[i].Name < symbols[j].Name
	})
	return symbols
}

func parseRspamdSymbolPayload(payload json.RawMessage) (float64, string) {
	var typed struct {
		Score       float64 `json:"score"`
		Description string  `json:"description"`
	}
	if err := json.Unmarshal(payload, &typed); err == nil {
		return typed.Score, strings.TrimSpace(typed.Description)
	}

	var generic map[string]any
	if err := json.Unmarshal(payload, &generic); err != nil {
		return 0, ""
	}
	score := anyNumberToFloat(generic["score"])
	desc := ""
	if d, ok := generic["description"]; ok {
		desc = strings.TrimSpace(fmt.Sprintf("%v", d))
	}
	return score, desc
}

func anyNumberToFloat(v any) float64 {
	switch t := v.(type) {
	case float64:
		return t
	case float32:
		return float64(t)
	case int:
		return float64(t)
	case int64:
		return float64(t)
	case json.Number:
		f, _ := t.Float64()
		return f
	case string:
		f, _ := strconv.ParseFloat(t, 64)
		return f
	default:
		return 0
	}
}

func rspamdSuggestionFor(symbols []rspamdSymbol, action string) string {
	parts := make([]string, 0, 4)
	if action == "reject" || action == "soft reject" {
		parts = append(parts, "Message was rejected by Rspamd; fix the highest positive symbols first.")
	}
	for _, s := range symbols {
		name := strings.ToUpper(s.Name)
		switch {
		case strings.Contains(name, "SPF"):
			parts = append(parts, "Fix SPF for the envelope sender and align with visible From.")
		case strings.Contains(name, "DKIM"):
			parts = append(parts, "Ensure DKIM signatures validate for this sending stream.")
		case strings.Contains(name, "DMARC"):
			parts = append(parts, "Align DMARC with SPF or DKIM pass for the From domain.")
		case strings.Contains(name, "URL"), strings.Contains(name, "PHISH"):
			parts = append(parts, "Review links; remove suspicious redirects/shorteners and limit tracking parameters.")
		case strings.Contains(name, "MIME"), strings.Contains(name, "HTML"):
			parts = append(parts, "Simplify MIME/HTML structure and avoid hidden/deceptive markup.")
		case strings.Contains(name, "RBL"), strings.Contains(name, "DNSBL"):
			parts = append(parts, "Check sender IP reputation and remove DNSBL/RBL listings.")
		}
		if len(parts) >= 4 {
			break
		}
	}
	if len(parts) == 0 {
		return "Inspect Rspamd symbol details and adjust auth, content, and link hygiene."
	}
	return strings.Join(dedupeSorted(parts), " ")
}

func domainFromDKIM(sig string) string {
	sig = strings.ToLower(sig)
	return extractTagValue(sig, "d")
}

func extractTagValue(v, key string) string {
	for _, token := range strings.Split(v, ";") {
		token = strings.TrimSpace(token)
		if strings.HasPrefix(token, key+"=") {
			return strings.TrimSpace(strings.TrimPrefix(token, key+"="))
		}
	}
	return ""
}

func emptyFallback(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

func dedupeSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	m := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, v := range in {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if _, ok := m[v]; ok {
			continue
		}
		m[v] = struct{}{}
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func readLimited(r interface{ Read([]byte) (int, error) }, limit int64) ([]byte, error) {
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 1024), int(limit))
	var b strings.Builder
	for s.Scan() {
		line := s.Text()
		if int64(b.Len()+len(line)+1) > limit {
			break
		}
		b.WriteString(line)
		b.WriteByte('\n')
	}
	if err := s.Err(); err != nil {
		return nil, err
	}
	return []byte(b.String()), nil
}

// rspamdSymbolExplain returns a German admin-facing explanation for a Rspamd
// symbol. Prefix matching handles symbol families (e.g. DMARC_POLICY_*).
func rspamdSymbolExplain(name string) string {
	// Exact matches first.
	switch name {
	// ── Authentication ───────────────────────────────────────────────────────
	case "DMARC_POLICY_ALLOW", "DMARC_POLICY_ALLOW_WITH_FAILURES":
		return "DMARC-Prüfung bestanden. SPF oder DKIM ist aligned mit der sichtbaren From-Domain. → Positiv: Kein Handlungsbedarf."
	case "DMARC_POLICY_REJECT":
		return "DMARC-Policy ist 'reject' und die Mail scheitert am DMARC-Check. → Kritisch: Empfänger-Server wird die Mail ablehnen. SPF und DKIM prüfen, sicherstellen dass mindestens einer aligned besteht."
	case "DMARC_POLICY_QUARANTINE":
		return "DMARC-Policy ist 'quarantine' und die Mail schlägt den Check fehl. → Hoch: Mail landet wahrscheinlich im Spam-Ordner. SPF/DKIM-Alignment korrigieren, DMARC-Policy erst auf 'none' mit Reporting testen."
	case "DMARC_POLICY_SOFTFAIL":
		return "DMARC ergibt Soft Fail: Authentifizierung ist nicht vollständig aligned. → Mittel: Bei strengen Providern negative Auswirkung. Alignment von SPF (Envelope-From) oder DKIM (d=-Tag) zur sichtbaren From-Domain prüfen."
	case "DMARC_NA":
		return "Kein DMARC-Record für die From-Domain. DMARC ist nicht konfiguriert. → Hoch: Die Domain kann von Dritten für Phishing/Spoofing missbraucht werden. Mindestens _dmarc.<domain> TXT mit p=none einrichten und Reporting aktivieren."
	case "R_DKIM_ALLOW", "DKIM_ALLOW":
		return "DKIM-Signatur vorhanden und gültig. Privater Schlüssel stimmt mit dem DNS-Record überein. → Positiv: Kein Handlungsbedarf; prüfen ob d=-Domain auch zur From-Domain passt (Alignment)."
	case "R_DKIM_REJECT", "DKIM_REJECT":
		return "DKIM-Signatur ungültig oder manipuliert. Verifizierung fehlgeschlagen. → Kritisch: Mail verliert Vertrauensbonus, DMARC kann scheitern. Mögliche Ursachen: Mail nach dem Signieren verändert, falscher Selector, abgelaufener DNS-Key. Selector und DNS-Record prüfen."
	case "R_DKIM_TEMPFAIL", "DKIM_TEMPFAIL":
		return "DKIM-Prüfung temporär fehlgeschlagen (DNS-Timeout bei der Schlüsselabfrage). → Gering: Kein dauerhaftes Problem, aber kein Vertrauensbonus für diese Zustellung. DNS-Erreichbarkeit des Signing-Selectors prüfen."
	case "R_DKIM_NA", "DKIM_NA":
		return "Keine DKIM-Signatur in der Mail. DKIM ist am Absender-MTA nicht konfiguriert. → Hoch: Ohne DKIM kann DMARC nur über SPF bestehen; viele Provider werten fehlende DKIM-Signatur negativ. DKIM-Signing im ausgehenden MTA (Postfix: OpenDKIM/Rspamd, Exim: built-in) aktivieren."
	case "R_SPF_ALLOW", "SPF_ALLOW":
		return "SPF-Prüfung bestanden. Die sendende IP ist im SPF-Record der Envelope-From-Domain autorisiert. → Positiv: Kein Handlungsbedarf; sicherstellen dass SPF-Domain auch zur From-Domain passt (Alignment für DMARC)."
	case "R_SPF_FAIL", "SPF_FAIL":
		return "SPF Hard Fail. Die sendende IP ist explizit nicht autorisiert (-all im SPF-Record). → Kritisch: Empfänger sollten diese Mail ablehnen. Entweder die IP zum SPF-Record hinzufügen oder den MTA so konfigurieren, dass er über eine autorisierte IP sendet."
	case "R_SPF_SOFTFAIL", "SPF_SOFTFAIL":
		return "SPF Soft Fail (~all). Die sendende IP ist nicht autorisiert, aber keine harte Ablehnung. → Mittel: Wird oft als Warnung behandelt, erhöht Spam-Score. Sendende IP in den SPF-Record aufnehmen (include:, ip4:, ip6:)."
	case "R_SPF_NEUTRAL", "SPF_NEUTRAL":
		return "SPF Neutral (? Qualifier). Der Record trifft keine Aussage über diese IP. → Gering: Kein positiver oder negativer Einfluss auf DMARC. SPF-Record so anpassen, dass autorisierte IPs explizit erlaubt sind."
	case "R_SPF_NA", "SPF_NA":
		return "Kein SPF-Record für die Envelope-From-Domain. SPF ist nicht konfiguriert. → Hoch: Ohne SPF verliert die Domain Vertrauenspunkte und DMARC kann SPF nicht nutzen. TXT-Record v=spf1 auf der Envelope-From-Domain setzen."
	case "R_SPF_DNSFAIL", "SPF_DNSFAIL":
		return "SPF-Prüfung wegen DNS-Fehler nicht abgeschlossen. → Gering bis mittel: Temporäres Problem; bei Wiederholung DNS-Erreichbarkeit und SPF-Record-Syntax prüfen (zu viele DNS-Lookups, >10, können SPF brechen)."
	case "ARC_ALLOW":
		return "ARC-Chain (Authenticated Received Chain) ist gültig. → Positiv: Weitergeleitete Mail mit intaktem Auth-Nachweis; hilft Empfängern korrekte Bewertung trotz Weiterleitung. Kein Handlungsbedarf."
	case "ARC_INVALID":
		return "ARC-Chain vorhanden, aber ungültig. → Mittel: Mögliche Manipulation nach Weiterleitung oder fehlerhafter ARC-Seal. Weiterleitenden Mailserver prüfen."
	case "ARC_NA":
		return "Keine ARC-Header. Mail wurde nicht weitergeleitet oder ARC nicht genutzt. → Neutral für direkt versendete Mails. Bei Weiterleitungs-Problemen: ARC im weiterleitenden Mailserver aktivieren."

	// ── DNSBL / IP-Reputation ────────────────────────────────────────────────
	case "RCVD_IN_DNSWL_NONE":
		return "IP steht auf keiner DNSWL-Whitelist. Kein Vertrauensbonus. → Neutral: Normal für neue oder kleine Sender. Mit der Zeit durch konsistentes sauberes Versenden Reputation aufbauen."
	case "RCVD_IN_DNSWL_LOW":
		return "IP auf DNSWL als Low-Trust gelistet. Geringe positive Reputation. → Leicht positiv: Zeigt, dass die IP als legitimer Sender bekannt ist."
	case "RCVD_IN_DNSWL_MED":
		return "IP auf DNSWL als Medium-Trust gelistet (z. B. bekannte Mailinglisten-Server). → Positiv: Gute Reputation; kein Handlungsbedarf."
	case "RCVD_IN_DNSWL_HI":
		return "IP auf DNSWL als High-Trust gelistet (große Provider wie Gmail, Outlook, Fastmail). → Sehr positiv: Beste erreichbare Whitelist-Kategorie; kein Handlungsbedarf."
	case "RCVD_IN_MSPIKE_H2":
		return "IP hat gute Reputation in der Mimecast/MSPIKE-Datenbank (Level H2). → Positiv: Kein Handlungsbedarf."
	case "RCVD_IN_MSPIKE_H3", "RCVD_IN_MSPIKE_H4", "RCVD_IN_MSPIKE_H5":
		return "IP hat sehr gute Reputation in der Mimecast/MSPIKE-Datenbank. → Sehr positiv: Kein Handlungsbedarf."
	case "RCVD_IN_MSPIKE_L4", "RCVD_IN_MSPIKE_L5":
		return "IP hat schlechte Reputation in der Mimecast/MSPIKE-Datenbank. → Hoch: Spam-Risiko erhöht. Ursache für schlechte Reputation finden (Spam-Beschwerden, abrupte Volumenänderungen) und beheben; Delisting unter https://www.barracudacentral.org/ beantragen."
	case "RCVD_IN_SBL", "RCVD_IN_SBL_CSS":
		return "IP auf Spamhaus SBL (Spam Block List) gelistet – direkt mit Spam-Quellen assoziiert. → Kritisch: Führt bei den meisten großen Providern zur direkten Ablehnung. Ursache stoppen (offenes Relay, Malware, Spam-Kampagne), dann Delisting unter https://check.spamhaus.org/ beantragen."
	case "RCVD_IN_XBL":
		return "IP auf Spamhaus XBL (Exploits Block List) gelistet – Botnet, Proxy oder kompromittierter Host. → Kritisch: System auf Malware/Botnet prüfen, Ports scannen, Passwörter ändern. Erst nach Bereinigung Delisting unter https://check.spamhaus.org/ beantragen."
	case "RCVD_IN_PBL":
		return "IP auf Spamhaus PBL (Policy Block List) gelistet – typischerweise dynamische/Consumer-IP ohne Mailserver-Berechtigung. → Hoch: E-Mail sollte über einen dedizierten Mailserver mit statischer IP gesendet werden; Consumer-IPs sind für direkten Mailversand nicht geeignet."
	case "RCVD_IN_ZEN":
		return "IP auf Spamhaus ZEN gelistet (kombinierte SBL/XBL/PBL-Datenbank). → Kritisch: Schwerwiegendes Spam-Signal; führt bei fast allen Providern zur Ablehnung. Zuerst prüfen welche Subliste zutrifft (SBL/XBL/PBL), dann gezielt beheben und Delisting beantragen."
	case "RCVD_IN_RP_CERTIFIED":
		return "IP ist Return Path Certified – seriöse ESPs mit strengen Versandstandards. → Positiv: Kein Handlungsbedarf; Vorteil durch bessere Posteingang-Platzierung bei Unterstützern."

	// ── Header-Vollständigkeit ───────────────────────────────────────────────
	case "MISSING_DATE":
		return "Kein Date-Header. RFC 5322 schreibt ihn vor. → Hoch: Deutet auf fehlkonfigurierten MTA hin; erhöht Spam-Score deutlich. MTA so konfigurieren, dass er Date-Header automatisch setzt."
	case "MISSING_FROM":
		return "Kein From-Header. RFC-Pflichtfeld. → Kritisch: Ohne From-Header wird die Mail von praktisch allen Filtern abgelehnt. Versandsoftware prüfen."
	case "MISSING_MID", "MISSING_MESSAGE_ID":
		return "Keine Message-ID. RFC-Pflichtfeld. → Hoch: Beeinträchtigt Threading in Mailclients und erhöht Spam-Score. MTA so konfigurieren, dass er eine eindeutige Message-ID erzeugt (Format: <uuid@domain>)."
	case "MISSING_MIME_VERSION":
		return "Kein MIME-Version-Header. Bei HTML-Mails Pflicht. → Mittel: Deutet auf schlechte MIME-Konstruktion hin; Header 'MIME-Version: 1.0' zur Mail hinzufügen."
	case "MISSING_SUBJECT":
		return "Kein Subject-Header. → Hoch: Erhöht Spam-Score deutlich; kein legitimer MTA lässt den Betreff weg. Betreff im Mailtemplate oder MTA-Konfiguration setzt den Subject-Header."
	case "MISSING_TO":
		return "Kein To-Header. RFC-Pflicht. → Hoch: Das Fehlen weist auf Massenversand ohne korrekten Envelope hin; To-Header in der Mail setzen."
	case "INVALID_DATE":
		return "Date-Header-Datum ist ungültig oder liegt stark in Vergangenheit/Zukunft. → Mittel: Serverzeit prüfen (NTP), MTA-Konfiguration für Date-Header kontrollieren."
	case "DATE_IN_FUTURE":
		return "Datum liegt in der Zukunft. → Mittel: Falsch gestellte Serverzeit oder manipulierter Header. NTP-Synchronisation prüfen."
	case "DATE_IN_PAST":
		return "Datum liegt weit in der Vergangenheit. → Mittel: Falsch gestellte Serverzeit oder lange Queue-Verzögerung. NTP und Mail-Queue-Status prüfen."

	// ── MIME / Struktur ──────────────────────────────────────────────────────
	case "MIME_HTML_ONLY":
		return "Mail enthält nur HTML ohne text/plain-Alternative. → Mittel: Erhöht Spam-Score; Plaintext-Part empfohlen. Mailtemplate so anpassen, dass multipart/alternative mit text/plain und text/html gesendet wird."
	case "MIME_GOOD":
		return "MIME-Struktur korrekt (multipart/alternative mit text/plain und text/html). → Positiv: Kein Handlungsbedarf."
	case "MIME_HTML_NO_TEXT":
		return "HTML-Part vorhanden, aber kein lesbarer Textinhalt extrahierbar. → Mittel: Möglicherweise bild-lastiger Aufbau; mehr sichtbaren Text in den HTML-Part aufnehmen."
	case "MIME_BAD_UNICODE":
		return "Ungültige Unicode-Zeichen im Inhalt. → Mittel: Kann auf Encoding-Fehler oder Obfuskation hinweisen. Charset-Deklaration und Encoding-Konvertierung im Mailtemplate prüfen."
	case "MIME_BASE64_TEXT":
		return "Textteil ist base64-kodiert. Ungewöhnlich. → Gering bis mittel: Einige Filter bewerten base64-kodierten Plaintext negativ. Textteil als quoted-printable oder plain-text senden."
	case "MIME_CHARSET_UNICODE":
		return "Unicode-Charset (UTF-8/UTF-16) verwendet. → Neutral: UTF-8 ist empfohlen; Charset korrekt im Content-Type angeben."

	// ── URLs / Links ─────────────────────────────────────────────────────────
	case "HAS_ONLY_HTML_PART":
		return "Nur HTML-Part, kein Plaintext. → Mittel: Häufiges Muster bei Marketing-Mails; Filter bewerten es negativ. Immer einen text/plain-Part mitschicken."
	case "HTTP_REDIRECTOR":
		return "Link führt über einen HTTP-Redirector. → Mittel bis hoch: Verschleiert das eigentliche Ziel; Spam-Signal. Direkte HTTPS-URLs oder eigene Tracking-Domain verwenden."
	case "R_SUSPICIOUS_URL":
		return "Verdächtige URL erkannt – Muster ähnelt bekannten Phishing- oder Spam-Domains. → Hoch: Alle Links im Mailtemplate auf verdächtige Domains oder Muster prüfen."
	case "URIBL_BLOCKED":
		return "URL-Abfrage durch URIBL geblockt (Abfrage-Limit erreicht). → Neutral: Kein aussagekräftiger Befund; auf eigenen Rspamd-Servern eigene URIBL-API-Keys konfigurieren."
	case "URIBL_SBL":
		return "URL-Domain auf Spamhaus SBL gelistet. → Kritisch: Direkte Spam-Assoziation der verlinkten Domain. Die betroffene Domain aus dem Mailtemplate entfernen oder eine saubere Domain verwenden."
	case "URIBL_ZEN_URIBL":
		return "URL-Domain auf Spamhaus ZEN URIBL gelistet. → Kritisch: Stark mit Spam assoziierte Domain. Verlinkte Domain prüfen und ersetzen."
	case "SURBL_ABUSE":
		return "URL-Domain auf SURBL Abuse-Liste. → Kritisch: Domain ist für Phishing oder Spam bekannt. Verlinkte Domain ersetzen; ggf. eigene Domain auf SURBL prüfen und Delisting beantragen."
	case "SURBL_MULTI":
		return "URL-Domain auf SURBL gelistet. → Hoch: Kombinations-Check mehrerer SURBL-Listen; verlinkte Domain prüfen und ggf. ersetzen."

	// ── Absender / Envelope ──────────────────────────────────────────────────
	case "FROM_HAS_DN":
		return "From enthält einen Anzeigenamen (Display Name). → Neutral bis positiv: Normal für legitime Mails. Mismatch zwischen Anzeigename und Adresse ist aber ein Phishing-Signal; beides konsistent halten."
	case "FROM_NEQ_ENVFROM":
		return "Header-From und Envelope-From (MAIL FROM) stimmen nicht überein. → Mittel: Kann legitim sein (ESP-Bounce-Domain), erhöht aber Spam-Score. Bounce-Domain als Subdomain der From-Domain konfigurieren um SPF-Alignment zu erhalten."
	case "TO_MATCH_ENVRCPT_ALL":
		return "Alle To-Adressen stimmen mit dem Envelope-Rcpt überein. → Positiv: Saubere Konfiguration; kein Handlungsbedarf."
	case "TO_MATCH_ENVRCPT_SOME":
		return "Nur ein Teil der To-Adressen stimmt mit dem Envelope überein. → Gering: Möglicherweise BCC-Versand oder fehlkonfiguriert. Nur wenn Score negativ: Envelope-Empfänger mit To-Header abstimmen."
	case "TO_DN_EQ_ADDR_FROM":
		return "Anzeigename im To-Header stimmt mit der From-Adresse überein. → Gering: Ungewöhnlich, aber selten problematisch."
	case "REPLYTO_DN_EQ_FROM_DN":
		return "Reply-To hat denselben Anzeigenamen wie From. → Neutral: Harmlos wenn intentional."
	case "FORGED_SENDER":
		return "Absender-Domain ist wahrscheinlich gefälscht. → Kritisch: Starkes Phishing-Signal; führt oft zur direkten Ablehnung. SPF, DKIM und DMARC korrekt konfigurieren; die eigene Domain nicht in From-Adressen verwenden ohne korrekte Authentifizierung."
	case "FROM_EXCESS_BASE64":
		return "From-Header ist unnötig base64-kodiert. → Mittel: Verschleierungs-Taktik oder Encoder-Fehler. From-Header als plain ASCII oder RFC 2047 encoded-word bei Sonderzeichen senden."

	// ── Reputation / Scoring ─────────────────────────────────────────────────
	case "BAYES_HAM":
		return "Bayes-Klassifikator stuft die Mail als legitim (Ham) ein. Inhalt ähnelt bekannten Non-Spam-Mails. → Positiv: Kein Handlungsbedarf; gut trainierter Bayes-Filter ist ein starkes positives Signal."
	case "BAYES_SPAM":
		return "Bayes-Klassifikator stuft die Mail als Spam ein. Inhalt ähnelt bekannten Spam-Mustern. → Hoch: Inhalt, Formulierungen und Struktur der Mail überprüfen. Spam-typische Phrasen ('Jetzt klicken!', 'Angebot nur heute', etc.) vermeiden."
	case "NEURAL_HAM":
		return "KI-Modell (neuronales Netz) klassifiziert die Mail als legitim. → Positiv: Starkes positives Signal von Rspamd's ML-Klassifikator; kein Handlungsbedarf."
	case "NEURAL_SPAM":
		return "KI-Modell (neuronales Netz) klassifiziert die Mail als Spam. → Hoch: Der ML-Klassifikator hat strukturelle oder inhaltliche Ähnlichkeit mit Spam erkannt. Inhalt, HTML-Struktur und Formulierungen überarbeiten."

	// ── Sonstiges ────────────────────────────────────────────────────────────
	case "ONCE_RECEIVED":
		return "Nur ein Received-Header. Mail direkt zugestellt ohne Zwischenhop. → Neutral bis positiv für einfache Infrastruktur; unüblich für komplexe Unternehmensinfrastruktur."
	case "TWO_RECEIVED":
		return "Genau zwei Received-Header. Typisch bei direktem Versand über einen Relayhost. → Neutral: Kein Handlungsbedarf."
	case "MULTIPLE_RECEIVED":
		return "Viele Received-Header. Lange Routing-Kette. → Neutral bei komplexer Infrastruktur; bei unerwartet vielen Hops Mail-Queue und Relay-Konfiguration prüfen, um Loops auszuschließen."
	case "HELO_LOCALHOST":
		return "HELO/EHLO ist 'localhost' oder ähnlich. → Kritisch: Fehlkonfigurierter MTA; fast alle Filter werten das stark negativ. myhostname in Postfix oder primary_hostname in Exim auf den echten FQDN des Servers setzen."
	case "HELO_NUMERIC":
		return "HELO/EHLO ist eine IP-Adresse statt eines Hostnamens. → Hoch: RFC-widrig; FQDN des Mailservers als HELO-Name konfigurieren."
	case "HELO_NORES_IP_1", "HELO_NORES_IP_2":
		return "HELO-Name löst nicht zur sendenden IP auf (kein Forward-confirmed rDNS). → Hoch: PTR-Record für die sendende IP beim Hosting-Provider setzen und sicherstellen, dass der A-Record des HELO-Namens auf dieselbe IP zeigt."
	case "RCPT_COUNT_ONE":
		return "Genau ein Empfänger. → Positiv für transaktionale Mails: Kein Handlungsbedarf."
	case "MX_INVALID":
		return "MX-Record der Absender-Domain ist ungültig oder nicht auflösbar. → Mittel: Bounces können nicht zugestellt werden; MX-Record und DNS-Auflösung prüfen."
	case "MX_MISSING":
		return "Kein MX-Record für die Absender-Domain. Bounce-Delivery nicht möglich. → Mittel: MX-Record setzen damit Bounces und DMARC-Reports zugestellt werden können."
	case "MAILLIST":
		return "Mail zeigt Merkmale einer Mailinglisten-Nachricht (List-* Header). → Neutral: ARC bei Weiterleitungen wichtig damit Auth-Ergebnisse erhalten bleiben."
	case "DMARC_DNSFAIL":
		return "DMARC-Abfrage wegen DNS-Fehler nicht abgeschlossen. → Gering: Temporäres Problem; bei Wiederholung _dmarc-DNS-Record und Nameserver prüfen."
	}

	// Prefix matching für Familien ohne exakten Match.
	switch {
	case strings.HasPrefix(name, "DMARC_"):
		return "DMARC-bezogenes Signal. Prüft das Alignment von SPF/DKIM mit der sichtbaren From-Domain. → DMARC-Record unter _dmarc.<domain> prüfen und sicherstellen, dass SPF oder DKIM aligned besteht."
	case strings.HasPrefix(name, "R_DKIM_") || strings.HasPrefix(name, "DKIM_"):
		return "DKIM-Signal. Betrifft die kryptografische Signatur der Mail. → DKIM-Selector, DNS-Key-Record und Signaturkonfiguration im MTA prüfen."
	case strings.HasPrefix(name, "R_SPF_") || strings.HasPrefix(name, "SPF_"):
		return "SPF-Signal. Prüft ob die sendende IP im DNS-Record der Absender-Domain autorisiert ist. → SPF-Record (v=spf1 ...) auf der Envelope-From-Domain prüfen und die sendende IP aufnehmen."
	case strings.HasPrefix(name, "RCVD_IN_"):
		return "IP-Reputationscheck (DNSBL/Whitelist). Die sendende IP wird gegen eine externe Liste geprüft. → IP unter https://multirbl.valli.org/ prüfen; bei negativen Listings Ursache beheben und Delisting beantragen."
	case strings.HasPrefix(name, "URIBL_") || strings.HasPrefix(name, "SURBL_"):
		return "URL-Blacklist-Treffer. Eine verlinkte Domain ist auf einer Spam- oder Phishing-Liste gelistet. → Alle Links im Mailtemplate prüfen; betroffene Domain unter https://mxtoolbox.com/blacklists.aspx prüfen."
	case strings.HasPrefix(name, "BAYES_"):
		return "Bayes-Klassifikator. Bewertet den Inhalt statistisch anhand erlernter Spam-/Ham-Muster. → Bei BAYES_SPAM: Formulierungen, Struktur und Inhalt der Mail überprüfen; Spam-typische Phrasen vermeiden."
	case strings.HasPrefix(name, "NEURAL_"):
		return "Neuronales Netz. KI-basierte Klassifikation des Mail-Inhalts. → Bei NEURAL_SPAM: Inhalt und HTML-Struktur überarbeiten; signifikante Änderungen sind oft nötig."
	case strings.HasPrefix(name, "FUZZY_"):
		return "Fuzzy-Hash-Treffer. Inhalt ähnelt einer bekannten Spam-Mail in der Datenbank. → Mail-Inhalt und Template deutlich überarbeiten; Wiederverwendung von Spam-Mustern vermeiden."
	case strings.HasPrefix(name, "MISSING_"):
		return "Pflicht-Header fehlt. RFC 5322 schreibt diesen Header vor. → MTA oder Versandsoftware so konfigurieren, dass alle RFC-Pflicht-Header (Date, From, Message-ID, MIME-Version) gesetzt werden."
	case strings.HasPrefix(name, "HELO_"):
		return "HELO/EHLO-Signal. Betrifft den Hostnamen, mit dem sich der sendende MTA vorstellt. → myhostname (Postfix) / primary_hostname (Exim) auf den echten FQDN des Servers setzen; PTR-Record muss übereinstimmen."
	case strings.HasPrefix(name, "MX_"):
		return "MX-Record-Check. Prüft ob die Absender-Domain korrekte Empfangsserver konfiguriert hat. → MX-Record für die Domain setzen und sicherstellen, dass er korrekt auflöst."
	case strings.HasPrefix(name, "ARC_"):
		return "ARC (Authenticated Received Chain). Bewahrt Auth-Ergebnisse über Weiterleitungen hinweg. → Relevant bei Mail-Weiterleitungen; weiterleitenden Mailserver mit ARC-Unterstützung konfigurieren."
	case strings.HasPrefix(name, "MIME_"):
		return "MIME-Struktur-Signal. Betrifft den technischen Aufbau der Nachricht (Multipart, Encoding, Charset). → multipart/alternative mit text/plain und text/html verwenden; Charset-Angabe und Boundaries prüfen."
	case strings.HasPrefix(name, "FROM_") || strings.HasPrefix(name, "TO_") || strings.HasPrefix(name, "REPLYTO_"):
		return "Absender/Empfänger-Signal. Prüft Konsistenz und Vertrauenswürdigkeit der Adress-Header. → From, Reply-To und Envelope-From konsistent und zur eigenen Domain passend konfigurieren."
	}
	return ""
}
