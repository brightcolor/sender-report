package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"sort"
	"strings"
	"time"

	"github.com/emersion/go-msgauth/dkim"
	"github.com/emersion/go-msgauth/dmarc"

	"github.com/brightcolor/sender-report/internal/analyzer"
	"github.com/brightcolor/sender-report/internal/config"
	"github.com/brightcolor/sender-report/internal/dnsfallback"
	"github.com/brightcolor/sender-report/internal/smtp"
)

// authDNS bündelt die DNS-Abfragen der Empfangsprüfung, damit Tests eigene
// Antworten liefern.
type authDNS interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
	LookupIP(ctx context.Context, network, host string) ([]net.IP, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupAddr(ctx context.Context, addr string) ([]string, error)
}

var (
	authResolver authDNS = net.DefaultResolver
	lookupTXT            = dnsfallback.LookupTXT
)

type authResults struct {
	SPFResult  string
	SPFDomain  string
	SPFDetail  string
	DKIMResult string
	DKIMDomain string
	// DKIMExtraDomains sind weitere Domains mit gültiger Signatur.
	DKIMExtraDomains []string
	DKIMDetail       string
	DMARCResult      string
	FromDomain       string
	DMARCDetail      string
}

func enrichWithReceiverAuthHeaders(ctx context.Context, cfg config.Config, rm smtp.ReceivedMail, raw string) string {
	res := evaluateAuthResults(ctx, rm, raw)
	authHeader := buildAuthenticationResultsHeader(cfg.SMTPDomain, res)
	receivedSPF := buildReceivedSPFHeader(cfg.SMTPDomain, rm, res.SPFResult)
	detailHeaders := []string{
		buildReturnPathHeader(rm.MailFrom),
		receivedHeaderFor(ctx, cfg, rm),
		authHeader,
		receivedSPF,
		"X-Sender-Report-SPF-Detail: " + safeAuthValue(emptyFallback(res.SPFDetail, "none")),
		"X-Sender-Report-DKIM-Detail: " + safeAuthValue(emptyFallback(res.DKIMDetail, "none")),
		"X-Sender-Report-DMARC-Detail: " + safeAuthValue(emptyFallback(res.DMARCDetail, "none")),
	}
	return prependHeaders(raw, detailHeaders)
}

// buildReturnPathHeader hält den Envelope-Absender fest, wie es die letzte
// Zustellung tut (RFC 5321 §4.4). Der leere Absender erscheint als <>.
func buildReturnPathHeader(mailFrom string) string {
	path := strings.Map(func(r rune) rune {
		if r < ' ' || r == 0x7f || r == '<' || r == '>' {
			return -1
		}
		return r
	}, mailFrom)
	return "Return-Path: <" + path + ">"
}

func evaluateAuthResults(ctx context.Context, rm smtp.ReceivedMail, raw string) authResults {
	out := authResults{
		SPFResult:   "none",
		DKIMResult:  "none",
		DMARCResult: "none",
	}

	ip := net.ParseIP(strings.TrimSpace(rm.RemoteIP))
	spfRes, spfDomain, spfDetail := evaluateSPF(ctx, ip, rm.HELO, rm.MailFrom)
	out.SPFResult = spfRes
	out.SPFDomain = spfDomain
	out.SPFDetail = spfDetail

	dkimRes, dkimDomain, passed, dkimDetail := evaluateDKIM(ctx, raw)
	out.DKIMResult = dkimRes
	out.DKIMDomain = dkimDomain
	out.DKIMDetail = dkimDetail
	out.FromDomain = fromDomain(raw)
	if len(passed) > 0 {
		passed = alignedFirst(passed, out.FromDomain)
		out.DKIMDomain, out.DKIMExtraDomains = passed[0], passed[1:]
	}

	out.DMARCResult, out.DMARCDetail = evaluateDMARC(ctx, out.FromDomain, out.SPFResult, out.SPFDomain, out.DKIMResult, passed)

	return out
}

// alignedFirst stellt die Domain nach vorn, die am besten zur From-Domain passt:
// gleich, dann dieselbe Organisation, dann die übrigen in ihrer Reihenfolge.
func alignedFirst(domains []string, from string) []string {
	rank := func(d string) int {
		switch {
		case strings.EqualFold(d, from):
			return 0
		case analyzer.RelaxedAligned(d, from):
			return 1
		}
		return 2
	}
	out := append([]string(nil), domains...)
	sort.SliceStable(out, func(i, j int) bool { return rank(out[i]) < rank(out[j]) })
	return out
}

func buildAuthenticationResultsHeader(authServID string, res authResults) string {
	if strings.TrimSpace(authServID) == "" {
		authServID = "sender-report.local"
	}
	spfDomain := safeAuthValue(emptyFallback(res.SPFDomain, "unknown"))
	dkimDomain := safeAuthValue(emptyFallback(res.DKIMDomain, "unknown"))
	fromDomain := safeAuthValue(emptyFallback(res.FromDomain, "unknown"))

	extra := ""
	for _, d := range res.DKIMExtraDomains {
		extra += "; dkim=pass header.d=" + safeAuthValue(d)
	}

	line := fmt.Sprintf(
		"Authentication-Results: %s; spf=%s smtp.mailfrom=%s; dkim=%s header.d=%s%s; dmarc=%s header.from=%s",
		authServID,
		safeAuthValue(res.SPFResult),
		spfDomain,
		safeAuthValue(res.DKIMResult),
		dkimDomain,
		extra,
		safeAuthValue(res.DMARCResult),
		fromDomain,
	)
	return line
}

// buildReceivedHeader writes the Received: line RFC 5321 §4.4 makes the duty of
// the *receiving* server — which, for a test message, is this one.
//
// It was missing, and the report then failed the sender for its absence with
// "the transport path must contain Received headers". A message delivered
// straight to this server, which is the normal case for a test, legitimately
// arrives with none: swaks, a script using smtplib, any MTA going directly to
// the MX. The sender could not have fixed that — the header was ours to write.
//
// Writing it also makes the TLS state of the delivery a fact rather than
// something guessed out of other people's Received lines.
//
// The peer reads "<helo> (<rdns> [<ip>])", or "<helo> ([<ip>])" without a
// confirmed reverse name, and the semicolon stands in front of the date.
func buildReceivedHeader(receiver string, rm smtp.ReceivedMail, rdns string) string {
	if strings.TrimSpace(receiver) == "" {
		receiver = "sender-report.local"
	}
	proto := "ESMTP"
	if rm.TLS {
		proto = "ESMTPS"
	}
	helo := safeAuthValue(emptyFallback(rm.HELO, "unknown"))
	peer := "[" + safeAuthValue(emptyFallback(rm.RemoteIP, "unknown")) + "]"
	if rdns != "" {
		peer = rdns + " " + peer
	}
	for_ := ""
	if r := strings.TrimSpace(rm.RcptTo); r != "" {
		for_ = "\r\n\tfor <" + safeAuthValue(r) + ">"
	}
	return fmt.Sprintf("Received: from %s (%s)\r\n\tby %s with %s%s;\r\n\t%s",
		helo, peer, safeAuthValue(receiver), proto, for_, time.Now().UTC().Format(time.RFC1123Z))
}

func buildReceivedSPFHeader(receiver string, rm smtp.ReceivedMail, spfResult string) string {
	return fmt.Sprintf(
		"Received-SPF: %s client-ip=%s; envelope-from=%s; helo=%s; receiver=%s",
		safeAuthValue(spfResult),
		safeAuthValue(rm.RemoteIP),
		safeAuthValue(emptyFallback(rm.MailFrom, "<>")),
		safeAuthValue(emptyFallback(rm.HELO, "unknown")),
		safeAuthValue(emptyFallback(receiver, "sender-report.local")),
	)
}

func prependHeaders(raw string, extra []string) string {
	norm := strings.ReplaceAll(raw, "\r\n", "\n")
	parts := strings.SplitN(norm, "\n\n", 2)
	headerPart := ""
	bodyPart := ""
	if len(parts) > 0 {
		headerPart = parts[0]
	}
	if len(parts) == 2 {
		bodyPart = parts[1]
	}

	all := make([]string, 0, len(extra)+1)
	for _, h := range extra {
		// Die Kopfzeilen kommen mit CRLF an (buildReceivedHeader faltet so). Ohne
		// diese Angleichung macht das abschließende Ersetzen aus CRLF ein CR CR LF.
		h = strings.TrimSpace(strings.ReplaceAll(h, "\r\n", "\n"))
		if h != "" {
			all = append(all, h)
		}
	}
	if strings.TrimSpace(headerPart) != "" {
		all = append(all, headerPart)
	}

	joined := strings.Join(all, "\n")
	if bodyPart != "" {
		joined += "\n\n" + bodyPart
	} else {
		joined += "\n\n"
	}
	return strings.ReplaceAll(joined, "\n", "\r\n")
}

func safeAuthValue(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return "unknown"
	}
	v = strings.ReplaceAll(v, ";", "")
	v = strings.ReplaceAll(v, "\r", "")
	v = strings.ReplaceAll(v, "\n", "")
	return v
}

func fromDomain(raw string) string {
	msg, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		return ""
	}
	from := strings.TrimSpace(msg.Header.Get("From"))
	if from == "" {
		return ""
	}
	addr, err := mail.ParseAddress(from)
	if err != nil {
		return extractDomain(from)
	}
	return extractDomain(addr.Address)
}

// evaluateDKIM prüft alle Signaturen. passed nennt jede Domain mit gültiger
// Signatur, denn für DMARC genügt eine passende unter ihnen.
func evaluateDKIM(ctx context.Context, raw string) (result, domain string, passed []string, detail string) {
	verifs, err := dkim.VerifyWithOptions(strings.NewReader(raw), &dkim.VerifyOptions{
		LookupTXT: func(name string) ([]string, error) { return lookupTXT(ctx, name) },
	})
	if len(verifs) == 0 {
		if err != nil {
			switch {
			case dkim.IsTempFail(err):
				return "temperror", "", nil, err.Error()
			case dkim.IsPermFail(err):
				return "permerror", "", nil, err.Error()
			default:
				return "fail", "", nil, err.Error()
			}
		}
		return "none", "", nil, "no signature"
	}

	chunks := make([]string, 0, len(verifs))
	seen := map[string]bool{}
	for _, v := range verifs {
		if v == nil {
			continue
		}
		if v.Err == nil {
			chunks = append(chunks, fmt.Sprintf("%s=pass", emptyFallback(v.Domain, "unknown")))
			if d := strings.ToLower(strings.TrimSpace(v.Domain)); d != "" && !seen[d] {
				seen[d] = true
				passed = append(passed, d)
			}
		} else {
			chunks = append(chunks, fmt.Sprintf("%s=%s", emptyFallback(v.Domain, "unknown"), v.Err.Error()))
		}
	}
	if len(passed) > 0 {
		return "pass", passed[0], passed, strings.Join(chunks, ", ")
	}
	for _, v := range verifs {
		if v == nil || v.Err == nil {
			continue
		}
		if dkim.IsTempFail(v.Err) {
			return "temperror", strings.ToLower(strings.TrimSpace(v.Domain)), nil, strings.Join(chunks, ", ")
		}
	}
	for _, v := range verifs {
		if v == nil || v.Err == nil {
			continue
		}
		if dkim.IsPermFail(v.Err) {
			return "permerror", strings.ToLower(strings.TrimSpace(v.Domain)), nil, strings.Join(chunks, ", ")
		}
	}
	for _, v := range verifs {
		if v != nil {
			return "fail", strings.ToLower(strings.TrimSpace(v.Domain)), nil, strings.Join(chunks, ", ")
		}
	}
	return "fail", "", nil, strings.Join(chunks, ", ")
}

func evaluateDMARC(ctx context.Context, fromDomain, spfResult, spfDomain, dkimResult string, dkimDomains []string) (string, string) {
	if strings.TrimSpace(fromDomain) == "" {
		return "none", "missing from domain"
	}
	rec, policy, err := lookupDMARC(ctx, fromDomain)
	if err != nil {
		switch {
		case errors.Is(err, dmarc.ErrNoPolicy):
			return "none", "no policy"
		case dmarc.IsTempFail(err):
			return "temperror", err.Error()
		default:
			return "permerror", err.Error()
		}
	}

	spfAligned := false
	if spfResult == "pass" {
		spfAligned = domainAligned(spfDomain, fromDomain, rec.SPFAlignment == dmarc.AlignmentStrict)
	}
	dkimAligned := false
	if dkimResult == "pass" {
		for _, d := range dkimDomains {
			dkimAligned = dkimAligned || domainAligned(d, fromDomain, rec.DKIMAlignment == dmarc.AlignmentStrict)
		}
	}
	detail := fmt.Sprintf("policy=%s spf_aligned=%t dkim_aligned=%t adkim=%s aspf=%s", policy, spfAligned, dkimAligned, rec.DKIMAlignment, rec.SPFAlignment)
	if spfAligned || dkimAligned {
		return "pass", detail
	}
	return "fail", detail
}

// lookupDMARC sucht den Eintrag der From-Domain und danach den der
// Organisationsdomain (RFC 7489 §6.6.3). Für eine Subdomain gilt dann sp=.
func lookupDMARC(ctx context.Context, fromDomain string) (*dmarc.Record, dmarc.Policy, error) {
	options := &dmarc.LookupOptions{
		LookupTXT: func(domain string) ([]string, error) { return lookupTXT(ctx, domain) },
	}
	rec, err := dmarc.LookupWithOptions(fromDomain, options)
	if err == nil {
		return rec, rec.Policy, nil
	}
	org := analyzer.RegistrableDomain(fromDomain)
	if !errors.Is(err, dmarc.ErrNoPolicy) || org == "" || strings.EqualFold(org, fromDomain) {
		return nil, "", err
	}
	rec, err = dmarc.LookupWithOptions(org, options)
	if err != nil {
		return nil, "", err
	}
	if rec.SubdomainPolicy != "" {
		return rec, rec.SubdomainPolicy, nil
	}
	return rec, rec.Policy, nil
}

func domainAligned(authDomain, fromDomain string, strict bool) bool {
	authDomain = strings.ToLower(strings.TrimSpace(authDomain))
	fromDomain = strings.ToLower(strings.TrimSpace(fromDomain))
	if authDomain == "" || fromDomain == "" {
		return false
	}
	if strict {
		return authDomain == fromDomain
	}
	return authDomain == fromDomain || analyzer.RelaxedAligned(authDomain, fromDomain)
}

func evaluateSPF(ctx context.Context, remoteIP net.IP, helo, envelopeFrom string) (result, domain string, detail string) {
	domain = extractDomain(envelopeFrom)
	if domain == "" {
		domain = strings.ToLower(strings.TrimSpace(helo))
	}
	if domain == "" || remoteIP == nil {
		return "none", domain, "missing sender domain or remote ip"
	}
	// Ohne Envelope-Absender gilt postmaster@<HELO> (RFC 7208 §2.4).
	sender := strings.ToLower(strings.Trim(strings.TrimSpace(envelopeFrom), "<>"))
	if extractDomain(sender) == "" {
		sender = "postmaster@" + domain
	}
	session := &spfSession{ip: remoteIP, sender: sender, helo: strings.TrimSpace(helo), seen: map[string]struct{}{}}
	res, matchedBy := session.checkDomain(ctx, domain, 0)
	detail = fmt.Sprintf("domain=%s mechanism=%s", domain, emptyFallback(matchedBy, "none"))
	return res, domain, detail
}

// spfLookupBudget is the RFC 7208 §4.6.4 limit on DNS-querying mechanisms per
// SPF evaluation. It is a property of the whole evaluation, not of one nesting
// level, which is why it lives in a counter passed down rather than in depth.
const spfLookupBudget = 10

// spfSession hält die Werte, die für die ganze Auswertung gelten.
type spfSession struct {
	ip      net.IP
	sender  string
	helo    string
	seen    map[string]struct{}
	lookups int
}

func (s *spfSession) checkDomain(ctx context.Context, domain string, depth int) (string, string) {
	if depth > 10 {
		return "permerror", "depth-limit"
	}
	domain = strings.ToLower(strings.TrimSpace(domain))
	if domain == "" {
		return "none", "empty-domain"
	}
	if _, ok := s.seen[domain]; ok {
		return "permerror", "loop-detected"
	}
	s.seen[domain] = struct{}{}
	defer delete(s.seen, domain)

	record, recErr := lookupSPFRecord(ctx, domain)
	if recErr == "none" {
		return "none", "no-record"
	}
	if recErr == "temperror" {
		return "temperror", "dns-temporary-error"
	}
	if recErr == "permerror" {
		return "permerror", "multiple-records"
	}

	tokens := strings.Fields(record)
	if len(tokens) == 0 {
		return "none", "empty-record"
	}

	redirect := ""
	for _, tok := range tokens[1:] {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if strings.HasPrefix(strings.ToLower(tok), "redirect=") {
			redirect = strings.TrimSpace(strings.SplitN(tok, "=", 2)[1])
			continue
		}
		if strings.HasPrefix(strings.ToLower(tok), "exp=") {
			continue
		}
		// Unbekannte Modifier werden übergangen. Ein "=" hinter dem Namen kann
		// auch ein Trennzeichen in einem Makro sein.
		if spfModifier.MatchString(tok) {
			continue
		}

		qualifier := byte('+')
		if strings.ContainsRune("+-~?", rune(tok[0])) {
			qualifier = tok[0]
			tok = tok[1:]
		}
		matched, errRes := s.match(ctx, domain, tok, depth)
		if errRes != "" {
			return errRes, nameOrToken(tok)
		}
		if matched {
			return qualifierToResult(qualifier), nameOrToken(tok)
		}
	}

	if redirect != "" {
		// redirect= counts against the same budget (RFC 7208 §4.6.4).
		s.lookups++
		if s.lookups > spfLookupBudget {
			return "permerror", "lookup-limit"
		}
		target, ok := s.expand(redirect, domain)
		if !ok {
			return "permerror", "redirect"
		}
		res, mech := s.checkDomain(ctx, target, depth+1)
		if mech == "" {
			mech = "redirect"
		}
		return res, "redirect->" + mech
	}
	return "neutral", "default-neutral"
}

func lookupSPFRecord(ctx context.Context, domain string) (record string, status string) {
	txts, err := lookupTXT(ctx, domain)
	if err != nil {
		if dnsErr, ok := err.(*net.DNSError); ok && dnsErr.IsNotFound {
			return "", "none"
		}
		return "", "temperror"
	}
	matchCount := 0
	for _, rec := range txts {
		rec = strings.TrimSpace(rec)
		if strings.HasPrefix(strings.ToLower(rec), "v=spf1") {
			matchCount++
			record = rec
		}
	}
	if matchCount > 1 {
		return "", "permerror"
	}
	if record != "" {
		return record, ""
	}
	return "", "none"
}

func (s *spfSession) match(ctx context.Context, currentDomain, mechanism string, depth int) (bool, string) {
	remoteIP := s.ip
	name, value, cidr4, cidr6, ok := parseSPFMechanism(mechanism)
	if !ok {
		return false, "permerror"
	}

	// RFC 7208 §4.6.4: include, a, mx, ptr and exists each cost one DNS lookup,
	// and at most ten are allowed across the whole evaluation. Receivers enforce
	// this, so a record that exceeds it fails in the real world — while this
	// evaluator, which bounded only nesting depth, happily followed a long flat
	// chain of includes and reported a pass.
	switch name {
	case "include", "a", "mx", "ptr", "exists":
		s.lookups++
		if s.lookups > spfLookupBudget {
			return false, "permerror"
		}
		expanded, ok := s.expand(value, currentDomain)
		if !ok {
			return false, "permerror"
		}
		value = expanded
	}

	switch name {
	case "all":
		return true, ""
	case "include":
		if value == "" {
			return false, "permerror"
		}
		res, _ := s.checkDomain(ctx, value, depth+1)
		if res == "pass" {
			return true, ""
		}
		if res == "temperror" || res == "permerror" {
			return false, res
		}
		return false, ""
	case "ip4", "ip6":
		return ipMatchesCIDR(remoteIP, net.ParseIP(value), cidr4, cidr6), ""
	case "a":
		target := value
		if target == "" {
			target = currentDomain
		}
		return hostResolvesToIP(ctx, target, remoteIP, cidr4, cidr6)
	case "mx":
		target := value
		if target == "" {
			target = currentDomain
		}
		return mxResolvesToIP(ctx, target, remoteIP, cidr4, cidr6)
	case "exists":
		target := value
		if target == "" {
			target = currentDomain
		}
		// RFC 7208 §5.7: exists fragt nach A-Einträgen, auch bei IPv6-Absendern.
		ips, err := authResolver.LookupIP(ctx, "ip4", target)
		if err != nil {
			// IsTemporary alone misses timeouts and non-DNSError failures, both of
			// which are lookup failures rather than an absent record.
			if analyzer.DNSLookupFailed(err) {
				return false, "temperror"
			}
			return false, ""
		}
		return len(ips) > 0, ""
	case "ptr":
		// RFC 7208 §5.5: without a value the mechanism uses the current domain.
		// Leaving it empty made the suffix comparison below trivially true for
		// every PTR name, so `v=spf1 mx ptr -all` authorised every IP on the
		// internet — the exact opposite of what such a record is meant to say.
		target := strings.ToLower(strings.TrimSpace(value))
		if target == "" {
			target = strings.ToLower(strings.TrimSpace(currentDomain))
		}
		if target == "" {
			return false, ""
		}
		ptrs, err := authResolver.LookupAddr(ctx, remoteIP.String())
		if err != nil {
			if analyzer.DNSLookupFailed(err) {
				return false, "temperror"
			}
			return false, ""
		}
		for _, host := range ptrs {
			host = strings.TrimSuffix(strings.ToLower(host), ".")
			if !ptrNameUnderDomain(host, target) {
				continue
			}
			// RFC 7208 §5.5 requires the PTR name to resolve back to the
			// connecting IP; without that check anyone who controls the reverse
			// zone of their own address could claim any domain.
			if matched, errRes := hostResolvesToIP(ctx, host, remoteIP, 32, 128); matched {
				return true, ""
			} else if errRes != "" {
				return false, errRes
			}
		}
		return false, ""
	default:
		return false, ""
	}
}

// ptrNameUnderDomain reports whether a reverse-DNS name belongs to a domain:
// it must be the domain itself or a subdomain of it, on a label boundary.
//
// Two bugs lived in the plain suffix comparison this replaces. With an empty
// domain it was trivially true for every name, so `v=spf1 mx ptr -all`
// authorised the entire internet. And without the boundary, "notexample.org"
// counted as belonging to "example.org" — anyone could register a name ending
// in someone else's domain and pass their ptr mechanism.
func ptrNameUnderDomain(host, domain string) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if host == "" || domain == "" {
		return false
	}
	return host == domain || strings.HasSuffix(host, "."+domain)
}

// hostResolvesToIP reports whether host resolves to an address matching
// remoteIP. The second return value is "temperror" when the lookup could not be
// answered at all: RFC 7208 §4.4 requires SPF evaluation to stop there instead
// of treating the mechanism as "no match". Without it a resolver outage lets a
// trailing `-all` turn a perfectly correct record into a hard fail.
func hostResolvesToIP(ctx context.Context, host string, remoteIP net.IP, cidr4, cidr6 int) (bool, string) {
	addrs, err := authResolver.LookupIPAddr(ctx, host)
	if err != nil {
		if analyzer.DNSLookupFailed(err) {
			return false, "temperror"
		}
		return false, ""
	}
	for _, a := range addrs {
		if ipMatchesCIDR(remoteIP, a.IP, cidr4, cidr6) {
			return true, ""
		}
	}
	return false, ""
}

// mxResolvesToIP reports whether any MX host of domain resolves to remoteIP.
// Like hostResolvesToIP it surfaces "temperror" for a lookup that failed —
// both for the MX query itself and for the address lookup of each MX host.
func mxResolvesToIP(ctx context.Context, domain string, remoteIP net.IP, cidr4, cidr6 int) (bool, string) {
	mxs, err := authResolver.LookupMX(ctx, domain)
	if err != nil {
		if analyzer.DNSLookupFailed(err) {
			return false, "temperror"
		}
		return false, ""
	}
	sort.SliceStable(mxs, func(i, j int) bool {
		return mxs[i].Pref < mxs[j].Pref
	})
	// A failed lookup for one MX host is remembered but does not stop the loop:
	// another host may still match. Only if none matches does the failure decide
	// the outcome — otherwise a single unreachable MX would mask a valid match.
	deferred := ""
	for _, mx := range mxs {
		host := strings.TrimSuffix(mx.Host, ".")
		matched, errRes := hostResolvesToIP(ctx, host, remoteIP, cidr4, cidr6)
		if matched {
			return true, ""
		}
		if errRes != "" {
			deferred = errRes
		}
	}
	return false, deferred
}

func qualifierToResult(q byte) string {
	switch q {
	case '+':
		return "pass"
	case '-':
		return "fail"
	case '~':
		return "softfail"
	case '?':
		return "neutral"
	default:
		return "neutral"
	}
}

func extractDomain(v string) string {
	v = strings.TrimSpace(strings.Trim(v, "<>"))
	if v == "" {
		return ""
	}
	at := strings.LastIndex(v, "@")
	if at < 0 || at+1 >= len(v) {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(v[at+1:]))
}

func nameOrToken(token string) string {
	token = strings.TrimSpace(token)
	if token == "" {
		return ""
	}
	if strings.ContainsRune("+-~?", rune(token[0])) {
		token = token[1:]
	}
	if i := strings.Index(token, ":"); i >= 0 {
		return strings.ToLower(strings.TrimSpace(token[:i]))
	}
	return strings.ToLower(token)
}

func emptyFallback(v, fallback string) string {
	if strings.TrimSpace(v) == "" {
		return fallback
	}
	return v
}

// stripReceiverHeaders entfernt die Kopfzeilen, die dieser Server beim Empfang
// vorangestellt hat (Received, Authentication-Results, Received-SPF und die
// X-Sender-Report-Detailzeilen). So lässt sich die Nachricht neu prüfen, ohne
// dass das alte Ergebnis neben dem neuen steht. host ist die Kennung des
// Servers aus SMTP_DOMAIN. Der zweite Wert sagt, ob die Übergabe
// verschlüsselt war; er steht in der entfernten Received-Zeile.
func stripReceiverHeaders(raw, host string) (clean string, tls bool) {
	norm := strings.ReplaceAll(raw, "\r\n", "\n")
	head, body, hasBody := strings.Cut(norm, "\n\n")
	var blocks []string
	for _, line := range strings.Split(head, "\n") {
		if (strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")) && len(blocks) > 0 {
			blocks[len(blocks)-1] += "\n" + line
			continue
		}
		blocks = append(blocks, line)
	}
	kept := make([]string, 0, len(blocks))
	droppedReceived := false
	ownReceived := func(block string) bool {
		name, value, _ := strings.Cut(block, ":")
		return strings.EqualFold(strings.TrimSpace(name), "received") &&
			strings.Contains(strings.Join(strings.Fields(value), " "), " by "+host+" with ")
	}
	for i, b := range blocks {
		name, value, _ := strings.Cut(b, ":")
		lname := strings.ToLower(strings.TrimSpace(name))
		flat := strings.Join(strings.Fields(value), " ")
		drop := false
		switch {
		case strings.HasPrefix(lname, "x-sender-report-"):
			drop = true
		case lname == "authentication-results":
			drop = strings.HasPrefix(flat, host+";")
		case lname == "received-spf":
			drop = strings.Contains(flat, "receiver="+host)
		case lname == "return-path":
			// Unser Return-Path steht direkt über unserer Received-Zeile; einen
			// mitgebrachten Return-Path des Absenders behält die Nachricht.
			drop = !droppedReceived && i+1 < len(blocks) && ownReceived(blocks[i+1])
		case lname == "received" && !droppedReceived:
			if ownReceived(b) {
				drop, droppedReceived = true, true
				tls = strings.Contains(strings.ToLower(flat), " with esmtps")
			}
		}
		if !drop {
			kept = append(kept, b)
		}
	}
	out := strings.Join(kept, "\n")
	if hasBody {
		out += "\n\n" + body
	}
	return strings.ReplaceAll(out, "\n", "\r\n"), tls
}

// reverifyReceiverAuth prüft SPF, DKIM und DMARC einer bereits gespeicherten
// Nachricht mit frischen DNS-Abfragen und liefert den Quelltext mit neuen
// Kopfzeilen des Empfängers.
func reverifyReceiverAuth(ctx context.Context, cfg config.Config, rm smtp.ReceivedMail, raw string) string {
	host := emptyFallback(strings.TrimSpace(cfg.SMTPDomain), "sender-report.local")
	clean, tls := stripReceiverHeaders(raw, host)
	rm.TLS = rm.TLS || tls
	rm.Data = []byte(clean)
	return enrichWithReceiverAuthHeaders(ctx, cfg, rm, clean)
}
