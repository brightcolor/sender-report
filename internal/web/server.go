package web

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"html/template"
	"io"
	"log"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/mail"
	"net/textproto"
	"net/url"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/brightcolor/sender-report/internal/analyzer"
	"github.com/brightcolor/sender-report/internal/config"
	"github.com/brightcolor/sender-report/internal/i18n"
	"github.com/brightcolor/sender-report/internal/ipt"
	"github.com/brightcolor/sender-report/internal/model"
	reportpdf "github.com/brightcolor/sender-report/internal/pdf"
	"github.com/brightcolor/sender-report/internal/ratelimit"
	"github.com/brightcolor/sender-report/internal/sealedbox"
	"github.com/brightcolor/sender-report/internal/store"
	"github.com/brightcolor/sender-report/internal/telemetry"
	"github.com/brightcolor/sender-report/internal/version"
	htmlcharset "golang.org/x/net/html/charset"
)

type Server struct {
	cfg            config.Config
	store          *store.Store
	logger         *log.Logger
	tmpl           *template.Template
	limiter        *ratelimit.Limiter
	burstLimiter   *ratelimit.Limiter
	payloadLimiter *ratelimit.Limiter // PAYLOAD_RATE_LIMIT_PER_MIN per IP for /api/payload/, rechecks and the simulator
	metrics        *telemetry.Counters
	staticFS       http.Handler
	trustedProxy   []*net.IPNet
	engine         *analyzer.Engine   // for live single-check rechecks
	reverify       AuthReverifier     // fresh SPF/DKIM/DMARC verdicts for /api/reanalyze; nil leaves the stored headers
	iptLimiter     *ratelimit.Limiter // IPT_RATE_LIMIT_PER_HOUR placement tests per IP
	seeds          *ipt.SeedConfig    // nil when feature disabled
	iptMailer      *ipt.Mailer        // nil when email alerting not configured
	// iptHealth caches the latest AccountStatus per account (key=provider+":"+user).
	// Written by the background health checker, read by iptStartAPI.
	iptHealth sync.Map
}

// AuthReverifier prüft SPF, DKIM und DMARC einer gespeicherten Nachricht mit
// frischen DNS-Abfragen neu und liefert den Quelltext mit neuen Kopfzeilen des
// Empfängers. Der Aufrufer in main setzt sie, weil die Prüfung dort liegt.
type AuthReverifier func(ctx context.Context, remoteIP, helo, mailFrom, rcptTo string, tls bool, raw string) string

// SetAuthReverifier stellt die Neuprüfung von SPF, DKIM und DMARC bereit.
func (s *Server) SetAuthReverifier(f AuthReverifier) { s.reverify = f }

var errActiveMailboxLimit = errors.New("active mailbox limit reached for ip")
var errGlobalActiveMailboxLimit = errors.New("active mailbox limit reached globally")

// IPTProviderInfo carries display info for one seed provider in templates.
type IPTProviderInfo struct {
	Name      string
	Available bool // false = health check failed, checkbox shown disabled
}

type HomeData struct {
	AppName              string
	Domain               string
	PublicURL            string
	Stats                store.GlobalStats
	Lang                 string
	EnableInboxPlacement bool
	IPTProviderNames     []string // kept for legacy; prefer IPTProviders
	IPTProviders         []IPTProviderInfo
	IPTTestMinutes       int // IPT_TEST_DURATION in minutes, named in the placement dialog
}

type PrivacyData struct {
	AppName          string
	PublicURL        string
	OperatorName     string
	OperatorAddress  string
	OperatorEmail    string
	HideTemplateNote bool
	Lang             string
	// Cookie settings, listed in the table of browser storage.
	CookieSecure      string
	LangCookieName    string
	LangCookieDays    int
	MailboxCookieName string
	// Lifetimes from MAILBOX_TTL and DATA_RETENTION_TTL, named in the text.
	MailboxHours  int
	RetentionDays int
	// External resolvers of DNS_FALLBACK_RESOLVERS (hosts without port), named
	// in the text because they see the queried domain names.
	DNSFallback []string
}

type MailboxData struct {
	AppName   string
	Mailbox   model.Mailbox
	Messages  []model.MessageWithReport
	Now       time.Time
	PublicURL string
	Lang      string
	// RetentionDays is how long a report stays retrievable after its message
	// arrived — independent of the mailbox's own receiving window.
	RetentionDays int
}

type ReportData struct {
	AppName              string
	Message              model.Message
	Mailbox              model.Mailbox
	Report               model.AnalysisReport
	Lang                 string
	Statuses             map[string]int
	CheckGroups          []ReportCheckGroup
	LinkGroups           []ReportLinkGroup
	LinkTotal            int
	HeroTitle            string
	HeroSubtitle         string
	PlainTextBody        string
	HTMLSourceBody       string
	HTMLPreviewBody      string
	Encrypted            bool   // true when content is E2E-encrypted (Phase 3+4)
	MsgRef               string // reference passed to /api/payload for decryption
	EnableInboxPlacement bool
	IPTProviderNames     []string
	IPTProviders         []IPTProviderInfo
	IPTTestMinutes       int // IPT_TEST_DURATION in minutes, named in the placement dialog
}

type ReportCheckGroup struct {
	Name      string              `json:"name"`
	Hint      string              `json:"hint"`
	Checks    []model.CheckResult `json:"checks"`
	PassCount int                 `json:"pass_count"`
	WarnCount int                 `json:"warn_count"`
	FailCount int                 `json:"fail_count"`
	InfoCount int                 `json:"info_count"`
	NACount   int                 `json:"na_count"`
}

// RBLHit is returned by the rblHits template function.
type RBLHit struct {
	Provider  string
	Response  string
	DelistURL string
	Delisting string
}

// RBLProviderInfo enthält Metadaten zu einem geprüften Provider.
type RBLProviderInfo struct {
	Host        string // z. B. zen.spamhaus.org
	DisplayName string // z. B. Spamhaus
	Description string // Was die Liste listet und wie sie genutzt wird
}

// rblProvidersFn parst checked_providers (Format: "host (Name)|Beschreibung") in strukturierte Einträge.
func rblProvidersFn(details map[string]string) []RBLProviderInfo {
	raw := details["checked_providers"]
	if raw == "" || raw == "none" {
		return nil
	}
	var out []RBLProviderInfo
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// Format: "host (Name)|Description"
		parts := strings.SplitN(line, "|", 2)
		hostPart := strings.TrimSpace(parts[0])
		desc := ""
		if len(parts) == 2 {
			desc = strings.TrimSpace(parts[1])
		}
		// "host (Name)" → host und name trennen
		host := hostPart
		displayName := hostPart
		if idx := strings.Index(hostPart, " ("); idx > 0 {
			host = hostPart[:idx]
			displayName = hostPart[idx+2 : len(hostPart)-1]
		}
		out = append(out, RBLProviderInfo{Host: host, DisplayName: displayName, Description: desc})
	}
	return out
}

// rblHitsFn parses the parallel slices stored in TechnicalDetails for a RBL
// check result and returns one RBLHit per listed provider.
func rblHitsFn(details map[string]string) []RBLHit {
	listed := details["listed_providers"]
	if listed == "" || listed == "none" {
		return nil
	}
	providers := strings.Split(listed, "\n")
	responses := strings.Split(details["listing_responses"], "\n")
	urls := strings.Split(details["provider_delist_urls"], "\n")
	steps := strings.Split(details["provider_delisting"], "\n\n")
	var hits []RBLHit
	for i, p := range providers {
		if strings.TrimSpace(p) == "" {
			continue
		}
		hit := RBLHit{Provider: strings.TrimSpace(p)}
		if i < len(responses) {
			hit.Response = strings.TrimSpace(responses[i])
		}
		if i < len(urls) {
			hit.DelistURL = strings.TrimSpace(urls[i])
		}
		if i < len(steps) {
			hit.Delisting = strings.TrimSpace(steps[i])
		}
		hits = append(hits, hit)
	}
	return hits
}

// techLabels maps raw TechnicalDetails keys to friendly German labels. Shared
// with the client (via techLabelsJSON) so the server-rendered and the E2E
// client-rendered raw-data tables read identically. Unknown keys fall back to a
// humanised form (underscores → spaces, capitalised).
//
//nolint:gochecknoglobals
var techLabels = map[string]string{
	"remote_ip": "Sendende IP", "helo": "HELO/EHLO", "helo_ehlo": "HELO/EHLO",
	"ptr_hostname": "PTR-Hostname", "ptr_pattern": "PTR-Muster",
	"dkim_result": "DKIM-Ergebnis", "dkim_domain": "DKIM-Domain (d=)", "dkim_signature": "DKIM-Signatur",
	"dkim_aligned": "DKIM aligned", "key_type": "Schlüsseltyp", "key_bits": "Schlüssellänge (Bit)",
	"dns_name":   "DNS-Name",
	"selector":   "DKIM-Selector (s=)", "verifier_detail": "Meldung des Prüfers", "scored_in": "Punkte zählen bei",
	"key_state":  "Zustand des Schlüssel-Records", "key_problem": "Problem im Schlüssel-Record",
	"spf_result": "SPF-Ergebnis", "spf_records": "SPF-Record(s)", "spf_aligned": "SPF aligned",
	"all_mechanism": "SPF all-Mechanismus", "lookup_mechanisms_toplevel": "SPF DNS-Lookups (Top-Level)",
	"dmarc_result": "DMARC-Ergebnis", "dmarc_records": "DMARC-Record(s)", "dmarc_policy": "DMARC-Policy (p=)", "policy": "Policy",
	"from_domain": "From-Domain", "header_from": "Header-From", "header_from_domain": "Header-From-Domain",
	"envelope_from_domain": "Envelope-From-Domain", "smtp_mail_from": "Envelope-From (MAIL FROM)",
	"return_path": "Return-Path", "return_path_domain": "Return-Path-Domain", "bounce_domain": "Bounce-Domain",
	"mx_host": "MX-Host", "mx_records": "MX-Records", "a_aaaa_records": "A/AAAA-Records",
	"domain": "Domain", "registered": "Registriert am", "age_days": "Domain-Alter (Tage)", "rdap_error": "RDAP-Fehler",
	"dnskey_records": "DNSKEY-Records", "tlsa_records": "TLSA-Records", "tlsa_name": "TLSA-Name", "mx_domain": "MX-Domain",
	"checked_providers": "Geprüfte Listen", "listed_on": "Gelistet auf", "listed": "Gelistet",
	"listed_providers": "Gelistet auf", "listing_responses": "Listing-Antworten", "lookup_errors": "Abfragefehler",
	"deliverability_impact": "Auswirkung auf Zustellung", "rbl_query_prefix": "RBL-Abfrage", "query_names": "Abfrage-Namen",
	"link_count": "Anzahl Links", "links": "Links", "link_domains_checked": "Geprüfte Link-Domains",
	"display_name": "Anzeigename", "impersonated_brand": "Imitierte Marke", "embedded_domain": "Eingebettete Domain",
	"subject": "Betreff", "subject_chars": "Betreff-Länge (Zeichen)", "exclamation_count": "Ausrufezeichen",
	"message_id": "Message-ID", "date": "Datum", "date_header": "Datum-Header", "date_skew": "Zeitabweichung",
	"received_count": "Anzahl Received-Header", "received_headers": "Received-Header",
	"content_type": "Content-Type", "content_transfer_encoding": "Transfer-Encoding", "charset": "Zeichensatz",
	"has_html_part": "HTML-Teil vorhanden", "has_text_part": "Text-Teil vorhanden",
	"html_chars": "HTML-Zeichen", "text_chars": "Text-Zeichen", "image_count": "Bilder",
	"image_text_ratio": "Bild/Text-Verhältnis", "attachment_count": "Anhänge", "part_count": "MIME-Teile",
	"list_unsubscribe": "List-Unsubscribe", "list_id": "List-Id", "precedence": "Precedence",
	"arc_seal": "ARC-Seal", "arc_message_signature": "ARC-Message-Signature",
	"error": "Fehler", "parse_error": "Parse-Fehler", "raw_bytes": "Rohgröße (Bytes)",
	"action": "Aktion", "required_score": "Schwellwert", "expected": "Erwartet", "spam_line": "Spam-Zeile",
	"preheader": "Preheader", "multipart_alt": "multipart/alternative",
}

// humanizeKey turns "some_raw_key" into "Some raw key" as a fallback label.
func humanizeKey(key string) string {
	s := strings.ReplaceAll(strings.TrimSpace(key), "_", " ")
	if s == "" {
		return key
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// techLabelsEN holds the English captions for the raw-data table. Only the
// entries that actually differ are listed; protocol names such as HELO/EHLO,
// Return-Path or List-Id read the same in both languages and fall through to
// the German table below.
var techLabelsEN = map[string]string{
	"remote_ip": "Sending IP", "ptr_hostname": "PTR hostname", "ptr_pattern": "PTR pattern",
	"dkim_result": "DKIM result", "dkim_signature": "DKIM signature",
	"key_type": "Key type", "key_bits": "Key length (bits)", "dns_name": "DNS name",
	"selector": "DKIM selector (s=)", "verifier_detail": "Verifier message", "scored_in": "Points counted in",
	"key_state": "State of the key record", "key_problem": "Problem in the key record",
	"spf_result": "SPF result", "spf_records": "SPF record(s)",
	"all_mechanism": "SPF all mechanism", "lookup_mechanisms_toplevel": "SPF DNS lookups (top level)",
	"dmarc_result": "DMARC result", "dmarc_records": "DMARC record(s)",
	"header_from_domain": "Header-From domain", "envelope_from_domain": "Envelope-From domain",
	"return_path_domain": "Return-Path domain", "bounce_domain": "Bounce domain",
	"mx_host": "MX host", "mx_records": "MX records", "a_aaaa_records": "A/AAAA records",
	"registered": "Registered on", "age_days": "Domain age (days)", "rdap_error": "RDAP error",
	"dnskey_records": "DNSKEY records", "tlsa_records": "TLSA records", "tlsa_name": "TLSA name",
	"mx_domain": "MX domain", "checked_providers": "Lists checked", "listed_on": "Listed on",
	"listed": "Listed", "listed_providers": "Listed on", "listing_responses": "Listing responses",
	"lookup_errors": "Lookup errors", "deliverability_impact": "Impact on delivery",
	"rbl_query_prefix": "RBL query", "query_names": "Query names",
	"link_count": "Number of links", "links": "Links", "link_domains_checked": "Link domains checked",
	"display_name": "Display name", "impersonated_brand": "Impersonated brand",
	"embedded_domain": "Embedded domain", "subject": "Subject", "subject_chars": "Subject length (characters)",
	"exclamation_count": "Exclamation marks", "date": "Date", "date_header": "Date header",
	"date_skew": "Clock skew", "received_count": "Number of Received headers",
	"received_headers": "Received headers", "charset": "Character set",
	"has_html_part": "HTML part present", "has_text_part": "Text part present",
	"html_chars": "HTML characters", "text_chars": "Text characters", "image_count": "Images",
	"image_text_ratio": "Image-to-text ratio", "attachment_count": "Attachments", "part_count": "MIME parts",
	"error": "Error", "parse_error": "Parse error", "raw_bytes": "Raw size (bytes)",
	"action": "Action", "required_score": "Threshold", "expected": "Expected", "spam_line": "Spam line",
	"dns_lookup": "DNS lookup", "beantwortet": "Answered", "nicht_pruefbar": "Not checkable",
	"defekt": "Broken", "geprueft": "Checked", "nicht_abgerufen": "Not opened",
	"nicht_abgerufen_grund": "Why not opened", "herkunft": "Source", "pct": "pct",
	"subdomain_policy": "Subdomain policy", "betroffene_links": "Affected links",
	"beantwortete_abfragen": "Answered queries", "recheck_pending": "Result still open",
	"simulator_uebersprungen": "Skipped in the simulator",
}

// techLabel returns the caption for a raw-data key in the report's language.
//
// The table was German only, so the English report showed English check names
// and explanations above a table captioned "Sendende IP" and "Schlüssellänge".
func techLabel(lang, key string) string {
	if i18n.Lang(lang) == i18n.EN {
		if v, ok := techLabelsEN[key]; ok {
			return v
		}
	}
	if v, ok := techLabels[key]; ok {
		return v
	}
	return humanizeKey(key)
}

// techLabelTable hands the caption table to the client-side renderer, which
// builds the raw-data table for decrypted reports. It has to carry the same
// language as the server-rendered half, or one report shows both. The
// template writes it into a script, where html/template encodes it as JSON.
func techLabelTable(lang string) map[string]string {
	table := techLabels
	if i18n.Lang(lang) == i18n.EN {
		table = make(map[string]string, len(techLabels))
		for k, v := range techLabels {
			table[k] = v
		}
		for k, v := range techLabelsEN {
			table[k] = v
		}
	}
	return table
}

// splitLinesFn splits a newline-separated string into a slice, skipping blank
// lines and the sentinel value "none".
func splitLinesFn(s string) []string {
	if s == "" || s == "none" {
		return nil
	}
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// RspamdSymbolRow is returned by the rspamdSymbols template function.
type RspamdSymbolRow struct {
	Name    string
	Score   float64
	Desc    string
	Explain string // human-readable admin explanation, may be empty
}

func rspamdSymbolsFn(details map[string]string) []RspamdSymbolRow {
	var out []RspamdSymbolRow
	for k, v := range details {
		if !strings.HasPrefix(k, "sym:") {
			continue
		}
		name := strings.TrimPrefix(k, "sym:")
		// Value format: "<score>|<description>|<explanation>" — explanation baked
		// in by the analyzer so this template path and the client-side decrypted
		// renderer share one source of truth.
		parts := strings.SplitN(v, "|", 3)
		score, _ := strconv.ParseFloat(parts[0], 64)
		desc, explain := "", ""
		if len(parts) > 1 {
			desc = parts[1]
		}
		if len(parts) > 2 {
			explain = parts[2]
		}
		out = append(out, RspamdSymbolRow{Name: name, Score: score, Desc: desc, Explain: explain})
	}
	sort.Slice(out, func(i, j int) bool {
		ai, aj := out[i].Score, out[j].Score
		if ai < 0 {
			ai = -ai
		}
		if aj < 0 {
			aj = -aj
		}
		if ai != aj {
			return ai > aj
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func rspamdMetaFn(details map[string]string) map[string]string {
	out := make(map[string]string, len(details))
	for k, v := range details {
		if !strings.HasPrefix(k, "sym:") {
			out[k] = v
		}
	}
	return out
}

func rspamdActionClass(action string) string {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "no action":
		return "success"
	case "add header", "rewrite subject", "greylist":
		return "warning"
	case "reject", "soft reject":
		return "danger"
	default:
		return "secondary"
	}
}

func rspamdScorePercent(details map[string]string) float64 {
	score, _ := strconv.ParseFloat(details["score"], 64)
	required, _ := strconv.ParseFloat(details["required_score"], 64)
	if required <= 0 {
		return 0
	}
	pct := score / required * 100
	if pct > 100 {
		pct = 100
	}
	if pct < 0 {
		pct = 0
	}
	return pct
}

type ReportLinkGroup struct {
	Domain string
	Count  int
	Links  []string
}

func New(cfg config.Config, st *store.Store, logger *log.Logger, metrics *telemetry.Counters) (*Server, error) {
	// A configuration built without config.Load, as in tests, leaves the
	// timing of placement tests at zero; such a server takes the defaults.
	if cfg.IPTTestDuration <= 0 {
		cfg.IPTTestDuration = config.DefaultIPTTestDuration
	}
	if cfg.IPTPollInterval <= 0 {
		cfg.IPTPollInterval = config.DefaultIPTPollInterval
	}
	if cfg.IPTEventsInterval <= 0 {
		cfg.IPTEventsInterval = config.DefaultIPTEventsInterval
	}
	if cfg.IPTSpamFolders == nil {
		cfg.IPTSpamFolders = strings.Split(config.DefaultIPTSpamFolders, ",")
	}
	if logger == nil {
		logger = log.Default()
	}
	if metrics == nil {
		metrics = telemetry.New()
	}
	t, err := template.New("").Funcs(template.FuncMap{
		"msgref":             messageReference,
		"statusIcon":         statusIcon,
		"statusGlyph":        statusGlyph,
		"statusLabel":        statusLabel,
		"detailsText":        detailsText,
		"safeID":             safeID,
		"scorePercent":       scorePercent,
		"langPath":           langPath,
		"guideLinks":         guideLinks,
		"seoHead":            seoHead,
		"rspamdSymbols":      rspamdSymbolsFn,
		"rspamdMeta":         rspamdMetaFn,
		"rspamdActionClass":  rspamdActionClass,
		"rspamdScorePercent": rspamdScorePercent,
		"rblHits":            rblHitsFn,
		"rblProviders":       rblProvidersFn,
		"splitLines":         splitLinesFn,
		"techLabel":          techLabel,
		"techLabelTable":     techLabelTable,
		"mailTypeLabel":      analyzer.MailTypeLabel,
		"mailTypeIcon":       analyzer.MailTypeIcon,
		"fmtDelta":           fmtDelta,
		"fmtScore":           fmtScore,
		"t":                  func(lang, key string) string { return i18n.T(i18n.Lang(lang), key) },
		"appVersion":         func() string { return version.Version },
		"defaultTheme":       func() string { return cfg.UIDefaultTheme },
		// tf is t for translations that carry printf verbs, so a number a template
		// knows (a retention window, a count) can be placed inside the sentence
		// rather than glued on after it, where German and English put it differently.
		"tf": func(lang, key string, args ...any) string {
			return fmt.Sprintf(i18n.T(i18n.Lang(lang), key), args...)
		},
		// The analyzer stores an English variant of every check's name, summary,
		// explanation and advice alongside the German one, precisely so a report
		// can be rendered in either language without re-analysing it. Nothing
		// read them: the server-rendered report was German whatever the visitor
		// selected, and only the client-side decrypted path used them.
		"cName":        func(lang string, c model.CheckResult) string { return pickLang(lang, c.Name, c.NameEN) },
		"cSummary":     func(lang string, c model.CheckResult) string { return pickLang(lang, c.Summary, c.SummaryEN) },
		"cExplanation": func(lang string, c model.CheckResult) string { return pickLang(lang, c.Explanation, c.ExplanationEN) },
		"cRecommendation": func(lang string, c model.CheckResult) string {
			return pickLang(lang, c.Recommendation, c.RecommendationEN)
		},
	}).ParseGlob(filepath.Join("internal", "web", "templates", "*.html"))
	if err != nil {
		return nil, err
	}
	trustedProxy, err := parseTrustedProxyCIDRs(cfg.TrustedProxyCIDRs)
	if err != nil {
		return nil, err
	}
	// Engine used for live single-check rechecks (DNS/RDAP/blocklist).
	engine := analyzer.New(analyzer.Options{
		EnableRBLChecks:          cfg.EnableRBLChecks,
		RBLProviders:             cfg.RBLProviders,
		EnableSpamAssassin:       cfg.EnableSpamAssassin,
		SpamAssassinHostPort:     cfg.SpamAssassinHostPort,
		SpamAssassinTimeout:      cfg.SpamAssassinTimeout,
		RspamdTimeout:            cfg.RspamdTimeout,
		SpamAssassinWarnRatio:    cfg.SpamAssassinWarnRatio,
		HiddenHTMLMax:            cfg.HiddenHTMLMax,
		EnableRspamd:             cfg.EnableRspamd,
		RspamdURL:                cfg.RspamdURL,
		RspamdPassword:           cfg.RspamdPassword,
		EnableDomainAge:          cfg.EnableDomainAge,
		EnableDomainBlocklist:    cfg.EnableDomainBlocklist,
		DomainBlocklistProviders: cfg.DomainBlocklistProviders,
	})
	// Load optional inbox placement seed accounts. Log and continue on error —
	// the feature stays disabled if seeds.json is missing or invalid.
	var seeds *ipt.SeedConfig
	if cfg.EnableInboxPlacement && cfg.SeedAccountsFile != "" {
		sc, err := ipt.LoadSeeds(cfg.SeedAccountsFile)
		if err != nil {
			logger.Printf("ipt: failed to load seeds from %s: %v (feature disabled)", cfg.SeedAccountsFile, err)
		} else if sc != nil {
			if err := sc.Validate(); err != nil {
				logger.Printf("ipt: seed config invalid: %v (feature disabled)", err)
			} else {
				seeds = sc
				logger.Printf("ipt: loaded %d provider(s)", len(sc.Providers))
			}
		}
	}

	var iptMailer *ipt.Mailer
	if cfg.IPTAlertEmail != "" && cfg.IPTAlertSMTPAddr != "" {
		iptMailer = ipt.NewMailer(ipt.MailerConfig{
			Addr:           cfg.IPTAlertSMTPAddr,
			From:           cfg.IPTAlertSMTPFrom,
			User:           cfg.IPTAlertSMTPUser,
			Pass:           cfg.IPTAlertSMTPPass,
			IncludeRawErrs: cfg.IPTAlertIncludeRaw,
		})
		logger.Printf("ipt: alert emails enabled → %s via %s", cfg.IPTAlertEmail, cfg.IPTAlertSMTPAddr)
	}

	return &Server{
		cfg:            cfg,
		store:          st,
		logger:         logger,
		tmpl:           t,
		limiter:        ratelimit.New(time.Minute, cfg.WebRateLimitPerMin),
		burstLimiter:   ratelimit.New(10*time.Second, cfg.WebBurstPer10Sec),
		payloadLimiter: ratelimit.New(time.Minute, cfg.PayloadRateLimitPerMin),
		iptLimiter:     ratelimit.New(time.Hour, cfg.IPTRateLimitPerHour),
		metrics:        metrics,
		staticFS:       http.StripPrefix("/static/", http.FileServer(http.Dir(filepath.Join("internal", "web", "static")))),
		trustedProxy:   trustedProxy,
		engine:         engine,
		seeds:          seeds,
		iptMailer:      iptMailer,
	}, nil
}

// StartBackgroundTasks launches long-running background goroutines.
// Call once after New(), before serving requests.
func (s *Server) StartBackgroundTasks(ctx context.Context) {
	if s.seeds == nil {
		return
	}
	// Run immediately at startup, then on the configured interval.
	go func() {
		s.runIPTHealthCheck(ctx)
		if s.cfg.IPTCheckInterval <= 0 {
			return
		}
		ticker := time.NewTicker(s.cfg.IPTCheckInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.runIPTHealthCheck(ctx)
			}
		}
	}()
}

// runIPTHealthCheck checks all configured seed accounts and updates the
// in-memory cache. Accounts that transition from OK to failed trigger an
// alert email (if configured).
func (s *Server) runIPTHealthCheck(ctx context.Context) {
	if s.seeds == nil {
		return
	}
	s.logger.Printf("ipt: running seed account health check (%d provider(s))", len(s.seeds.Providers))
	statuses := ipt.CheckAll(ctx, s.seeds.Providers)

	var newlyFailed []ipt.AccountStatus
	for _, st := range statuses {
		key := st.Provider + ":" + st.User
		prev, hadPrev := s.iptHealth.Load(key)
		s.iptHealth.Store(key, st)

		if !st.OK {
			s.logger.Printf("ipt: health FAIL provider=%s user=%s err=%s", st.Provider, st.User, st.ErrRaw)
			// Only alert on newly-failed accounts (not ones that were already broken).
			if !hadPrev || prev.(ipt.AccountStatus).OK {
				newlyFailed = append(newlyFailed, st)
			}
		} else {
			if hadPrev && !prev.(ipt.AccountStatus).OK {
				s.logger.Printf("ipt: health RECOVERED provider=%s user=%s", st.Provider, st.User)
			}
		}
	}

	if len(newlyFailed) > 0 && s.iptMailer != nil && s.cfg.IPTAlertEmail != "" {
		if err := s.iptMailer.SendIPTAlert(s.cfg.IPTAlertEmail, newlyFailed); err != nil {
			s.logger.Printf("ipt: alert email error: %v", err)
		} else {
			s.logger.Printf("ipt: alert email sent to %s (%d account(s))", s.cfg.IPTAlertEmail, len(newlyFailed))
		}
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/static/", s.staticCacheHeaders(s.staticFS))
	// Browsers and crawlers request /favicon.ico at the root regardless of the
	// <link rel="icon"> tag; redirect them to the vector favicon.
	mux.HandleFunc("/favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/static/favicon.svg", http.StatusMovedPermanently)
	})
	mux.HandleFunc("/robots.txt", s.robotsTxt)
	mux.HandleFunc("/sitemap.xml", s.sitemapXML)
	mux.HandleFunc("/lang", s.setLang)
	mux.HandleFunc("/", s.home)
	mux.HandleFunc("/about", s.aboutPage)
	mux.HandleFunc("/privacy", s.privacyPage)
	mux.HandleFunc("/guides", s.guidesIndex)
	mux.HandleFunc("/guides/", s.guidePage)
	mux.HandleFunc("/healthz", s.health)
	mux.HandleFunc("/readyz", s.ready)
	mux.HandleFunc("/metrics", s.metricsPage)
	mux.HandleFunc("/api/stats", s.statsHandler)
	mux.HandleFunc("/api/stats/events", s.statsEvents)
	mux.HandleFunc("/api/mailboxes", s.createMailbox)
	mux.HandleFunc("/api/mailboxes/", s.mailboxAPI)
	mux.HandleFunc("/api/reports/", s.reportAPI)
	mux.HandleFunc("/api/pdf/", s.reportPDFHandler)
	mux.HandleFunc("/api/payload/", s.payloadAPI)
	mux.HandleFunc("/api/recheck/", s.recheckAPI)
	mux.HandleFunc("/api/recheck-persist/", s.recheckPersistAPI)
	mux.HandleFunc("/api/reanalyze/", s.reanalyzeAPI)
	mux.HandleFunc("/simulate", s.simulatePage)
	mux.HandleFunc("/api/simulate", s.simulateAPI)
	mux.HandleFunc("/api/simulate/recheck/", s.simulateRecheckAPI)
	mux.HandleFunc("/mailbox/", s.mailboxPage)
	mux.HandleFunc("/report/", s.reportPage)
	mux.HandleFunc("/raw/", s.rawPage)
	return s.withLogging(s.withSecurityHeaders(s.withRateLimit(s.withHTTPSRedirect(s.withLangPrefix(mux)))))
}

// staticCacheHeaders sets caching policy for static assets. Requests carrying a
// version query (e.g. /static/app.js?v=v1.5.1) are immutable and cached for a
// year — each release changes the version, busting the cache automatically.
// Versionless requests (vendor libs, favicon) must be revalidated so a stale
// app.js can never linger after an update.
func (s *Server) staticCacheHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("v") != "" {
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		} else {
			w.Header().Set("Cache-Control", "no-cache")
		}
		next.ServeHTTP(w, r)
	})
}

// withSecurityHeaders adds baseline HTTP security headers to every response.
// 'unsafe-inline' is required because templates use inline scripts and styles;
// a future migration to nonce-based CSP would tighten this further.
func (s *Server) withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("Content-Security-Policy",
			"default-src 'self'; "+
				"script-src 'self' 'unsafe-inline'; "+
				"style-src 'self' 'unsafe-inline'; "+
				"img-src 'self' data: blob:; "+
				"font-src 'self' data:; "+
				"connect-src 'self'; "+
				"frame-src 'self'; "+
				"form-action 'self'; "+
				"base-uri 'self'",
		)
		next.ServeHTTP(w, r)
	})
}

// withHTTPSRedirect sends plain-HTTP requests to the same path over HTTPS
// (FORCE_HTTPS). The target host is the host of PUBLIC_BASE_URL when that is
// set, the request host otherwise. The paths in FORCE_HTTPS_EXEMPT_PATHS
// answer over plain HTTP as well, so a healthcheck inside the container
// reaches /healthz on http://127.0.0.1 regardless of PUBLIC_BASE_URL.
func (s *Server) withHTTPSRedirect(next http.Handler) http.Handler {
	if !s.cfg.ForceHTTPS {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.requestScheme(r) == "https" || s.httpsExempt(r.URL.Path) {
			next.ServeHTTP(w, r)
			return
		}
		host := s.httpsRedirectHost(r)
		if host == "" {
			http.Error(w, pickLang(string(s.lang(r)),
				"Die Anfrage nennt keinen gültigen Hostnamen und lässt sich deshalb nicht auf HTTPS umleiten. Rufen Sie die Seite über ihre öffentliche Adresse auf.",
				"The request names no valid host name, so it cannot be redirected to HTTPS. Open the page through its public address."),
				http.StatusBadRequest)
			return
		}
		target := url.URL{Scheme: "https", Host: host, Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: r.URL.RawQuery}
		http.Redirect(w, r, target.String(), http.StatusPermanentRedirect)
	})
}

// httpsExempt reports whether a request for path answers over plain HTTP
// although FORCE_HTTPS is set: path equals an entry of
// FORCE_HTTPS_EXEMPT_PATHS or lies below an entry that ends in a slash. A
// path with empty, "." or ".." segments never qualifies.
func (s *Server) httpsExempt(path string) bool {
	if !cleanRequestPath(path) {
		return false
	}
	for _, p := range s.cfg.ForceHTTPSExemptPaths {
		if path == p || (strings.HasSuffix(p, "/") && strings.HasPrefix(path, p)) {
			return true
		}
	}
	return false
}

// cleanRequestPath reports whether p is an absolute path without empty, "."
// or ".." segments; a trailing slash is allowed.
func cleanRequestPath(p string) bool {
	if !strings.HasPrefix(p, "/") {
		return false
	}
	segs := strings.Split(p[1:], "/")
	for i, seg := range segs {
		if seg == "." || seg == ".." || (seg == "" && i < len(segs)-1) {
			return false
		}
	}
	return true
}

// hostPortPattern matches a host name, an IPv4 address or a bracketed IPv6
// address, each with an optional port.
var hostPortPattern = regexp.MustCompile(`^(?:[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\.?|\[[0-9A-Fa-f:.]+\])(?::[0-9]{1,5})?$`)

// httpsRedirectHost is the host withHTTPSRedirect sends a request to: the host
// of PUBLIC_BASE_URL when it is set, otherwise the request host, provided it
// has the form host[:port]. An empty result means there is no usable host.
func (s *Server) httpsRedirectHost(r *http.Request) string {
	if host := s.publicHost(); host != "" {
		return host
	}
	if host := s.requestHost(r); hostPortPattern.MatchString(host) {
		return host
	}
	return ""
}

// publicHost is the host[:port] of PUBLIC_BASE_URL, or "" when it is unset.
func (s *Server) publicHost() string {
	u, err := url.Parse(s.cfg.PublicBaseURL)
	if err != nil || !hostPortPattern.MatchString(u.Host) {
		return ""
	}
	return u.Host
}

func (s *Server) withRateLimit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/healthz") || strings.HasPrefix(r.URL.Path, "/readyz") || strings.HasPrefix(r.URL.Path, "/metrics") || strings.HasPrefix(r.URL.Path, "/static/") {
			next.ServeHTTP(w, r)
			return
		}
		ip := s.clientIP(r)
		if !s.limiter.Allow("web:minute:"+ip) || !s.burstLimiter.Allow("web:burst:"+ip) {
			s.metrics.IncWebRateLimited()
			http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) withLogging(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		s.metrics.IncHTTPRequests()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		s.logger.Printf("http method=%s path=%s status=%d from=%s dur=%s", r.Method, r.URL.Path, rec.status, s.clientIP(r), time.Since(start).Round(time.Millisecond))
	})
}

func (s *Server) health(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

// setLang handles POST /lang?l=de|en: it stores the choice in the language
// cookie (LANG_COOKIE_NAME, kept for LANG_COOKIE_DAYS) and returns the visitor
// to the page the switcher sat on.
func (s *Server) setLang(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, pickLang(string(s.lang(r)),
			"Die Sprache wechseln Sie über den Umschalter oben auf der Seite.",
			"Change the language with the switcher at the top of the page."),
			http.StatusMethodNotAllowed)
		return
	}
	lang := i18n.Lang(r.FormValue("l"))
	if lang != i18n.DE && lang != i18n.EN {
		lang = i18n.EN
	}
	http.SetCookie(w, &http.Cookie{
		Name:     s.cfg.LangCookieName,
		Value:    string(lang),
		Path:     "/",
		MaxAge:   s.cfg.LangCookieDays * secondsPerDay,
		HttpOnly: true,
		Secure:   s.secureCookies(r),
		SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, swapLangPrefix(localReturnPath(r.Header.Get("Referer")), lang), http.StatusSeeOther)
}

const secondsPerDay = 24 * 60 * 60

// localReturnPath is the page the language switch returns to: path and query
// of the referring page, applied to this instance, or "/" when the request
// carries no usable referrer.
func localReturnPath(referer string) string {
	ref, err := url.Parse(referer)
	if err != nil {
		return "/"
	}
	path := ref.EscapedPath()
	// Browsers read //name and /\name as a host reference, so the result
	// keeps to paths with a single leading slash.
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") || strings.HasPrefix(path, `/\`) {
		return "/"
	}
	if ref.RawQuery != "" {
		path += "?" + ref.RawQuery
	}
	return path
}

// lang is the language of the response to r: the choice stored in the
// language cookie, otherwise the browser preference.
func (s *Server) lang(r *http.Request) i18n.Lang {
	if l, ok := r.Context().Value(langOverrideKey{}).(i18n.Lang); ok {
		return l
	}
	return i18n.Detect(r, s.cfg.LangCookieName)
}

// secureCookies reports whether cookies in the response to r carry the Secure
// attribute (COOKIE_SECURE, see config.CookieSecureModes).
func (s *Server) secureCookies(r *http.Request) bool {
	mode := s.cfg.CookieSecure
	return mode == "always" || (mode == "auto" &&
		(s.requestScheme(r) == "https" || strings.HasPrefix(strings.ToLower(s.cfg.PublicBaseURL), "https://")))
}

// pickLang returns the English text when the report is being rendered in
// English and one exists, and the German original otherwise.
//
// The fallback matters for stored reports: everything analysed before the
// English variants existed has them empty, and showing an empty explanation
// would be worse than showing a German one.
func pickLang(lang, de, en string) string {
	if i18n.Lang(lang) == i18n.EN && strings.TrimSpace(en) != "" {
		return en
	}
	return de
}

// gonePage renders a readable page for a link whose mailbox no longer exists.
//
// Reaching one of these is a normal event, not a malfunction: mailboxes expire
// on purpose, and that expiry is the privacy promise this service makes. It used
// to end in a blank page carrying the two English words "mailbox not found",
// with no explanation of why and no way onward — for a reader who had done
// nothing wrong and, in the German UI, may not read English at all.
func (s *Server) gonePage(w http.ResponseWriter, r *http.Request, status int) {
	lang := s.lang(r)
	title, body, back := "Dieser Link ist abgelaufen", "Testpostfächer und ihre Berichte werden nach Ablauf der Aufbewahrungsfrist automatisch gelöscht — das gehört zum Datenschutzversprechen dieses Dienstes. Der Bericht dahinter existiert nicht mehr und lässt sich auch nicht wiederherstellen. Schicken Sie einfach eine neue Testmail, um einen frischen Bericht zu bekommen.", "Neuen Test starten"
	if lang == i18n.EN {
		title, body, back = "This link has expired", "Test mailboxes and their reports are deleted automatically once the retention period is over — that is part of this service's privacy promise. The report behind this link no longer exists and cannot be restored. Send a new test message to get a fresh report.", "Start a new test"
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	_, _ = fmt.Fprintf(w, `<!doctype html><html lang="%s"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex">
<title>%s</title>
<style>
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
background:#f6f7f9;color:#1d2125;font:16px/1.6 system-ui,-apple-system,"Segoe UI",sans-serif}
main{max-width:34rem;padding:2rem;text-align:center}
h1{font-size:1.4rem;margin:0 0 .75rem}
p{margin:0 0 1.5rem;color:#4a5157}
a{display:inline-block;padding:.6rem 1.2rem;border-radius:.5rem;background:#1d2125;color:#fff;text-decoration:none}
@media (prefers-color-scheme:dark){body{background:#15181b;color:#e8eaed}p{color:#a8adb3}a{background:#e8eaed;color:#15181b}}
</style></head><body><main><h1>%s</h1><p>%s</p><a href="/">%s</a></main></body></html>`,
		lang, html.EscapeString(title), html.EscapeString(title), html.EscapeString(body), html.EscapeString(back))
}

func (s *Server) ready(w http.ResponseWriter, _ *http.Request) {
	// The DNS failure counter is reported here but does not make the service
	// unready on purpose: a restart cannot fix a resolver outage, it would only
	// take the service down on top of it. What was missing was visibility — an
	// outage used to show up nowhere except as odd results inside individual
	// reports, with a green healthcheck and no log line. A number climbing here
	// means this server's resolver needs attention, not the senders' domains.
	failures := analyzer.DNSFailureCount()
	w.WriteHeader(http.StatusOK)
	_, _ = fmt.Fprintf(w, "ready\ndns_lookup_failures_total %d\n", failures)
}

func (s *Server) metricsPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write([]byte(s.metrics.RenderPrometheus()))
}

func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	domain := s.requestSMTPDomain(r)
	// Phase 2: mailbox creation is now client-side (crypto key generation in browser).
	// The home page renders an empty widget; JavaScript fills it after generating
	// the X25519 key pair and calling POST /api/mailboxes with {identifier, public_key}.
	stats, _ := s.store.GetGlobalStats(r.Context())
	data := HomeData{
		AppName:              s.cfg.AppName,
		Domain:               domain,
		PublicURL:            s.publicBaseURL(r),
		Stats:                stats,
		Lang:                 string(s.lang(r)),
		EnableInboxPlacement: s.seeds != nil,
		IPTProviderNames:     s.iptProviderNames(),
		IPTProviders:         s.iptProviders(),
		IPTTestMinutes:       int(s.cfg.IPTTestDuration / time.Minute),
	}
	s.render(w, "home", data)
}

func (s *Server) createMailbox(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ip := s.clientIP(r)
	ctx := r.Context()

	active, err := s.store.CountActiveMailboxesByIP(ctx, ip)
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	if active >= s.cfg.MaxActivePerIP {
		http.Error(w, "too many active mailboxes for this IP", http.StatusTooManyRequests)
		return
	}
	activeGlobal, err := s.store.CountActiveMailboxes(ctx)
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	if activeGlobal >= s.cfg.MaxActiveGlobal {
		http.Error(w, "too many active mailboxes globally", http.StatusTooManyRequests)
		return
	}

	// Phase 2: try to parse a client-supplied {identifier, public_key} body.
	// If present and valid, use client-generated identity (E2E path).
	// Otherwise fall back to server-side generation (legacy/API-tool path).
	var mb model.Mailbox
	domain := s.requestSMTPDomain(r)

	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		var body struct {
			Identifier           string `json:"identifier"`
			PublicKey            string `json:"public_key"` // hex-encoded 32-byte X25519 public key
			CheckDomainAge       bool   `json:"check_domain_age"`
			CheckDomainBlocklist bool   `json:"check_domain_blocklist"`
			CheckBrokenLinks     bool   `json:"check_broken_links"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err == nil &&
			body.Identifier != "" && body.PublicKey != "" {
			// Validate: identifier must equal sealedbox.Identifier(decoded public key).
			pubBytes, hexErr := hex.DecodeString(body.PublicKey)
			if hexErr != nil || len(pubBytes) != 32 {
				http.Error(w, "invalid public_key", http.StatusBadRequest)
				return
			}
			if sealedbox.Identifier(pubBytes) != body.Identifier {
				http.Error(w, "identifier does not match public_key", http.StatusBadRequest)
				return
			}
			addr := body.Identifier + "@" + cleanDomain(domain)
			// Check address is not already in use (e.g. replay).
			if existing, lookErr := s.store.GetMailboxByToken(ctx, body.Identifier); lookErr == nil {
				// Return existing mailbox if still valid — idempotent create.
				if time.Now().UTC().Before(existing.ExpiresAt) {
					_ = s.store.TouchMailbox(ctx, existing.ID)
					jsonResp(w, http.StatusOK, s.mailboxJSON(existing, r))
					return
				}
				// Expired — delete and re-create.
				_ = s.store.DeleteMailboxByToken(ctx, existing.Token)
			}
			mb, err = s.store.CreateMailbox(ctx, body.Identifier, addr, body.PublicKey, ip, s.cfg.MailboxTTL)
			if err != nil {
				http.Error(w, "could not create mailbox", http.StatusInternalServerError)
				return
			}
			// Persist optional third-party check opt-ins chosen by the user.
			if body.CheckDomainAge || body.CheckDomainBlocklist || body.CheckBrokenLinks {
				_ = s.store.UpdateMailboxChecks(ctx, mb.Token, body.CheckDomainAge, body.CheckDomainBlocklist, body.CheckBrokenLinks)
				mb.CheckDomainAge = body.CheckDomainAge
				mb.CheckDomainBlocklist = body.CheckDomainBlocklist
				mb.CheckBrokenLinks = body.CheckBrokenLinks
			}
			s.metrics.IncMailboxesCreated()
			jsonResp(w, http.StatusCreated, s.mailboxJSON(mb, r))
			return
		}
		// JSON body present but no crypto fields → legacy JSON create.
		token, addr, genErr := s.generateMailboxAddress(ctx, domain)
		if genErr != nil {
			http.Error(w, "could not create mailbox", http.StatusInternalServerError)
			return
		}
		mb, err = s.store.CreateMailbox(ctx, token, addr, "", ip, s.cfg.MailboxTTL)
		if err != nil {
			http.Error(w, "could not create mailbox", http.StatusInternalServerError)
			return
		}
		s.metrics.IncMailboxesCreated()
		jsonResp(w, http.StatusCreated, s.mailboxJSON(mb, r))
		return
	}

	// Form POST fallback (non-JSON).
	token, addr, err := s.generateMailboxAddress(ctx, domain)
	if err != nil {
		http.Error(w, "could not create mailbox", http.StatusInternalServerError)
		return
	}
	mb, err = s.store.CreateMailbox(ctx, token, addr, "", ip, s.cfg.MailboxTTL)
	if err != nil {
		http.Error(w, "could not create mailbox", http.StatusInternalServerError)
		return
	}
	s.metrics.IncMailboxesCreated()
	s.setMailboxCookie(w, r, mb)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

func (s *Server) mailboxPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	token := strings.TrimPrefix(r.URL.Path, "/mailbox/")
	if token == "" || strings.Contains(token, "/") {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	mb, err := s.store.GetMailboxByToken(ctx, token)
	if err != nil {
		status := http.StatusInternalServerError
		if errors.Is(err, store.ErrNotFound) {
			status = http.StatusNotFound
		}
		s.gonePage(w, r, status)
		return
	}
	_ = s.store.TouchMailbox(ctx, mb.ID)

	msgs, err := s.store.ListMessagesWithReports(ctx, mb.ID, 30)
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}
	s.render(w, "mailbox", MailboxData{
		AppName:       s.cfg.AppName,
		Mailbox:       mb,
		Messages:      msgs,
		Now:           time.Now().UTC(),
		PublicURL:     s.publicBaseURL(r),
		Lang:          string(s.lang(r)),
		RetentionDays: int(s.cfg.RetentionTTL.Hours() / 24),
	})
}

func (s *Server) reportPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	token := strings.TrimPrefix(r.URL.Path, "/report/")
	if token == "" || strings.Contains(token, "/") {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	mb, err := s.store.GetMailboxByToken(ctx, token)
	if err != nil {
		s.gonePage(w, r, http.StatusNotFound)
		return
	}

	msgs, err := s.store.ListMessagesWithReports(ctx, mb.ID, 100)
	if err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}

	var selected *model.MessageWithReport
	msgRefQuery := strings.TrimSpace(r.URL.Query().Get("msg"))
	selected = selectMessageWithReport(token, msgs, msgRefQuery)
	if selected == nil {
		for i := range msgs {
			if msgs[i].Report != nil {
				selected = &msgs[i]
				break
			}
		}
	}
	if selected == nil || selected.Report == nil {
		http.Error(w, "report not found", http.StatusNotFound)
		return
	}

	encrypted := selected.Message.Encrypted()
	var plainText, htmlSource string
	if !encrypted {
		plainText, htmlSource = messageBodyViews(selected.Message.RawSource)
	}
	statuses := map[string]int{"pass": 0, "warn": 0, "fail": 0, "info": 0}
	sortChecks(selected.Report.Checks)
	for _, c := range selected.Report.Checks {
		statuses[c.Status]++
	}
	checkGroups := groupReportChecks(selected.Report.Checks, string(s.lang(r)))
	linkGroups := groupLinksByDomain(selected.Report.Links)
	msgRef := messageReference(mb.Token, selected.Message.ID)
	s.render(w, "report", ReportData{
		AppName:              s.cfg.AppName,
		Message:              selected.Message,
		Mailbox:              mb,
		Report:               *selected.Report,
		Statuses:             statuses,
		CheckGroups:          checkGroups,
		LinkGroups:           linkGroups,
		LinkTotal:            len(selected.Report.Links),
		HeroTitle:            reportHeroTitle(selected.Report.Score, string(s.lang(r))),
		HeroSubtitle:         reportHeroSubtitle(selected.Report.Score, string(s.lang(r))),
		PlainTextBody:        plainText,
		HTMLSourceBody:       htmlSource,
		HTMLPreviewBody:      htmlSource,
		Encrypted:            encrypted,
		MsgRef:               msgRef,
		Lang:                 string(s.lang(r)),
		EnableInboxPlacement: s.seeds != nil,
		IPTProviderNames:     s.iptProviderNames(),
		IPTProviders:         s.iptProviders(),
		IPTTestMinutes:       int(s.cfg.IPTTestDuration / time.Minute),
	})
}

func (s *Server) rawPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/raw/")
	parts := strings.Split(rest, "/")
	if len(parts) != 3 {
		http.NotFound(w, r)
		return
	}
	token := strings.TrimSpace(parts[0])
	msgRef := strings.TrimSpace(parts[1])
	part := strings.TrimSpace(parts[2])
	if token == "" || msgRef == "" {
		http.NotFound(w, r)
		return
	}

	mb, err := s.store.GetMailboxByToken(r.Context(), token)
	if err != nil {
		http.NotFound(w, r)
		return
	}

	msgs, err := s.store.ListMessagesByMailbox(r.Context(), mb.ID, 500)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	var msg *model.Message
	for i := range msgs {
		if messageReference(token, msgs[i].ID) == msgRef {
			msg = &msgs[i]
			break
		}
	}
	if msg == nil {
		http.NotFound(w, r)
		return
	}

	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	switch part {
	case "headers":
		_, _ = w.Write([]byte(msg.HeaderBlock))
	case "source":
		_, _ = w.Write([]byte(msg.RawSource))
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) aboutPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	s.render(w, "about", struct {
		AppName              string
		Domain               string
		PublicURL            string
		Lang                 string
		EnableInboxPlacement bool
		RetentionDays        int
		MailboxHours         int
	}{
		AppName:              s.cfg.AppName,
		Domain:               host,
		PublicURL:            s.publicBaseURL(r),
		Lang:                 string(s.lang(r)),
		EnableInboxPlacement: s.seeds != nil,
		RetentionDays:        int(s.cfg.RetentionTTL.Hours() / 24),
		MailboxHours:         int(s.cfg.MailboxTTL.Hours()),
	})
}

func (s *Server) privacyPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	s.render(w, "privacy", PrivacyData{
		AppName:           s.cfg.AppName,
		PublicURL:         s.publicBaseURL(r),
		OperatorName:      s.cfg.PrivacyOperatorName,
		OperatorAddress:   s.cfg.PrivacyOperatorAddress,
		OperatorEmail:     s.cfg.PrivacyOperatorEmail,
		HideTemplateNote:  s.cfg.PrivacyHideTemplateNote,
		Lang:              string(s.lang(r)),
		CookieSecure:      s.cfg.CookieSecure,
		LangCookieName:    s.cfg.LangCookieName,
		LangCookieDays:    s.cfg.LangCookieDays,
		MailboxCookieName: s.cfg.MailboxCookieName,
		MailboxHours:      int(s.cfg.MailboxTTL.Hours()),
		RetentionDays:     int(s.cfg.RetentionTTL.Hours() / 24),
		DNSFallback:       resolverHosts(s.cfg.DNSFallbackResolvers),
	})
}

// resolverHosts strips the port from host:port resolver addresses.
func resolverHosts(addrs []string) []string {
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		if h, _, err := net.SplitHostPort(a); err == nil {
			a = h
		}
		out = append(out, a)
	}
	return out
}

func (s *Server) reportAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		jsonResp(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/api/reports/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 {
		jsonResp(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	token := strings.TrimSpace(parts[0])
	msgRef := strings.TrimSpace(parts[1])
	if token == "" || msgRef == "" {
		jsonResp(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}

	mb, err := s.store.GetMailboxByToken(r.Context(), token)
	if err != nil {
		jsonResp(w, http.StatusNotFound, map[string]string{"error": "mailbox not found"})
		return
	}
	msgs, err := s.store.ListMessagesWithReports(r.Context(), mb.ID, 500)
	if err != nil {
		jsonResp(w, http.StatusInternalServerError, map[string]string{"error": "db error"})
		return
	}
	selected := selectMessageWithReport(token, msgs, msgRef)
	if selected == nil || selected.Report == nil {
		jsonResp(w, http.StatusNotFound, map[string]string{"error": "report not found"})
		return
	}

	jsonResp(w, http.StatusOK, map[string]any{
		"mailbox": map[string]any{
			"token":      mb.Token,
			"address":    mb.Address,
			"expires_at": mb.ExpiresAt,
		},
		"message": map[string]any{
			"reference":   msgRef,
			"received_at": selected.Message.ReceivedAt,
			"smtp_from":   selected.Message.SMTPFrom,
			"rcpt_to":     selected.Message.RCPTTo,
			"remote_ip":   selected.Message.RemoteIP,
			"helo":        selected.Message.HELO,
			"subject":     selected.Message.Subject,
			"size_bytes":  selected.Message.SizeBytes,
		},
		"report": selected.Report,
	})
}

// payloadAPI serves the encrypted payload blob for a single message so the
// browser can decrypt it client-side (Phase 4).
// Route: GET /api/payload/{token}/{msgref}
func (s *Server) payloadAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		jsonResp(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	// Dedicated tighter rate limit for this endpoint to slow down ciphertext enumeration.
	ip := s.clientIP(r)
	if s.payloadLimiter != nil && !s.payloadLimiter.Allow("payload:"+ip) {
		jsonResp(w, http.StatusTooManyRequests, map[string]string{"error": "rate limited"})
		return
	}
	parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/api/payload/"), "/", 2)
	if len(parts) != 2 {
		jsonResp(w, http.StatusBadRequest, map[string]string{"error": "bad path"})
		return
	}
	token, msgRef := parts[0], parts[1]
	ctx := r.Context()

	mb, err := s.store.GetMailboxByToken(ctx, token)
	if err != nil {
		jsonResp(w, http.StatusNotFound, map[string]string{"error": "not found"})
		return
	}
	if mb.PublicKey == "" {
		jsonResp(w, http.StatusNotFound, map[string]string{"error": "mailbox not encrypted"})
		return
	}

	msgs, err := s.store.ListMessagesWithReports(ctx, mb.ID, 100)
	if err != nil {
		jsonResp(w, http.StatusInternalServerError, map[string]string{"error": "db error"})
		return
	}
	selected := selectMessageWithReport(token, msgs, msgRef)
	if selected == nil {
		jsonResp(w, http.StatusNotFound, map[string]string{"error": "message not found"})
		return
	}
	if !selected.Message.Encrypted() {
		jsonResp(w, http.StatusNotFound, map[string]string{"error": "message not encrypted"})
		return
	}

	jsonResp(w, http.StatusOK, map[string]any{
		"payload_enc": selected.Message.PayloadEnc,
		"token":       token,
	})
}

// recheckAPI re-runs a single external-dependent check live (after a DNS fix),
// without requiring a new test mail. The client supplies the externally-observable
// inputs (domain/IP/etc.) from the decrypted report; nothing is stored.
// Route: POST /api/recheck/{token}/{msgref}
func (s *Server) recheckAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonResp(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	ip := s.clientIP(r)
	if s.payloadLimiter != nil && !s.payloadLimiter.Allow("recheck:"+ip) {
		jsonResp(w, http.StatusTooManyRequests, map[string]string{"error": "rate limited"})
		return
	}
	parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/api/recheck/"), "/", 2)
	if len(parts) != 2 || parts[0] == "" {
		jsonResp(w, http.StatusBadRequest, map[string]string{"error": "bad path"})
		return
	}
	// Require a valid (existing) mailbox token so this can't be used anonymously.
	mb, err := s.store.GetMailboxByToken(r.Context(), parts[0])
	if err != nil {
		jsonResp(w, http.StatusNotFound, map[string]string{"error": "mailbox not found"})
		return
	}
	var body struct {
		CheckID        string   `json:"check_id"`
		FromDomain     string   `json:"from_domain"`
		EnvelopeDomain string   `json:"envelope_domain"`
		ReturnDomain   string   `json:"return_domain"`
		RemoteIP       string   `json:"remote_ip"`
		HELO           string   `json:"helo"`
		DKIMSignature  string   `json:"dkim_signature"`
		Links          []string `json:"links"`
		// The finding this recheck replaces. The report page sends it so a
		// recheck that can only confirm a record exists keeps the original
		// penalty rather than clearing a verdict it never re-verified. Older
		// clients omit it; the analyzer then falls back to a conservative value
		// instead of to zero.
		PrevStatus string  `json:"prev_status"`
		PrevDelta  float64 `json:"prev_delta"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&body); err != nil {
		jsonResp(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	if !analyzer.Recheckable(body.CheckID) {
		jsonResp(w, http.StatusBadRequest, map[string]string{"error": "check not re-checkable"})
		return
	}
	// If the client explicitly activates an opt-in check, persist the flag.
	if r.URL.Query().Get("activate") == "1" {
		switch body.CheckID {
		case "domain_age":
			_ = s.store.UpdateMailboxChecks(r.Context(), mb.Token, true, mb.CheckDomainBlocklist, mb.CheckBrokenLinks)
		case "domain_blocklist":
			_ = s.store.UpdateMailboxChecks(r.Context(), mb.Token, mb.CheckDomainAge, true, mb.CheckBrokenLinks)
		case "broken_links":
			_ = s.store.UpdateMailboxChecks(r.Context(), mb.Token, mb.CheckDomainAge, mb.CheckDomainBlocklist, true)
		}
	}
	res, ok := s.engine.Recheck(r.Context(), body.CheckID, analyzer.RecheckInput{
		FromDomain:     body.FromDomain,
		EnvelopeDomain: body.EnvelopeDomain,
		ReturnDomain:   body.ReturnDomain,
		RemoteIP:       body.RemoteIP,
		HELO:           body.HELO,
		DKIMSignature:  body.DKIMSignature,
		Links:          body.Links,
		PrevStatus:     body.PrevStatus,
		PrevDelta:      body.PrevDelta,
	})
	if !ok {
		jsonResp(w, http.StatusBadRequest, map[string]string{"error": "recheck failed"})
		return
	}
	jsonResp(w, http.StatusOK, res)
}

// recheckPersistAPI persists the result of a client-side recheck. Because reports
// are end-to-end encrypted, the server cannot edit them itself: the client
// re-seals the updated payload (with the rechecked check + recomputed values) and
// sends the new ciphertext plus the cleartext check list. The server stores the
// new ciphertext, recomputes the authoritative score/label from the checks, and
// updates the cleartext report row. Route: POST /api/recheck-persist/{token}/{msgref}
func (s *Server) recheckPersistAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonResp(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	ip := s.clientIP(r)
	if s.payloadLimiter != nil && !s.payloadLimiter.Allow("recheck:"+ip) {
		jsonResp(w, http.StatusTooManyRequests, map[string]string{"error": "rate limited"})
		return
	}
	parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/api/recheck-persist/"), "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		jsonResp(w, http.StatusBadRequest, map[string]string{"error": "bad path"})
		return
	}
	token, msgRef := parts[0], parts[1]
	ctx := r.Context()

	mb, err := s.store.GetMailboxByToken(ctx, token)
	if err != nil {
		jsonResp(w, http.StatusNotFound, map[string]string{"error": "mailbox not found"})
		return
	}
	msgs, err := s.store.ListMessagesByMailbox(ctx, mb.ID, 500)
	if err != nil {
		jsonResp(w, http.StatusInternalServerError, map[string]string{"error": "db error"})
		return
	}
	var msg *model.Message
	for i := range msgs {
		if messageReference(token, msgs[i].ID) == msgRef {
			msg = &msgs[i]
			break
		}
	}
	if msg == nil || !msg.Encrypted() {
		jsonResp(w, http.StatusNotFound, map[string]string{"error": "message not found"})
		return
	}

	var body struct {
		PayloadEnc string              `json:"payload_enc"`
		Checks     []model.CheckResult `json:"checks"`
	}
	// The payload holds the message source, for 8-bit text outside UTF-8 a second
	// time as base64, so the limit follows MAX_MESSAGE_BYTES.
	persistLimit := s.cfg.MaxMessageBytes*6 + 1024*1024
	if err := json.NewDecoder(io.LimitReader(r.Body, persistLimit)).Decode(&body); err != nil {
		jsonResp(w, http.StatusBadRequest, map[string]string{"error": "Der neu verschlüsselte Bericht ließ sich nicht lesen oder ist zu groß. Laden Sie den Bericht neu und wiederholen Sie die Prüfung."})
		return
	}
	// Validate the new ciphertext is a real sealed blob ("MPE1" magic) before storing.
	if blob, derr := base64.RawURLEncoding.DecodeString(body.PayloadEnc); derr != nil || len(blob) < 4 || string(blob[:4]) != "MPE1" {
		jsonResp(w, http.StatusBadRequest, map[string]string{"error": "invalid payload"})
		return
	}
	if len(body.Checks) == 0 {
		jsonResp(w, http.StatusBadRequest, map[string]string{"error": "no checks"})
		return
	}

	// Authoritative score from the supplied checks (not gameable via a sent number).
	score, label := analyzer.ComputeScore(body.Checks)
	stripped := make([]model.CheckResult, 0, len(body.Checks))
	for _, c := range body.Checks {
		stripped = append(stripped, model.CheckResult{ID: c.ID, Name: c.Name, Status: c.Status})
	}
	checksJSON, _ := json.Marshal(stripped)

	if err := s.store.UpdateMessagePayloadEnc(ctx, msg.ID, body.PayloadEnc); err != nil {
		jsonResp(w, http.StatusInternalServerError, map[string]string{"error": "store error"})
		return
	}
	if err := s.store.UpdateReportScoreChecks(ctx, msg.ID, score, label, string(checksJSON)); err != nil {
		jsonResp(w, http.StatusInternalServerError, map[string]string{"error": "store error"})
		return
	}
	jsonResp(w, http.StatusOK, map[string]any{"status": "saved", "score": score, "score_label": label})
}

// reanalyzeAPI fragt alles neu ab, was von DNS abhängt, und berechnet den Bericht
// neu: SPF, DKIM und DMARC der Nachricht, DNS-Records, Blocklisten und die
// Bewertung. Der Browser schickt den Quelltext aus dem entschlüsselten Bericht
// mit; der Server speichert nichts und liefert den neuen Bericht zurück. Der
// Browser sichert ihn danach über /api/recheck-persist verschlüsselt.
// Route: POST /api/reanalyze/{token}/{msgref}
func (s *Server) reanalyzeAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonResp(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	ip := s.clientIP(r)
	if s.payloadLimiter != nil && !s.payloadLimiter.Allow("recheck:"+ip) {
		jsonResp(w, http.StatusTooManyRequests, map[string]string{"error": "rate limited"})
		return
	}
	parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/api/reanalyze/"), "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		jsonResp(w, http.StatusBadRequest, map[string]string{"error": "bad path"})
		return
	}
	ctx := r.Context()
	mb, err := s.store.GetMailboxByToken(ctx, parts[0])
	if err != nil {
		jsonResp(w, http.StatusNotFound, map[string]string{"error": "mailbox not found"})
		return
	}
	msgs, err := s.store.ListMessagesByMailbox(ctx, mb.ID, 500)
	if err != nil {
		jsonResp(w, http.StatusInternalServerError, map[string]string{"error": "db error"})
		return
	}
	found := false
	for i := range msgs {
		if messageReference(parts[0], msgs[i].ID) == parts[1] {
			found = true
			break
		}
	}
	if !found {
		jsonResp(w, http.StatusNotFound, map[string]string{"error": "message not found"})
		return
	}
	var body struct {
		RawSource string `json:"raw_source"`
		// RawSourceB64 carries a source that is no valid UTF-8, byte for byte.
		RawSourceB64 string `json:"raw_source_b64"`
		RemoteIP     string `json:"remote_ip"`
		HELO         string `json:"helo"`
		SMTPFrom     string `json:"smtp_from"`
	}
	// Base64 and JSON escaping make the request larger than the message.
	limit := s.cfg.MaxMessageBytes*3/2 + 64*1024
	if err := json.NewDecoder(io.LimitReader(r.Body, limit)).Decode(&body); err != nil {
		jsonResp(w, http.StatusBadRequest, map[string]string{"error": "Die Anfrage zur Neuprüfung ließ sich nicht lesen. Laden Sie den Bericht neu und versuchen Sie es erneut."})
		return
	}
	raw := body.RawSource
	if body.RawSourceB64 != "" {
		exact, err := base64.StdEncoding.DecodeString(body.RawSourceB64)
		if err != nil {
			jsonResp(w, http.StatusBadRequest, map[string]string{"error": "Der Quelltext in raw_source_b64 ist kein gültiges Base64. Laden Sie den Bericht neu und versuchen Sie es erneut."})
			return
		}
		raw = string(exact)
	}
	if strings.TrimSpace(raw) == "" {
		jsonResp(w, http.StatusBadRequest, map[string]string{"error": "Die Anfrage enthält keinen Quelltext. Öffnen Sie den Bericht über Ihren Direktlink und versuchen Sie es erneut."})
		return
	}
	// Die Neuprüfung fragt viele DNS-Server nacheinander und braucht mehr Zeit als
	// der übliche Schreibrahmen der Antwort.
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Now().Add(reanalyzeTimeout + 5*time.Second))
	ctx, cancel := context.WithTimeout(ctx, reanalyzeTimeout)
	defer cancel()

	if s.reverify != nil {
		raw = s.reverify(ctx, body.RemoteIP, body.HELO, body.SMTPFrom, mb.Address, false, raw)
	}
	report := s.engine.Analyze(ctx, analyzer.Input{
		Message: model.Message{
			MailboxID: mb.ID, SMTPFrom: body.SMTPFrom, RCPTTo: mb.Address, RemoteIP: body.RemoteIP,
			HELO: body.HELO, ReceivedAt: time.Now().UTC(), RawSource: raw,
		},
		SMTPDomain:            s.cfg.SMTPDomain,
		EnableDomainAge:       mb.CheckDomainAge,
		EnableDomainBlocklist: mb.CheckDomainBlocklist,
		EnableBrokenLinks:     mb.CheckBrokenLinks,
	})
	head, _, _ := strings.Cut(strings.ReplaceAll(raw, "\r\n", "\n"), "\n\n")
	out := map[string]any{
		"report":       report,
		"raw_source":   raw,
		"header_block": strings.ReplaceAll(head, "\n", "\r\n"),
	}
	if !utf8.ValidString(raw) {
		out["raw_source_b64"] = base64.StdEncoding.EncodeToString([]byte(raw))
	}
	jsonResp(w, http.StatusOK, out)
}

// reanalyzeTimeout begrenzt die Neuprüfung. Sie entspricht der Zeit, die der
// Empfang einer Mail für Prüfung und Analyse hat.
const reanalyzeTimeout = 45 * time.Second

// iptProviderNames returns the display names of all configured seed providers,
// or nil when the feature is disabled.
func (s *Server) iptProviderNames() []string {
	if s.seeds == nil {
		return nil
	}
	return s.seeds.ProviderNames()
}

// iptProviders returns provider display info including availability from the
// cached health check. Providers with all accounts failed are marked unavailable.
func (s *Server) iptProviders() []IPTProviderInfo {
	if s.seeds == nil {
		return nil
	}
	out := make([]IPTProviderInfo, 0, len(s.seeds.Providers))
	for _, p := range s.seeds.Providers {
		available := false
		for _, acc := range p.Accounts {
			key := p.Name + ":" + acc.User
			if v, ok := s.iptHealth.Load(key); ok {
				if v.(ipt.AccountStatus).OK {
					available = true
					break
				}
			} else {
				// No health data yet — assume available.
				available = true
				break
			}
		}
		out = append(out, IPTProviderInfo{Name: p.Name, Available: available})
	}
	return out
}

// simulatePage serves the /simulate UI page.
func (s *Server) simulatePage(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/simulate" {
		http.NotFound(w, r)
		return
	}
	lang := string(s.lang(r))
	s.render(w, "simulate", map[string]any{
		"Lang": lang,
	})
}

// simulateAPI analyzes a raw RFC 2822 source in simulation mode (no persistence).
// Route: POST /api/simulate
func (s *Server) simulateAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonResp(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	ip := s.clientIP(r)
	if s.payloadLimiter != nil && !s.payloadLimiter.Allow("simulate:"+ip) {
		jsonResp(w, http.StatusTooManyRequests, map[string]string{"error": "rate limited"})
		return
	}
	var body struct {
		Token  string `json:"token"`
		Source string `json:"source"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 512*1024)).Decode(&body); err != nil {
		jsonResp(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	if _, err := s.store.GetMailboxByToken(r.Context(), body.Token); err != nil {
		jsonResp(w, http.StatusUnauthorized, map[string]string{"error": "invalid token"})
		return
	}
	if strings.TrimSpace(body.Source) == "" {
		jsonResp(w, http.StatusBadRequest, map[string]string{"error": "source is empty"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	report := s.engine.Analyze(ctx, analyzer.Input{
		Message:        model.Message{RawSource: body.Source},
		SimulationMode: true,
	})
	jsonResp(w, http.StatusOK, report)
}

// simulateRecheckAPI re-runs a single DNS/external check for the simulator.
// Route: POST /api/simulate/recheck/{token}
func (s *Server) simulateRecheckAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonResp(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	ip := s.clientIP(r)
	if s.payloadLimiter != nil && !s.payloadLimiter.Allow("recheck:"+ip) {
		jsonResp(w, http.StatusTooManyRequests, map[string]string{"error": "rate limited"})
		return
	}
	token := strings.TrimPrefix(r.URL.Path, "/api/simulate/recheck/")
	if token == "" {
		jsonResp(w, http.StatusBadRequest, map[string]string{"error": "missing token"})
		return
	}
	if _, err := s.store.GetMailboxByToken(r.Context(), token); err != nil {
		jsonResp(w, http.StatusNotFound, map[string]string{"error": "mailbox not found"})
		return
	}
	var body struct {
		CheckID        string   `json:"check_id"`
		FromDomain     string   `json:"from_domain"`
		EnvelopeDomain string   `json:"envelope_domain"`
		ReturnDomain   string   `json:"return_domain"`
		RemoteIP       string   `json:"remote_ip"`
		HELO           string   `json:"helo"`
		DKIMSignature  string   `json:"dkim_signature"`
		Links          []string `json:"links"`
		// The finding this recheck replaces. The report page sends it so a
		// recheck that can only confirm a record exists keeps the original
		// penalty rather than clearing a verdict it never re-verified. Older
		// clients omit it; the analyzer then falls back to a conservative value
		// instead of to zero.
		PrevStatus string  `json:"prev_status"`
		PrevDelta  float64 `json:"prev_delta"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&body); err != nil {
		jsonResp(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
		return
	}
	if !analyzer.Recheckable(body.CheckID) {
		jsonResp(w, http.StatusBadRequest, map[string]string{"error": "check not re-checkable"})
		return
	}
	res, ok := s.engine.Recheck(r.Context(), body.CheckID, analyzer.RecheckInput{
		FromDomain:     body.FromDomain,
		EnvelopeDomain: body.EnvelopeDomain,
		ReturnDomain:   body.ReturnDomain,
		RemoteIP:       body.RemoteIP,
		HELO:           body.HELO,
		DKIMSignature:  body.DKIMSignature,
		Links:          body.Links,
		PrevStatus:     body.PrevStatus,
		PrevDelta:      body.PrevDelta,
	})
	if !ok {
		jsonResp(w, http.StatusBadRequest, map[string]string{"error": "recheck failed"})
		return
	}
	jsonResp(w, http.StatusOK, res)
}

// mailboxJSON returns the standard JSON payload for a newly created/found mailbox.
func (s *Server) mailboxJSON(mb model.Mailbox, r *http.Request) map[string]any {
	base := s.publicBaseURL(r)
	return map[string]any{
		"token":                  mb.Token,
		"address":                mb.Address,
		"encrypted":              mb.PublicKey != "",
		"expires_at":             mb.ExpiresAt,
		"mailbox_url":            fmt.Sprintf("%s/mailbox/%s", base, mb.Token),
		"status_path":            fmt.Sprintf("/api/mailboxes/%s/status", mb.Token),
		"events_path":            fmt.Sprintf("/api/mailboxes/%s/events", mb.Token),
		"check_domain_age":       mb.CheckDomainAge,
		"check_domain_blocklist": mb.CheckDomainBlocklist,
		"check_broken_links":     mb.CheckBrokenLinks,
	}
}

func (s *Server) mailboxAPI(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/mailboxes/")
	parts := strings.Split(path, "/")
	if len(parts) < 2 {
		http.NotFound(w, r)
		return
	}
	token, action := parts[0], parts[1]
	ctx := r.Context()
	switch {
	// Inbox placement test routes: /api/mailboxes/{token}/ipt/start
	// and /api/mailboxes/{token}/ipt/{pt}/events and /api/mailboxes/{token}/ipt/{pt}
	case action == "ipt" && len(parts) == 3 && parts[2] == "start" && r.Method == http.MethodPost:
		s.iptStartAPI(w, r, token)
	case action == "ipt" && len(parts) == 4 && parts[3] == "events" && r.Method == http.MethodGet:
		s.iptEventsAPI(w, r, token, parts[2])
	case action == "ipt" && len(parts) == 3 && r.Method == http.MethodGet:
		s.iptResultAPI(w, r, token, parts[2])

	case action == "status" && r.Method == http.MethodGet:
		mb, err := s.store.GetMailboxByToken(ctx, token)
		if err != nil {
			jsonResp(w, http.StatusNotFound, map[string]string{"error": "not found"})
			return
		}
		resp, err := s.mailboxStatusPayload(ctx, mb, 1)
		if err != nil {
			jsonResp(w, http.StatusInternalServerError, map[string]string{"error": "db error"})
			return
		}
		jsonResp(w, http.StatusOK, resp)
	case action == "events" && r.Method == http.MethodGet:
		s.mailboxEvents(w, r, token)
	case action == "checks" && r.Method == http.MethodPost:
		// Per-mailbox opt-in for third-party reputation checks. The user makes an
		// informed choice on the home page (consent modal) before sending the test
		// mail; the analysis at receipt time reads these flags. See /privacy §2.2.
		var body struct {
			CheckDomainAge       bool `json:"check_domain_age"`
			CheckDomainBlocklist bool `json:"check_domain_blocklist"`
			CheckBrokenLinks     bool `json:"check_broken_links"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1024)).Decode(&body); err != nil {
			jsonResp(w, http.StatusBadRequest, map[string]string{"error": "invalid body"})
			return
		}
		if err := s.store.UpdateMailboxChecks(ctx, token, body.CheckDomainAge, body.CheckDomainBlocklist, body.CheckBrokenLinks); err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, store.ErrNotFound) {
				status = http.StatusNotFound
			}
			jsonResp(w, status, map[string]string{"error": "mailbox not found"})
			return
		}
		jsonResp(w, http.StatusOK, map[string]any{
			"status":                 "updated",
			"check_domain_age":       body.CheckDomainAge,
			"check_domain_blocklist": body.CheckDomainBlocklist,
			"check_broken_links":     body.CheckBrokenLinks,
		})

	case action == "delete" && r.Method == http.MethodPost:
		err := s.store.DeleteMailboxByToken(ctx, token)
		if err != nil {
			status := http.StatusInternalServerError
			if errors.Is(err, store.ErrNotFound) {
				status = http.StatusNotFound
			}
			jsonResp(w, status, map[string]string{"error": "mailbox not found"})
			return
		}
		jsonResp(w, http.StatusOK, map[string]string{"status": "deleted"})

	default:
		http.NotFound(w, r)
	}
}

func (s *Server) mailboxStatusPayload(ctx context.Context, mb model.Mailbox, limit int) (map[string]any, error) {
	msgs, err := s.store.ListMessagesWithReports(ctx, mb.ID, limit)
	if err != nil {
		return nil, err
	}
	resp := map[string]any{"mailbox": mb.Address, "expires_at": mb.ExpiresAt, "message_count": 0}
	if len(msgs) > 0 {
		resp["message_count"] = len(msgs)
		resp["latest_message_id"] = msgs[0].Message.ID
		resp["latest_received_at"] = msgs[0].Message.ReceivedAt
		if msgs[0].Report != nil {
			resp["latest_report_path"] = fmt.Sprintf("/report/%s?msg=%s", mb.Token, messageReference(mb.Token, msgs[0].Message.ID))
			resp["latest_score"] = msgs[0].Report.Score
		}
	}
	return resp, nil
}

func (s *Server) mailboxEvents(w http.ResponseWriter, r *http.Request, token string) {
	mb, err := s.store.GetMailboxByToken(r.Context(), token)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming not supported", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()

	lastPayload := ""
	send := func() error {
		resp, err := s.mailboxStatusPayload(r.Context(), mb, 1)
		if err != nil {
			return err
		}
		raw, _ := json.Marshal(resp)
		if string(raw) == lastPayload {
			return nil
		}
		lastPayload = string(raw)
		_, _ = fmt.Fprintf(w, "event: status\ndata: %s\n\n", raw)
		flusher.Flush()
		return nil
	}

	if err := send(); err != nil {
		http.Error(w, "db error", http.StatusInternalServerError)
		return
	}

	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			if err := send(); err != nil {
				_, _ = fmt.Fprintf(w, "event: error\ndata: {\"error\":\"db error\"}\n\n")
				flusher.Flush()
				return
			}
		}
	}
}

func (s *Server) mailboxByID(ctx context.Context, id int64) (model.Mailbox, error) {
	return s.store.GetMailboxByID(ctx, id)
}

func (s *Server) generateMailboxAddress(ctx context.Context, domain string) (token, address string, err error) {
	domain = cleanDomain(domain)
	if domain == "" {
		domain = "sender-report.local"
	}
	for i := 0; i < 8; i++ {
		tok, e := randomToken(6)
		if e != nil {
			return "", "", e
		}
		addr := tok + "@" + domain
		_, e = s.store.GetMailboxByAddress(ctx, addr)
		if errors.Is(e, store.ErrNotFound) {
			return tok, addr, nil
		}
		if e != nil {
			return "", "", e
		}
	}
	return "", "", fmt.Errorf("could not generate unique mailbox")
}

func randomToken(bytesLen int) (string, error) {
	b := make([]byte, bytesLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (s *Server) clientIP(r *http.Request) string {
	remoteIP := remoteAddrIP(r.RemoteAddr)
	if s.isTrustedProxy(remoteIP) {
		if xf := firstForwardedIP(r.Header.Get("X-Forwarded-For")); xf != "" {
			return xf
		}
	}
	if remoteIP != "" {
		return remoteIP
	}
	return r.RemoteAddr
}

func (s *Server) publicBaseURL(r *http.Request) string {
	if s.cfg.PublicBaseURL != "" {
		return s.cfg.PublicBaseURL
	}
	return s.requestScheme(r) + "://" + s.requestHost(r)
}

func (s *Server) requestSMTPDomain(r *http.Request) string {
	if domain := cleanDomain(s.cfg.SMTPDomain); domain != "" {
		return domain
	}
	return cleanDomain(s.requestHost(r))
}

func (s *Server) requestScheme(r *http.Request) string {
	if r.TLS != nil || s.cfg.EnableTLS {
		return "https"
	}
	if s.isRequestFromTrustedProxy(r) {
		if proto := firstHeaderValue(r.Header.Get("X-Forwarded-Proto")); proto == "https" || proto == "http" {
			return proto
		}
		if proto := forwardedHeaderValue(r.Header.Get("Forwarded"), "proto"); proto == "https" || proto == "http" {
			return proto
		}
	}
	return "http"
}

func (s *Server) requestHost(r *http.Request) string {
	host := strings.TrimSpace(r.Host)
	if s.isRequestFromTrustedProxy(r) {
		if forwardedHost := forwardedHeaderValue(r.Header.Get("Forwarded"), "host"); forwardedHost != "" {
			host = forwardedHost
		} else if xfHost := firstHeaderValue(r.Header.Get("X-Forwarded-Host")); xfHost != "" {
			host = xfHost
		}
	}
	host = strings.TrimSpace(strings.Trim(host, `"`))
	host = strings.TrimPrefix(host, "http://")
	host = strings.TrimPrefix(host, "https://")
	if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host = host[:i]
	}
	if host == "" {
		return "localhost:8080"
	}
	return host
}

func (s *Server) isRequestFromTrustedProxy(r *http.Request) bool {
	return s.isTrustedProxy(remoteAddrIP(r.RemoteAddr))
}

func firstHeaderValue(header string) string {
	for _, part := range strings.Split(header, ",") {
		if value := strings.ToLower(strings.TrimSpace(part)); value != "" {
			return value
		}
	}
	return ""
}

func forwardedHeaderValue(header, key string) string {
	key = strings.ToLower(strings.TrimSpace(key))
	for _, element := range strings.Split(header, ",") {
		for _, pair := range strings.Split(element, ";") {
			name, value, ok := strings.Cut(strings.TrimSpace(pair), "=")
			if !ok || strings.ToLower(strings.TrimSpace(name)) != key {
				continue
			}
			return strings.ToLower(strings.Trim(strings.TrimSpace(value), `"`))
		}
	}
	return ""
}

func cleanDomain(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	value = strings.TrimPrefix(value, "http://")
	value = strings.TrimPrefix(value, "https://")
	if strings.HasPrefix(value, "[") {
		if i := strings.Index(value, "]"); i >= 0 {
			return strings.Trim(value[:i+1], "[]")
		}
	}
	if host, _, err := net.SplitHostPort(value); err == nil {
		return strings.Trim(host, "[]")
	}
	if i := strings.IndexAny(value, ":/?#"); i >= 0 {
		value = value[:i]
	}
	return strings.Trim(value, "[]")
}

func parseTrustedProxyCIDRs(values []string) ([]*net.IPNet, error) {
	out := make([]*net.IPNet, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if ip := net.ParseIP(value); ip != nil {
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			_, cidr, _ := net.ParseCIDR(fmt.Sprintf("%s/%d", ip.String(), bits))
			out = append(out, cidr)
			continue
		}
		_, cidr, err := net.ParseCIDR(value)
		if err != nil {
			return nil, fmt.Errorf("invalid TRUSTED_PROXY_CIDRS entry %q: %w", value, err)
		}
		out = append(out, cidr)
	}
	return out, nil
}

func remoteAddrIP(remoteAddr string) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err == nil {
		if ip := net.ParseIP(host); ip != nil {
			return ip.String()
		}
		return host
	}
	if ip := net.ParseIP(strings.TrimSpace(remoteAddr)); ip != nil {
		return ip.String()
	}
	return ""
}

func firstForwardedIP(header string) string {
	for _, part := range strings.Split(header, ",") {
		if ip := net.ParseIP(strings.TrimSpace(part)); ip != nil {
			return ip.String()
		}
	}
	return ""
}

func (s *Server) isTrustedProxy(ipText string) bool {
	ip := net.ParseIP(strings.TrimSpace(ipText))
	if ip == nil {
		return false
	}
	for _, cidr := range s.trustedProxy {
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}

func (s *Server) render(w http.ResponseWriter, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := s.tmpl.ExecuteTemplate(w, name, data); err != nil {
		http.Error(w, "template error", http.StatusInternalServerError)
		s.logger.Printf("template render error: %v", err)
	}
}

func jsonResp(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// apiError answers an API request with status, the technical reason as
// "error" and an explanation with the next step in the visitor's language as
// "message".
func (s *Server) apiError(w http.ResponseWriter, r *http.Request, status int, reason, de, en string) {
	jsonResp(w, status, map[string]string{"error": reason, "message": pickLang(string(s.lang(r)), de, en)})
}

// countNoun writes n followed by the singular or the plural noun.
func countNoun(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.Itoa(n) + " " + many
}

// waitSeconds is d in whole seconds, rounded up, at least 1. It serves as the
// value of a Retry-After header.
func waitSeconds(d time.Duration) int {
	secs := int((d + time.Second - 1) / time.Second)
	if secs < 1 {
		return 1
	}
	return secs
}

// waitText writes the wait d for a message in lang: in seconds below a
// minute, in minutes from there on, rounded up.
func waitText(lang i18n.Lang, d time.Duration) string {
	secs := waitSeconds(d)
	if secs < 60 {
		if lang == i18n.EN {
			return countNoun(secs, "second", "seconds")
		}
		return countNoun(secs, "Sekunde", "Sekunden")
	}
	mins := (secs + 59) / 60
	if lang == i18n.EN {
		return countNoun(mins, "minute", "minutes")
	}
	return countNoun(mins, "Minute", "Minuten")
}

// setMailboxCookie stores the mailbox created by the form fallback (without
// JavaScript) in the mailbox cookie (MAILBOX_COOKIE_NAME); it expires with the
// mailbox.
func (s *Server) setMailboxCookie(w http.ResponseWriter, r *http.Request, mb model.Mailbox) {
	maxAge := int(time.Until(mb.ExpiresAt).Seconds())
	if maxAge < 0 {
		maxAge = 0
	}
	http.SetCookie(w, &http.Cookie{
		Name:     s.cfg.MailboxCookieName,
		Value:    mb.Token,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   s.secureCookies(r),
		SameSite: http.SameSiteLaxMode,
	})
}

func sortChecks(checks []model.CheckResult) {
	// Most actionable first: errors, then warnings, then informational notices,
	// and finally passed checks (which need no attention) at the bottom.
	rank := map[string]int{"fail": 0, "warn": 1, "info": 2, "pass": 3}
	sort.SliceStable(checks, func(i, j int) bool {
		ri := rank[checks[i].Status]
		rj := rank[checks[j].Status]
		if ri == rj {
			return checks[i].Name < checks[j].Name
		}
		return ri < rj
	})
}

// groupTitles and groupHints hold the display texts for the five report
// sections. The German category name doubles as the internal key, because it is
// stored inside every report that already exists — translating it away would
// break them. Only the presentation is language-dependent.
var groupTitles = map[string]string{
	"Authentifizierung":     "Authentication",
	"DNS und Infrastruktur": "DNS and infrastructure",
	"Spamfilter":            "Spam filters",
	"Format und Inhalt":     "Format and content",
	"Header und Rohdaten":   "Headers and raw data",
}

var groupHintsDE = map[string]string{
	"Authentifizierung":     "Beweist, dass die Nachricht wirklich von Ihrer Domain stammt. SPF, DKIM und DMARC sind heute der wichtigste Faktor für die Zustellung — Gmail und Outlook lehnen Nachrichten ohne sie zunehmend ab.",
	"DNS und Infrastruktur": "Prüft, ob Ihre sendende IP-Adresse und Ihre Hostnamen sauber im DNS hinterlegt sind (Rückwärtsauflösung, HELO, MX, A/AAAA, TLS). Widersprüche hier wirken auf Empfänger wie ein schlecht eingerichteter oder übernommener Server.",
	"Spamfilter":            "Externe Reputations- und Inhaltsfilter (SpamAssassin, Rspamd, Blocklisten). Zeigt, wie verbreitete Filter Ihre Nachricht bewerten und welche Einzelsignale dabei zählen.",
	"Format und Inhalt":     "Aufbau der Nachricht: MIME-Struktur, Verhältnis von Text zu HTML, Links, Betreff und Anhänge. Ein schlechtes Format ist ein klassisches Spam-Signal und kann die Darstellung beim Empfänger zerstören.",
	"Header und Rohdaten":   "Technische Pflichtangaben im Kopfbereich (Datum, Message-ID, Received-Kette). Fehlende oder unplausible Felder deuten auf einen fehlerhaft eingerichteten Mailserver hin.",
}

var groupHintsEN = map[string]string{
	"Authentifizierung":     "Proves the message really comes from your domain. SPF, DKIM and DMARC are the single biggest factor in deliverability today — Gmail and Outlook increasingly reject mail without them.",
	"DNS und Infrastruktur": "Checks whether your sending IP address and hostnames are properly published in DNS (reverse DNS, HELO, MX, A/AAAA, TLS). Inconsistencies here look to a receiver like a misconfigured or hijacked server.",
	"Spamfilter":            "External reputation and content filters (SpamAssassin, Rspamd, blocklists). Shows how widely used filters rate your message and which individual signals count.",
	"Format und Inhalt":     "How the message is built: MIME structure, text-to-HTML ratio, links, subject and attachments. Poor formatting is a classic spam signal and can wreck how the message looks to the reader.",
	"Header und Rohdaten":   "Mandatory technical header fields (Date, Message-ID, Received chain). Missing or implausible values point to a badly configured mail server.",
}

func groupReportChecks(checks []model.CheckResult, lang string) []ReportCheckGroup {
	order := []string{"Authentifizierung", "DNS und Infrastruktur", "Spamfilter", "Format und Inhalt", "Header und Rohdaten"}
	english := i18n.Lang(lang) == i18n.EN
	hints := groupHintsDE
	if english {
		hints = groupHintsEN
	}
	grouped := make(map[string][]model.CheckResult)
	for _, check := range checks {
		category := strings.TrimSpace(check.Category)
		if category == "" {
			category = "Header und Rohdaten"
		}
		grouped[category] = append(grouped[category], check)
	}
	out := make([]ReportCheckGroup, 0, len(order))
	for _, name := range order {
		if len(grouped[name]) == 0 {
			continue
		}
		title := name
		if english && groupTitles[name] != "" {
			title = groupTitles[name]
		}
		grp := ReportCheckGroup{Name: title, Hint: hints[name], Checks: grouped[name]}
		for _, c := range grouped[name] {
			switch c.Status {
			case "pass":
				grp.PassCount++
			case "warn":
				grp.WarnCount++
			case "fail":
				grp.FailCount++
			case "na":
				grp.NACount++
			default:
				grp.InfoCount++
			}
		}
		out = append(out, grp)
	}
	return out
}

func groupLinksByDomain(links []string) []ReportLinkGroup {
	grouped := make(map[string][]string)
	for _, raw := range links {
		parsed, err := url.Parse(raw)
		domain := "unbekannte-domain"
		if err == nil && strings.TrimSpace(parsed.Hostname()) != "" {
			domain = strings.ToLower(strings.TrimPrefix(parsed.Hostname(), "www."))
		}
		grouped[domain] = append(grouped[domain], raw)
	}
	domains := make([]string, 0, len(grouped))
	for domain := range grouped {
		domains = append(domains, domain)
	}
	sort.Strings(domains)
	out := make([]ReportLinkGroup, 0, len(domains))
	for _, domain := range domains {
		sort.Strings(grouped[domain])
		out = append(out, ReportLinkGroup{Domain: domain, Count: len(grouped[domain]), Links: grouped[domain]})
	}
	return out
}

func reportHeroTitle(score float64, lang string) string {
	if lang == "en" {
		switch {
		case score >= 9:
			return "Wow, this email is very well prepared"
		case score >= 7.5:
			return "Solid deliverability with minor issues"
		case score >= 5.5:
			return "This email needs some technical work"
		default:
			return "High deliverability risk detected"
		}
	}
	switch {
	case score >= 9:
		return "Wow, diese Mail ist sehr gut vorbereitet"
	case score >= 7.5:
		return "Solide Zustellbarkeit mit kleinen Baustellen"
	case score >= 5.5:
		return "Diese Mail braucht technische Nacharbeit"
	default:
		return "Hohes Zustellbarkeitsrisiko erkannt"
	}
}

func reportHeroSubtitle(score float64, lang string) string {
	if lang == "en" {
		switch {
		case score >= 9:
			return "The most important authentication and content checks look good."
		case score >= 7.5:
			return "The foundation is solid; individual warnings should be resolved before larger campaigns."
		case score >= 5.5:
			return "Several signals may negatively affect inbox placement at Gmail, Outlook, Yahoo or Apple Mail."
		default:
			return "Please prioritise fixing authentication, DNS and content issues before sending further."
		}
	}
	switch {
	case score >= 9:
		return "Die wichtigsten Authentifizierungs- und Inhaltschecks sehen gut aus."
	case score >= 7.5:
		return "Die Basis stimmt, einzelne Warnungen sollten vor größeren Kampagnen geklärt werden."
	case score >= 5.5:
		return "Mehrere Signale können die Inbox-Platzierung bei Gmail, Outlook, Yahoo oder Apple Mail verschlechtern."
	default:
		return "Bitte zuerst Authentifizierung, DNS und Inhalt in Ordnung bringen, bevor Sie weiter versenden."
	}
}

func statusIcon(status string) string {
	switch status {
	case "pass":
		return "OK"
	case "warn":
		return "!"
	case "fail":
		return "X"
	default:
		return "i"
	}
}

// statusGlyph returns the Bootstrap icon shown inside the coloured status square.
func statusGlyph(status string) template.HTML {
	switch status {
	case "pass":
		return template.HTML(`<i class="bi bi-check-lg"></i>`)
	case "warn":
		return template.HTML(`<i class="bi bi-exclamation-lg"></i>`)
	case "fail":
		return template.HTML(`<i class="bi bi-x-lg"></i>`)
	case "na":
		return template.HTML(`<i class="bi bi-dash-lg"></i>`)
	default:
		return template.HTML(`<i class="bi bi-info-lg"></i>`)
	}
}

func statusLabel(status string) string {
	switch status {
	case "pass":
		return "Bestanden"
	case "warn":
		return "Warnung"
	case "fail":
		return "Fehler"
	case "na":
		return "N/A"
	default:
		return "Info"
	}
}

// fmtDelta formats a score delta with up to 2 decimal places, stripping
// trailing zeros, and prefixing positive values with "+".
// Examples: -0.25 → "-0.25", -0.6 → "-0.6", 0 → "–".
func fmtDelta(d float64) string {
	if d == 0 {
		return "–"
	}
	s := strconv.FormatFloat(d, 'f', 2, 64)
	s = strings.TrimRight(s, "0")
	s = strings.TrimRight(s, ".")
	if d > 0 {
		return "+" + s
	}
	return s
}

// fmtScore formats the overall score (0..10) with up to 2 decimal places,
// stripping trailing zeros: 9.15 → "9.15", 10.0 → "10", 9.5 → "9.5".
func fmtScore(f float64) string {
	s := strconv.FormatFloat(f, 'f', 2, 64)
	s = strings.TrimRight(s, "0")
	s = strings.TrimRight(s, ".")
	return s
}

func detailsText(details map[string]string) string {
	if len(details) == 0 {
		return ""
	}
	keys := make([]string, 0, len(details))
	for key := range details {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, key := range keys {
		value := strings.TrimSpace(details[key])
		if value == "" {
			continue
		}
		b.WriteString(key)
		b.WriteString(": ")
		b.WriteString(value)
		b.WriteByte('\n')
	}
	return strings.TrimSpace(b.String())
}

func safeID(value string) string {
	value = strings.ToLower(strings.TrimSpace(value))
	var b strings.Builder
	for _, r := range value {
		switch {
		case r >= 'a' && r <= 'z':
			b.WriteRune(r)
		case r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "item"
	}
	return out
}

func scorePercent(score float64) float64 {
	if score < 0 {
		return 0
	}
	if score > 10 {
		return 100
	}
	return score * 10
}

func messageReference(mailboxToken string, messageID int64) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%d", mailboxToken, messageID)))
	return hex.EncodeToString(sum[:8])
}

func selectMessageWithReport(token string, msgs []model.MessageWithReport, msgRef string) *model.MessageWithReport {
	msgRef = strings.TrimSpace(msgRef)
	if msgRef == "" {
		return nil
	}
	for i := range msgs {
		if messageReference(token, msgs[i].Message.ID) == msgRef {
			return &msgs[i]
		}
	}
	return nil
}

var htmlTagPattern = regexp.MustCompile(`(?s)<[^>]*>`)

func messageBodyViews(raw string) (plainText string, htmlSource string) {
	msg, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		return "", ""
	}
	body, err := io.ReadAll(io.LimitReader(msg.Body, 5*1024*1024))
	if err != nil {
		return "", ""
	}
	plainText, htmlSource = extractBodyViews(textproto.MIMEHeader(msg.Header), body)
	if plainText == "" && htmlSource != "" {
		plainText = strings.TrimSpace(stripHTMLTags(htmlSource))
	}
	return strings.TrimSpace(plainText), strings.TrimSpace(htmlSource)
}

func extractBodyViews(headers textproto.MIMEHeader, body []byte) (plainText string, htmlSource string) {
	contentType := headers.Get("Content-Type")
	mediaType, params, err := mime.ParseMediaType(contentType)
	if err != nil {
		decoded := decodeTransferBody(headers, body)
		return strings.TrimSpace(decoded), ""
	}
	mediaType = strings.ToLower(strings.TrimSpace(mediaType))
	switch {
	case strings.HasPrefix(mediaType, "multipart/"):
		boundary := strings.TrimSpace(params["boundary"])
		if boundary == "" {
			return strings.TrimSpace(decodeTransferBody(headers, body)), ""
		}
		mr := multipart.NewReader(bytes.NewReader(body), boundary)
		for {
			part, partErr := mr.NextPart()
			if partErr != nil {
				break
			}
			partBody, readErr := io.ReadAll(io.LimitReader(part, 3*1024*1024))
			_ = part.Close()
			if readErr != nil {
				continue
			}
			pText, pHTML := extractBodyViews(part.Header, partBody)
			if plainText == "" && pText != "" {
				plainText = pText
			}
			if htmlSource == "" && pHTML != "" {
				htmlSource = pHTML
			}
		}
		return strings.TrimSpace(plainText), strings.TrimSpace(htmlSource)
	case mediaType == "text/plain":
		return strings.TrimSpace(decodeTransferBody(headers, body)), ""
	case mediaType == "text/html":
		return "", strings.TrimSpace(decodeTransferBody(headers, body))
	default:
		decoded := decodeTransferBody(headers, body)
		return strings.TrimSpace(decoded), ""
	}
}

func decodeTransferBody(headers textproto.MIMEHeader, body []byte) string {
	enc := strings.ToLower(strings.TrimSpace(headers.Get("Content-Transfer-Encoding")))
	var decoded []byte
	switch enc {
	case "base64":
		out, err := base64.StdEncoding.DecodeString(removeWhitespace(string(body)))
		if err == nil {
			decoded = out
			break
		}
		decoded = body
	case "quoted-printable":
		reader := quotedprintable.NewReader(bytes.NewReader(body))
		out, err := io.ReadAll(reader)
		if err == nil {
			decoded = out
			break
		}
		decoded = body
	default:
		decoded = body
	}
	return decodeCharset(headers, decoded)
}

func decodeCharset(headers textproto.MIMEHeader, body []byte) string {
	_, params, err := mime.ParseMediaType(headers.Get("Content-Type"))
	if err != nil {
		return string(body)
	}
	label := strings.TrimSpace(params["charset"])
	if label == "" {
		return string(body)
	}
	reader, err := htmlcharset.NewReaderLabel(label, bytes.NewReader(body))
	if err != nil {
		return string(body)
	}
	decoded, err := io.ReadAll(reader)
	if err != nil {
		return string(body)
	}
	return string(decoded)
}

func removeWhitespace(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	return strings.TrimSpace(s)
}

func stripHTMLTags(s string) string {
	out := htmlTagPattern.ReplaceAllString(s, " ")
	return strings.Join(strings.Fields(out), " ")
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

// statsHandler returns live global platform statistics as JSON (read straight
// from the DB counters, always up to date). Used for the initial render fallback
// and as the polling fallback when SSE is unavailable.
// GET /api/stats
func (s *Server) statsHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	stats, err := s.store.GetGlobalStats(r.Context())
	if err != nil {
		jsonResp(w, http.StatusInternalServerError, map[string]string{"error": "db error"})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-cache")
	if err := json.NewEncoder(w).Encode(stats); err != nil {
		s.logger.Printf("stats encode error: %v", err)
	}
}

// statsEvents streams live platform statistics via Server-Sent Events, pushing an
// update every few seconds (and immediately on connect) whenever the values
// change. Reads straight from the DB counters, so it reflects new activity within
// seconds. GET /api/stats/events
func (s *Server) statsEvents(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming not supported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()

	last := ""
	send := func() error {
		stats, err := s.store.GetGlobalStats(r.Context())
		if err != nil {
			return err
		}
		raw, _ := json.Marshal(stats)
		if string(raw) == last {
			return nil
		}
		last = string(raw)
		_, _ = fmt.Fprintf(w, "event: stats\ndata: %s\n\n", raw)
		flusher.Flush()
		return nil
	}

	_ = send()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			if err := send(); err != nil {
				return
			}
		}
	}
}

// reportPDFHandler generates a PDF for a report and returns it as application/pdf.
// GET /api/pdf/{token}?pass=1&warn=1&fail=1&info=1&hero=1&meta=1&details=1
func (s *Server) reportPDFHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	token := strings.TrimPrefix(r.URL.Path, "/api/pdf/")
	if token == "" || strings.Contains(token, "/") {
		http.NotFound(w, r)
		return
	}
	ctx := r.Context()
	mb, err := s.store.GetMailboxByToken(ctx, token)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	withReports, err := s.store.ListMessagesWithReports(ctx, mb.ID, 1)
	if err != nil || len(withReports) == 0 || withReports[0].Report == nil {
		http.Error(w, "no report found", http.StatusNotFound)
		return
	}
	msg := withReports[0].Message
	repVal, err := s.store.GetReportByMessageID(ctx, msg.ID)
	rep := &repVal
	if err != nil {
		http.Error(w, "no report found", http.StatusNotFound)
		return
	}

	q := r.URL.Query()
	boolParam := func(key string, def bool) bool {
		v := q.Get(key)
		if v == "" {
			return def
		}
		return v == "1" || v == "true"
	}

	opts := reportpdf.Options{
		IncludePass:    boolParam("pass", true),
		IncludeWarn:    boolParam("warn", true),
		IncludeFail:    boolParam("fail", true),
		IncludeInfo:    boolParam("info", true),
		IncludeHero:    boolParam("hero", true),
		IncludeMeta:    boolParam("meta", true),
		IncludeDetails: boolParam("details", true),
	}

	groups := groupReportChecks(rep.Checks, string(s.lang(r)))
	pdfGroups := make([]reportpdf.CheckGroup, len(groups))
	for i, g := range groups {
		pdfGroups[i] = reportpdf.CheckGroup{Name: g.Name, Hint: g.Hint, Checks: g.Checks}
	}

	data := reportpdf.ReportData{
		AppName:     s.cfg.AppName,
		PublicURL:   s.cfg.PublicBaseURL,
		Mailbox:     mb,
		Message:     msg,
		Report:      *rep,
		Groups:      pdfGroups,
		GeneratedAt: time.Now().UTC(),
	}

	pdfBytes, err := reportpdf.Generate(data, opts)
	if err != nil {
		s.logger.Printf("pdf generate error: %v", err)
		http.Error(w, "PDF generation failed", http.StatusInternalServerError)
		return
	}

	filename := fmt.Sprintf("deliverability-report-%s.pdf", token[:8])
	w.Header().Set("Content-Type", "application/pdf")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("Content-Length", strconv.Itoa(len(pdfBytes)))
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(pdfBytes)
}

// Flush forwards to the underlying ResponseWriter so that Server-Sent Events
// (mailboxEvents) keep working when wrapped by the logging middleware.
// Embedding http.ResponseWriter does not promote Flush(), so it must be
// implemented explicitly.
func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// ── Inbox Placement Testing ───────────────────────────────────────────────────

// iptStartAPI starts a new inbox placement test.
// Route: POST /api/mailboxes/{token}/ipt/start
//
// Every error answer carries the technical reason as "error" and an
// explanation with the next step in the visitor's language as "message".
func (s *Server) iptStartAPI(w http.ResponseWriter, r *http.Request, mailboxToken string) {
	if s.seeds == nil {
		s.apiError(w, r, http.StatusServiceUnavailable, "inbox placement testing not configured",
			"Platzierungstests stehen auf diesem Server gerade nicht zur Verfügung. Laden Sie die Seite neu, um den aktuellen Stand zu sehen.",
			"Placement tests are unavailable on this server right now. Reload the page to see the current state.")
		return
	}
	ip := s.clientIP(r)
	if key := "ipt:" + ip; !s.iptLimiter.Allow(key) {
		s.placementRateLimited(w, r, s.iptLimiter.RetryAfter(key))
		return
	}
	ctx := r.Context()
	mb, err := s.store.GetMailboxByToken(ctx, mailboxToken)
	if err != nil {
		s.apiError(w, r, http.StatusNotFound, "mailbox not found",
			"Dieses Test-Postfach gibt es nicht mehr, wahrscheinlich ist es abgelaufen. Legen Sie auf der Startseite ein neues an und starten Sie den Test dort.",
			"This test mailbox no longer exists; it has probably expired. Create a new one on the home page and start the test there.")
		return
	}

	var body struct {
		SelectedProviders []string `json:"selected_providers"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&body); err != nil {
		s.apiError(w, r, http.StatusBadRequest, "invalid body",
			"Die Anfrage zum Start des Tests ließ sich nicht lesen. Laden Sie die Seite neu und starten Sie den Test erneut.",
			"The request to start the test could not be read. Reload the page and start the test again.")
		return
	}

	allProviders := s.seeds.Filter(body.SelectedProviders)
	if len(allProviders) == 0 {
		s.apiError(w, r, http.StatusBadRequest, "no valid providers selected",
			"Keiner der gewählten Anbieter ist auf diesem Server eingerichtet. Wählen Sie mindestens einen der angezeigten Anbieter aus.",
			"None of the selected providers is set up on this server. Select at least one of the providers shown.")
		return
	}

	// Filter out providers whose accounts are currently unhealthy (per cached check).
	var providers []ipt.Provider
	var unavailable []string
	for _, p := range allProviders {
		healthy := false
		for _, acc := range p.Accounts {
			key := p.Name + ":" + acc.User
			if v, ok := s.iptHealth.Load(key); ok {
				if v.(ipt.AccountStatus).OK {
					healthy = true
					break
				}
			} else {
				// No health data yet (first run still pending) — allow the provider.
				healthy = true
				break
			}
		}
		if healthy {
			providers = append(providers, p)
		} else {
			unavailable = append(unavailable, p.Name)
		}
	}
	if len(providers) == 0 {
		names := strings.Join(unavailable, ", ")
		jsonResp(w, http.StatusServiceUnavailable, map[string]any{
			"error": "all selected providers are currently unavailable",
			"message": pickLang(string(s.lang(r)),
				"Die gewählten Anbieter sind gerade nicht erreichbar: "+names+". Wählen Sie andere Anbieter oder starten Sie den Test später erneut.",
				"The selected providers cannot be reached right now: "+names+". Select other providers or start the test again later."),
			"unavailable": unavailable,
		})
		return
	}

	pt, err := s.newPlacementToken()
	if err != nil {
		s.logger.Printf("ipt: placement token error: %v", err)
		s.apiError(w, r, http.StatusInternalServerError, "token error",
			"Der Server konnte kein Token für den Test erzeugen. Starten Sie den Test erneut; tritt der Fehler wieder auf, informieren Sie den Betreiber.",
			"The server could not create a token for the test. Start the test again; if the error persists, tell the operator.")
		return
	}
	subjectTag := "[SR-" + pt + "]"
	infos, accounts := ipt.Pick(providers)
	expiresAt := time.Now().UTC().Add(s.cfg.IPTTestDuration)

	if err := s.store.CreatePlacementTest(ctx, mb.ID, pt, infos, expiresAt); err != nil {
		s.logger.Printf("ipt: store placement test: %v", err)
		s.apiError(w, r, http.StatusInternalServerError, "db error",
			"Der Server konnte den Test nicht speichern. Starten Sie den Test erneut; tritt der Fehler wieder auf, informieren Sie den Betreiber.",
			"The server could not save the test. Start the test again; if the error persists, tell the operator.")
		return
	}

	// Build parallel IMAP host list matching the picked accounts.
	imapHosts := make([]string, len(providers))
	for i, p := range providers {
		imapHosts[i] = p.IMAP
	}

	// Poll in background; write each result to DB immediately so SSE sees it.
	go func() {
		pollCtx, cancel := context.WithDeadline(context.Background(), expiresAt)
		defer cancel()
		since := time.Now().UTC().Add(-s.cfg.IPTSearchMargin)
		results := make(chan ipt.ProviderResult, len(infos))
		settings := ipt.PollSettings{Interval: s.cfg.IPTPollInterval, SpamFolders: s.cfg.IPTSpamFolders}
		go ipt.PollWithHosts(pollCtx, settings, infos, accounts, imapHosts, pt, since, results)

		var collected []ipt.ProviderResult
		for res := range results {
			collected = append(collected, res)
			status := "running"
			if len(collected) == len(infos) {
				status = "done"
				for _, r := range collected {
					if r.Status == "timeout" {
						status = "timeout"
						break
					}
				}
			}
			_ = s.store.UpdatePlacementTestResult(context.Background(), pt, collected, status)
		}
	}()

	resp := map[string]any{
		"placement_token": pt,
		"subject_tag":     subjectTag,
		"seeds":           infos,
		"expires_at":      expiresAt,
	}
	if len(unavailable) > 0 {
		resp["unavailable_providers"] = unavailable
	}
	jsonResp(w, http.StatusOK, resp)
}

// newPlacementToken returns a random token of IPT_TOKEN_LENGTH hexadecimal
// characters for a new placement test. A length outside the bounds of the
// setting yields an error.
func (s *Server) newPlacementToken() (string, error) {
	n := s.cfg.IPTTokenLength
	if n < config.MinIPTTokenLength || n > config.MaxIPTTokenLength {
		return "", fmt.Errorf("IPT_TOKEN_LENGTH=%d is outside %d to %d", n, config.MinIPTTokenLength, config.MaxIPTTokenLength)
	}
	tok, err := randomToken((n + 1) / 2)
	if err != nil {
		return "", err
	}
	return tok[:n], nil
}

// placementTokenAccepted reports whether token opens the placement test pt
// at the time now: a token with at least IPT_TOKEN_LENGTH characters for as
// long as the test is stored, a shorter one until the test expires.
func (s *Server) placementTokenAccepted(token string, pt ipt.PlacementTest, now time.Time) bool {
	return len(token) >= s.cfg.IPTTokenLength || now.Before(pt.ExpiresAt)
}

// placementTestFor returns the placement test behind ptToken when the mailbox
// mb started it and the token opens it (placementTokenAccepted). Otherwise it
// returns store.ErrNotFound, or the error of the store.
func (s *Server) placementTestFor(ctx context.Context, mb model.Mailbox, ptToken string) (ipt.PlacementTest, error) {
	pt, err := s.store.GetPlacementTest(ctx, ptToken)
	if err != nil {
		return ipt.PlacementTest{}, err
	}
	if pt.MailboxID != mb.ID || !s.placementTokenAccepted(ptToken, pt, time.Now()) {
		return ipt.PlacementTest{}, store.ErrNotFound
	}
	return pt, nil
}

// placementRateLimited answers a placement test start beyond
// IPT_RATE_LIMIT_PER_HOUR with 429, a Retry-After header and a message in the
// visitor's language that names the limit and when the next test can start.
func (s *Server) placementRateLimited(w http.ResponseWriter, r *http.Request, wait time.Duration) {
	n := s.cfg.IPTRateLimitPerHour
	w.Header().Set("Retry-After", strconv.Itoa(waitSeconds(wait)))
	jsonResp(w, http.StatusTooManyRequests, map[string]string{
		"error": "rate limit: max " + countNoun(n, "placement test", "placement tests") + " per hour",
		"message": pickLang(string(s.lang(r)),
			fmt.Sprintf("Ihre IP-Adresse hat in der letzten Stunde schon %s gestartet, das ist die Obergrenze dieses Servers. Den nächsten Test können Sie in %s starten.",
				countNoun(n, "Platzierungstest", "Platzierungstests"), waitText(i18n.DE, wait)),
			fmt.Sprintf("Your IP address has already started %s in the last hour, which is the limit on this server. You can start the next test in %s.",
				countNoun(n, "placement test", "placement tests"), waitText(i18n.EN, wait))),
	})
}

// iptEventsAPI streams placement test progress via SSE.
// Route: GET /api/mailboxes/{token}/ipt/{pt}/events
func (s *Server) iptEventsAPI(w http.ResponseWriter, r *http.Request, mailboxToken, ptToken string) {
	mb, err := s.store.GetMailboxByToken(r.Context(), mailboxToken)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	// A placement test is only visible through the mailbox that started it.
	if _, err := s.placementTestFor(r.Context(), mb, ptToken); err != nil {
		http.NotFound(w, r)
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming not supported", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ticker := time.NewTicker(s.cfg.IPTEventsInterval)
	defer ticker.Stop()
	lastPayload := ""

	send := func() (done bool, err error) {
		pt, err := s.placementTestFor(r.Context(), mb, ptToken)
		if err != nil {
			return false, err
		}
		raw, _ := json.Marshal(pt)
		if string(raw) != lastPayload {
			lastPayload = string(raw)
			_, _ = fmt.Fprintf(w, "event: ipt\ndata: %s\n\n", raw)
			flusher.Flush()
		}
		return pt.Status == "done" || pt.Status == "timeout", nil
	}

	if done, err := send(); err != nil || done {
		if done {
			_, _ = fmt.Fprintf(w, "event: done\ndata: {}\n\n")
			flusher.Flush()
		}
		return
	}

	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			done, err := send()
			if err != nil {
				reason := `{"error":"db error"}`
				if errors.Is(err, store.ErrNotFound) {
					reason = `{"error":"test not found"}`
				}
				_, _ = fmt.Fprintf(w, "event: error\ndata: %s\n\n", reason)
				flusher.Flush()
				return
			}
			if done {
				_, _ = fmt.Fprintf(w, "event: done\ndata: {}\n\n")
				flusher.Flush()
				return
			}
		}
	}
}

// iptResultAPI returns the current state of a placement test as JSON.
// Route: GET /api/mailboxes/{token}/ipt/{pt}
func (s *Server) iptResultAPI(w http.ResponseWriter, r *http.Request, mailboxToken, ptToken string) {
	mb, err := s.store.GetMailboxByToken(r.Context(), mailboxToken)
	if err != nil {
		jsonResp(w, http.StatusNotFound, map[string]string{"error": "mailbox not found"})
		return
	}
	// A placement test is only visible through the mailbox that started it.
	pt, err := s.placementTestFor(r.Context(), mb, ptToken)
	if err != nil {
		jsonResp(w, http.StatusNotFound, map[string]string{"error": "test not found"})
		return
	}
	jsonResp(w, http.StatusOK, pt)
}
