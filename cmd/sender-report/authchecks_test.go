package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"net"
	"strings"
	"testing"

	"github.com/emersion/go-msgauth/dkim"

	"github.com/brightcolor/sender-report/internal/smtp"
)

// fakeDNS beantwortet die DNS-Abfragen der Empfangsprüfung aus Tabellen.
type fakeDNS struct {
	txt   map[string]string
	hosts map[string][]string
	asked []string
}

func (f *fakeDNS) notFound(name string) error {
	return &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func (f *fakeDNS) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	f.asked = append(f.asked, host)
	var out []net.IPAddr
	for _, a := range f.hosts[host] {
		out = append(out, net.IPAddr{IP: net.ParseIP(a)})
	}
	if out == nil {
		return nil, f.notFound(host)
	}
	return out, nil
}

func (f *fakeDNS) LookupIP(ctx context.Context, network, host string) ([]net.IP, error) {
	addrs, err := f.LookupIPAddr(ctx, host)
	var out []net.IP
	for _, a := range addrs {
		if network == "ip4" && a.IP.To4() == nil {
			continue
		}
		out = append(out, a.IP)
	}
	if err == nil && out == nil {
		err = f.notFound(host)
	}
	return out, err
}

func (f *fakeDNS) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	return nil, f.notFound(name)
}

func (f *fakeDNS) LookupAddr(_ context.Context, addr string) ([]string, error) {
	return nil, f.notFound(addr)
}

func useFakeDNS(t *testing.T, f *fakeDNS) {
	t.Helper()
	oldResolver, oldTXT := authResolver, lookupTXT
	t.Cleanup(func() { authResolver, lookupTXT = oldResolver, oldTXT })
	authResolver = f
	lookupTXT = func(_ context.Context, name string) ([]string, error) {
		if v, ok := f.txt[name]; ok {
			return []string{v}, nil
		}
		return nil, f.notFound(name)
	}
}

func TestDMARCUsesTheOrganizationalDomain(t *testing.T) {
	for _, tc := range []struct {
		name, from string
		txt        map[string]string
		want       string
	}{
		{"sp counts for subdomains", "news.example.org", map[string]string{"_dmarc.example.org": "v=DMARC1; p=reject; sp=quarantine"}, "policy=quarantine"},
		{"without sp the policy counts", "news.example.org", map[string]string{"_dmarc.example.org": "v=DMARC1; p=reject"}, "policy=reject"},
		{"own record wins", "news.example.org", map[string]string{"_dmarc.news.example.org": "v=DMARC1; p=none", "_dmarc.example.org": "v=DMARC1; p=reject"}, "policy=none"},
		{"sp is ignored on the domain itself", "example.org", map[string]string{"_dmarc.example.org": "v=DMARC1; p=reject; sp=none"}, "policy=reject"},
	} {
		useFakeDNS(t, &fakeDNS{txt: tc.txt})
		res, detail := evaluateDMARC(context.Background(), tc.from, "pass", tc.from, "none", nil)
		if res != "pass" || !strings.Contains(detail, tc.want) {
			t.Errorf("%s: %s (%s), want pass with %s", tc.name, res, detail, tc.want)
		}
	}
}

func TestDMARCAlignmentOfSiblingDomains(t *testing.T) {
	for _, tc := range []struct{ record, want string }{
		{"v=DMARC1; p=reject", "pass"},
		{"v=DMARC1; p=reject; aspf=s; adkim=s", "fail"},
	} {
		useFakeDNS(t, &fakeDNS{txt: map[string]string{"_dmarc.news.example.org": tc.record}})
		res, detail := evaluateDMARC(context.Background(), "news.example.org", "pass", "bounce.example.org", "pass", []string{"mail.example.org"})
		if res != tc.want {
			t.Errorf("%s: %s (%s), want %s", tc.record, res, detail, tc.want)
		}
	}
}

// An ESP signs with its own domain first and with the customer's domain second.
func TestEveryPassingDKIMSignatureCounts(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	record := "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der)
	useFakeDNS(t, &fakeDNS{txt: map[string]string{
		"s._domainkey.example.org":     record,
		"s._domainkey.esp.example.net": record,
		"_dmarc.example.org":           "v=DMARC1; p=reject",
	}})
	sign := func(msg, domain string) string {
		var out bytes.Buffer
		if err := dkim.Sign(&out, strings.NewReader(msg), &dkim.SignOptions{Domain: domain, Selector: "s", Signer: key, Hash: crypto.SHA256}); err != nil {
			t.Fatal(err)
		}
		return out.String()
	}
	raw := sign(sign("From: news@example.org\r\nSubject: s\r\n\r\nHallo\r\n", "example.org"), "esp.example.net")

	res := evaluateAuthResults(context.Background(), smtp.ReceivedMail{RemoteIP: "203.0.113.5", HELO: "mail.esp.example.net", MailFrom: "b@esp.example.net"}, raw)
	if res.DKIMResult != "pass" || res.DKIMDomain != "example.org" {
		t.Errorf("DKIM %s for %q, want pass for the aligned domain", res.DKIMResult, res.DKIMDomain)
	}
	if res.DMARCResult != "pass" {
		t.Errorf("DMARC %s (%s), want pass", res.DMARCResult, res.DMARCDetail)
	}
	header := buildAuthenticationResultsHeader("mx.sender.test", res)
	for _, want := range []string{"dkim=pass header.d=example.org", "dkim=pass header.d=esp.example.net"} {
		if !strings.Contains(header, want) {
			t.Errorf("header misses %q: %s", want, header)
		}
	}
}

// RFC 7208 §7.4
func TestSPFMacroExamplesFromTheStandard(t *testing.T) {
	s := &spfSession{ip: net.ParseIP("192.0.2.3"), sender: "strong-bad@email.example.com", helo: "mx.example.org"}
	for in, want := range map[string]string{
		"%{s}":                              "strong-bad@email.example.com",
		"%{o}":                              "email.example.com",
		"%{d}":                              "email.example.com",
		"%{d4}":                             "email.example.com",
		"%{d2}":                             "example.com",
		"%{d1}":                             "com",
		"%{dr}":                             "com.example.email",
		"%{d2r}":                            "example.email",
		"%{l}":                              "strong-bad",
		"%{l-}":                             "strong.bad",
		"%{lr}":                             "strong-bad",
		"%{lr-}":                            "bad.strong",
		"%{l1r-}":                           "strong",
		"%{ir}.%{v}._spf.%{d2}":             "3.2.0.192.in-addr._spf.example.com",
		"%{lr-}.lp._spf.%{d2}":              "bad.strong.lp._spf.example.com",
		"%{h}":                              "mx.example.org",
		"%{S}":                              "strong-bad%40email.example.com",
		"a%%b%_c%-d":                        "a%b c%20d",
		"%{d2}.trusted-domains.example.net": "example.com.trusted-domains.example.net",
	} {
		got, ok := s.expand(in, "email.example.com")
		if !ok || got != want {
			t.Errorf("%s = %q (%v), want %q", in, got, ok, want)
		}
	}
	for _, bad := range []string{"%{c}", "%{x}", "%{d0}", "%{d", "%x", "end%"} {
		if got, ok := s.expand(bad, "email.example.com"); ok {
			t.Errorf("%s = %q, want an error", bad, got)
		}
	}
	v6 := &spfSession{ip: net.ParseIP("2001:db8::cb01"), sender: "a@example.com"}
	got, _ := v6.expand("%{ir}.%{v}._spf.%{d2}", "email.example.com")
	if want := "1.0.b.c.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6._spf.example.com"; got != want {
		t.Errorf("IPv6: %q, want %q", got, want)
	}
	long, _ := s.expand(strings.Repeat("label.", 50)+"%{d}", "example.com")
	if len(long) > 253 || !strings.HasSuffix(long, ".example.com") || strings.HasPrefix(long, ".") {
		t.Errorf("long name was not cut on the left: %d %q", len(long), long)
	}
}

func TestSPFDualCIDRAndMacrosInRecords(t *testing.T) {
	hosts := map[string][]string{
		"example.org":                   {"192.0.2.10", "2001:db8:1::10"},
		"mail.example.org":              {"192.0.2.10"},
		"3.2.0.192.ok.example.org":      {"127.0.0.2"},
		"bad.strong.lp._spf.other.test": {"127.0.0.2"},
	}
	for _, tc := range []struct{ record, ip, want string }{
		{"v=spf1 a/24//64 -all", "192.0.2.99", "pass"},
		{"v=spf1 a/24//64 -all", "2001:db8:1::99", "pass"},
		{"v=spf1 a/24//64 -all", "192.0.3.1", "fail"},
		{"v=spf1 a:mail.example.org/24 -all", "192.0.2.99", "pass"},
		{"v=spf1 a//64 -all", "192.0.2.99", "fail"},
		{"v=spf1 a//64 -all", "2001:db8:1::99", "pass"},
		{"v=spf1 a:mail.example.org/16 -all", "2001:db8:1::99", "fail"},
		{"v=spf1 a/33 -all", "192.0.2.99", "permerror"},
		{"v=spf1 a//129 -all", "2001:db8:1::99", "permerror"},
		{"v=spf1 ip4:192.0.2.0/33 -all", "192.0.2.99", "permerror"},
		{"v=spf1 ip6:2001:db8::/32 -all", "2001:db8:1::99", "pass"},
		{"v=spf1 exists:%{ir}.ok.%{d} -all", "192.0.2.3", "pass"},
		{"v=spf1 exists:%{lr-}.lp._spf.other.test -all", "192.0.2.3", "pass"},
		{"v=spf1 exists:%{c}.example.org -all", "192.0.2.3", "permerror"},
		{"v=spf1 include:_spf.%{d} -all", "192.0.2.3", "pass"},
		{"v=spf1 redirect=_spf.%{d}", "192.0.2.3", "pass"},
		{"v=spf1 unknown=%{d} ip4:192.0.2.3 -all", "192.0.2.3", "pass"},
	} {
		useFakeDNS(t, &fakeDNS{hosts: hosts, txt: map[string]string{
			"example.org":      tc.record,
			"_spf.example.org": "v=spf1 ip4:192.0.2.3 -all",
		}})
		res, _, detail := evaluateSPF(context.Background(), net.ParseIP(tc.ip), "mail.example.org", "strong-bad@example.org")
		if res != tc.want {
			t.Errorf("%s from %s: %s (%s), want %s", tc.record, tc.ip, res, detail, tc.want)
		}
	}
}
