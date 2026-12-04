package main

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/brightcolor/sender-report/internal/config"
	"github.com/brightcolor/sender-report/internal/smtp"
)

// fakeResolver answers PTR and address lookups from two maps. A name missing
// from a map does not exist; fail makes every lookup go unanswered.
type fakeResolver struct {
	ptr  map[string][]string
	addr map[string][]string
	fail bool
	// wait holds back every answer until the context of the lookup ends.
	wait bool
}

func (f fakeResolver) LookupAddr(ctx context.Context, ip string) ([]string, error) {
	if f.wait {
		<-ctx.Done()
		return nil, &net.DNSError{Err: "i/o timeout", IsTimeout: true}
	}
	if f.fail {
		return nil, &net.DNSError{Err: "server misbehaving", IsTemporary: true}
	}
	if names, ok := f.ptr[ip]; ok {
		return names, nil
	}
	return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
}

func (f fakeResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	ips, ok := f.addr[strings.TrimSuffix(host, ".")]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
	}
	out := make([]net.IPAddr, 0, len(ips))
	for _, ip := range ips {
		out = append(out, net.IPAddr{IP: net.ParseIP(ip)})
	}
	return out, nil
}

func useResolver(t *testing.T, r rdnsResolver) {
	t.Helper()
	old := receivedResolver
	receivedResolver = r
	t.Cleanup(func() { receivedResolver = old })
}

func TestConfirmedReverseName(t *testing.T) {
	res := fakeResolver{
		ptr: map[string][]string{
			"203.0.113.5":  {"mail.example.org."},
			"203.0.113.6":  {"spoofed.example.org."},
			"203.0.113.7":  {"gone.example.org.", "second.example.org."},
			"203.0.113.8":  {"bad name) [198.51.100.1].example.org."},
			"2001:db8::25": {"v6.example.org."},
		},
		addr: map[string][]string{
			"mail.example.org":                     {"203.0.113.5"},
			"spoofed.example.org":                  {"198.51.100.9"},
			"second.example.org":                   {"198.51.100.9", "203.0.113.7"},
			"bad name) [198.51.100.1].example.org": {"203.0.113.8"},
			"v6.example.org":                       {"2001:0db8:0000::0025"},
		},
	}
	for _, tc := range []struct{ what, ip, want string }{
		{"PTR that resolves back", "203.0.113.5", "mail.example.org"},
		{"PTR that points elsewhere", "203.0.113.6", ""},
		{"second PTR name confirms", "203.0.113.7", "second.example.org"},
		{"name that would break the header", "203.0.113.8", ""},
		{"IPv6", "2001:db8::25", "v6.example.org"},
		{"no PTR", "203.0.113.99", ""},
		{"no address", "unknown", ""},
	} {
		got, err := confirmedReverseName(context.Background(), res, tc.ip, time.Second)
		if err != nil {
			t.Errorf("%s: unexpected error %v", tc.what, err)
		}
		if got != tc.want {
			t.Errorf("%s: got %q, want %q", tc.what, got, tc.want)
		}
	}
}

func TestConfirmedReverseNameReportsUnansweredLookups(t *testing.T) {
	got, err := confirmedReverseName(context.Background(), fakeResolver{fail: true}, "203.0.113.5", time.Second)
	if got != "" || err == nil {
		t.Fatalf("unanswered lookup: got %q, err %v", got, err)
	}

	start := time.Now()
	_, err = confirmedReverseName(context.Background(), fakeResolver{wait: true}, "203.0.113.5", 50*time.Millisecond)
	if err == nil {
		t.Fatal("a lookup past the timeout has to report an error")
	}
	if waited := time.Since(start); waited > 2*time.Second {
		t.Fatalf("the configured timeout did not end the lookup, waited %s", waited)
	}
}

// SpamAssassin reads the rDNS name from "from <helo> (<name> [<ip>])" and raises
// RDNS_NONE when the name is missing. The semicolon belongs in front of the date
// (RFC 5321 section 4.4).
func TestReceivedLineCarriesTheReverseName(t *testing.T) {
	useResolver(t, fakeResolver{
		ptr:  map[string][]string{"203.0.113.5": {"web.example.org."}},
		addr: map[string][]string{"web.example.org": {"203.0.113.5"}},
	})
	cfg := config.Config{SMTPDomain: "mx.sender.test", ReceivedRDNSTimeout: time.Second}

	received := func(ip, rcpt string) string {
		rm := smtp.ReceivedMail{RemoteIP: ip, HELO: "mx.example.org", RcptTo: rcpt, TLS: true}
		return receivedHeaderFor(context.Background(), cfg, rm)
	}
	unfold := func(h string) string { return strings.Join(strings.Fields(h), " ") }

	got := unfold(received("203.0.113.5", "x@mx.sender.test"))
	want := "Received: from mx.example.org (web.example.org [203.0.113.5]) by mx.sender.test with ESMTPS for <x@mx.sender.test>; "
	if !strings.HasPrefix(got, want) {
		t.Errorf("with PTR:\n got %q\nwant prefix %q", got, want)
	}

	got = unfold(received("203.0.113.99", "x@mx.sender.test"))
	want = "Received: from mx.example.org ([203.0.113.99]) by mx.sender.test with ESMTPS for <x@mx.sender.test>; "
	if !strings.HasPrefix(got, want) {
		t.Errorf("without PTR:\n got %q\nwant prefix %q", got, want)
	}

	got = unfold(received("203.0.113.5", ""))
	want = "Received: from mx.example.org (web.example.org [203.0.113.5]) by mx.sender.test with ESMTPS; "
	if !strings.HasPrefix(got, want) {
		t.Errorf("without recipient:\n got %q\nwant prefix %q", got, want)
	}
	date := strings.TrimPrefix(got, want)
	if _, err := time.Parse(time.RFC1123Z, date); err != nil {
		t.Errorf("no date behind the semicolon: %q", date)
	}
}
