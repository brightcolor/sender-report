package main

import (
	"context"
	"errors"
	"log"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/brightcolor/sender-report/internal/analyzer"
	"github.com/brightcolor/sender-report/internal/config"
	"github.com/brightcolor/sender-report/internal/smtp"
)

// rdnsResolver is the part of net.Resolver the Received: line needs.
type rdnsResolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

var receivedResolver rdnsResolver = net.DefaultResolver

// hostNamePattern keeps a name from foreign DNS from breaking out of its place
// in the header: no spaces, brackets or parentheses.
var hostNamePattern = regexp.MustCompile(`^[A-Za-z0-9_]([A-Za-z0-9_.-]{0,251}[A-Za-z0-9_])?$`)

// receivedHeaderFor looks up the reverse name of the sending address and writes
// the Received: line with it.
func receivedHeaderFor(ctx context.Context, cfg config.Config, rm smtp.ReceivedMail) string {
	timeout := cfg.ReceivedRDNSTimeout
	if timeout <= 0 {
		timeout = config.DefaultReceivedRDNSTimeout
	}
	name, err := confirmedReverseName(ctx, receivedResolver, rm.RemoteIP, timeout)
	if err != nil {
		// The address stays out of the log: for encrypted mailboxes it is part of
		// the sealed report.
		log.Printf("received: Die Rückwärtsauflösung der sendenden IP wurde nicht beantwortet (%s). Die Received-Zeile nennt nur die IP-Adresse, SpamAssassin kann dadurch RDNS_NONE melden. Prüfen Sie den DNS-Resolver des Servers oder erhöhen Sie RECEIVED_RDNS_TIMEOUT (derzeit %s).", dnsErrorText(err), config.FormatDuration(timeout))
	}
	return buildReceivedHeader(cfg.SMTPDomain, rm, name)
}

// confirmedReverseName returns the PTR name of ip that resolves back to ip, the
// same condition under which Postfix names a client in its Received: line.
// SpamAssassin takes that name from the header and raises RDNS_NONE without it.
// An address without such a name yields "" and no error; an error means a lookup
// went unanswered, so nothing is known about the address.
func confirmedReverseName(ctx context.Context, res rdnsResolver, ip string, timeout time.Duration) (string, error) {
	addr := net.ParseIP(strings.TrimSpace(ip))
	if addr == nil {
		return "", nil
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	names, err := res.LookupAddr(ctx, addr.String())
	if len(names) == 0 {
		if err != nil && analyzer.DNSLookupFailed(err) {
			return "", err
		}
		return "", nil
	}

	var unanswered error
	for _, name := range names {
		name = strings.TrimSuffix(name, ".")
		if !hostNamePattern.MatchString(name) {
			continue
		}
		// The trailing dot keeps the resolver from appending search domains.
		forward, err := res.LookupIPAddr(ctx, name+".")
		if err != nil {
			if analyzer.DNSLookupFailed(err) {
				unanswered = err
			}
			continue
		}
		for _, a := range forward {
			if a.IP.Equal(addr) {
				return name, nil
			}
		}
	}
	return "", unanswered
}

// dnsErrorText returns the reason of a failed lookup without the queried name,
// which for a PTR lookup spells out the IP address.
func dnsErrorText(err error) string {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return dnsErr.Err
	}
	return "Zeitüberschreitung oder Netzwerkfehler"
}
