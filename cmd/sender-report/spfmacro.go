package main

import (
	"net"
	"regexp"
	"strconv"
	"strings"
)

// spfMaxNameLength ist die längste Domain, die eine Makro-Erweiterung ergeben
// darf (RFC 7208 §7.3).
const spfMaxNameLength = 253

var (
	spfMacroBody  = regexp.MustCompile(`^([slodiphvSLODIPHV])([0-9]*)([rR]?)([.\-+,/_=]*)$`)
	spfModifier   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.\-]*=`)
	spfDualSuffix = regexp.MustCompile(`^(.*?)(?:/([0-9]+))?(?://([0-9]+))?$`)
)

// expand setzt die Makros eines domain-spec ein (RFC 7208 §7). Das zweite
// Ergebnis ist falsch, wenn der Ausdruck fehlerhaft ist; SPF verlangt dann
// permerror.
func (s *spfSession) expand(spec, domain string) (string, bool) {
	if !strings.Contains(spec, "%") {
		return spec, true
	}
	var out strings.Builder
	for i := 0; i < len(spec); i++ {
		if spec[i] != '%' {
			out.WriteByte(spec[i])
			continue
		}
		if i+1 >= len(spec) {
			return "", false
		}
		i++
		switch spec[i] {
		case '%':
			out.WriteByte('%')
		case '_':
			out.WriteByte(' ')
		case '-':
			out.WriteString("%20")
		case '{':
			end := strings.IndexByte(spec[i:], '}')
			if end < 0 {
				return "", false
			}
			value, ok := s.macro(spec[i+1:i+end], domain)
			if !ok {
				return "", false
			}
			out.WriteString(value)
			i += end
		default:
			return "", false
		}
	}
	name := out.String()
	for len(name) > spfMaxNameLength {
		_, rest, found := strings.Cut(name, ".")
		if !found {
			return "", false
		}
		name = rest
	}
	return name, true
}

// macro wertet den Inhalt von %{...} aus. Die Buchstaben c, r und t gelten nur
// in Erklärungstexten und sind hier ein Fehler.
func (s *spfSession) macro(body, domain string) (string, bool) {
	m := spfMacroBody.FindStringSubmatch(body)
	if m == nil {
		return "", false
	}
	letter, digits, reverse, delimiters := m[1], m[2], m[3] != "", m[4]

	local, senderDomain := "postmaster", s.sender
	if at := strings.LastIndex(s.sender, "@"); at >= 0 {
		if at > 0 {
			local = s.sender[:at]
		}
		senderDomain = s.sender[at+1:]
	}

	var value string
	switch strings.ToLower(letter) {
	case "s":
		value = local + "@" + senderDomain
	case "l":
		value = local
	case "o":
		value = senderDomain
	case "d":
		value = domain
	case "i":
		value = spfMacroIP(s.ip)
	case "p":
		// RFC 7208 §7.2 rät von diesem Makro ab; "unknown" ist der dort
		// vorgesehene Wert ohne bestätigten Rückwärtsnamen.
		value = "unknown"
	case "h":
		value = s.helo
	case "v":
		value = "in-addr"
		if s.ip.To4() == nil {
			value = "ip6"
		}
	}

	if digits != "" || reverse || delimiters != "" {
		if delimiters == "" {
			delimiters = "."
		}
		parts := splitAny(value, delimiters)
		if reverse {
			for a, b := 0, len(parts)-1; a < b; a, b = a+1, b-1 {
				parts[a], parts[b] = parts[b], parts[a]
			}
		}
		if digits != "" {
			keep, err := strconv.Atoi(digits)
			if err != nil || keep == 0 {
				return "", false
			}
			if keep < len(parts) {
				parts = parts[len(parts)-keep:]
			}
		}
		value = strings.Join(parts, ".")
	}

	// Ein großer Makrobuchstabe verlangt die URL-Kodierung.
	if letter == strings.ToUpper(letter) {
		value = spfURLEscape(value)
	}
	return value, true
}

// splitAny trennt an jedem Zeichen aus delimiters und behält leere Teile.
func splitAny(value, delimiters string) []string {
	var parts []string
	start := 0
	for i := 0; i < len(value); i++ {
		if strings.IndexByte(delimiters, value[i]) >= 0 {
			parts = append(parts, value[start:i])
			start = i + 1
		}
	}
	return append(parts, value[start:])
}

// spfMacroIP schreibt IPv4 gepunktet und IPv6 als einzelne Halbbytes.
func spfMacroIP(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	const hexDigits = "0123456789abcdef"
	nibbles := make([]string, 0, 32)
	for _, b := range ip.To16() {
		nibbles = append(nibbles, string(hexDigits[b>>4]), string(hexDigits[b&0x0f]))
	}
	return strings.Join(nibbles, ".")
}

func spfURLEscape(v string) string {
	const hexDigits = "0123456789ABCDEF"
	var out strings.Builder
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._~", c) >= 0 {
			out.WriteByte(c)
			continue
		}
		out.Write([]byte{'%', hexDigits[c>>4], hexDigits[c&0x0f]})
	}
	return out.String()
}

// parseSPFMechanism zerlegt einen Mechanismus in Name, Wert und die Präfixlängen
// für IPv4 und IPv6. a und mx erlauben beide zugleich ("a/24//64"), ip4 und ip6
// genau eine. ok ist falsch bei einer Länge außerhalb des Bereichs.
func parseSPFMechanism(mech string) (name, value string, cidr4, cidr6 int, ok bool) {
	cidr4, cidr6 = 32, 128
	raw := strings.TrimSpace(mech)
	rest := ""
	if i := strings.IndexAny(raw, ":/"); i >= 0 {
		name, rest = strings.ToLower(raw[:i]), raw[i:]
	} else {
		name = strings.ToLower(raw)
	}
	hasValue := strings.HasPrefix(rest, ":")
	rest = strings.TrimPrefix(rest, ":")

	bits := func(text string, max int, target *int) bool {
		if text == "" {
			return true
		}
		n, err := strconv.Atoi(text)
		if err != nil || n < 0 || n > max {
			return false
		}
		*target = n
		return true
	}

	switch name {
	case "ip4", "ip6":
		address, length, found := strings.Cut(rest, "/")
		if found && length == "" {
			return name, address, cidr4, cidr6, false
		}
		if name == "ip4" {
			return name, address, cidr4, cidr6, bits(length, 32, &cidr4)
		}
		return name, address, cidr4, cidr6, bits(length, 128, &cidr6)
	case "a", "mx":
		m := spfDualSuffix.FindStringSubmatch(rest)
		value = m[1]
		// Ohne Doppelpunkt darf hinter dem Namen nur eine Präfixlänge stehen.
		if !hasValue && value != "" {
			return name, value, cidr4, cidr6, false
		}
		ok = bits(m[2], 32, &cidr4) && bits(m[3], 128, &cidr6)
		return name, value, cidr4, cidr6, ok
	}
	return name, rest, cidr4, cidr6, true
}

// ipMatchesCIDR vergleicht innerhalb derselben Adressfamilie.
func ipMatchesCIDR(remoteIP, candidate net.IP, cidr4, cidr6 int) bool {
	if remoteIP == nil || candidate == nil {
		return false
	}
	r4, c4 := remoteIP.To4(), candidate.To4()
	if (r4 == nil) != (c4 == nil) {
		return false
	}
	if r4 != nil {
		mask := net.CIDRMask(cidr4, 32)
		return r4.Mask(mask).Equal(c4.Mask(mask))
	}
	mask := net.CIDRMask(cidr6, 128)
	return remoteIP.Mask(mask).Equal(candidate.Mask(mask))
}
