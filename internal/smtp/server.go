package smtp

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/brightcolor/sender-report/internal/config"
	"github.com/brightcolor/sender-report/internal/ratelimit"
)

type ReceivedMail struct {
	RemoteIP string
	HELO     string
	MailFrom string
	RcptTo   string
	Data     []byte
	TLS      bool // true wenn die Verbindung über STARTTLS aufgebaut wurde
}

type Handler func(ctx context.Context, m ReceivedMail) error
type RecipientValidator func(ctx context.Context, rcpt string) bool

type Server struct {
	Addr            string
	Domain          string
	MaxMessageBytes int64
	// MaxCommandLength und MaxRecipients begrenzen Befehlszeile und Empfänger je
	// Mail; 0 nimmt die Vorgaben aus config.
	MaxCommandLength int
	MaxRecipients    int
	TLSConfig        *tls.Config // optional; wenn gesetzt wird STARTTLS angeboten
	RateLimiter      *ratelimit.Limiter
	BurstLimiter     *ratelimit.Limiter
	OnRateLimited    func(remoteIP string)
	Logger           *log.Logger
	HandleMail       Handler
	AllowRecipient   RecipientValidator

	ln net.Listener
	wg sync.WaitGroup
}

func (s *Server) Start(ctx context.Context) error {
	if s.Logger == nil {
		s.Logger = log.Default()
	}
	ln, err := net.Listen("tcp", s.Addr)
	if err != nil {
		return err
	}
	s.ln = ln
	if s.TLSConfig != nil {
		s.Logger.Printf("smtp: lausche auf %s (STARTTLS aktiv)", s.Addr)
	} else {
		s.Logger.Printf("smtp: lausche auf %s (kein TLS)", s.Addr)
	}

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		<-ctx.Done()
		_ = s.ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			s.Logger.Printf("smtp: accept-Fehler: %v", err)
			continue
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			// Last-resort safety net: an unrecovered panic in a connection handler
			// would otherwise crash the entire process. Contain it per connection.
			defer func() {
				if r := recover(); r != nil && s.Logger != nil {
					s.Logger.Printf("smtp: panic recovered in connection handler: %v", r)
				}
			}()
			s.handleConn(ctx, c)
		}(conn)
	}
}

func (s *Server) Wait() {
	s.wg.Wait()
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	remoteIP, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
	if remoteIP == "" {
		remoteIP = conn.RemoteAddr().String()
	}
	if (s.RateLimiter != nil && !s.RateLimiter.Allow("smtp:hour:"+remoteIP)) ||
		(s.BurstLimiter != nil && !s.BurstLimiter.Allow("smtp:burst:"+remoteIP)) {
		if s.OnRateLimited != nil {
			s.OnRateLimited(remoteIP)
		}
		writeLine(conn, "451 4.7.1 rate limit exceeded")
		return
	}

	_ = conn.SetDeadline(time.Now().Add(3 * time.Minute))
	writeLine(conn, "220 "+s.Domain+" Sender-Report SMTP")

	r := bufio.NewReader(conn)
	var helo, mailFrom string
	var rcptTo []string
	var isTLS bool
	// MAIL FROM:<> ist gültig (Bounces, Abwesenheitsnotizen), deshalb merkt sich
	// ein eigener Schalter, ob die Transaktion begonnen hat.
	var hasSender bool
	resetTransaction := func() {
		mailFrom, hasSender, rcptTo = "", false, nil
	}

	maxCommand, maxRecipients := s.MaxCommandLength, s.MaxRecipients
	if maxCommand <= 0 {
		maxCommand = config.DefaultSMTPMaxCommandLength
	}
	if maxRecipients <= 0 {
		maxRecipients = config.DefaultSMTPMaxRecipients
	}

	for {
		line, err := readCommand(r, maxCommand)
		if errors.Is(err, errCommandTooLong) {
			writeLine(conn, fmt.Sprintf("500 5.5.6 Befehlszeile zu lang: höchstens %d Zeichen. Bitte den Befehl kürzen.", maxCommand))
			continue
		}
		if err != nil {
			if err != io.EOF {
				s.Logger.Printf("smtp: Lesefehler von %s: %v", remoteIP, err)
			}
			return
		}
		line = strings.TrimSpace(line)
		upper := strings.ToUpper(line)

		switch {
		case strings.HasPrefix(upper, "EHLO ") || strings.HasPrefix(upper, "HELO "):
			helo = strings.TrimSpace(line[5:])
			resetTransaction()
			writeLine(conn, "250-"+s.Domain)
			// RFC 6152: without this a sender with 8-bit text has to re-encode the
			// body after signing it, and the DKIM body hash no longer matches.
			writeLine(conn, "250-8BITMIME")
			if s.TLSConfig != nil && !isTLS {
				writeLine(conn, "250-STARTTLS")
			}
			writeLine(conn, "250 SIZE "+fmt.Sprintf("%d", s.MaxMessageBytes))

		case upper == "STARTTLS":
			if s.TLSConfig == nil {
				writeLine(conn, "502 5.5.1 STARTTLS nicht verfügbar")
				continue
			}
			if isTLS {
				writeLine(conn, "503 5.5.1 TLS bereits aktiv")
				continue
			}
			writeLine(conn, "220 2.0.0 bereit für TLS")
			tlsConn := tls.Server(conn, s.TLSConfig)
			if err := tlsConn.Handshake(); err != nil {
				s.Logger.Printf("smtp: TLS-Handshake von %s fehlgeschlagen: %v", remoteIP, err)
				return
			}
			// Verbindung auf TLS umschalten; Reader neu erstellen.
			conn = tlsConn
			r = bufio.NewReader(conn)
			isTLS = true
			// Session-Status zurücksetzen (RFC 3207).
			helo = ""
			resetTransaction()

		case strings.HasPrefix(upper, "MAIL FROM:"):
			if value, ok := unsupportedBodyType(line[len("MAIL FROM:"):]); ok {
				writeLine(conn, "501 5.5.4 BODY="+value+" wird nicht unterstützt. Bitte BODY=8BITMIME oder BODY=7BIT senden oder den Parameter weglassen.")
				continue
			}
			arg := strings.TrimSpace(line[len("MAIL FROM:"):])
			sender := extractSMTPPath(arg)
			// Ohne spitze Klammern zählt nur eine Adresse, sonst würde ein
			// Parameter wie BODY=8BITMIME zum Absender.
			bare := !strings.HasPrefix(arg, "<")
			if (sender == "" && !strings.HasPrefix(arg, "<>")) || (bare && !strings.Contains(sender, "@")) {
				writeLine(conn, "501 5.1.7 Absender fehlt. Bitte MAIL FROM:<adresse@domain> senden, für Unzustellbarkeitsmeldungen MAIL FROM:<>.")
				continue
			}
			resetTransaction()
			mailFrom, hasSender = sender, true
			writeLine(conn, "250 2.1.0 OK")

		case strings.HasPrefix(upper, "RCPT TO:"):
			rcpt := extractSMTPPath(line[len("RCPT TO:"):])
			if rcpt == "" {
				writeLine(conn, "501 5.1.3 ungültiger Empfänger")
				continue
			}
			if len(rcptTo) >= maxRecipients {
				writeLine(conn, fmt.Sprintf("452 4.5.3 Zu viele Empfänger: höchstens %d je Mail. Bitte die übrigen in einer weiteren Mail senden.", maxRecipients))
				continue
			}
			if s.AllowRecipient != nil && !s.AllowRecipient(ctx, rcpt) {
				writeLine(conn, "550 5.1.1 Empfänger abgelehnt")
				continue
			}
			rcptTo = append(rcptTo, strings.ToLower(rcpt))
			writeLine(conn, "250 2.1.5 OK")

		case upper == "DATA":
			if !hasSender || len(rcptTo) == 0 {
				writeLine(conn, "503 5.5.1 Vor DATA bitte erst MAIL FROM und mindestens ein angenommenes RCPT TO senden.")
				continue
			}
			writeLine(conn, "354 Daten senden, Ende mit <CR><LF>.<CR><LF>")
			data, derr := readData(r, s.MaxMessageBytes)
			if errors.Is(derr, errMessageTooLarge) {
				writeLine(conn, fmt.Sprintf("552 5.3.4 Nachricht zu groß: höchstens %d Bytes erlaubt. Bitte Anhänge verkleinern und erneut senden.", s.MaxMessageBytes))
				resetTransaction()
				continue
			}
			if derr != nil {
				s.Logger.Printf("smtp: Nachricht von %s brach vor dem Ende ab: %v", remoteIP, derr)
				return
			}
			for _, rcpt := range rcptTo {
				if s.HandleMail == nil {
					continue
				}
				err = s.HandleMail(ctx, ReceivedMail{
					RemoteIP: remoteIP,
					HELO:     helo,
					MailFrom: mailFrom,
					RcptTo:   rcpt,
					Data:     data,
					TLS:      isTLS,
				})
				if err != nil {
					s.Logger.Printf("smtp: Handler-Fehler: %v", err)
				}
			}
			writeLine(conn, "250 2.0.0 eingereiht")
			resetTransaction()

		case upper == "RSET":
			resetTransaction()
			writeLine(conn, "250 2.0.0 zurückgesetzt")

		case upper == "NOOP":
			writeLine(conn, "250 2.0.0 OK")

		case upper == "QUIT":
			writeLine(conn, "221 2.0.0 auf Wiedersehen")
			return

		default:
			writeLine(conn, "500 5.5.2 Befehl nicht erkannt")
		}
	}
}

func writeLine(w io.Writer, line string) {
	_, _ = io.WriteString(w, line+"\r\n")
}

// unsupportedBodyType reads the parameters behind the path of a MAIL command and
// reports a BODY value other than 7BIT and 8BITMIME (RFC 6152). The value comes
// back shortened and limited to printable ASCII, so it can be quoted in a reply.
func unsupportedBodyType(arg string) (string, bool) {
	arg = strings.TrimSpace(arg)
	if strings.HasPrefix(arg, "<") {
		_, arg, _ = strings.Cut(arg, ">")
	} else {
		_, arg, _ = strings.Cut(arg, " ")
	}
	for _, param := range strings.Fields(arg) {
		name, value, _ := strings.Cut(param, "=")
		if !strings.EqualFold(name, "BODY") || strings.EqualFold(value, "7BIT") || strings.EqualFold(value, "8BITMIME") {
			continue
		}
		value = strings.Map(func(r rune) rune {
			if r < '!' || r > '~' {
				return -1
			}
			return r
		}, value)
		if len(value) > 32 {
			value = value[:32]
		}
		return value, true
	}
	return "", false
}

func extractSMTPPath(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "<") {
		if end := strings.Index(s, ">"); end > 0 {
			s = s[1:end]
		} else {
			s = strings.TrimPrefix(s, "<")
		}
	}
	if i := strings.Index(s, " "); i > 0 {
		s = s[:i]
	}
	return strings.ToLower(strings.TrimSpace(s))
}

var errCommandTooLong = errors.New("Befehlszeile zu lang")

// readCommand liest eine Befehlszeile mit höchstens max Zeichen samt
// Zeilenende. Eine längere wird bis zum Zeilenende verworfen.
func readCommand(r *bufio.Reader, max int) (string, error) {
	var line strings.Builder
	tooLong := false
	for {
		chunk, err := r.ReadSlice('\n')
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			return "", err
		}
		if !tooLong {
			if line.Len()+len(chunk) > max {
				tooLong = true
			} else {
				line.Write(chunk)
			}
		}
		if err == nil {
			break
		}
	}
	if tooLong {
		return "", errCommandTooLong
	}
	return line.String(), nil
}

var errMessageTooLarge = errors.New("Nachricht überschreitet die maximale Größe")

// readData liest den DATA-Block bis zur Zeile mit dem einzelnen Punkt. Eine zu
// große Nachricht wird bis dorthin verworfen, damit ihr Rest nicht als Befehle
// gelesen wird und der Absender genau eine Antwort bekommt.
func readData(r *bufio.Reader, maxBytes int64) ([]byte, error) {
	var out strings.Builder
	tooLarge, atLineStart := false, true
	for {
		// ReadSlice liefert überlange Zeilen in Stücken, so wächst der Speicher
		// nicht mit der Zeilenlänge.
		chunk, err := r.ReadSlice('\n')
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			return nil, err
		}
		line := string(chunk)
		if atLineStart {
			if line == ".\r\n" || line == ".\n" {
				break
			}
			if strings.HasPrefix(line, "..") {
				line = line[1:]
			}
		}
		atLineStart = err == nil
		if tooLarge {
			continue
		}
		if int64(out.Len()+len(line)) > maxBytes {
			tooLarge = true
			out.Reset()
			continue
		}
		out.WriteString(line)
	}
	if tooLarge {
		return nil, errMessageTooLarge
	}
	return []byte(out.String()), nil
}
