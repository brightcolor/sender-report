# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

## [@@VERSION@@] - 2026-12-10

### Added
- **Das Zeitlimit für SpamAssassin und Rspamd ist einstellbar** (`SPAMASSASSIN_TIMEOUT`,
  `RSPAMD_TIMEOUT`, `1s` bis `25s`, Vorgaben `5s` und `6s` wie bisher). Auf kleinen Servern braucht
  SpamAssassin länger, vor allem nach einem Neustart.

### Changed
- Überschreitet ein Spamfilter sein Zeitlimit, nennt der Bericht das Limit und die Einstellung.
  Die Fehlermeldungen zu Rspamd sind jetzt deutsch.

## [1.46.1] - 2026-12-04

### Fixed
- **Eine Domain ohne Empfangsmöglichkeit kostet jetzt wirklich einmal Punkte.** In 1.46.0 zogen
  `MX-Records`, `A/AAAA-Records` und die Empfangsprüfung weiterhin einzeln ab. Die Punkte zählen
  jetzt allein bei `MX-Records`; die übrigen Befunde bleiben als Warnung ohne Abzug sichtbar. Eine
  abweichende Bounce-Domain wird für sich bewertet.

## [1.46.0] - 2026-12-04

### Fixed
- **Betreffzeilen werden dekodiert geprüft.** „Grüße“ gilt nicht länger als Großschreibung, und
  „AW:“ ohne Bezug oder viele Ausrufezeichen werden erkannt.
- **Versteckter Text:** `font-size:0.9em` zählt nicht mehr, `display: none` mit Leerzeichen wird
  auch als Preheader erkannt.
- **Einteilige Mails in `quoted-printable`** werden vor der Link- und HTML-Prüfung dekodiert.
- **`DOCTYPE` und `xmlns`-Adressen** zählen nicht als Links.
- **Null-MX** (`MX 0 .`) gilt als „nimmt keine Mail an“.
- **Striktes DMARC** (`aspf=s`, `adkim=s`) wird beim Alignment beachtet.
- **DKIM-Schlüssellänge:** Alle Signaturen werden geprüft, Leerzeichen im Schlüssel sind erlaubt.
- **SPF:** Nur `v=spf1` gilt als SPF-Eintrag.

### Changed
- **Eine Domain ohne Empfangsmöglichkeit kostet einmal Punkte.** `MX-Records` und
  `A/AAAA-Records` warnen weiter, den Abzug trägt die Prüfung der Empfangsfähigkeit.
- **Der SMTP-Empfang begrenzt Befehlszeilen und Empfänger** (`SMTP_MAX_COMMAND_LENGTH`,
  `SMTP_MAX_RECIPIENTS`). Die Grenze für versteckte Elemente steht in `HIDDEN_HTML_MAX`.

## [1.45.8] - 2026-12-04

### Fixed
- **Subdomains derselben Organisation gelten auch bei `Envelope-From / Header-From` als passend**,
  etwa `bounce.example.org` und `news.example.org`. Dasselbe gilt für eine Adresse im
  Anzeigenamen des Absenders.

## [1.45.7] - 2026-12-04

### Fixed
- **`Return-Path` steht jetzt in jeder empfangenen Mail.** Der Empfänger schreibt ihn wie eine
  normale Zustellung (RFC 5321). Berichte zu Newslettern melden damit keinen fehlenden Header mehr.
- **Unzustellbarkeitsmeldungen und Abwesenheitsnotizen werden angenommen** (`MAIL FROM:<>`). Der
  Bericht zieht dafür keine Punkte bei den Prüfungen des Envelope-Absenders ab.
- **Zu große Mails bekommen genau eine Antwort** mit der erlaubten Größe; ihr Rest wird verworfen.
- **DMARC:** Der Eintrag der Organisationsdomain gilt auch für Subdomains (mit `sp=`),
  Schwester-Subdomains sind bei lockerem Alignment ausgerichtet, und jede gültige DKIM-Signatur
  zählt.
- **SPF:** `a/24//64` wird je Adressfamilie ausgewertet, und Makros wie `%{i}` oder `%{d}` werden
  eingesetzt (RFC 7208).
- **Compose-Vorlage:** Der mitgelieferte Resolver arbeitet jetzt selbst rekursiv
  (`deploy/unbound/unbound.conf`). Netz und Adresse stehen in `DNS_SUBNET` und `DNS_ADDRESS`.
  Bestehende Installationen übernehmen beides, indem sie Compose-Datei und Konfiguration
  aktualisieren.

## [1.45.6] - 2026-12-04

### Fixed
- **SpamAssassin meldet `RDNS_NONE` nur noch für Adressen ohne passenden Reverse-DNS-Namen.** Die
  `Received`-Zeile des Empfängers nennt jetzt den Namen aus dem PTR-Eintrag, wenn er wieder auf
  dieselbe IP-Adresse zeigt: `from <HELO> (<Name> [<IP>])`. Das Semikolon steht vor dem Datum
  (RFC 5321). Die Zeitgrenze der Abfrage setzt `RECEIVED_RDNS_TIMEOUT` (Vorgabe `3s`).

## [1.45.5] - 2026-12-04

### Fixed
- **Mails mit Umlauten im 8-Bit-Text bestehen die DKIM-Prüfung.** Der SMTP-Empfang bietet jetzt
  `8BITMIME` (RFC 6152) an. Bisher kodierte der sendende Server solchen Text nach dem Signieren
  in `quoted-printable` um, und der Bericht meldete „DKIM-Body-Hash stimmt nicht“. `MAIL FROM`
  mit einem anderen `BODY`-Wert als `7BIT` oder `8BITMIME` wird mit 501 abgelehnt.
- Verschlüsselte Berichte bewahren auch Zeichen außerhalb von UTF-8 (etwa ISO-8859-1) Byte für
  Byte, für die Neuprüfung und den Download des Quelltexts.

## [1.45.4] - 2026-12-04

### Changed
- **Die Version vergibt die CI beim Merge eines Pull Requests.** Die Stufe kommt aus dem Label
  `major`, `minor` oder `patch`. Das Abbild `latest` entsteht aus dem Versions-Tag, ein Push auf
  `main` erzeugt `main` und `sha-…`.

## [1.45.3] - 2026-10-16

### Fixed
- **„Neu prüfen“ bei SPF, DKIM, DMARC und deren Alignment führt die volle Neuberechnung aus.**
  Diese Ergebnisse hängen an der Nachricht und lassen sich aus einem DNS-Eintrag allein nicht
  entscheiden. Der Einzelknopf prüfte bisher nur, ob der Record existiert, und zeigte dann
  „Info“ mit einem Abzug von 1,3 Punkten, mit dem Hinweis, eine neue Testmail zu senden.
  Jetzt startet der Knopf (auch der der Sektion) dieselbe Neuberechnung wie „DNS neu abfragen
  & neu bewerten“. DKIM und die Alignment-Befunde haben ebenfalls einen Neuprüfen-Knopf.
- Bleibt ein Befund nach einer reinen Record-Prüfung mit Abzug stehen, heißt er „Warnung“
  statt „Info“, und der Hinweis nennt die Neuberechnung im Bericht.

## [1.45.2] - 2026-10-16

### Fixed
- **Die Zähler im Kopf des Berichts („31 bestanden, 3 Warnungen …“) folgen jetzt der Neuprüfung.**
  Nach „DNS neu abfragen & neu bewerten“ oder einer Einzelprüfung stand die Gesamtwertung
  schon bei 10/10, während die Zähler im Kopf noch den alten Stand zeigten, auch nach dem
  Neuladen der Seite. Der Browser leitet die Zähler jetzt aus den entschlüsselten Befunden ab.

## [1.45.1] - 2026-10-16

### Fixed
- **Eine Maildomain ohne A/AAAA-Record bekommt keine Warnung mehr, wenn MX-Records da sind.**
  Der Befund „A/AAAA-Records“ zog 0,3 Punkte ab, wenn die Hauptdomain (etwa `hopux.de`)
  keine Adresse trägt, und empfahl „A-Record setzen: mail.hopux.de“, obwohl dieser
  Hostname samt IPv6-Adresse längst existierte. Die Hauptdomain trägt in der Regel nur MX,
  SPF und DMARC, der Server heißt `mail.<domain>`. Jetzt gilt: MX vorhanden → Info ohne
  Abzug, mit den MX-Hosts in den Rohdaten. Weder A/AAAA noch MX → Warnung, die sagt, dass
  Antworten und Rückläufer kein Ziel haben. Die Anleitung nennt die geprüfte Domain und
  `dig`-Befehle für MX, A und AAAA statt des HELO-Namens.

## [1.45.0] - 2026-10-16

### Added
- **Suchmaschinenoptimierung.** Öffentliche Seiten haben eigene Adressen je Sprache
  (`/de/…`, `/en/…`) mit `canonical`, `hreflang` (de, en, x-default) und `Vary:
  Accept-Language` auf den Adressen ohne Präfix. Bisher lieferte eine Adresse je nach
  Cookie oder `Accept-Language` Deutsch oder Englisch; Suchmaschinen ohne Sprachkopf
  sahen nur Englisch. Der Sprachumschalter wechselt auf Präfixseiten zur anderen
  Sprachadresse.
- **Ratgeber unter `/de/guides` und `/en/guides`** mit acht Seiten: Zustellbarkeit
  verbessern, SPF, DKIM, DMARC, Spam-Score, Blacklist-Check, Reverse-DNS und eine
  Mail-Tester-Alternative. Jede Seite hat strukturierte Daten (Article, BreadcrumbList,
  FAQPage), führt zum Test und verlinkt verwandte Ratgeber. Die Startseite verlinkt alle
  Ratgeber, das Menü ebenfalls.
- Die Sitemap nennt jede öffentliche Seite in beiden Sprachen mit `xhtml:link`-Alternativen
  und `lastmod` bei Ratgebern. `robots.txt` erlaubt die neuen Pfade.
- Vorschaubild `og-image.png` (1200 × 630). Soziale Netzwerke stellen das bisherige SVG nicht
  dar; Open-Graph- und Twitter-Karten verweisen jetzt auf das PNG.

## [1.44.0] - 2026-10-16

### Added
- **„DNS neu abfragen & neu bewerten“ im Bericht.** Ein Knopf in der Filterleiste fragt alles
  neu ab, was von DNS abhängt, und berechnet die Bewertung neu: SPF, DKIM und DMARC der
  Nachricht (bisher nur beim Empfang geprüft, also nicht neu abfragbar), die DNS-Records,
  Blocklisten und alle Befunde. Wer im DNS etwas geändert hat, braucht dafür keine neue
  Testmail. Der Browser schickt den entschlüsselten Quelltext aus dem Bericht an
  `POST /api/reanalyze/{token}/{msgref}`; der Server speichert nichts im Klartext, und der
  Browser verschlüsselt den neuen Bericht wieder. Fehler erklären, was geschah und was zu tun
  ist (zu viele Neuprüfungen, Nachricht nicht mehr gespeichert, Server nicht erreichbar). Die
  Datenschutzerklärung beschreibt den Vorgang.
- Einstellung `SPAMASSASSIN_WARN_RATIO` (Vorgabe `0.9`, `0.1` bis `1.0`): Anteil des
  SpamAssassin-Limits, ab dem der Befund gelb wird.

### Changed
- **SpamAssassin wird erst bei fast erreichtem Limit gelb.** Bisher warnte der Befund ab
  60 % des Limits (3,0 von 5,0). Die Vorgabe liegt jetzt bei 90 % (ab 4,5 von 5,0).

## [1.43.3] - 2026-10-16

### Fixed
- **Der SpamAssassin-Befund nennt die Regeln, die seinen Wert ausmachen.** Bei „3,5 von 5,0,
  dicht an der Grenze“ verwies der Text auf „die Auslöser in den technischen Details“, die
  dort nie standen. spamd wird jetzt mit `REPORT` statt `SYMBOLS` gefragt. Der Bericht führt
  jede Regel mit Punkten und Beschreibung als Tabelle auf, nach Gewicht sortiert, und die
  Empfehlung nennt die drei Regeln mit den meisten Punkten. Die Rohdaten zeigen die Regeln
  nicht ein zweites Mal.

## [1.43.2] - 2026-10-16

### Fixed
- Die Tests des DNS-Fallbacks zählten Anfragen an einen Test-Resolver und schlugen auf
  Systemen mit Suchdomäne in `resolv.conf` fehl (zwei statt einer Anfrage je Name). Sie
  fragen jetzt absolute Namen. Der Code des Fallbacks bleibt unverändert; v1.43.0 und
  v1.43.1 wurden wegen dieses Testfehlers nicht gebaut.

## [1.43.1] - 2026-10-16

### Changed
- Die Vorgabe von `DNS_FALLBACK_RESOLVERS` enthält jetzt auch Quad9 (`9.9.9.9`):
  `1.1.1.1,8.8.8.8,9.9.9.9`. Damit antwortet ein dritter Betreiber, wenn Cloudflare und
  Google keinen Record liefern. Wer die Einstellung selbst gesetzt hat, behält seine Liste.

## [1.43.0] - 2026-10-16

### Added
- **Externe DNS-Resolver für TXT-Records.** Findet der lokale Resolver (in Docker meist
  `127.0.0.11`) einen DKIM-Schlüssel, SPF- oder DMARC-Record nicht, fragt sender.report
  zusätzlich `1.1.1.1` und `8.8.8.8`. Ein „no such host“ aus einem Zwischenspeicher mit
  Negativ-Antwort führte bisher zu „DKIM-Schlüssel nicht gefunden“ bei einem Record, den es
  gibt. Die Abfrage gilt für die Prüfung der eingehenden Mail (DKIM, SPF, DMARC) und für
  die Befunde im Bericht samt Neuprüfung. Blocklisten (DNSBL) bleiben beim lokalen Resolver,
  weil öffentliche Resolver sie mit Fehlercodes beantworten.
- Einstellungen `DNS_FALLBACK_RESOLVERS` (Vorgabe `1.1.1.1,8.8.8.8`, höchstens 5, `none`
  schaltet ab) und `DNS_FALLBACK_TIMEOUT` (Vorgabe `2s`, `500ms` bis `10s`). Ungültige Werte
  stoppen den Start mit einer Meldung, die Wert und Korrektur nennt.
- Meldet der Bericht „Record fehlt“, nennt er die befragten externen Resolver mit.
- Die Datenschutzerklärung nennt die externen Resolver, solange sie eingestellt sind. Sie
  erfahren den Namen der abgefragten Domain, aber weder die sendende IP noch den Inhalt.

## [1.42.2] - 2026-10-16

### Fixed
- **Der DKIM-Befund „Schlüssel nicht gefunden“ sagt jetzt, was das Problem ist.** Bisher stand
  nur „Selector-DNS-Record fehlt, ist leer oder fehlerhaft“ mit dem Platzhalter
  `<selector>._domainkey.<domain>`. Der Befund nennt jetzt Selector und Domain aus der
  Signatur, den abgefragten DNS-Namen und die Ursache aus einer Abfrage des Records:
  kein Record vorhanden, DNS ohne Antwort, Record fehlerhaft (mehrere Records, `p=` fehlt
  oder leer, kein gültiges Base64, kein lesbarer Schlüssel, `s=` ohne `email`, zu kurzer
  RSA-Schlüssel) oder Record inzwischen vorhanden (Negativ-Antwort aus dem Zwischenspeicher).
  Die Empfehlung enthält den konkreten Namen und den Befehl `dig +short TXT …`. Die Meldung
  des Prüfers steht wörtlich dabei. Ist der Record inzwischen abrufbar oder das DNS stumm,
  wird der Befund als Warnung gewertet, weil ein fehlender Record damit offen bleibt.
- Die Rohdaten des DKIM-Befunds zeigen Selector, DNS-Name und Zustand des Records.

## [1.42.1] - 2026-10-16

### Fixed
- **Rspamd bekam den Quelltext mit kaputtem Kopfblock und meldete fehlende Header.** Die
  vom Server ergänzte `Received:`-Zeile wurde mit CR CR LF eingefügt. Rspamd las das als
  Ende des Kopfblocks und behandelte alle Originalheader als Text. Der Bericht zeigte
  daraufhin „kein From, kein Date, keine Message-ID, kein Betreff, kein DMARC-Record“
  (Score 15,9, Aktion „reject“) bei einer vollständigen, authentifizierten Mail. Jede
  Zeile endet jetzt auf CRLF.
- **Rspamd erhält die Daten der SMTP-Sitzung** (`IP`, `Helo`, `From`, `Rcpt`). Damit kann
  es SPF, Blocklisten und die Zuordnung der Authentifizierung selbst bewerten.
- **Die DMARC-Empfehlung nennt nur, was der Record braucht.** Bei `p=quarantine; sp=none`
  stand „pct= entfernen“, obwohl kein `pct=` gesetzt war.

## [1.42.0] - 2026-10-09

### Fixed
- **Berichte bleiben so lange abrufbar, wie `DATA_RETENTION_TTL` es sagt.** Eingestellt
  waren 7 Tage (`168h`), tatsächlich verschwand ein Bericht nach 24 Stunden: Berichte
  hängen per `ON DELETE CASCADE` an ihrer Nachricht und die an ihrer Mailbox, und der
  Aufräumjob löschte jede Mailbox, sobald ihr `MAILBOX_TTL` abgelaufen war. Wer einen
  Report-Link weiterreichte oder am nächsten Tag noch einmal öffnete, landete auf
  „Dieser Link ist abgelaufen“. Jetzt ist `MAILBOX_TTL` das **Empfangsfenster** (danach
  nimmt die Adresse keine Mail mehr an), und `DATA_RETENTION_TTL` bestimmt allein, wie
  lange Nachricht und Bericht **abrufbar** bleiben. Der Aufräumjob löscht eine Mailbox
  erst, wenn auch ihre jüngstmögliche Nachricht aus der Aufbewahrung gefallen ist. Die
  Vorgabe bleibt 7 Tage. Eine Mailbox zählt weiter nur während ihres Empfangsfensters
  gegen `MAX_ACTIVE_MAILBOXES_PER_IP` und `MAX_ACTIVE_MAILBOXES_GLOBAL`.

### Changed
- Die Mailbox-Ansicht nennt „Empfängt bis“, nach Ablauf „Empfang beendet“, und darunter,
  wie lange die Berichte noch abrufbar sind.
- Die Seiten `/about` (mit FAQ) und `/privacy` nennen Empfangsfenster und Aufbewahrung aus
  `MAILBOX_TTL` und `DATA_RETENTION_TTL`, so wie sie eingestellt sind.

### Removed
- **Das Verlängern der Mailbox** samt Knopf, Dialog, `POST /api/mailboxes/{token}/extend`
  und `MAILBOX_MAX_EXTEND_DAYS`. Es diente dazu, den Bericht länger zu halten; das regelt
  jetzt die Aufbewahrung.

## [1.41.0] - 2026-10-09

### Security
- **Platzierungstests tragen ein Token mit 128 Bit** — neue Platzierungstests bekommen im
  Betreff-Tag `[SR-…]` ein zufälliges Token aus 32 Hex-Zeichen. `IPT_TOKEN_LENGTH` legt
  die Länge fest (Vorgabe 32, erlaubt 16 bis 64 Zeichen zu je 4 Bit). Ergebnis und
  Fortschritt eines Tests (`/api/mailboxes/{token}/ipt/{pt}` und `…/events`) öffnet ein
  Token mit mindestens dieser Länge, solange der Test gespeichert ist; ein kürzeres Token
  öffnet seinen Test bis zu dessen Ablauf.

### Added
- **`PAYLOAD_RATE_LIMIT_PER_MIN` und `IPT_RATE_LIMIT_PER_HOUR`** — `PAYLOAD_RATE_LIMIT_PER_MIN`
  (Vorgabe 30, erlaubt 1 bis 600) begrenzt je IP-Adresse und Minute die Abrufe
  verschlüsselter Berichte; erneute Prüfungen und Simulator-Analysen zählen getrennt gegen
  dieselbe Zahl. `IPT_RATE_LIMIT_PER_HOUR` (Vorgabe 3, erlaubt 1 bis 60) begrenzt die
  Platzierungstests je IP-Adresse und Stunde. Ein Wert außerhalb der Grenzen oder ohne
  ganze Zahl hält den Start mit einer Meldung an, die Grenzen und Vorgabe nennt; dasselbe
  gilt für `IPT_TOKEN_LENGTH`.
- **`FORCE_HTTPS_EXEMPT_PATHS`** — die Pfade, die mit `FORCE_HTTPS` auch über einfaches
  HTTP direkt antworten (Vorgabe `/healthz,/readyz`). Ein Eintrag gilt für genau diesen
  Pfad, ein Eintrag mit `/` am Ende für alle Pfade darunter; `none` leitet alle Pfade um.
  Ein Eintrag, der kein Pfad ist, und `/` allein halten den Start mit einer Meldung an,
  die das erwartete Format nennt.
- **Zeitplan und Ordner der Platzierungstests** — `IPT_TEST_DURATION` (Vorgabe `10m`,
  erlaubt `1m` bis `1h` in ganzen Minuten) legt fest, wie lange ein Test auf seine
  Nachricht wartet; der Dialog nennt diese Dauer. `IPT_POLL_INTERVAL` (Vorgabe `30s`, `5s`
  bis `5m`, kürzer als die Testdauer) ist die Pause zwischen zwei IMAP-Abfragen je
  Seed-Konto, `IPT_EVENTS_INTERVAL` (Vorgabe `5s`, `1s` bis `1m`) der Takt, in dem der
  offene Dialog den Stand seines Tests bekommt, und `IPT_SEARCH_MARGIN` (Vorgabe `2m`, `0s`
  bis `1h`) der Vorlauf der IMAP-Suche vor dem Teststart. `IPT_SPAM_FOLDERS` nennt die
  Ordner, die ein Test nach INBOX durchsucht, in dieser Reihenfolge (Vorgabe
  `Spam,Junk,[Gmail]/Spam,Bulk Mail,Bulk,Junk E-Mail`, höchstens 20; `none` sucht nur in
  INBOX). Ein Wert außerhalb der Grenzen hält den Start mit einer Meldung an, die Grenzen
  und Vorgabe nennt.

### Changed
- **Health-Pfade antworten mit `FORCE_HTTPS` direkt** — `/healthz` und `/readyz`
  antworten auch über einfaches HTTP. Der Healthcheck im Container
  (`wget http://127.0.0.1:8080/healthz`) erreicht den Server damit unabhängig von
  `PUBLIC_BASE_URL`.
- **Meldungen beim Start eines Platzierungstests** — Fehlerantworten von
  `POST /api/mailboxes/{token}/ipt/start` tragen neben `error` das Feld `message` mit
  Ursache und nächstem Schritt in der Sprache des Besuchers. Über der Grenze antwortet der
  Server mit 429 und `Retry-After`; die Meldung nennt die eingestellte Zahl und die Zeit
  bis zum nächsten möglichen Test. Startseite und Report zeigen diese Meldungen an; bei
  einem Verbindungsfehler weisen sie auf die Internetverbindung hin, bei einer Antwort
  ohne eigene Meldung nennen sie den HTTP-Status.
- **Startmeldungen nennen Variable und Wert** — liegt eine Grenze oder ein Zeitraum unter
  dem erlaubten Wert (`MAX_ACTIVE_MAILBOXES_*`, `WEB_*`, `SMTP_*`, `MAX_MESSAGE_BYTES`,
  `MAILBOX_TTL`, `DATA_RETENTION_TTL`, `CLEANUP_INTERVAL`), nennt die Meldung beim Start
  die Variable mit ihrem Wert.

### Fixed
- **Platzierungstests starten auch aus dem Report** — das Skript des Dialogs
  „Inbox Placement Test“ im Report bekommt das Postfach-Token aus den Seitendaten und
  läuft bei verschlüsselten wie unverschlüsselten Berichten; „Test starten“ schickt die
  Anfrage ab.

## [1.40.2] - 2026-10-05

### Security
- **Der Container läuft als Benutzer `app`** — das Image legt `USER app` fest; uid 100
  und gid 101 stehen jetzt fest im Dockerfile. Vor dem Öffnen der Datenbank prüft der
  Server, ob er `DATA_DIR`, das Verzeichnis von `DB_PATH` und vorhandene
  Datenbankdateien schreiben kann. Andernfalls stoppt er mit einer Meldung, die Pfad,
  uid, gid und den passenden `chown`-Befehl nennt. Bestehende Installationen haben ein
  `./data`, das bereits `app` gehört. Neue Installationen übergeben `./data` einmal mit
  `sudo chown -R 100:101 ./data`; `scripts/quickstart.sh` erledigt das selbst. Ein als
  root gestarteter Container (`user: root`) übergibt `DATA_DIR` an `app` und startet den
  Server als `app`.
- **Cookies tragen `HttpOnly`, `SameSite=Lax` und über HTTPS `Secure`** — das gilt für
  das Sprach- und das Postfach-Cookie. `COOKIE_SECURE` steuert `Secure`: `auto`
  (Vorgabe) setzt es bei Anfragen über HTTPS, direkt oder über einen Proxy aus
  `TRUSTED_PROXY_CIDRS`, und auf jeder Anfrage, sobald `PUBLIC_BASE_URL` mit `https://`
  beginnt; `always` setzt es immer, `never` passt zu Testumgebungen mit reinem HTTP.
  Namen und Lebensdauer sind Einstellungen: `LANG_COOKIE_NAME` (`sr_lang`),
  `LANG_COOKIE_DAYS` (365, höchstens 400) und `MAILBOX_COOKIE_NAME` (`sr_mailbox`). Ein
  unbekannter Modus, ein ungültiger oder doppelter Name und eine Tageszahl, die keine
  ganze Zahl von 1 bis 400 ist, halten den Start mit einer Meldung an, die die erlaubten
  Werte nennt.
- **Platzierungstests gehören zu ihrem Postfach** — Ergebnis und Fortschritt eines
  Platzierungstests (`/api/mailboxes/{token}/ipt/{pt}` und `…/events`) liefert der Server
  nur über das Postfach, das den Test gestartet hat; für jedes andere Postfach antwortet
  er mit 404.
- **Der Sprachwechsel führt auf eine Seite dieser Instanz zurück** — `POST /lang` leitet
  auf Pfad und Query der aufrufenden Seite um, immer auf dem eigenen Host.
- **Die HTTPS-Umleitung führt auf den Host aus `PUBLIC_BASE_URL`** — mit `FORCE_HTTPS`
  ist das Ziel der Host aus `PUBLIC_BASE_URL`, ohne diese Einstellung der Host der
  Anfrage in der Form `host[:port]`. Hat er eine andere Form, antwortet der Server mit
  400 und dem Hinweis, die öffentliche Adresse zu verwenden.
- **Seitenskripte bekommen ihre Daten von `html/template`** — Report und Startseite
  setzen Werte direkt in ihre Skripte; `html/template` schreibt sie dort als JSON und
  maskiert `<`, `>` und `&`. Die ausgelieferten Seiten bleiben byteweise gleich.
- **Go 1.26 und `golang.org/x/crypto` 0.56.0** — x/crypto 0.56.0 setzt Go 1.26 voraus;
  `go.mod`, das Build-Image (`golang:1.26-alpine`) und die README ziehen mit. Die mit
  0.56.0 behobenen Lücken betreffen `x/crypto/ssh`, das sender.report nicht einbindet.
- **CI: Das `GITHUB_TOKEN` liest nur, Actions sind auf Commits festgelegt** — `ci.yml`
  gibt dem Token `contents: read`, der Container-Job bekommt zusätzlich
  `packages: write`. Alle Actions in `ci.yml` und `release.yml` stehen auf einer
  Commit-SHA, die Version als Kommentar daneben.

### Changed
- **`GET /lang` erklärt den Sprachwechsel** — die Antwort (405 mit `Allow: POST`)
  verweist in der Sprache des Besuchers auf den Umschalter oben auf der Seite.
- **Die Datenschutzseite nennt beide Cookies** — die Tabelle der Browser-Speicher führt
  jetzt auch das Sprach-Cookie und zeigt bei beiden Cookies den eingestellten Namen,
  die Attribute und beim Sprach-Cookie die Lebensdauer.

## [1.40.1] - 2026-10-05

### Security
- **Abhängigkeiten mit bekannten Schwachstellen aktualisiert** — `golang.org/x/net`
  0.50.0 → 0.58.0, `golang.org/x/text` 0.34.0 → 0.41.0, `golang.org/x/crypto` 0.48.0 →
  0.55.0 und `golang.org/x/mod` 0.33.0 → 0.40.0. Die Updates betreffen die Analyse
  eingehender Mails (HTML-Parser aus `x/net/html`, Umwandlung internationaler Domainnamen
  in `x/net/idna` und `x/text`). Die Lücken in `x/crypto` (SSH,
  SSH-Agent, known_hosts) und `x/mod` (sumdb) liegen in Paketen, die sender.report nicht
  verwendet; mit dem Update verschwinden sie aus den Scans. Die Go-Version bleibt 1.25.
- **Release-Workflow: Die Versionseingabe bleibt reiner Text** — Die eingegebene Version
  erreicht die Skripte von `release.yml` als Umgebungsvariable, die Prüfung greift vor jeder
  Verwendung, und die Meldungen bei ungültiger oder schon
  vergebener Version nennen den nächsten Schritt.
- **Container: Entrypoint und Binary gehören root** — `/app` mit Binary, Vorlagen,
  statischen Dateien und `entrypoint.sh` gehört root und ist für den Dienst nur lesbar. Nur
  `/data` gehört dem Benutzer `app`; der Dienst läuft wie bisher als `app`.

### Fixed
- **THIRD_PARTY_NOTICES.md nennt alle gelinkten Module** — die Lizenzen von `go-imap/v2`,
  `go-message`, `go-sasl` und `google/uuid` fehlten, obwohl diese Module im Binary stecken.
  Der Generator erstellt die Liste jetzt für das Linux-Image (`NOTICES_GOOS` und
  `NOTICES_GOARCH` wählen ein anderes Ziel) und schreibt auch die Werkbank-Schriften, die
  bisher nur von Hand eingetragen waren.

## [1.40.0] - 2026-09-28

### Fixed
- **Auf dem Handy sind alle Knöpfe der Kopfleiste erreichbar** — die Leiste lief bisher
  über den rechten Bildschirmrand hinaus: Im Report ließen sich „Mail simulieren“, „PDF“
  und „Neuer Test“ nicht antippen, auf den übrigen Seiten „Startseite“, „Zurück“ oder die
  Wahl der Darstellung. Unter 576 px Breite stehen die Aktionen einer Seite jetzt im Menü
  hinter dem Knopf ☰, auch im Simulator; bis 767 px behält der Report „PDF“ und „Neuer
  Test“ in der Leiste. Die Menüs öffnen sich auf dem Handy rechtsbündig unter der Leiste.
  Ab 768 px sieht die Kopfleiste aus wie bisher.
- **Werkbank: Überschrift im Darstellungsmenü mit ausreichendem Kontrast** — „Darstellung“
  stand mit 4,1:1 auf dem Papiergrund und erreicht jetzt 5,9:1 (WCAG AA).

## [1.39.0] - 2026-09-28

### Added
- **Dritte Darstellung „Werkbank“ neben Hell und Dunkel** — der Knopf in der Kopfleiste
  öffnet jetzt ein Menü mit System, Hell, Dunkel und Werkbank. Werkbank setzt auf einen
  warmen Papiergrund mit weißen Karten, Titeln und großen Zahlen in Anton-Versalien,
  Fließtext in Atkinson Hyperlegible und Adressen in IBM Plex Mono; Zustände laufen über
  Limette (bestanden), Gelb (Warnung) und Pink (Fehler), jeweils mit ihrem Wort. Die
  Schriften liegen auf dem eigenen Server und werden erst geladen, wenn jemand Werkbank
  wählt. Die Wahl bleibt im Browser gespeichert; Menü, Beschriftung und Fokus sind per
  Tastatur bedienbar. Alle Texte erreichen mindestens WCAG AA.
- **`UI_DEFAULT_THEME`** legt fest, was neue Besucher zuerst sehen: `auto` (folgt dem
  System, Vorgabe), `light`, `dark` oder `werkbank`. Ein unbekannter Wert hält den Start
  mit einer Meldung an, die die erlaubten Werte nennt.

### Fixed
- **Die Seite „Über“ brach nach dem Abschnitt zum Mail-Simulator ab** — seit 1.22.0 fehlte
  der Seite ein Wert, nach dem die Vorlage fragt. Der Server antwortete trotzdem mit
  Status 200 und schickte die halbe Seite mit „template error“ am Ende: Prüfliste, FAQ,
  Fußzeile und Skripte fehlten. Die Seite wird wieder vollständig ausgeliefert; ein Test
  prüft, dass „Über“ und „Datenschutz“ bis zum Ende rendern.

## [1.38.0] - 2026-09-04

### Fixed
- **Die Beschriftungen der Rohdaten-Tabelle gab es nur auf Deutsch** — im englischen
  Bericht standen englische Prüfnamen und Erklärungen über einer Tabelle mit
  „Sendende IP", „Schlüssellänge (Bit)" und „Geprüfte Listen". Für die Einträge, die
  sich unterscheiden, gibt es jetzt eine englische Fassung; Protokollnamen wie HELO/EHLO
  oder Return-Path bleiben in beiden Sprachen gleich. Der clientseitige Renderer für
  entschlüsselte Berichte bekommt dieselbe Tabelle, damit nicht eine Hälfte des Berichts
  in der einen und die andere in der anderen Sprache erscheint.

## [1.37.0] - 2026-09-04

### Fixed
- **Der Absender wurde für einen Kopfzeileneintrag bestraft, den dieser Server selbst
  hätte schreiben müssen** — den `Received:`-Eintrag schreibt nach RFC 5321 §4.4 der
  *empfangende* Server, und das ist bei einer Testnachricht dieser hier. Er wurde nie
  geschrieben. Eine Nachricht, die direkt hierher zugestellt wird — das ist beim Testen
  der Normalfall, etwa mit swaks, einem Python-Skript oder einem Mailserver, der direkt
  an den MX liefert — kam damit korrekterweise ohne einen einzigen `Received:`-Eintrag
  an und bekam dafür einen roten Befund samt der Aufforderung, den Transportweg zu
  korrigieren. Daran konnte der Absender nichts ändern. Der Eintrag wird jetzt
  geschrieben, mit HELO-Name, IP-Adresse, Empfängeradresse und Zeitstempel.
- **Der Verschlüsselungszustand wurde aus fremden Kopfzeilen geraten** — geprüft wurde,
  ob irgendwo in der gesamten `Received:`-Kette ein Hinweis auf TLS steht. Damit
  entschied ein Eintrag, den eine frühere, nicht überprüfbare Station geschrieben hatte,
  über das Urteil — auch dann, wenn die letzte Teilstrecke unverschlüsselt war. Genau
  diese letzte Teilstrecke ist gemeint, und nur für sie kann dieser Server aus eigener
  Kenntnis sprechen. Bewertet wird jetzt der jüngste Eintrag; der Text sagt in klaren
  Worten, ob die Nachricht verschlüsselt übergeben wurde.

## [1.36.0] - 2026-09-04

### Fixed
- **Der Report war immer deutsch, egal welche Sprache gewählt war** — der Analysator legt
  zu jeder Prüfung eine englische Fassung von Name, Ergebnis, Erklärung und Empfehlung
  ab, genau damit ein Bericht ohne erneute Analyse in beiden Sprachen dargestellt werden
  kann. Gelesen wurden diese Felder von keiner Stelle: nur der clientseitig
  entschlüsselte Pfad nutzte sie, der serverseitig gerenderte Bericht blieb deutsch.
  Er folgt jetzt der Sprachwahl. Berichte aus der Zeit vor diesen Feldern behalten ihren
  deutschen Text, statt leer zu bleiben.
- **Die fünf Abschnittsüberschriften und ihre Erläuterungen waren fest deutsch** — im
  englischen Bericht standen deutsche Überschriften über englisch übersetzten Prüfungen.
  Beide Sprachen sind jetzt hinterlegt; der deutsche Kategoriename bleibt intern der
  Schlüssel, weil er in allen bereits gespeicherten Berichten steht.

### Changed
- **Der Wächtertest für die Anrede prüft jetzt auch die Weboberfläche** — er deckte nur
  den Analysator ab, weshalb die Abschnittserläuterungen den Leser weiter duzten, direkt
  über Prüfungen, die ihn siezten. Er fand beim Erweitern sofort zwei weitere Stellen.

## [1.35.0] - 2026-09-04

### Fixed
- **Fest deutsche Beschriftungen im englischen Report** — „Empfehlung", „Kopieren",
  „Vollständige Rohnachricht" und „E-Mail-Quelltext & Rohdaten anzeigen" standen fest
  verdrahtet im Template, obwohl die Übersetzungsschlüssel teils schon existierten und
  unmittelbar daneben korrekt verwendet wurden. Sie folgen jetzt der Sprachwahl.

## [1.34.0] - 2026-09-04

### Fixed
- **Ein-Klick-Abmeldung galt schon mit der halben Voraussetzung als eingerichtet** —
  RFC 8058 verlangt zweierlei: die Kopfzeile `List-Unsubscribe-Post` **und** eine
  https-Adresse im `List-Unsubscribe`, an die der Abmeldeklick geschickt werden kann.
  Geprüft wurde nur die Kopfzeile. Eine Massenmail mit ausschließlich einer
  mailto-Adresse galt damit als vollständig konform — obwohl Gmail und Yahoo, für die
  man RFC 8058 überhaupt umsetzt, dort nichts finden, was sie ansprechen können, und den
  Absender behandeln, als fehlte die Angabe ganz. Fehlt die https-Adresse, erscheint das
  jetzt als Warnung mit der Erklärung, warum die Ein-Klick-Abmeldung so wirkungslos bleibt.

## [1.33.0] - 2026-09-04

### Fixed
- **Die RFC-konforme Schreibweise im HELO wurde belohnt statt bemängelt** — RFC 5321
  §4.1.3 verlangt für eine IP-Adresse im EHLO die Klammerform `[203.0.113.5]`. Die
  Prüfung erkannte nur die Form ohne Klammern; die vorgeschriebene Schreibweise fiel durch
  alle Zweige und landete bei „sieht plausibel aus" samt Bonuspunkt. Die standardkonforme
  Variante schnitt damit besser ab als die nicht konforme. Beide Formen werden jetzt
  erkannt, inklusive der `IPv6:`-Kennzeichnung.
- **SpamAssassin: 4,9 von 5,0 galt als sauber** — bewertet wurde nur die Ja/Nein-Schwelle,
  und die setzt jeder Empfänger selbst. Ein Wert knapp unterhalb der eigenen Grenze
  bedeutet, dass die Nachricht bei jedem strengeren Empfänger bereits als Spam gilt.
  Ab 60 % der Grenze erscheint das jetzt als Warnung mit dem konkreten Wert, statt
  wortlos zu bestehen.

## [1.32.0] - 2026-09-04

### Fixed
- **Die Link-Prüfung öffnete Abmeldelinks und meldete damit die Testadresse ab** — geprüft
  wurde jeder Link der Nachricht per HTTP-GET, und im Fuß eines Newsletters steht der
  Abmeldelink. Außerhalb des Ein-Klick-Verfahrens nach RFC 8058 wirken diese Links bereits
  beim bloßen Aufruf: die Prüfung meldete also die getestete Adresse vom Verteiler ab und
  wies den Link anschließend als „erreichbar" aus. Links, deren Adresse auf Abmeldung,
  Austragung oder Bestätigung hindeutet, werden jetzt gar nicht mehr geöffnet und im
  Bericht als bewusst übersprungen ausgewiesen.
- **Nicht erreichbar, abgewiesen und tatsächlich defekt waren dasselbe** — ein Zeitablauf,
  ein TLS-Problem oder eine Abweisung durch einen Schutzdienst (Cloudflare & Co. antworten
  unbekannten Programmen mit 403) wurden als „Link defekt" gewertet, mit der Aufforderung,
  ihn zu entfernen. Ein Newsletter, der auf einen geschützten Shop verlinkt, bekam so
  regelmäßig Abzüge für einwandfreie Links. Es wird jetzt getrennt: Fehlercodes der
  Zielseite gelten als defekt und werden mit Statuscode benannt, Transportprobleme und
  Abweisungen als „nicht prüfbar" ohne Punktabzug. Außerdem wird zuerst mit HEAD gefragt
  statt die Seite vollständig abzurufen.
- **DMARC-Policy: `pct=` und `sp=` wurden übergangen** — `p=reject; pct=1` bedeutet, dass
  die Regel auf eine von hundert Nachrichten angewendet wird, wurde aber als „stärkster
  Schutz gegen Domain-Spoofing" gelobt. Ebenso blieb ein abweichendes `sp=none`
  unerwähnt, das sämtliche Subdomains ungeschützt lässt — dort, wo Fälschungsversuche
  meist ansetzen. Beide Angaben werden jetzt ausgewertet und im Klartext erklärt.
- **Newsletter ohne List-Kopfzeilen wurden als persönliche Nachricht eingestuft** — und
  damit wurde die Prüfung auf den fehlenden Abmeldelink als „nicht anwendbar"
  übersprungen. Genau die Nachricht mit dem Problem wurde also von der Prüfung
  ausgenommen, weil das Fehlen des Merkmals zugleich das Erkennungsmerkmal war. Sieht der
  Inhalt nach einer Massensendung aus (HTML, viele Links, Abmeldeformulierung im Text und
  kein Bezug auf eine laufende Unterhaltung), wird die Nachricht jetzt als solche bewertet
  und der Grund im Bericht genannt.

## [1.31.0] - 2026-09-04

### Fixed
- **Der Simulator gab übernommene Ergebnisse als eigene Prüfung aus** — SPF, DKIM und
  DMARC wurden im Mail-Simulator aus der eingefügten `Authentication-Results`-Kopfzeile
  gelesen und wie ein selbst ermitteltes Ergebnis dargestellt. Wer dort „spf=pass"
  einfügte, bekam ein bestandenes SPF angezeigt. Diese Prüfungen sind jetzt als
  übernommen gekennzeichnet, mit dem Hinweis, dass die Feststellung vom empfangenden
  Server der eingefügten Nachricht stammt und nicht vom Simulator.
- **Im Simulator trugen 16 Prüfungen ihre technische Kennung als Titel** — im Report
  standen Zeilen wie `dane_tlsa` oder `ptr_pattern`. Sie tragen jetzt dieselben Namen wie
  überall sonst.
- **Der Simulator versprach einen Knopf, den es nicht gibt** — jeder Platzhalter trug den
  Hinweis „per ↻ einzeln abrufbar", auch die Blocklisten- und PTR-Prüfungen, die gar nicht
  nachprüfbar sind: sie brauchen die IP-Adresse eines echten Verbindungsaufbaus. Für diese
  steht jetzt, dass eine Testmail nötig ist; die übrigen behalten den Hinweis.
- **Das Simulator-Ergebnis wurde nicht als Teilergebnis gekennzeichnet** — obwohl rund ein
  Dutzend Prüfungen nicht laufen. Ein Hinweis am Kopf des Reports nennt jetzt die Zahl und
  sagt, dass sich der Wert nicht mit dem einer versendeten Testmail vergleichen lässt.
- **Abgelaufene Report-Links endeten in einer weißen Seite mit „mailbox not found"** —
  zwei englische Wörter ohne Erklärung, auch in der deutschen Oberfläche. Dass ein Link
  abläuft, ist kein Fehler, sondern das Datenschutzversprechen dieses Dienstes. Es gibt
  jetzt eine Seite in der Sprache des Besuchers, die das erklärt und zum Start zurückführt.
- **Die Empfehlungen in der Seitenleiste waren alphabetisch sortiert** — dadurch stand
  eine Kleinigkeit über dem Grund, aus dem die Nachricht im Spam landet. Sie erscheinen
  jetzt nach Gewicht, und mehrzeilige Konfigurationsbeispiele behalten ihre Zeilenumbrüche
  statt in einer Zeile zusammenzulaufen.

## [1.30.0] - 2026-09-04

### Added
- **Eigener rekursiver DNS-Resolver im Compose-Setup** — `unbound` läuft jetzt als
  eigener Dienst unter einer festen Adresse, und sowohl `sender-report` als auch `rspamd`
  richten ihre Namensauflösung per `dns:` darauf aus. Das ist keine Kür, sondern
  Voraussetzung: Spamhaus, URIBL und SURBL beantworten keine Anfragen, die über
  öffentliche Resolver wie 8.8.8.8 oder 1.1.1.1 kommen — sie antworten mit einem
  Fehlercode aus `127.255.255.0/24`. Der Reputationsteil jeder Prüfung fiel damit aus.
  Der Docker-eigene Resolver (127.0.0.11) ist ebenfalls ungeeignet: er drosselt bei der
  Abfragemenge, die Rspamd erzeugt, und liefert keine DNSKEY- oder TLSA-Einträge, die
  DNSSEC und DANE benötigen.
- **Zähler für nicht beantwortete DNS-Abfragen** — `/readyz` gibt jetzt
  `dns_lookup_failures_total` aus. Ein Resolver-Ausfall hinterließ bisher keinerlei Spur:
  keine Logzeile, keine Kennzahl, und der Healthcheck blieb grün. Der Dienst wird dabei
  bewusst **nicht** als „nicht bereit" gemeldet — ein Neustart behebt keinen externen
  DNS-Ausfall, er würde den Betrieb nur zusätzlich stören.
- **README-Abschnitt zur Betriebsvoraussetzung DNS** — erklärt, warum ein eigener
  Resolver nötig ist, was bei öffentlichen und bei Docker-internen Resolvern schiefgeht,
  und was zu tun ist, wenn bereits ein eigener Resolver betrieben wird.

### Changed
- **Die gepinnten öffentlichen Nameserver in `rspamd/local.d/options.inc` sind entfallen** —
  sie waren gegen die Schwächen des Docker-Resolvers gesetzt worden und haben dabei das
  größere Problem eingehandelt: Blocklisten weisen genau diese Server ab. Die Datei
  dokumentiert jetzt beide Fallen und überlässt die Auflösung dem Resolver aus dem
  Compose-Setup.

## [1.29.0] - 2026-09-04

### Fixed
- **Blocklisten: „keine Antwort" wurde als „nicht gelistet" gewertet — samt Bonuspunkt** —
  scheiterten alle Abfragen, meldete der Report „Die Absender-IP ist in den konfigurierten
  RBLs nicht gelistet" und vergab dafür +0,1 Punkte. Das ist ein Freispruch für eine
  Prüfung, die nicht stattgefunden hat, und tritt regelmäßig auf: viele Blocklisten lehnen
  Anfragen ab, die über öffentliche DNS-Server wie 8.8.8.8 laufen. Es wird jetzt gezählt,
  wie viele Anbieter tatsächlich geantwortet haben — bei keinem einzigen erscheint ein
  Hinweis ohne Punktvergabe, der erklärt, dass das an der Namensauflösung des Prüfservers
  liegt und nicht am Absender. Haben nur einige geantwortet, nennt der Text die Zahl.
  Dasselbe gilt für die Domain- und die Link-Blocklist.
- **Fehlermeldungen der Blocklisten galten als Treffer** — erkannt wurden nur zwei der
  Spamhaus-Fehlercodes. Die übrigen Antworten aus `127.255.255.0/24` (Anfrage abgelehnt,
  offener Resolver, Kontingent überschritten) sowie `127.0.0.1`, das mehrere Listen als
  Test- oder Sperrantwort verwenden, wurden als Listung gewertet. Der Report forderte dann
  zu einem Delisting-Antrag für eine Listung auf, die es nie gab. Alle Fehlercodes werden
  jetzt als „nicht beantwortet" behandelt.
- **Die ausführlichen Handlungsanweisungen erschienen nie** — `defaultRecommendation`
  begann mit einer Rückgabe der Kurzfassung, sobald eine gesetzt war. Da jede Prüfung eine
  setzt (alle Ergebnisarten nehmen sie als Parameter entgegen), war der gesamte Block
  darunter unerreichbar: rund zwei Dutzend ausformulierte Anleitungen mit der eigenen
  Domain, der eigenen IP und dem eigenen Selektor. Der spezifische Text hat jetzt Vorrang,
  die Kurzfassung dient als Rückfall.
- **Die Abhilfe wurde nur bei Warnungen und Fehlern angezeigt** — Prüfungen mit dem Status
  „Hinweis" blieben ohne Handlungsteil, darunter die nicht abfragbaren aus v1.26.0. Genau
  dort steht der Satz, dass der Nutzer nichts falsch gemacht hat.

### Changed
- **Einheitliche Anrede im gesamten Report** — an einigen Stellen wurde der Leser geduzt,
  an anderen gesiezt, teils innerhalb einer Bildschirmseite. Alle Texte siezen jetzt. Ein
  Test über die gesamte Datei hält das fest.
- **SPF, DKIM und DMARC werden erklärt, statt vorausgesetzt** — die drei Erklärungen, die
  jeder Leser zu sehen bekommt, schreiben die Abkürzung jetzt aus und beschreiben in
  Alltagssprache, was der Mechanismus tut und was ohne ihn passiert. DKIM erklärt zudem,
  warum es Weiterleitungen übersteht und SPF nicht; DMARC führt den Begriff Alignment ein,
  von dem das Ergebnis abhängt.

## [1.28.0] - 2026-09-04

### Fixed
- **Verschachtelte MIME-Struktur wurde nicht ausgepackt — die Inhaltsprüfungen liefen ins
  Leere** — der Parser durchlief nur die oberste MIME-Ebene. Ein Teil, der selbst wieder
  `multipart/…` war, passte in keinen Zweig und wurde samt seinem gesamten Inhalt
  verworfen. Das betrifft nicht seltene Sonderfälle, sondern die zwei häufigsten
  Aufbauten überhaupt: `multipart/alternative` mit einem `multipart/related` darin (HTML
  mit eingebetteten Bildern) und `multipart/mixed` mit einem `multipart/alternative`
  darin (jede Mail mit Anhang). Bei beiden erreichte kein HTML die Prüfungen — alle
  HTML-basierten Checks meldeten Entwarnung für einen leeren Text, und drei Prüfungen
  verschwanden ganz aus dem Report. Der Parser steigt jetzt rekursiv ab (begrenzt auf
  zehn Ebenen). Auch der Zeichensatz wird jetzt aus den Teilen gelesen, wo er bei
  mehrteiligen Mails steht, statt nur aus der obersten Kopfzeile.
- **SPF: `ptr` ohne Wert autorisierte jede beliebige IP-Adresse** — RFC 7208 §5.5 sieht
  vor, dass der Mechanismus ohne Angabe die aktuelle Domain verwendet. Diese Vorgabe
  fehlte, wodurch der Namensvergleich gegen eine leere Zeichenkette lief und für jeden
  PTR-Namen zutraf. Ein Record wie `v=spf1 mx ptr -all` erlaubte damit dem gesamten
  Internet den Versand — das Gegenteil seiner Aussage. Zusätzlich wird der Name jetzt an
  der Label-Grenze geprüft (`notexample.org` galt als Teil von `example.org`) und muss
  laut RFC auf die sendende IP zurück auflösen.
- **SPF: das Lookup-Budget wurde nicht geprüft** — begrenzt war nur die Verschachtelungs-
  tiefe. RFC 7208 §4.6.4 erlaubt jedoch insgesamt zehn DNS-Abfragen je Auswertung
  (`include`, `a`, `mx`, `ptr`, `exists`, `redirect` zusammen). Eine lange, flache Kette
  von `include`s überschritt das Limit, ohne erkannt zu werden: echte Empfänger werten
  das als `permerror`, dieses Werkzeug meldete `pass`.
- **DMARC wurde nur unter der exakten Absenderdomain gesucht** — RFC 7489 §6.6.3 sieht
  zwei Schritte vor: erst die From-Domain, und falls dort kein Eintrag steht, die
  Hauptdomain. Nur der erste Schritt war umgesetzt. Damit galt der übliche und empfohlene
  Aufbau „Absender auf einer Subdomain, DMARC einmal auf der Hauptdomain" als „kein
  DMARC-Record" — der größte Einzelabzug des Reports für eine korrekte Konfiguration.
  Für Subdomains gilt jetzt das `sp=`-Tag, wo es gesetzt ist. Der Report sagt außerdem,
  von welcher Domain die Regel stammt, und nennt bei einem fehlenden Eintrag beide
  geprüften Stellen samt fertigem Beispieleintrag.
- **Alignment traf den Normalfall nicht und ließ einen Angriffsfall durch** — die Prüfung
  verglich Domainenden. Dadurch galten Geschwister-Subdomains (`bounce.example.org` und
  `mail.example.org`) als nicht zusammengehörig, obwohl sie zur selben Domain gehören,
  während `notexample.org` als zu `example.org` gehörig durchging. Verglichen wird jetzt
  die Hauptdomain beider Seiten.
- **Nur die erste DKIM-Signatur wurde ausgewertet** — bei Mails, die sowohl vom
  Versanddienstleister als auch von der eigenen Domain signiert sind (Standard bei jedem
  Dienstleister), entschied die Reihenfolge im Kopfbereich über das Ergebnis. Stand die
  Signatur des Dienstleisters vorn, behauptete der Report „kein DKIM-Alignment", während
  zwei Zeilen darüber „DMARC bestanden" stand. Jetzt werden alle Signaturen gelesen und
  die passende ausgewiesen.

### Changed
- **Hinweis zum Rspamd-Web-UI in `docker-compose.yml` korrigiert** — der auskommentierte
  Vorschlag war als „read-only, kein Passwort" beschriftet und band den Port an alle
  Schnittstellen. Der Controller ist nicht schreibgeschützt. Der Hinweis bindet jetzt an
  `127.0.0.1` und weist auf das nötige Passwort hin.

## [1.27.0] - 2026-09-03

### Fixed
- **„Erneut prüfen" hob SPF und DMARC auf bestanden, ohne etwas nachgewiesen zu haben** —
  die beiden Rechecks prüfen nur, ob ein Record im DNS existiert. Ob eine Mail SPF
  besteht, entscheidet sich aber an der sendenden IP-Adresse, und ob DMARC besteht,
  zusätzlich am Alignment. Beides lässt sich ohne echte Zustellung nicht feststellen.
  Trotzdem lieferten beide Prüfungen `pass`, womit der jeweilige Abzug verschwand.
  Beide Prüfungen sind als „Kritisch" eingestuft, der Abzug beträgt je −2,6 — ein Klick
  war also bis zu 5,2 Punkte wert, ohne dass sich am Setup etwas geändert hatte.
  Zusätzlich entfiel dadurch die Zehn-Punkte-Sperre, weil deren Prüfung nur den Status
  betrachtet.
  - Beide Rechecks melden jetzt „Eintrag vorhanden, Ergebnis noch offen" und behalten
    die Bewertung des Erstbefunds, bis eine neue Testmail sie bestätigt. Der Text sagt
    ausdrücklich, was noch fehlt und wie man es bestätigt.
  - Die Report-Seite schickt den bisherigen Befund beim Recheck mit. Fehlt er (ältere
    Seite im Browser-Cache), wird nicht auf 0 zurückgefallen, sondern auf den
    Warnungs-Abzug der jeweiligen Wichtigkeit.
  - Spiegelfall mitbehoben: War überhaupt kein SPF-Record vorhanden, stufte der Recheck
    den Befund von „Warnung" auf „Hinweis" herab und verbesserte den Score um 1,3
    Punkte — für eine Domain, die weiterhin keinen SPF-Record hatte.
- **Jeder Linktext mit einem Punkt und ohne Leerzeichen galt als Phishing** — die
  Erkennung von irreführenden Links prüfte lediglich, ob der sichtbare Text einen Punkt
  und kein Leerzeichen enthält, und deutete ihn dann als Domainnamen. Da die
  Public-Suffix-Auswertung eine unbekannte Endung als eigenes Suffix behandelt, wurden
  Dateinamen (`Rechnung_2025_11.pdf`), Sätze mit Schlusspunkt (`Weiterlesen.`),
  Versions- und Aktenzeichen allesamt zu „Domains", die nicht zum Linkziel passten.
  Der Check ist als „Kritisch" eingestuft, jeder Fehlalarm kostete −2,6 Punkte und
  bezeichnete die Mail als „klassisches Phishing-Muster".
  - Ein Linktext gilt nur noch dann als Domain, wenn seine Endung eine tatsächlich
    gelistete Top-Level-Domain ist. `.zip` und `.mov` sind davon ausgenommen: sie sind
    zwar echte Endungen, stehen in Linktexten aber praktisch immer für Dateien.
  - **Klick-Tracking wird nicht mehr als Täuschung gewertet** — zeigt der Linktext die
    eigene Absenderdomain und führt der Link über eine Zähl-Adresse des
    Versanddienstleisters, ist das das Standardverhalten von Mailchimp, CleverReach,
    Brevo und anderen. Der Absender kann daran nichts ändern und täuscht niemanden.
    Dieser Fall erscheint jetzt als Hinweis ohne Punktabzug, mit der Erklärung, wozu
    das dient und wie sich eine eigene Zähl-Domain einrichten lässt. Nennt der Linktext
    dagegen eine **fremde** Domain, bleibt es beim roten Befund.
  - Der Report nennt jetzt die betroffenen Links konkret, statt nur ihre Anzahl.

### Fixed
- **Eine gestörte DNS-Auflösung wurde dem Absender als fehlender Eintrag gemeldet** —
  `net.Resolver` liefert bei SERVFAIL, Zeitüberschreitung und NXDOMAIN dasselbe leere
  Ergebnis und unterscheidet die Fälle nur über den Fehlerwert. Dieser Fehler wurde an
  den meisten Abfragestellen verworfen. Ein Aussetzer des Resolvers führte deshalb zu
  Aussagen wie „Kein DMARC-Record für die From-Domain gefunden" oder „Kein PTR/rDNS für
  die sendende IP gefunden" — für eine Domain, die vollständig korrekt konfiguriert ist.
  In der Summe kostete ein Ausfall bis zu 4,8 Punkte, und der Report wurde trotzdem als
  vollständig ausgeliefert.
  - Alle DNS-Abfragen laufen jetzt über eine gemeinsame Schicht, die drei Zustände
    unterscheidet: Eintrag vorhanden, Eintrag nachweislich nicht vorhanden (NXDOMAIN
    beziehungsweise leere Antwort mit NOERROR), und Abfrage nicht beantwortet. Nur der
    mittlere Fall führt weiterhin zu einer negativen Bewertung.
  - Betroffen waren SPF, DMARC, MX, A/AAAA, PTR/rDNS, PTR-Muster, DKIM-Schlüssel,
    Bounce-Empfang, Empfangsfähigkeit der From-Domain, MTA-STS, TLS-RPT, BIMI, DNSSEC
    und DANE/TLSA — jeweils im Hauptreport und in den Rechecks.
- **Der Recheck schrieb einen solchen Falschbefund dauerhaft fest** — die vier
  Recheck-Prüfungen (SPF, SPF-Strenge, DMARC, DMARC-Policy) werden genau dann
  ausgeführt, wenn jemand gerade einen DNS-Eintrag korrigiert hat, also in dem Moment,
  in dem vorübergehende Auflösungsfehler am wahrscheinlichsten sind. Das Ergebnis wurde
  über `/api/recheck-persist` samt neuem Score über das vorherige, korrekte Ergebnis
  geschrieben. Diese Prüfungen melden jetzt „nicht abfragbar", statt einen Eintrag für
  fehlend zu erklären.
- **SPF meldete `fail` statt `temperror`, wenn eine Mechanismus-Abfrage scheiterte** —
  bei den Mechanismen `a`, `mx` und `ptr` wurde ein DNS-Fehler als „Mechanismus trifft
  nicht zu" gewertet. Bei einem Record wie `v=spf1 a mx -all` griff dadurch das
  abschließende `-all`, und ein korrekt konfigurierter Absender bekam ein hartes
  `fail` mit der Aufforderung, seinen SPF-Record zu korrigieren. RFC 7208 §4.4 verlangt
  hier `temperror`. Der `exists`-Mechanismus prüfte bereits auf `IsTemporary`, erfasste
  damit aber weder Zeitüberschreitungen noch Fehler, die kein `net.DNSError` sind.
- **DNSSEC- und DANE-Abfragen werteten weder Rcode noch Truncation aus** — ein SERVFAIL
  ist auf Transportebene ein erfolgreicher Austausch und war von „kein Record vorhanden"
  nicht zu unterscheiden. Da diese Abfragen das DO-Bit setzen, überschreiten DNSKEY- und
  RRSIG-Antworten regelmäßig 512 Byte; eine gekürzte Antwort wurde als leere Antwort
  gelesen. Beides wird jetzt erkannt, gekürzte Antworten werden über TCP wiederholt.
- **Domains mit Umlauten sahen aus wie nicht existierende Domains** — Go weist
  Nicht-ASCII-Namen bereits vor der Abfrage ab und meldet dabei „nicht gefunden".
  Namen werden jetzt vor jeder Abfrage labelweise nach Punycode umgewandelt;
  Unterstrich-Label wie `_dmarc` oder `selector._domainkey` bleiben dabei unverändert.

### Added
- **Dritter Ergebniszustand „nicht abfragbar"** — betroffene Prüfungen erscheinen als
  Hinweis ohne Punktabzug und erklären in einfachen Worten, dass die Namensauflösung
  nicht geantwortet hat und der Eintrag durchaus vorhanden sein kann. Der Text nennt
  ausdrücklich, dass die Ursache nicht beim E-Mail-Versand des Absenders liegt.
- **Hinweis am Kopf des Reports, wenn Prüfungen ausgefallen sind** — nennt die Anzahl
  und bezeichnet das Ergebnis als unvollständig, damit der Score nicht für ein
  abgeschlossenes Urteil gehalten wird. Die Zehn-Punkte-Sperre greift weiterhin, weil
  eine nicht abfragbare Pflichtprüfung nicht als bestanden zählt.

## [1.25.1] - 2026-07-14

### Fixed
- **Export/Download bei E2E-Mailboxen lieferte „[encrypted]" statt der echten Daten** —
  die Buttons „Header herunterladen", „Raw herunterladen" und „JSON Export" im Report
  zeigten auf Server-Endpunkte (`/raw/.../headers`, `/raw/.../source`, `/api/reports/…`),
  die die **gespeicherten** DB-Daten ausliefern. Bei Ende-zu-Ende-verschlüsselten
  Mailboxen sind diese Felder aber `[encrypted]` bzw. der Report ist gestrippt — der
  Server kann sie prinzipbedingt nicht entschlüsseln (kein Schlüssel).
  - Im entschlüsselten Report werden die drei Exporte jetzt **clientseitig** aus dem
    bereits entschlüsselten Payload erzeugt (Blob + Download): Header aus
    `header_block`, Raw als `.eml` aus `raw_source`, JSON als vollständiger
    entschlüsselter Payload. Für nicht-verschlüsselte Mailboxen bleiben die
    serverseitigen Download-Links unverändert.



### Changed
- **rsa-sha1-DKIM: Stichtag 01.01.2027** — bis dahin bleibt eine rsa-sha1-signierte
  (aber kryptografisch gültige) DKIM-Signatur eine gelbe Warnung (−0.6) mit Hinweis
  „Ab dem 01.01.2027 wird das als Fehler gewertet". Ab dem 01.01.2027 wird sie
  automatisch als roter Fehler (−1.0) bewertet. Der Stichtag wird gegen den
  Analyse-Zeitpunkt (report.CreatedAt) geprüft — kein manuelles Umschalten nötig.
  Das l=-Tag bleibt unabhängig davon eine Warnung.

## [1.24.1] - 2026-07-13

### Changed
- **rsa-sha1 und das unsichere l=-Tag werden jetzt als Warnung statt als harter
  Fehler dargestellt** — in diesen Fällen ist die DKIM-Signatur kryptografisch
  gültig und nur die Krypto/Policy ist schwach. Der Report zeigt das nun gelb
  („Signatur gültig, aber …") statt rot, mit reduziertem Score-Abzug (rsa-sha1 −0.6,
  l=-Tag −0.5). Echte Fehler (Body-Hash-Mismatch, fehlender/zu kurzer Schlüssel,
  abgelaufene Signatur, mehrere/fehlende Selector-Records) bleiben rot.
- Die **Handlungsempfehlung ist jetzt grundgenau**: Bei rsa-sha1 wird „auf rsa-sha256
  umstellen" empfohlen statt fälschlich „neues Schlüsselpaar erzeugen" — der Absender
  hat ja bereits DKIM. Englische Zusammenfassung und Empfehlung sind entsprechend
  angepasst (kein generisches „DKIM reports a failure" mehr für erkannte Gründe).

## [1.24.0] - 2026-07-13

### Fixed
- **DKIM wurde bei sauberen Signaturen fälschlich als „fehlerhaft" oder „nicht
  existent" dargestellt** — sender.report verifiziert DKIM beim SMTP-Empfang
  kryptografisch echt (go-msgauth, RFC 8301/6376) und damit deutlich strenger als
  mail-tester.com & viele andere Online-Checker. Eine dort grün angezeigte Signatur
  konnte hier abgelehnt werden. Der eigentliche Grund lag zwar bereits im internen
  Header `X-Sender-Report-DKIM-Detail` vor, wurde vom Report aber verworfen und durch
  ein generisches „DKIM meldet permerror" ersetzt — das las sich wie kaputtes/fehlendes
  DKIM.
  - Der Report zeigt jetzt den **konkreten Grund** und eine passende Handlungsempfehlung.
    Erkannt werden u. a.:
    - **rsa-sha1** (RFC 8301 „hash algorithm too weak") — häufigster Fall: Signatur ist
      kryptografisch gültig, nutzt aber den veralteten sha1-Algorithmus, den tolerante
      Tools noch akzeptieren. → Empfehlung: auf rsa-sha256 umstellen.
    - unsicheres **l=-Tag** (Body-Length),
    - **Schlüssel < 1024 Bit**,
    - **abgelaufene Signatur** (x=),
    - **Body-Hash-Mismatch** (Inhalt nach dem Signieren verändert, z. B. Footer-Injektor),
    - **Selector-DNS-Record fehlt/leer/mehrfach**,
    - From-Feld nicht signiert / Domain-Mismatch.
  - Unbekannte Fehlergründe werden nun ebenfalls im Klartext durchgereicht statt
    verschluckt; der Rohgrund steht zusätzlich in den technischen Details
    (`verifier_detail`).

## [1.23.2] - 2026-07-08

### Changed
- **Halbtransparenter Backdrop beim "Adresse kopiert"-Modal** — der dunkle Hintergrund
  hinter dem Kopiert-Popup ist jetzt deutlich heller (Opacity .25 statt Bootstrap-Default
  .5), damit die Seite dahinter sichtbar bleibt und das Popup als leichter Hinweis statt
  als blockierender Dialog wirkt.

### Fixed
- Die Opacity-Override wurde zunächst über die CSS-Variable `--bs-backdrop-opacity`
  gesetzt, was von einem Cascade-Konflikt zwischen den identischen Deklarationen in
  `bootstrap.min.css` und `adminlte.min.css` (beide Spezifität 0.5) unterlaufen wurde —
  die `var()`-Auflösung in `.modal-backdrop.show{opacity:var(...)}` ignorierte die
  eigentlich höher spezifische Override-Variable und fiel auf den CSS-Default (1)
  zurück. Jetzt wird `opacity` direkt mit `!important` gesetzt.

## [1.23.1] - 2026-07-08

### Fixed
- **"Mail-Programm öffnen"-Button im Kopiert-Modal reagierte nicht auf normalen Klick** —
  der Button war ein `<a href="mailto:...">` mit `data-bs-dismiss="modal"`. Bootstrap
  ruft bei `<a>`/`<area>`-Elementen mit `data-bs-dismiss` immer `preventDefault()` auf
  (verhindert z.B. das Springen zu `#`), was auch die `mailto:`-Navigation blockierte.
  Nur "Link in neuem Fenster öffnen" (Rechtsklick) umging den JS-Handler und
  funktionierte deshalb. Jetzt: `<button>` ohne `href`, Navigation und Modal-Schließen
  laufen über einen manuellen Klick-Handler in `app.js`.

## [1.23.0] - 2026-07-08

### Added
- **"Adresse kopiert" Modal auf der Startseite** — beim Klick auf die Mailbox-Adresse
  wird die Adresse wie bisher in die Zwischenablage kopiert, zusätzlich erscheint jetzt
  ein kompaktes Modal mit der Frage, ob direkt eine neue Mail im Mailprogramm geöffnet
  werden soll (`mailto:`-Link). Auffällig durch grünes Bounce-Icon, aber unaufdringlich
  durch kleine Größe und klaren "Später"-Ausweg.

## [1.22.3] - 2026-06-29

### Fixed
- **SPF redirect= not recognised in strictness check** — records like
  `v=spf1 redirect=XXXXX.de.spf.hornetdmarc.com` have no `all` mechanism of their
  own; per RFC 7208 §6.1 the redirect target's policy (including its `all`) is
  authoritative. The analyser now follows the redirect one DNS level deep and
  evaluates the target's `all` qualifier. The report shows the effective `all`
  with a `(via redirect=...)` note, and the raw + resolved records in the detail
  panel. Previously these records always produced a spurious "no all mechanism"
  warning.

## [1.22.2] - 2026-06-29

### Fixed
- **SPF false-positive on forwarded mail** — when a mail passes through a forwarding
  MTA, SPF always fails at the final hop because the forwarder's IP is not listed in
  the original sender's SPF record. This is expected and unavoidable, not a sender
  misconfiguration. The analyzer now detects forwarding and adjusts the verdict:
  - `fail/softfail` with forwarding → `warn` (−0.3) instead of `fail` (−1.4) with an
    explanatory message pointing to DKIM as the robust alternative.
  - DMARC alignment check similarly downgraded when SPF alignment breaks at a forwarder
    but DKIM alignment is intact.
  - Forwarding detected via: `arc=pass`/`arc=fail` in Authentication-Results, presence
    of ARC-Seal / ARC-Message-Signature headers, `Resent-From`/`Resent-To`/`Resent-Sender`
    headers, and `X-Forwarded-To` header.

## [1.22.1] - 2026-06-23

### Added
- **IPT seed account health monitoring** — the server now checks every configured
  seed account at startup and periodically (default every 6 hours) via a TLS IMAP
  login/logout ping.
  - Failed accounts are marked as unavailable; the UI shows them with a grey "N/A"
    badge and the checkbox is disabled so users cannot select broken providers.
  - `iptStartAPI` filters out providers whose accounts are all unhealthy and returns
    `unavailable_providers` in the response.
  - Admin alert emails are sent when an account transitions from healthy to failed
    (one email per event, not every check cycle). Recovery is logged server-side.
  - Alert emails include the raw IMAP/TLS error string when
    `IPT_ALERT_INCLUDE_RAW_ERRORS=true` (default).
  - New environment variables: `IPT_CHECK_INTERVAL`, `IPT_ALERT_EMAIL`,
    `IPT_ALERT_SMTP_ADDR`, `IPT_ALERT_SMTP_FROM`, `IPT_ALERT_SMTP_USER`,
    `IPT_ALERT_SMTP_PASS`, `IPT_ALERT_INCLUDE_RAW_ERRORS`.
  - Supports port 465 (implicit TLS) and port 587/25 (STARTTLS) for outbound SMTP.

## [1.22.0] - 2026-06-23

### Added
- **Inbox Placement Testing** — operator-configurable seed accounts let users verify
  whether a test mail actually lands in the inbox or spam folder at real providers.
  - Operators configure seed accounts in `seeds.json` (multiple accounts per provider
    pooled; one is picked at random per test to avoid overloading individual accounts).
  - Users choose which providers to test via checkboxes in the UI; a unique subject
    token (`[SR-xxxxxx]`) is generated per test so the system can identify the mail.
  - Users send the mail directly from their own server to the displayed seed addresses
    — no relay, no header modification.
  - The system polls IMAP every 30 s (TLS-only, port 993) for up to 10 minutes and
    delivers live results via SSE (same pattern as mailbox events).
  - Results: `inbox`, `spam`, or `not arrived` (timeout).
  - Available from the home page (after mailbox creation) and from the report toolbar.
  - New environment variables: `ENABLE_INBOX_PLACEMENT`, `SEED_ACCOUNTS_FILE`.
  - Privacy: seed credentials are never exposed to clients; TLS-only IMAP; a privacy
    notice is shown in the UI before each test.

### Fixed
- **Simulator score parity** — `spf_strictness`, `dmarc_policy`, and `broken_links`
  were incorrectly listed as Group B sim-placeholder checks, causing duplicate `info`
  entries and a corrupted score when comparing simulator vs. report results.
  All three run in Group A (synchronous header/content checks) and must not appear
  in the Group B placeholder list.

## [1.21.0] - 2026-06-22

### Added
- **Mail Simulator (`/simulate`)** — paste any RFC 2822 email source into the editor
  and see live check results and score updates without sending a real test mail.
  - Content/header checks (Group A) run on each keystroke, debounced 600 ms.
  - DNS/network checks (Group B) and opt-in checks (Group C) are skipped by default
    and shown as placeholder info results; each can be triggered individually via a
    per-check "Jetzt prüfen / Run now" recheck button.
  - Score bar with live progress, delta indicator vs. original report score.
  - "Mail simulieren" button on the report page opens the simulator pre-loaded with
    the current mail source (stored in sessionStorage).
  - New API endpoints: `POST /api/simulate` and `POST /api/simulate/recheck/{token}`.
  - `analyzer.Input.SimulationMode` flag skips Group B/C goroutine pool and injects
    placeholder `info` results enriched through the normal enrichment pipeline.

## [1.20.0] - 2026-06-22

### Added
- **New check `x_google_dkim`** — parses `x-google-dkim=` from Authentication-Results.
  info if not present (only relevant for Google-routed mail); warn(-0.2) on fail.
  Category: Authentifizierung, Importance: Optional.
- **New check `too_many_links`** — >30 links in a mail is a recognised spam signal.
  warn(-0.3); info for 5–30 links; silent below 5.
  Category: Format und Inhalt, Importance: Empfohlen.
- **New check `no_reply_reply_to`** — From is a no-reply address but Reply-To is absent.
  warn(-0.2); recipients' replies go nowhere.
  Category: Header und Rohdaten, Importance: Empfohlen.
- **New check `link_domain_mismatch`** — link text shows a different domain than the
  actual href target (phishing pattern). fail(-0.8) when detected; pass otherwise.
  Uses the html.Node parser for accurate anchor text extraction.
  Category: Format und Inhalt, Importance: Kritisch.
- **Broken-Link-Check opt-in** — new optional check `broken_links` that makes HTTP GET
  requests (max 50 unique URLs, 5 concurrent, 8 s timeout) to all links in the email.
  Shown as info("disabled") when not enabled. Full opt-in stack:
  - DB migration: `check_broken_links` column on mailboxes table.
  - `model.Mailbox.CheckBrokenLinks`, `analyzer.Options/Input.EnableBrokenLinks`,
    `config.EnableBrokenLinks` / env `ENABLE_BROKEN_LINKS`.
  - `/api/mailboxes/{token}/checks` API accepts `check_broken_links`.
  - Home-page advanced-checks modal: new checkbox with bilingual inline privacy
    warning (explains that HTTP requests are made to destination servers).
  - app.js: `broken_links` persisted in `sr:advchecks` localStorage, synced to server.

### All new checks include full DE/EN enrichment (name, explanation, summary, recommendation).

## [1.19.1] - 2026-06-22

### Added
- **New check `image_alt` – Image Alt Text.**
  Parses the HTML body and counts `<img>` tags missing an `alt` attribute.
  Pass if all images have alt; warn(-0.2) if some are missing; warn(-0.4) if all
  are missing; info if no images. Helps with image-to-text ratio and client
  rendering when images are blocked.
- **New check `harmful_html` – Harmful HTML Elements.**
  Detects `<script>` tags (fail, -0.7) and `<meta http-equiv=refresh>` redirects
  (warn, -0.4) in the HTML body. Both are strong spam signals: no email client
  executes JavaScript or meta-redirects, but many spam filters heavily penalise
  their presence. Category: Format und Inhalt, Importance: Wichtig.
- **New check `fake_reply` – Fake Reply Prefix.**
  Detects when the Subject starts with a reply/forward prefix (Re:, Fwd:, Aw:,
  Wg: and 10 other localisations) but neither `In-Reply-To` nor `References`
  headers are present — the classic "fake-reply spam" trick. Warn(-0.4) when
  detected; no check added otherwise.
- **New check `message_id_format` – Message-ID Format.**
  Validates that an existing Message-ID follows RFC 5322 format
  (`<local@domain>`). Warn(-0.3) for invalid format; pass otherwise. Only
  evaluated when a Message-ID is present (the `message_id` presence check
  already covers the missing case).

## [1.19.0] - 2026-06-21

### Added
- **New check `from_domain_rcv` – From Domain Reachability.**
  DNS lookup (MX → A/AAAA fallback) on the From: header domain to verify that
  replies and bounces are actually deliverable. Pass if MX found, info if only
  A/AAAA, warn (-0.4) if neither. Runs concurrently with other DNS checks.
  Skipped (info) when From domain equals bounce/envelope domain to avoid
  duplicate penalties.
- **New check `one_click_unsub` – One-Click Unsubscribe (RFC 8058).**
  For bulk mail with a List-Unsubscribe header: checks whether the
  `List-Unsubscribe-Post: List-Unsubscribe=One-Click` header is present.
  Pass (+0.1) if compliant, warn (-0.3) if missing. N/A for personal and
  transactional mail. Google and Yahoo mandated RFC 8058 for bulk senders
  (>5 000 mails/day) starting February 2024.
- **New check `template_urls` – Template Placeholders in Links.**
  Detects unreplaced ESP merge-tag placeholders in links
  (`{var}`, `{{var}}`, `*|VAR|*`, `${var}`, `%7B…%7D`).
  Fail (-0.6) if found (broken links for recipients), N/A for personal/
  transactional mail, info if no links present.
- **Enhanced ARC check.**
  Now parses the `arc=` result from `Authentication-Results` headers.
  `arc=pass` → info(0.0) "chain verified"; `arc=fail` → warn(-0.2)
  "chain broken"; headers present but no result → info; no headers → info
  (unchanged from before, only relevant in forwarding scenarios).

### Changed
- **Scoring adjustments — more realistic impact weights:**
  - `tls_transport` (no TLS evidence): `info(0.0)` → `warn(-0.2)`.
    TLS in transit is a baseline expectation in 2024/2025.
  - `plain_text` (missing text part): delta -0.8 → -0.5.
  - `hidden_html` (excessive hidden content): delta -0.6 → -0.4.
  - `envelope_mx` (bounce domain without MX): delta -0.4 → -0.5.
- **Improved `image_text_ratio` algorithm.**
  Replaced the crude two-state check (`>=4 images AND <240 chars`) with a
  graduated four-tier check:
  - fail(-0.7): images present, virtually no text (<80 chars) — pure image mail
  - warn(-0.4): ≥3 images, little text (<250 chars)
  - warn(-0.3): image-to-text ratio >60 % (overweight on images)
  - info(0.0): everything else

## [1.18.3] - 2026-06-10

### Fixed
- **report.html: all remaining hardcoded German strings translated.**
  The i18n agent in v1.18.0 missed many static strings in report.html.
  Everything is now language-aware via `{{t .Lang "..."}}` / `{{if eq .Lang "de"}}` / `LANG===` ternaries:
  - Navbar: "More/Mehr", "About/Über", "What gets checked?/Was wird geprüft?",
    "Privacy/Datenschutz", "Toggle theme/Theme wechseln", "New test/Neuer Test"
  - Metadata boxes: "(no subject)/(kein Betreff)", "🔒 encrypted/verschlüsselt",
    "(empty)/(leer)", date locale (en-GB / de-DE)
  - Filter bar: "Filter:/Anzeigen:", "All/Alle", status labels
  - E2E lock banner: full text + "Enter key/Schlüssel eingeben" + "Decrypting…"
  - Key-entry modal: title, hint, placeholder, Cancel/Abbrechen, Decrypt/Entschlüsseln
  - PDF modal: all labels, checkboxes, warnings, button text
  - Raw data card header
  - RBL "Show all checked lists" button
  - Mail-type badge title
  - JS decrypt flow error/status messages
  - Recheck toasts (section recheck, save, failure messages)
  - PDF error alerts

## [1.18.2] - 2026-06-10

### Fixed
- **E2E decryption broken after i18n changes.** The background agent that
  introduced the language-aware labels in `renderDecCheckItem` used curly/smart
  quotes (U+2018/U+2019) as JavaScript string delimiters instead of straight
  ASCII quotes. This caused a JS syntax error that aborted the entire encrypted
  IIFE before any event listeners (DOMContentLoaded auto-decrypt, key-submit
  click) could register — resulting in "nothing happens" on all decryption
  paths. All smart quotes replaced with straight ASCII `'` quotes.

## [1.18.0] - 2026-06-09

### Added
- **DE/EN language support.** The UI is now available in German and English.
  Language is selected automatically from the browser's Accept-Language header
  and can be overridden by clicking the DE/EN switcher in every navbar.
  The preference is stored in the `sr_lang` cookie.

  Scope of the translation:
  - All templates (home, mailbox, report): UI chrome, labels, buttons,
    section names, status pills, group status text, category hints.
  - JavaScript: statusLbl, groupStatusHTML, GROUP_HINTS, importance badges,
    RBL detail labels, check body headings, mail type badge.
  - Analyzer: every check result now carries parallel English fields
    (`name_en`, `summary_en`, `explanation_en`, `recommendation_en`) for
    the most important checks (SPF, DKIM, DMARC, PTR, RBL, alignments,
    policy checks, etc.); stored in the encrypted payload so existing
    reports can be viewed in either language.
  - New endpoint `POST /lang` sets the language cookie and redirects back.
  - New package `internal/i18n` with language detection and string tables.

## [1.17.0] - 2026-06-09

### Added
- **RBL details in encrypted reports.** The rich RBL display (impact banner,
  per-provider hit list with delisting buttons, collapsible delisting hints,
  pre-delisting checklist, DE/EN template letter) already existed for
  non-encrypted reports. Added `renderRblDetails()` in JS so E2E-encrypted
  reports render the identical structured output after client-side decryption.

## [1.16.5] - 2026-06-07

### Changed
- **Exact score and delta display (no rounding).** Score deltas are now shown
  with up to 2 decimal places, stripping trailing zeros: `-0.25` instead of
  `-0.3`, `-0.6` instead of `-0.6` (unchanged here), `–` for zero. The total
  score is similarly shown without forced single-decimal rounding: `9.15`
  instead of `9.2`. This makes the individual deltas add up visibly to the
  total score without apparent discrepancies.

## [1.16.4] - 2026-06-07

### Added
- **`dmarc_policy` live recheck.** The DMARC policy strength check now has
  a refresh icon like all other DNS-based checks. Clicking it re-fetches the
  `_dmarc.<domain>` TXT record and re-evaluates the `p=` tag (none /
  quarantine / reject) without re-sending a mail.

## [1.16.3] - 2026-06-07

### Changed
- **Mail-type default flipped to "personal".** If no explicit bulk signals
  are present (`Precedence`, `List-*`, `Feedback-ID`) and no transactional
  `Auto-Submitted` header, the mail is now classified as `personal` instead
  of `unknown`. Bulk mailers always carry at least one of these headers;
  everything else (custom domains, Google Workspace, self-hosted, etc.)
  is treated as a human-sent message and bulk-only checks (`return_path`,
  `list_unsub`) are marked N/A.

## [1.16.2] - 2026-06-07

### Fixed
- **Mail-type detection for webmail clients.** Gmail, Outlook.com, Yahoo,
  iCloud, GMX, web.de, ProtonMail and ~30 other consumer webmail providers
  set no `X-Mailer`/`User-Agent` header via their web UI, causing mails to
  fall back to "unknown" instead of "personal". Added `isConsumerWebmail()`
  that matches the From-address domain against a list of known consumer
  providers, so `return_path` and `list_unsub` are correctly marked N/A for
  personal mails sent via webmail.

## [1.16.1] - 2026-06-07

### Changed
- **Monospace link fields.** All fields that show the mailbox address or share
  link (`mp-addr-inline`, `mp-share-text`) now use the same cool monospace stack
  (`Cascadia Code` → `JetBrains Mono` → `ui-monospace` → `Consolas`) and
  `font-weight: 600` for a slightly bolder, technical look.

## [1.16.0] - 2026-06-07

### Added
- **Mail-type auto-detection.** The analyzer now detects the mail type from headers
  (`Precedence`, `List-Unsubscribe`, `List-ID`, `Feedback-ID`, `Auto-Submitted`,
  `X-Mailer`, `User-Agent`) and classifies each message as `personal`, `transactional`,
  `bulk`, or `unknown`. The detected type is stored in `AnalysisReport.MailType` and
  included in the E2E-encrypted payload.
- **N/A check status.** Checks that are irrelevant for a given mail type are now marked
  `na` (not applicable) instead of being scored as failures. Affected checks:
  - `return_path` → N/A for personal and transactional mails
  - `list_unsub` → N/A for personal and transactional; always enforced for bulk
  N/A checks show a grey dash icon, carry no score delta, and display a full
  explanation of why they are not applicable.
- **Mail-type badge in the report hero.** A small badge (🧑 Persönlich /
  ⚙️ Transactional / 📬 Newsletter/Bulk) appears next to the score heading.
  For E2E-encrypted reports it is populated by JS after decryption; for
  cleartext reports it is rendered server-side.
- **N/A count in section headers.** Sections with N/A checks show a grey "– N" badge
  alongside the existing pass/warn/fail/info counters.

## [1.15.2] - 2026-06-04

### Fixed
- **Rspamd DNS resolution.** Pinned Rspamd's resolver to public nameservers
  (`8.8.8.8` / `1.1.1.1`) via `rspamd/local.d/options.inc`, so DNSBL/URIBL/SPF/DKIM
  lookups work instead of failing through Docker's embedded resolver. Also mount
  `rspamd/local.d` into the rspamd service in `docker-compose.yml` and the standalone
  example (the quickstart override already mounted it).

### Added
- `THIRD_PARTY_NOTICES.md` reproducing the licenses of all statically linked Go
  modules (MIT / BSD-3-Clause) plus the bundled frontend assets; generated by
  `scripts/gen-third-party-notices.js`. `LICENSE` + the notices now ship inside the
  container image.

### Changed / Fixed (license hygiene)
- Restored the public-domain attribution header on `tweetnacl.min.js`.
- Moved the Inter font (OFL-1.1, with its `LICENSE.txt`) out of the `vvveb/` path to
  `vendor/inter/`; updated the `@font-face` URLs.
- Removed the unused Vvveb `admin.css` and the now-unused `vvveb/` folder (nothing
  from the Vvveb template was referenced anymore).
- `LICENSE` copyright holder renamed to "sender.report contributors".

### Added
- **SPF strictness is now re-checkable** (refresh icon, fresh SPF-record lookup +
  strictness re-evaluation).
- **Section reload**: each section header has a refresh icon that re-runs *all*
  re-checkable checks in that group at once, updates each item in place
  (preserving open/collapsed state), refreshes the section's counters/status pill,
  and saves once at the end.

### Changed
- The theme toggle now always flips the currently *visible* theme on the first
  click. Default is still "auto" (follow the system), but e.g. with a dark system
  theme the first click switches straight to light (previously the first click
  set "dark" explicitly, which looked like nothing happened).

## [1.14.4] - 2026-06-04

### Changed
- The coloured status squares in the report's check list now contain an icon
  matching the status: ✓ (pass), ! (warn), i (info), ✗ (fail). Applied to both the
  server-rendered and the E2E client-rendered report.

## [1.14.3] - 2026-06-04

### Changed
- A recheck now leaves the check's open/collapsed state exactly as it was — it no
  longer force-opens (or closes) the item.

## [1.14.2] - 2026-06-04

### Changed
- Recheck UX: the recheck control is now a compact **refresh icon in the check's
  header** (with a spinner while running, larger tap target on mobile) instead of
  a button in the body. After a recheck the check **stays open** so the fresh
  result is visible, and a small toast confirms "Aktualisiert / Gespeichert ✓".

### Added
- **Rechecks are now persisted** (they survive a reload). Because reports are
  end-to-end encrypted, the browser re-seals the updated report with the rechecked
  value and the recomputed score and sends the new ciphertext to a new endpoint
  (`POST /api/recheck-persist/{token}/{msgref}`). The server validates the sealed
  blob, recomputes the authoritative score/label from the supplied checks
  (`analyzer.ComputeScore`), overwrites `messages.payload_enc`, and updates the
  cleartext report row (score, label, stripped checks) — without touching the
  cumulative counters. The score ring on the report updates immediately too.

### Added
- **Per-check "Neu prüfen" (live recheck).** Fixed a DNS record? You can now
  re-run an individual external-dependent check straight from the report — no need
  to send a new test mail. Each re-checkable check shows a small button with a
  spinner; the value updates in place when the fresh result comes back.
  - Covers the DNS/RDAP/blocklist checks: SPF & DMARC *record* presence,
    MX, A/AAAA, DKIM key length, bounce-MX, MTA-STS, TLS-RPT, BIMI, DNSSEC,
    DANE/TLSA, PTR + PTR pattern, domain age, domain/link blocklist.
  - The core SPF/DKIM/DMARC *verdicts* (which cryptographically verify the actual
    message) still require a real send, so DKIM offers its key-length recheck and
    SPF/DMARC re-check their DNS record.
  - New endpoint `POST /api/recheck/{token}/{msgref}`; the client supplies the
    externally-observable inputs (domain/IP/…) from the already-decrypted report,
    so nothing extra is stored. Rate-limited; analysis bounded by a 20s timeout
    and panic-isolated.

### Changed
- **A perfect 10 must now be earned.** The score is capped below 10 unless every
  essential check is a clean *pass* — SPF, DKIM, DMARC and PTR. This closes the
  loophole where an unconfirmed/neutral essential (e.g. an ambiguous SPF result
  with a 0 score impact) could still leave a message at a full 10.

## [1.13.0] - 2026-06-04

### Changed
- **Reworked the scoring to be importance-weighted and realistic.** The score now
  starts at 10 and *only* goes down for problems — no more inflation from
  "expected" passes. Each check's impact is derived consistently from its
  importance × status (mirroring how real mail systems weight things):
  - Authentication & reputation dominate: a **critical** failure (SPF/DKIM/DMARC,
    PTR, RBL, domain/link blocklist) costs ~−2.6; **important** ~−1.3; **recommended**
    ~−0.5; **optional** signals (DNSSEC, DANE, BIMI, MTA-STS, …) never penalise.
    So one critical failure outweighs a handful of cosmetic content nits.
  - **Domain age is now dynamic/continuous**: a brand-new domain is penalised
    strongly and the penalty fades smoothly to zero as the domain matures (~1 year),
    instead of the old fixed steps.
  - Reputation checks recalibrated: RBL scales with the number of lists hit
    (−1.3 → −3.0); SpamAssassin "spam" is a fail (−1.6); Rspamd reject −2.2 /
    soft-reject −1.5 / add-header −0.8.
  - Importance tiers updated accordingly (domain-/link-blocklist → Kritisch;
    From-display-name and Received-chain → Wichtig); the /about reference reflects this.

### Removed
- **The home-page scan animation (terminal/score-ring/modal) is gone.** The flow
  is now simply: send the test mail → the page waits for it → as soon as the report
  is ready it briefly confirms "Mail empfangen — Report wird geöffnet" and opens
  the report. No terminal, no animation, no "Zum Report" button.
- Dropped the `ENABLE_CHECK_ANIMATION` setting (config, env migration, .env.example)
  and all related JS/CSS/markup.

## [1.11.1] - 2026-06-04

### Changed
- The scan terminal is now **scrollable**: the full transcript is kept (auto-scroll
  to the newest line during the run; scroll up afterwards to review every check),
  with a slim custom scrollbar and a slightly refined dark look.

## [1.11.0] - 2026-06-04

### Changed
- The scanner now opens in a **larger terminal-window modal** (traffic-light title
  bar, monospace, `✕` to close) that is **fullscreen on mobile** — much roomier
  than the cramped inline box. The encryption finale shows the **full scheme**
  (`X25519 + HKDF-SHA256 + AES-256-GCM`) and wraps instead of truncating. Closing
  the modal restores the idle widget; the "Zum Report" button still ends the flow.

### Changed
- **The scanner animation now looks like a real terminal and uses real data.**
  On the home page the message is decrypted client-side (the key is already local,
  same trust model as the report page) so the terminal shows a shell prompt, the
  actual **sender, source IP, HELO, subject and size**, then every check grouped
  by area (`[OK]/[WARN]/[FAIL]/[INFO]` with score deltas), the total score, and a
  credible, accurate encryption finale ("Klartext wird aus dem Arbeitsspeicher
  entfernt …" → "Verschlüsselt · AES-256-GCM + X25519" → "Schlüssel nur in deinem
  Link"). Pacing is a bit slower so it's readable; falls back to the stored check
  list if decryption isn't available.

### Changed
- The scanner animation now **plays for every visitor** — it is no longer gated
  behind `prefers-reduced-motion` (which silently disabled it for many users
  without them changing anything). The terminal feed and ring count-up always run.
- **No more auto-redirect** at the end of the scan: the report opens via a clear
  **"Zum Report"** button (with the decryption key in the link) instead of jumping
  there automatically.

## [1.9.1] - 2026-06-04

### Fixed
- The home-page scanner animation appeared to "not run" (the score ring flashed
  and it jumped straight to the report) whenever the OS/browser had **reduce
  motion** enabled — the code skipped the whole effect. Now reduced motion still
  shows the full check list and the final score ring, held briefly for reading,
  before redirecting; full motion (terminal feed + ring count-up) plays when the
  user hasn't requested reduced motion.

## [1.9.0] - 2026-06-04

### Changed
- **Home-page statistics are now live.** Stats are read straight from the DB
  counters (always current) and pushed to the browser via **Server-Sent Events**
  (`GET /api/stats/events`, ~3 s cadence, only on change), so the counters tick up
  within seconds instead of after the old 30 s/60 s poll. `/api/stats` now also
  serves live DB values and remains the polling fallback when SSE is unavailable.

### Removed
- The plain-text `stat_*` files in the data volume and the 5-minute file writer
  (`internal/statsfiles`). They added staleness and an editable-override path that
  is no longer needed now that everything comes from the DB. To adjust the
  displayed numbers, edit the `counters` table directly (e.g.
  `UPDATE counters SET value = 0;`).

### Changed
- The home-page scanner animation now lists **every check** from the report (one
  line each, with result and score delta), ordered by category then severity —
  instead of ~12 grouped phases. The total run time stays bounded (the per-line
  speed adapts to the number of checks), and the score ring still counts up to the
  final score.

## [1.8.1] - 2026-06-04

### Changed
- The home-page scanner animation is now **on by default (opt-out)**:
  `ENABLE_CHECK_ANIMATION` defaults to `true`; set it to `false` to fall back to
  the brief "received → analysed → redirect" status.

## [1.8.0] - 2026-06-04

### Added
- **Opt-in "scanner" animation on the home page** (`ENABLE_CHECK_ANIMATION`,
  default `false`). When enabled, waiting for the report shows a live monospace
  terminal tickering through the checks while a central score ring fills and counts
  up to the final score, then pulses and redirects. Honors
  `prefers-reduced-motion` (skips straight to the final state).
  - Default (off): a brief, calm "Mail empfangen → Mail analysiert → Weiterleitung
    zum Report" and then the redirect — no flashy animation.
  - New env var documented in `.env.example` and the env migration.

## [1.7.0] - 2026-06-04

### Added
- **Per-check importance badge** (Kritisch / Wichtig / Empfohlen / Optional) shown
  directly on each check row in the report (server-rendered and E2E views), so
  priorities are visible at a glance — not only in the /about reference.
- **Friendly German labels for raw data.** The "Rohdaten" key/value tables now use
  human-readable labels (e.g. `dkim_domain` → "DKIM-Domain (d=)") from a single
  Go map shared with the client, with a humanised fallback for unknown keys.
- **Animated count-up** for the home-page statistics on first load; the stats bar
  is hidden on a fresh instance (all-zero) and revealed automatically once there
  is real activity.
- More unit tests: concurrent check runner (ordering + panic isolation),
  importance classification, registrable-domain extraction, and an
  Analyze-doesn't-panic-on-garbage-input guard.

### Changed
- **Network-bound checks now run concurrently** (DNS, RBL, RDAP,
  SpamAssassin/Rspamd, MTA-STS/DNSSEC/DANE, …) with bounded parallelism instead of
  sequentially, so reports are produced noticeably faster.

### Fixed / Hardened
- **Crash & hang protection.** Every check is panic-isolated and the whole
  analysis is wrapped in a recover, so a single malformed mail can no longer take
  down the process or drop the message; the SMTP connection handler also recovers
  from panics as a last resort.
- **Timeouts.** Inbound processing is bounded (45 s) and the analysis itself has a
  30 s deadline, so a slow or unreachable DNS / third-party service can never hang
  an SMTP worker indefinitely.

## [1.6.2] - 2026-06-03

### Changed
- Per-check summaries in the report list are no longer truncated with an ellipsis;
  they now wrap and are shown in full (the check title wraps too instead of being cut).

## [1.6.1] - 2026-06-03

### Changed
- Reverted the shortened section-header hints back to the full explanations
  (shown in full on their own line beneath the section title).

## [1.6.0] - 2026-06-03

### Added
- **SEO.** The public pages are now discoverable:
  - Rich `<head>` metadata on the home and about pages: keyword-focused title &
    description, `canonical`, Open Graph + Twitter Card tags, and a social share
    image (`/static/og-image.svg`).
  - JSON-LD structured data: `WebApplication` on the home page and a `FAQPage`
    on the about page (eligible for FAQ rich results).
  - `GET /robots.txt` (allows public pages, disallows token-scoped private pages
    and `/api/`, links the sitemap) and `GET /sitemap.xml` (home, about, privacy).
  - Private, token-scoped pages (`/report/*`, `/mailbox/*`) are marked
    `noindex,nofollow` so report contents never get indexed.
  - All absolute URLs derive from `PUBLIC_BASE_URL` (or the request host when
    unset) — set `PUBLIC_BASE_URL` for correct canonical/OG/sitemap links.

### Changed
- Report section headers now glow softly across the whole header in their status
  colour (green / yellow / red) instead of a uniform blue.
- The section intro hints are shortened to a single concise line.

## [1.5.2] - 2026-06-03

### Changed
- Within each report section, checks are now ordered by severity so the most
  actionable surface first: **Fehler → Warnungen → Infos → Bestanden** (passed
  checks sink to the bottom, ties broken alphabetically). Applied consistently to
  the server-rendered report, the client-side decrypted E2E view, and the PDF
  export. (Previously passed checks could appear above informational notices.)

## [1.5.1] - 2026-06-03

### Fixed
- **Stale-cache bug after updates.** Static assets (`app.js`, `app.css`,
  `crypto.js`, `pdf-report.js`) were served without cache-busting, so browsers
  could keep an outdated `app.js` after a release. The visible symptom: the
  „Erweiterte Reputations-Checks" modal opened but the *Übernehmen* button did
  nothing — the page had the new modal markup (fresh HTML) but the old JavaScript
  (cached) that lacked the save handler, so the modal never closed and no active
  indicator appeared.
  - App-owned assets now carry a `?v=<version>` query that changes every release,
    forcing a fresh fetch.
  - Static responses send `Cache-Control: immutable` for versioned URLs and
    `no-cache` (revalidate) for versionless ones, so a stale `app.js` can never
    linger again.
  - (The underlying opt-in logic was already correct — verified end-to-end in a
    real browser; the only issue was asset caching.)

## [1.5.0] - 2026-06-03

### Changed
- **Report check-groups are now collapsible and collapsed by default.** Each group
  header shows an at-a-glance status indicator — „Handlungsbedarf" (red),
  „Prüfen empfohlen" (yellow) or „Alles in Ordnung" (green) — plus a coloured left
  accent on the card, so the whole report can be scanned without opening anything.
  The status filter (Alle / Bestanden / …) auto-expands the matching groups.
- The group intro hint now always sits on its own line below the title.
- Mobile polish: the score ring is centred (instead of left-aligned) when the hero
  wraps, the summary pills centre with it, and the group header reflows cleanly on
  narrow screens.
- The score ring is a bit thicker on all screen sizes for better legibility.

(Applies to both the server-rendered report and the client-side decrypted E2E view.)

## [1.4.0] - 2026-06-03

### Added
- **User-controlled opt-in for third-party reputation checks.** The previously
  operator-only checks (domain age via RDAP, domain/link blocklists) can now be
  enabled per mailbox by each user directly on the home page, via a new
  "Erweiterte Reputations-Checks" modal that explains — discreetly but in detail —
  what each check does and which data (domain names only, never mail content) is
  sent to which external service. The choice is stored as a local preference and
  applied to the user's mailbox; default remains OFF.
  - New per-mailbox columns `check_domain_age` / `check_domain_blocklist`
    (idempotent migration, default 0).
  - New endpoint `POST /api/mailboxes/{token}/checks` to update the opt-ins; the
    create endpoint also accepts `check_domain_age` / `check_domain_blocklist`.
  - `analyzer.Input` carries per-request flags, OR-combined with the operator
    `Options` defaults, so the existing global `ENABLE_DOMAIN_AGE` /
    `ENABLE_DOMAIN_BLOCKLIST` env switches keep working as a force-on default.
- **Complete check reference on the About page** (`/about#checks-detail`): every
  check, grouped into the five categories, with an importance rating
  (Kritisch / Wichtig / Empfohlen / Optional), a plain-language explanation of
  what it is and why it matters, and authoritative further-reading links
  (RFCs, dmarc.org, Spamhaus, rspamd, BIMI, …).

### Changed
- Privacy policy: documents that the domain-age and blocklist checks are
  user-activated per mailbox (consent under Art. 6 (1)(a) GDPR, revocable by
  toggling off) and reiterates that only domain names are transmitted.

## [1.3.0] - 2026-06-02

### Added
- Opt-in third-party reputation checks (batch C — OFF by default; contact external services with the sender/link domain):
  - **Domain age** (`domain_age`): registration age via RDAP (rdap.org). Domains < 30 days are flagged strongly, < 90 days mildly. Enable with `ENABLE_DOMAIN_AGE=true`.
  - **Domain blocklist** (`domain_blocklist`): the sender's registrable domain checked against domain blocklists (Spamhaus DBL etc.).
  - **Link-domain blocklist** (`link_blocklist`): registrable domains of all links checked against URI blocklists (URIBL/SURBL/DBL). Both enabled with `ENABLE_DOMAIN_BLOCKLIST=true`, providers via `DOMAIN_BLOCKLIST_PROVIDERS`.
- New config: `ENABLE_DOMAIN_AGE`, `ENABLE_DOMAIN_BLOCKLIST`, `DOMAIN_BLOCKLIST_PROVIDERS` (documented in `.env.example` and env migration).
- Privacy policy updated to disclose these optional third-party data flows (RDAP, domain/URI blocklists) in sections 2.2 and 5.
- New dependency `golang.org/x/net/publicsuffix` for registrable-domain (eTLD+1) extraction.

## [1.2.0] - 2026-06-02

### Added
- DNS maturity / transport-security checks (batch B):
  - **MTA-STS** (`mta_sts`): detects a published `_mta-sts` policy (enforced TLS transport).
  - **TLS-RPT** (`tls_rpt`): detects `_smtp._tls` reporting configuration.
  - **BIMI** (`bimi`): detects a `default._bimi` brand-indicator record.
  - **DNSSEC** (`dnssec`): checks whether the sender zone is DNSSEC-signed (DNSKEY present).
  - **DANE/TLSA** (`dane_tlsa`): checks for TLSA records on the primary MX host.
- New dependency `github.com/miekg/dns` for DNSKEY/TLSA record types the stdlib resolver cannot query. DNSSEC/DANE use only the operator's configured system resolver (no public-resolver fallback) and degrade gracefully when none is available; all five checks are informational/bonus signals and never penalise a sender for not using these optional features.

## [1.1.0] - 2026-06-02

### Added
- Deeper deliverability checks (batch A — derived from already-available data, no extra third-party calls):
  - **DMARC policy strength** (`dmarc_policy`): rates `p=none`/`quarantine`/`reject` and flags a missing `rua=` reporting address.
  - **SPF strictness** (`spf_strictness`): evaluates the trailing `all` qualifier (`-all`/`~all`/`?all`/dangerous `+all`) and warns when the top-level DNS-lookup count approaches the RFC 7208 limit of 10.
  - **DKIM key length** (`dkim_keylength`): fetches the DKIM public key via DNS and flags weak RSA keys (<2048 bit); recognises Ed25519.
  - **PTR hostname pattern** (`ptr_pattern`): flags generic/dynamic-looking reverse-DNS hostnames (a strong spam signal even when FCrDNS passes).
  - **From display-name spoofing** (`display_name`): flags brand impersonation and foreign e-mail addresses embedded in the From display name.
  - **Bounce-domain MX** (`envelope_mx`): verifies the Return-Path/Envelope-From domain can actually receive bounces (DSN/NDR).

## [1.0.0] - 2026-06-02

First stable release. Consolidates the large body of work accumulated since
0.1.0 — full E2E encryption, the score-first web UI, client-side PDF export,
live statistics, the privacy policy, and the rename to sender.report — into a
clean 1.0 baseline. Going forward this project follows Semantic Versioning:
new features bump the MINOR version, fixes bump PATCH, breaking changes bump MAJOR.

### Changed
- **Renamed the project from MailProbe to Sender-Report** (complete rename): display name, Go module path (`github.com/brightcolor/sender-report`), `cmd/` folder, binary, Docker image (`ghcr.io/brightcolor/sender-report`), `SENDER_REPORT_IMAGE` env var, Prometheus metric prefix (`sender_report_*`), and the brand mark (`SR`). Internal storage keys, cookies, the SQLite filename and cryptographic protocol constants are intentionally kept stable for backward compatibility.
- **Completed the rename down to internal identifiers (breaking, hard reset).** The remaining `mailprobe` references were removed too: browser storage keys are now `sr:*` (theme, consent, mailboxes, lastmsg), the fallback cookie is `sr_mailbox`, the SQLite filename default is `sender-report.db`, and the cryptographic domain-separation constants are now `senderreport-id-v1` / `senderreport-content-v1`. This **invalidates any pre-existing encrypted mailboxes and mailbox links** and changes all mailbox addresses — a deliberate clean break, no backward compatibility. The `MPE1` blob magic is unchanged. (The `mailprobe` name remains only in this changelog as project history.)

### Added
- Client-side PDF report export (jsPDF) with a section/status filter modal — generated entirely in the browser, so it also works for end-to-end-encrypted reports without exposing plaintext to the server.
- Live platform statistics on the home page (cumulative counters for created mailboxes, analyzed mails, generated reports, and the average score), backed by plain-text counter files in the data volume.
- SVG favicon served via `/static/favicon.svg` with a `/favicon.ico` redirect.
- Home-page security explainer describing the brief plaintext-analysis → immediate-encryption flow and the "your link is the key" model, plus a green "Ende-zu-Ende verschlüsselt" badge.
- Added provider-specific RBL/DNSBL delisting guidance, lookup evidence, TXT evidence, and pre-delisting remediation steps.
- Added optional built-in HTTPS serving via `ENABLE_TLS`, `TLS_CERT_FILE`, and `TLS_KEY_FILE`.
- Added configurable HTTP-to-HTTPS redirects via `FORCE_HTTPS`.
- Added request-derived public URL and mailbox domain detection so `PUBLIC_BASE_URL` and `SMTP_DOMAIN` can stay empty by default.
- Added local Vvveb Admin Template vendor assets (`admin.css`, Inter fonts, Apache-2.0 license) for the web UI.
- Added explicit light/dark/auto theme switching with persisted browser preference.
- Added structured German check detail output with `technical_details`, `explanation`, `recommendation`, `severity`, and `category` fields.
- Added explicit MX, A/AAAA, SPF alignment, DKIM alignment, DMARC alignment, Reply-To, and TLS transport checks to the analyzer.
- Added a colorful report dashboard with score hero, grouped check cards, status icons, collapsible technical details, raw-data accordions, and copy buttons.
- Added tokenized JSON report export at `GET /api/reports/<mailbox-token>/<message-ref>` for automation and integrations.
- Added JSON report links to mailbox and report pages.
- Added a score-first web UI with a guided send-and-check flow, live mailbox status, prioritized report checks, and clearer export actions.
- Added in-place test address generation without a full page reload.
- Added sandboxed rendered HTML mail preview alongside raw HTML source.
- Added SemVer Docker image tags, immutable commit SHA image tags, and a validated release-tag workflow for safer rollbacks.
- Documented `TRUSTED_PROXY_CIDRS` in the environment template and README.

### Changed
- Brought the privacy policy in line with the actual data flow: transient in-memory plaintext analysis, encrypted-at-rest storage of sensitive fields, the mailbox-creation IP retained for abuse protection, anonymous aggregate counters, and the client-side PDF export.
- Switched the home-page statistics to cumulative counters that survive cleanup and mailbox expiry (they only ever increase); only the "currently active" figure is a live count.
- Hardened the home page layout for narrow/mobile screens (card-header badge wrap, action-button wrapping, tighter padding).
- Reduced repeated technical detail noise in report check accordions by attaching only check-specific values to each check.
- Expanded explanations and remediation text for authentication, DNS/infrastructure, SpamAssassin, and RBL findings.
- Made `SMTP_DOMAIN` an optional override instead of a required setting; SMTP acceptance still requires an active temporary mailbox.
- Updated quickstart defaults to leave `PUBLIC_BASE_URL` and `SMTP_DOMAIN` empty unless explicitly provided.
- Removed visible Metrics/Health navigation from the web UI while keeping the endpoints available.
- Removed EventSource/SSE usage in the web UI and switched mailbox/check updates to polling to avoid broken event-stream states behind proxies.
- Removed the left sidebar from the Vvveb-based shell in favor of a top navigation layout.
- Show check remediation as "Wie wird's gemacht?" only for warning and failing checks.
- Group report links by domain and show total link counts.
- Rebuilt the home, mailbox, and report screens around a Vvveb-style topbar dashboard shell.
- Enriched existing analysis checks with concrete remediation guidance, DNS/MTA examples, and raw values where available.
- Grouped report checks by authentication, DNS/infrastructure, spam filters, content/format, and header/raw-data categories.
- Redesigned the home, mailbox, and report pages into a more focused email testing workflow with prominent test address, status panels, score summary, diagnostics, and raw data sections.
- Adjusted the web UI closer to a mail-tester-style flow: central test address, clear check button, compact metadata, and accordion-style report checks.

### Fixed
- Fixed a startup crash after restart where the cumulative-counter backfill used a non-idempotent `INSERT` and hit a `UNIQUE` constraint on `counters.key`.
- Extract links from decoded HTML source as well as visible text so `href` URLs are included in reports.
- Only trust `X-Forwarded-For` when the direct client IP matches `TRUSTED_PROXY_CIDRS`, preventing spoofed client IPs from bypassing web rate limits.
- Decode folded and RFC 2047 encoded `Subject` headers before storing message metadata.
- Decode transfer encoding and declared charsets for displayed text and HTML mail bodies.

## [0.1.0] - 2026-04-22

### Added
- Initial self-hosted Sender-Report implementation.
- Single-binary Go backend with integrated SMTP receiver and web UI.
- SQLite persistence for mailboxes, messages, and reports.
- Deliverability and spam heuristics (SPF, DKIM, DMARC, PTR, HELO, MIME, links, headers, newsletter checks, Unicode checks, optional RBL).
- Dockerfile + docker-compose stack with healthchecks and persistent volume.
- Cleanup worker for TTL-based deletion of old mailboxes/messages.
- Reverse proxy examples for NGINX and Caddy.
- Documentation, environment template, and MIT license.
- GitHub Actions CI for tests and multi-arch container publishing to GHCR.
- Optional Rspamd integration via controller API (`/checkv2`) with report scoring.
- Added `scripts/quickstart.sh` to install Docker/Compose (if missing) and deploy Sender-Report in one command.
- Quickstart now prompts for optional `rspamd` and `redis`, writes `.env` flags, and generates `docker-compose.override.yml` accordingly.
- Rspamd analysis now surfaces top positive symbols and concrete remediation guidance in report checks.
