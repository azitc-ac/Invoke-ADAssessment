# Uebergabe Invoke-ADAssessment - Stand 2026-12-31

Anlass: Kontoumzug. Die bisherige Cloud-Session ist danach nicht mehr erreichbar.
Alles hier Beschriebene ist auf `main` gepusht; es gibt keine uncommitteten Aenderungen.

## Was fertig ist

**Invoke-ADAssessment.ps1 (Hauptskript)**
- Skript komplett englisch (Kommentare, Log, Konsole); HTML-Report zweisprachig EN/DE
  mit Umschalter, Default EN (`Bi`-Helfer, `Format-Bi`, `Get-BiText`; CSVs mit `_DE`-Spalten).
- dcdiag: SystemLog/DFSREvent als eigenes Medium-Finding (oft transient), echte DC/Test-Paare;
  nicht erkannte Sprache (weder EN `failed test` noch DE `nicht bestanden`) erzeugt ein
  explizites "Pass/Fail nicht bestimmbar"-Finding statt stiller Entwarnung.
- DCSync: beide Extended Rights (Get-Changes + Get-Changes-All) plus GenericAll und
  All-Zero-ObjectType; legitime Prinzipale per well-known SID statt Name
  (`Test-KnownSid`, `$script:Tier0Sids` eng, `$script:ReplicationLegitSids` weiter).
- Neue Checks 17/18: gefaehrliche ACEs (GenericAll/WriteDacl/WriteOwner) auf AdminSDHolder,
  Domain-Root und OUs (nur explizite, nicht vererbte ACEs; Deckel 200).
- Konten-Hygiene (Abschnitt 7) forestweit ueber `(Get-ADForest).Domains`, Spalte `Domain`,
  Schalter `-CurrentDomainOnly`; Hinweis auf LastLogonTimestamp-Unschaerfe (9-14 Tage).
- DistinguishedName in allen Objektlisten.

**Begleitskripte Netzwerksegmentierung (neu in dieser Session)**
- `Test-AdPortMatrix.ps1`: TCP-Connects auf die festen AD-Ports; UDP nur dort, wo AD es nutzt
  und ein guenstiger gueltiger Request existiert: echte DNS-Query, echter NTP-Client-Request,
  echte CLDAP-RootDSE-Suche (connectionless LdapConnection), je `-UdpRepeat` (3) mit
  Antwortquote. Kerberos/kpasswd UDP werden bewusst nicht geprobt ("Not probed", Windows-
  Clients nutzen TCP). Dynamischer RPC-Bereich: konfigurierte Ports aus der Registry, sonst
  echter DCOM/RPC-Call (Reachable / access denied = reachable / Unreachable / Unknown).
- `Test-AdSiteSubnetCoverage.ps1`: Sites/Subnets/Site-Links-Audit, optional DNS-A-Records
  gegen registrierte Subnetze (`-CheckDns`).
- `Compare-SegmentProbes.ps1`: Diff mehrerer Probe-JSONs; Listener-Spalte
  (listening / NOT listening / unknown) aus `_listeners.json`; `-HtmlReport`.
- `Invoke-SegmentProbeFanOut.ps1`: remotet Test-AdPortMatrix per WinRM in je einen Host pro
  Segment (`-Segments` als Hostnamen oder Hashtables), sammelt JSONs in `-ResultsFolder`,
  erhebt Listener-Inventar auf den Zielen, startet den Compare. Faellt pro Segment auf
  "manuell ausfuehren" zurueck; `-SkipExisting` fuer den zweiten Durchlauf.

Der Fan-out/Compare-Pfad wurde im Lab (zwei DCs im selben Subnetz) einmal durchgaengig
verifiziert - mit dem Stand VOR dem UDP-Umbau.

## Was offen ist

1. **Lab-Validierung des UDP-Umbaus (Commit "Replace dummy-payload UDP probes...")** -
   die DNS-Bytes wurden gegen einen echten Resolver geprueft, NTP (UDP 123 aus der Sandbox
   blockiert) und CLDAP (kein AD in der Sandbox) nicht. Erwartung bei
   `.\Test-AdPortMatrix.ps1 -Target <dc1>,<dc2> -SegmentName Direct`:
   UDP 53/123/389 `Responded` mit `3/3 replies`, UDP 88/464 grau `Not probed`.
   Zeigt CLDAP `Error`, ist das Fehlercode-Mapping in `Invoke-CldapExchange` (85/81) anzupassen.
   Danach ein Fan-out-Lauf, um die Listener-Spalte im HTML zu sehen.
2. Aus der urspruenglichen Uebergabe noch nicht gemacht: Word-Report-Vorlage;
   weitere Schwellenwert-Parameter (bisher nur `-InactiveDays`, `-CurrentDomainOnly`).
3. "Danach"-Punkte aus dem Bugfix-Auftrag: PSOs (Fine-Grained Password Policies) auswerten;
   Schema Admins als eigener Befund (Erwartung leer); HTML-Encoding der Werte bei
   `ConvertTo-Html -Fragment`-Listen; Protected Users (welche Tier-0-Konten fehlen).
4. Offene Entscheidungen: Zeilenenden sind seit dem ersten Commit LF, nicht CRLF (bewusst so
   gelassen, PS 5.1 ist das egal); Schema Admins (-518) ist in KEINER Allowlist (bewusst).
5. Nur Abschnitt 7 ist forestweit; die uebrigen domaenenbezogenen Checks laufen gegen die
   aktuelle Domaene.
6. Der CTL-Check (`Test-LdapsCtl.ps1`) greift nur bei oeffentlich vertrauenswuerdigen Ketten -
   bei reiner interner PKI korrekt "nicht relevant".

## Naechster Schritt

Punkt 1 (Lab-Validierung) vor dem naechsten Kundeneinsatz. Dann Punkt 3 nach Bedarf.

## Konventionen (bitte beibehalten)

- PowerShell 5.1: kein `??`, `?.`, ternaerer Operator, `-Parallel`. (`$x = if ... else ...`
  ist gueltiges 5.1 und wird durchgaengig genutzt.)
- Strikt read-only: keine Set-/New-/Remove-AD*, keine Registry-Writes.
- Keine Umlaute im Code (ae/oe/ue). Hauptskript UTF-8 mit BOM; die neueren Begleitskripte
  ohne BOM, LF.
- Keine Kundennamen in Repo, Commits oder Beispielen (Grund fuer den Repo-Neuaufbau).
- Pruefung vor Commit: Klammerbalance, BOM (Hauptskript), kein PS7-Syntax; Tokenizer-/
  ScriptAnalyzer-Lauf nur auf Windows moeglich.
- Freigabe durch Alex: direkt auf `main` pushen, kein PR noetig.
