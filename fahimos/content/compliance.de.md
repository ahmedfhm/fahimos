# FAHIMOS Compliance-Handbuch

## Umfang und Ergebnisse

Halten Sie Host, Zeitpunkt, Version, Prüfprofil, Berechtigungen und Verantwortliche fest. Schützen Sie die Markdown- und JSON-Berichte. Prüfen Sie nach einer Änderung dieselben Ziele mit denselben Berechtigungen erneut.

Die **Vollprüfung** umfasst System, Updates, Konten, SSH, Netzwerk, Härtung, Zertifikate, Sicherungen, Protokollierung und Docker. Für Malware gibt es ein eigenes Profil. Das Dashboard erlaubt 60 Sekunden je integrierter Prüfphase und 600 Sekunden je Malware-Scanner.

**PASS** bedeutet, dass das beobachtete Ziel die Regel erfüllt. **WARN** erfordert eine Prüfung. **FAIL** zeigt ein Problem an. **ERROR** kennzeichnet einen Lese- oder Ausführungsfehler. **SKIP** steht für fehlende Abdeckung oder Berechtigungen bzw. eine ausstehende manuelle Prüfung. Manche nicht verfügbaren Quellen fehlen ganz. Vergleichen Sie deshalb die erfassten Ziele mit Ihrem Inventar.

## System und Live-Diagramme

**System.** /etc/os-release liefert die Betriebssystemdaten, /proc/uptime die Laufzeit. Bei einer Minutenlast aus /proc/loadavg von mehr als 2 je CPU erscheint ein Hinweis.

**Speicher.** Ab 85 % gerundeter Belegung erscheint ein Hinweis, ab 95 % ein Problem. Beim RAM zählt 1 − MemAvailable/MemTotal, beim Datenträger 1 − verfügbare Blöcke/Gesamtblöcke. Pro Gerät wird ein erreichbarer Einhängepunkt für ext3, ext4, XFS, Btrfs, ZFS oder F2FS geprüft.

**Neustart und Zeit.** /var/run/reboot-required löst einen Hinweis aus. Fehlt /run/systemd/timesync/synchronized, bleibt die Zeitsynchronisation unbestätigt.

**Live-Anzeige.** Die Schwellen liegen für CPU bei 50/85 %, RAM bei 70/90 %, Datenträger bei 85/95 % und Last je CPU bei 0,7/1,5. Der kombinierte Netzwerkverkehr wechselt bei 1 und 50 MB/s die Stufe. Die Live-Anzeige kann bereits vor dem Audit warnen.

## Updates

**Ubuntu.** /var/lib/update-notifier/updates-available enthält eine zwischengespeicherte Schätzung. Erkannte Sicherheitsupdates gelten als Problem, sonstige ausstehende Pakete als Hinweis. Bei null Updates warnt ein Zeitstempel in der Zukunft oder ein Alter über sieben Tagen. Unbekannte Formate können entfallen. Ohne Aufschlüsselung bleibt die Zahl der Sicherheitsupdates unbekannt. Zusätzliche ESM-Angebote sind ausgenommen.

**Automatik.** Fehlt /etc/apt/apt.conf.d/20auto-upgrades oder der Eintrag Unattended-Upgrade "1", erscheint ein Hinweis. Prüfen Sie die letzten Ausführungen separat.

## Konten und SSH

**Konten.** /etc/passwd liefert Konten mit Anmeldeshell und UID 0. Weitere Konten mit UID 0 und leere Passwortfelder in /etc/shadow gelten als Problem. Bei mehr als drei verschiedenen Mitgliedern der Gruppen sudo, wheel oder admin in /etc/group erscheint ein Hinweis. Unlesbare Schattendaten werden übersprungen.

**SSH.** Die Prüfung liest globale Einstellungen, bindet Include-Dateien ein und verwendet den ersten Wert. Prüfen Sie Match-Blöcke separat. PermitRootLogin yes und PermitEmptyPasswords yes gelten als Problem. PasswordAuthentication yes, X11Forwarding yes, MaxAuthTries über 4 sowie das Fehlen beider Regeln AllowUsers und AllowGroups lösen Hinweise aus.

**Zweiter Faktor.** Jede Alternative in AuthenticationMethods muss publickey mit password oder keyboard-interactive kombinieren, damit die manuelle Bestätigung erreicht wird. Prüfen Sie die wirksamen Regeln je Nutzer, PAM und die Benutzerprüfung am Sicherheitsschlüssel.

**Schlüssel.** Die Prüfung zählt lesbare authorized_keys-Einträge unter /root und /home. DSA und kurze RSA-Zeilen unter 300 Zeichen sind Hinweise. Prüfen Sie Typ und Länge direkt. Ohne lesbare Einträge entfällt die Prüfung.

## Netzwerk und Firewall

**TCP.** Die Prüfung liest LISTEN-Einträge aus /proc/net/tcp und tcp6. Ports außer 22, 80 und 443 an allen oder bestimmten externen Adressen erzeugen Hinweise. Private Adressen, Loopback und erkannte WireGuard-Adressen erscheinen separat. Ein Port kann mehreren Gruppen angehören.

**Erreichbarkeit.** Prüfen Sie Firewall, NAT, Docker-Freigaben und Anbieterregeln. UDP und die tatsächliche Erreichbarkeit aus dem Internet bleiben offen.

**Firewall.** ENABLED=yes in ufw.conf erfüllt die Konfigurationsregel. Deaktiviertes UFW gilt als Problem. Bei fehlender Datei sind nftables.conf und weitere Firewall-Regeln zu prüfen. Ein Fail2ban-Socket belegt die Anwesenheit. Kontrollieren Sie aktive Regeln und geschützte Dienste separat.

## Kernel und Protokollierung

**Erwartete Werte unter /proc/sys.** kernel.randomize_va_space = 2, net.ipv4.tcp_syncookies = 1, fs.protected_hardlinks = 1, fs.protected_symlinks = 1, kernel.dmesg_restrict = 1 und net.ipv4.conf.all.accept_redirects = 0. Für kernel.yama.ptrace_scope, kernel.unprivileged_bpf_disabled und kernel.kptr_restrict wird ein Wert ungleich null erwartet. Abweichungen erzeugen Hinweise.

**AppArmor.** Y unter /sys/module/apparmor/parameters/enabled erfüllt die Regel. Prüfen Sie die tatsächlich erzwungenen Profile.

**Protokolle.** Fehlende auditd-PID-Dateien unter /run oder /var/run und ein fehlendes /var/log/journal erzeugen Hinweise. Prüfen Sie Prozess, Auditregeln und Aufbewahrung.

**Lynis.** Nach sieben Tagen erscheint ein Hinweis zum Zeitstempel report_datetime_end in lynis-report.dat. Ohne Bericht oder Endzeit wird die Prüfung übersprungen. Lesen Sie die Befunde separat.

## TLS-Zertifikate

**Lokale Dateien.** Bis zu 30 cert.pem unter /etc/letsencrypt/live werden anhand von notAfter in UTC geprüft. Abgelaufene Zertifikate gelten als Problem. Bei weniger als 21 ganzen Tagen Restlaufzeit erscheint ein Hinweis. Unlesbare Dateien erzeugen Fehler.

**Ausgeliefertes Zertifikat.** observe-tls kontaktiert Port 443 mit SNI und validiert Kette und Hostnamen. Das Audit liest gespeicherte Beobachtungen aus evidence/tls. Ungültige Zertifikate gelten als Problem, Verbindungsfehler als Prüffehler. Es gilt dieselbe 21-Tage-Schwelle. Erfolgreiche Beobachtungen über 24 Stunden werden als veraltet markiert. Vergleichen Sie die erfassten Domains mit Ihrem Inventar.

## Sicherungen und Uploads

**Aufträge.** Die Prüfung sucht Sicherungsaufträge in crontab, cron.d, cron.daily, cron.weekly und /etc/systemd/system. Prüfen Sie Datum, Ziel und Ergebnis der letzten Sicherung.

**Wiederherstellung.** restore-test.json belegt einen isolierten Test. Ein Fehlschlag gilt als Problem. Ab 36 vollen Tagen erscheint ein Hinweis. Dokumentieren Sie Umfang, Snapshot, Zielzeit, Dauer, Integrität und nächsten Termin.

**Uploads.** upload-scan.json verwendet dasselbe Format und warnt ab acht Tagen. Prüfen Sie, dass abgelehnte Dateien vor der Freigabe unzugänglich bleiben.

Belege dürfen höchstens 4096 Byte umfassen und benötigen einen booleschen Wert ok und checkedAt mit Zeitzone. Ungültige oder zukünftige Angaben erzeugen Fehler. Fehlende Belege werden übersprungen. Standardpfad ist /var/lib/fahimos/evidence, ersatzweise das persönliche Belegverzeichnis von FAHIMOS.

## Docker

**Umfang.** Die Prüfung fragt Version, Container und Details über den lokalen Docker-Socket ab. Fehlen Socket oder Rechte, entfällt die Prüfung. API-Fehler erscheinen als Prüffehler.

**Zustand.** Neustartschleifen, dead, OOMKilled, Fehlercodes und unhealthy gelten als Probleme. Anlaufende Zustandsprüfungen und regulär gestoppte Container mit der Richtlinie always erzeugen Hinweise. Kontrollieren Sie die Anwendungsbereitschaft separat.

**Konfiguration.** Mehr als drei Neustarts seit Erstellung, privilegierte Container und Freigaben an allen Adressen außerhalb der Ports 80 und 443 erzeugen Hinweise.

## Malware

**Rootkit Hunter und chkrootkit.** Das separate Profil nutzt installierte Scanner mit Administratorrechten. Vergleichen Sie Hinweise mit der lokalen Originalausgabe, bevor Sie einen Vorfall bestätigen.

**ClamAV.** Der Scanner prüft /tmp und /var/tmp rekursiv ohne symbolischen Links zu folgen oder Dateisystemgrenzen zu überschreiten. Rückgabewert 1 bedeutet einen Fund, andere Werte ungleich null einen Fehler. Prüfen Sie Signaturen, Ausnahmen und Rechte.

Jeder Scanner hat 600 Sekunden. Fehlende Werkzeuge oder unzureichende Rechte führen zu SKIP. Berichte enthalten Zusammenfassungen. Die Vollprüfung erfasst die vorhandenen Rootkit-Werkzeuge.

## Befunde und Nachprüfung

**Sicherheitszentrum.** FAIL wird als hoch, WARN als mittel und ERROR als niedrig eingestuft. PASS und SKIP erzeugen keine neuen Befunde. Externe Scanner liefern eigene Einstufungen.

**Verifizierung.** Dokumentieren Sie Verantwortliche, Maßnahme, Beleg und Datum. Eine zweite Person gibt die Nachprüfung frei. Für den Abschluss eines integrierten Befunds muss dieselbe Regel am selben Ziel und System bestanden werden. Übersprungene Prüfungen bleiben offen. Dokumentieren Sie bei akzeptierten Risiken Begründung und Ablaufdatum.

**Checklisten.** Unter den letzten 20 Läufen zählt je Titel der jüngste abgeschlossene Lauf mit diesem Titel. Bei mehreren Zielen gilt das schlechteste Ergebnis. PASS kann einen Punkt automatisch markieren. Manuelle Entscheidungen haben Vorrang.

## Compliance-Kontrollen

**Beobachtung.** INV-01 erfasst Betriebssystemdaten, NET-01 zählt lauschende IPv4-TCP-Dienste, IAM-01 zählt Konten mit UID 0 und LOG-01 prüft das Journalverzeichnis.

**Technik.** UPD-01 erfordert Paketbestand und Datum, NET-02 wirksame Regeln und Ausnahmen, IAM-02 MFA-Belege je Anmeldeweg und BK-01 eine aktuelle Sicherung. BC-01 verlangt eine zeitlich gemessene Wiederherstellung mit Integritätsprüfung innerhalb der Zielzeit.

**Organisation.** IR-01 umfasst Vorfallkontakte und Abläufe, PR-01 Auftragsverarbeitung und Datenumgang, SCP-01 die Anwendbarkeit auf Organisation und Dienste.

Drücken Sie unter Kontrollen N für die Quelle. Zuordnungen zu ISO 27001, BSI, DSGVO, NIS2 und BSIG dienen der Orientierung. Halten Sie Ausgabe, Umfang, Ausnahmen und Genehmigung für eine formelle Bewertung fest.
