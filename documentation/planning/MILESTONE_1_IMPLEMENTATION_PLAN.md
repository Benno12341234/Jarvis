# JARVIS Milestone 1 – Implementierungsplan

Status: Entwurf zur Pre-Code-Freigabe  
Stand: 2026-07-20  
Zielversion: `0.1.0-alpha.1`

## 1. Ziel des Milestones

Milestone 1 liefert eine private Single-User-Alpha für genau einen freigegebenen Windows-11-PC. Der Nutzer erhält einen tatsächlich nutzbaren Assistenten mit Desktop-Chat, Push-to-Talk, lokaler Spracherkennung, sicherem Cloud-Chat, automatischem Langzeitgedächtnis, lokalem Projektkontext, Lockdown sowie Backup und Wiederherstellung.

Die Anwendung bleibt local-first und offline-tolerant. FastAPI ist das lokale Anwendungs-Backend. SQLite ist der lokale Primärspeicher. Das getrennte Supabase-Projekt `Jarvis_Assistant` ergänzt diese Architektur als verwaltete, Ende-zu-Ende-verschlüsselte Synchronisations- und Cloud-Datenschicht; es ersetzt weder FastAPI noch SQLite.

## 2. Verbindliche Scope-Änderungen

Die folgenden neueren Entscheidungen ersetzen ausschließlich die widersprechenden früheren Milestone-1-Ausschlüsse:

1. Supabase gehört zu Milestone 1.
2. Automatisches Langzeitgedächtnis gehört zu Milestone 1.
3. Das bestehende Supabase-Projekt mit AngelPilot- und Wemmby-Daten darf niemals für JARVIS verwendet oder verändert werden.
4. Ausschließlich das neue Projekt darf verwendet werden:
   - Name: `Jarvis_Assistant`
   - Project Ref: `xnoiazfiofnhvgxgkpgs`
   - Region: `eu-central-1`
5. Die im PyCharm-MISC-Projekt gefundene reversible Obfuskation ist keine zulässige JARVIS-Verschlüsselung und wird weder kopiert noch als Abhängigkeit eingebunden.

Alle übrigen freigegebenen Sicherheits-, Datenschutz- und Architekturregeln bleiben bestehen.

## 3. Systemgrenzen

### Enthalten

- C#/.NET 10, WinUI 3 und Windows App SDK
- modularer FastAPI-Monolith als lokaler Backendprozess
- lokaler Primärspeicher mit SQLite
- separates Supabase-Projekt für verschlüsselte Synchronisation
- Gemini-Textchat über eine fest gepinnte Modell-ID
- Gemini-TTS über einen freigegebenen stabilen EU-Endpunkt
- lokale Whisper-Spracherkennung für Deutsch und Englisch
- automatisches, kontrollierbares Langzeitgedächtnis
- lesender Kontext aus ausdrücklich freigegebenen Projektdateien
- Policy Gateway, Policy Engine, Capabilities und Approvals
- lokaler Event Bus mit Outbox und Dead-Letter-Verarbeitung
- manipulationsgeschütztes Audit
- Lockdown
- portable verschlüsselte Backups
- manuell installiertes, signiertes MSIX

### Nicht enthalten

- Android
- Multi-User- oder Mandantenbetrieb
- Plugins, Connectors oder MCP
- allgemeine Windows-, Terminal-, Git- oder Dateischreibsteuerung
- autonome Workflows und zeitgesteuerte Automationen
- externe Kalenderintegration
- RAG, Vektorsuche oder Embeddings
- automatische Multi-Provider-Fallbacks
- öffentliche Distribution und automatische Updates

## 4. Technische Ausgangsbasis

Der vermessene Ziel-PC besitzt:

- Windows 11 Pro, 64 Bit
- AMD Ryzen 5 PRO 4650G
- 6 Kerne und 12 logische Prozessoren
- ungefähr 32 GB RAM
- integrierte AMD Radeon Graphics

Whisper muss deshalb immer einen CPU-Pfad besitzen. Das quantisierte mehrsprachige Small-Modell bleibt Qualitätsstandard; Base ist die freigegebene Rückfalloption. Beide werden vor dem Alpha-Release reproduzierbar gemessen.

## 5. Verbindlicher Datenfluss

```text
WinUI Desktop
  -> gepinnte lokale HTTPS-Verbindung
  -> FastAPI Policy Gateway
  -> fachliches Modul
  -> verschlüsseltes SQLite-Repository
  -> optional verschlüsselter Supabase-Sync

Cloud-Chat
  -> exakte Nutzerfreigabe
  -> FastAPI Policy Gateway
  -> Gemini-Adapter
  -> validierte Antwort
  -> UI und optional TTS
```

Kein Desktop-Modul greift direkt auf Gemini, Supabase oder SQLite zu. Externe Cloudzugriffe laufen ausschließlich über das lokale FastAPI-Backend und die dafür vorgesehenen Adapter.

## 6. Epic-Reihenfolge

| Epic | Ergebnis | Abhängigkeit |
|---|---|---|
| 0 | Kanonische Spezifikation und ADRs | keine |
| 1 | Repository, Builds und CI-Grundlage | 0 |
| 2 | Geschützter lokaler Runtime-Kern | 0–1 |
| 3 | Lokale Daten, Kryptografie, Audit und Events | 0–2 |
| 4 | Supabase, Auth, RLS und verschlüsselter Sync | 0–3 |
| 5 | Desktop-Shell und Onboarding | 2–3 |
| 6 | Sicherer Textchat und Projektkontext | 2–5 |
| 7 | Automatisches Langzeitgedächtnis | 3–6 |
| 8 | Voice, Whisper und TTS | 2, 5–6 |
| 9 | Backup, Wiederherstellung und Lockdown | 2–5, 7 |
| 10 | Sicherheits-, Qualitäts- und Performance-Härtung | 1–9 |
| 11 | Signierte private Alpha und Baseline | 10 |

## Epic 0 – Kanonische Spezifikation und ADRs

### Arbeitsschritte

1. Alle freigegebenen Kapitel in einer kanonischen Spezifikation konsolidieren.
2. Product Vision und Core Principles als genehmigte Kapitel aufnehmen.
3. Ein Erratum für Scope-Änderungen, Supabase und automatisches Memory anlegen.
4. Jede normative Anforderung mit einer stabilen Requirement-ID versehen.
5. Eine Traceability-Matrix aus Anforderung, ADR, Implementierung, Test und Abnahmenachweis anlegen.
6. Mindestens folgende ADRs schreiben und freigeben:
   - M1-Scope und modularer Monolith
   - WinUI/FastAPI-Prozesstopologie
   - lokale HTTPS-Bootstrap-Authentisierung
   - Autorisierungskette und einmalige Grants
   - SQLite und Repository-Grenzen
   - AES-256-GCM, DPAPI, Schlüsselrotation und Löschung
   - Supabase-Rolle, technische Cloudidentität und RLS
   - E2EE-Synchronisationsprotokoll und Konfliktauflösung
   - automatisches Memory und erlaubte Kategorien
   - Audit-Kette und Bereinigung
   - Event-Outbox, Retry und Dead Letter
   - Lockdown und Windows Hello
   - Backupformat und Restore
   - Gemini, TTS, Regionen und Datenschutz
   - Whisper-Auswahl und Benchmarkverfahren
   - MSIX-Signierung, Upgrade und Rollback
7. Bedrohungsmodell und akzeptierte Restrisiken aktualisieren.

### Exit-Kriterien

- Keine offenen sicherheitskritischen Widersprüche.
- Alle ADRs sind versioniert und freigegeben.
- Die Traceability-Matrix deckt alle Milestone-1-Anforderungen ab.
- Ausdrückliche Pre-Code-Freigabe liegt vor.

## Epic 1 – Repository, Builds und CI-Grundlage

### Arbeitsschritte

1. Den leeren Branch `Benno` ohne Historienverlust in `main` umbenennen.
2. Die spezifizierte Monorepo-Struktur anlegen.
3. .NET-, Windows-App-SDK-, Python-, FastAPI- und Whisper-Versionen nach aktueller Kompatibilitätsprüfung exakt pinnen.
4. Reproduzierbare Lockfiles und ein Modellmanifest mit Prüfsummen anlegen.
5. `.gitignore` für Secrets, Datenbanken, Logs, Zertifikatsschlüssel, Modelle, Caches und Buildartefakte erstellen.
6. Secret-Scan über Worktree und vollständige Git-Historie ausführen.
7. GitHub Actions auf Windows-Runnern für Build, Tests, Formatierung, statische Analyse, Dependency-Prüfung und SBOM einrichten.
8. Ausschließlich deterministische AI-Testadapter in CI verwenden.
9. Privates GitHub-Repository `Jarvis_Assistant` verbinden und `main` schützen.

### Exit-Kriterien

- Ein sauberer Clone lässt sich reproduzierbar bauen und testen.
- Keine Geheimnisse oder persönlichen Daten befinden sich im Repository.
- CI führt keine kostenpflichtigen oder produktiven Cloudaufrufe aus.

## Epic 2 – Geschützter lokaler Runtime-Kern

### Arbeitsschritte

1. WinUI startet den gebündelten FastAPI-Prozess ohne Administratorrechte.
2. Backend ausschließlich an `127.0.0.1:0` binden.
3. Pro Start ein flüchtiges TLS-Zertifikat und ein zufälliges 256-Bit-Sitzungstoken erzeugen.
4. Bootstrapdaten nur über geerbte anonyme Pipes übertragen.
5. Die UI bindet Vertrauen an Kindprozess, signiertes Backendartefakt und SPKI-Pin.
6. Backend in einem Windows Job Object mit Kill-on-parent-close betreiben.
7. Jede REST- und WebSocket-Anfrage authentisieren.
8. Die verbindliche Kette implementieren:
   `Windows-Identität -> Policy Gateway -> Policy Engine -> Capability Manager -> optional Approval Engine -> einmaliger Grant -> Executor`.
9. Parameter und Ressourcen eines Grants kanonisch hashen und unveränderlich binden.
10. Unbekannte Capabilities, abgelaufene oder wiederverwendete Grants immer ablehnen.

### Exit-Kriterien

- Kein externes Netzwerkinterface ist gebunden.
- Portscan, fremder Prozess, Token-Replay und Pin-Manipulation scheitern geschlossen.
- Ein Orphan-Backend wird niemals übernommen.

## Epic 3 – Lokale Daten, Kryptografie, Audit und Events

### Arbeitsschritte

1. SQLite als lokale, offline-fähige Primärdatenbank implementieren.
2. Operative Daten und Auditdaten logisch trennen.
3. Sensible Felder mit AES-256-GCM verschlüsseln.
4. Pro Verschlüsselung einen kryptografisch zufälligen 96-Bit-Nonce verwenden.
5. AAD an Datentyp, Datensatz-ID, Feld, Schema- und Schlüsselversion binden.
6. Versionierte Master Keys per Windows DPAPI schützen.
7. API-Tokens und Cloudsecrets ausschließlich im Windows Credential Manager speichern.
8. Schlüsselrotation durch erneutes Wrapping von Datenverschlüsselungsschlüsseln unterstützen.
9. Auditdatensätze HMAC-verketten und ohne Inhaltsdaten speichern.
10. Event Bus, transaktionale Outbox, Idempotenzregister, begrenzte Retries und Dead-Letter-Tabelle implementieren.
11. Betriebslogs bei 14 Tagen oder 100 MB rotieren, je nachdem, was zuerst erreicht wird.

### Exit-Kriterien

- Nonce-Eindeutigkeit, Manipulationserkennung und Schlüsselrotation sind getestet.
- Datenbank, WAL, Logs und Audit enthalten keine verbotenen Klartextinhalte.
- Audit-Manipulation und Event-Replay werden zuverlässig erkannt beziehungsweise dedupliziert.

## Epic 4 – Supabase, Auth, RLS und verschlüsselter Sync

### Ziel

Supabase speichert nur clientseitig verschlüsselte Synchronisationsdaten und notwendige, minimierte Metadaten. SQLite bleibt die lokale Quelle des Betriebszustands. Ein Supabase-Ausfall darf den lokalen Assistenten nicht unbrauchbar machen.

### Projektgrenze

- Zulässig: `xnoiazfiofnhvgxgkpgs` (`Jarvis_Assistant`).
- Verboten: jedes bestehende Projekt mit AngelPilot-, Wemmby- oder anderen Nicht-JARVIS-Daten.
- Project Ref wird in Deploymentkonfiguration und Laufzeit zusätzlich geprüft; ein Mismatch bricht den Sync ab.

### Technische Identität

1. Windows bleibt die einzige sichtbare Benutzeridentität.
2. Supabase Auth erzeugt beim freigegebenen Onboarding per Anonymous Auth eine interne, installationsgebundene technische Identität ohne separates JARVIS-Login, E-Mail oder Passwort.
3. Zugriffstoken und Refresh-Token liegen ausschließlich im Windows Credential Manager.
4. Der Desktop erhält niemals `service_role`-, Secret- oder Datenbank-Administratorzugänge.
5. Verlust der technischen Identität wird in M1 über das portable Backup und eine neue Geräteidentität behoben; Multi-Device-Kontowiederherstellung bleibt außerhalb des Milestones.

### Datenmodell

Das erste Cloudschema bleibt absichtlich klein:

- `devices`: registrierte technische Geräteidentitäten
- `device_revocations`: unveränderliche Widerrufe
- `sync_records`: verschlüsselte, versionierte Datenstände
- `sync_tombstones`: nicht rückrechenbare Löschmarker

Chat-, Memory-, Einstellungs- oder Projektdaten werden nicht als Klartexttabellen in Supabase modelliert. Nutzdaten liegen in versionierten AES-GCM-Sync-Envelopes. Metadaten werden auf Besitzer, Objekttyp, Revision, Schlüsselversion, Geräte-ID, Zeit und nicht rückrechenbare Ciphertextnachweise begrenzt.

### RLS-Regeln

1. JARVIS erhält ein eigenes exponiertes API-Schema und ein nicht exponiertes internes Schema.
2. `public` enthält keine JARVIS-Anwendungstabellen.
3. Rechte für `anon` sind vollständig entzogen.
4. `authenticated` erhält nur explizit benötigte Tabellen- und Spaltenrechte.
5. RLS und `FORCE ROW LEVEL SECURITY` sind für jede Anwendungstabelle verpflichtend.
6. Jede Policy bindet die Zeile mit `(select auth.uid()) = user_id` an ihren Besitzer.
7. `UPDATE` verwendet immer `USING` und `WITH CHECK`.
8. Gerätespezifische Inserts erfordern ein nicht widerrufenes Gerät desselben Besitzers.
9. Sync-Revisionen und Widerrufe sind append-only; vorhandene Nutzdaten werden nicht still überschrieben.
10. Löschen erzeugt zuerst einen Tombstone und entfernt anschließend alte Ciphertexte.
11. Views sind `security_invoker` oder bleiben nicht exponiert.
12. In exponierten Schemas sind keine ausführbaren `SECURITY DEFINER`-Funktionen zulässig.
13. Default Privileges gewähren neuen Tabellen, Sequenzen oder Funktionen niemals automatisch Zugriff.
14. Jede Migration endet mit Security- und Performance-Advisors sowie Rollen-Isolationstests.

### Synchronisation

1. Synchronisation ist im Onboarding standardmäßig nicht vorausgewählt.
2. Lokale Transaktionen schreiben zunächst SQLite und Outbox.
3. Milestone 1 synchronisiert nur nach einer sichtbaren, exakt an das aktuelle Sync-Manifest gebundenen Freigabe; unbeaufsichtigter Hintergrund-Sync ist nicht enthalten.
4. Der Sync Worker verschlüsselt die freigegebenen logischen Änderungen lokal und lädt nur Ciphertext hoch.
5. Heruntergeladener Ciphertext wird authentifiziert, entschlüsselt, schema-validiert und erst danach lokal angewendet.
6. Konflikte werden deterministisch per Objekt-Revision, Geräte-ID und Ereigniszeit erkannt; niemals lautlos überschrieben.
7. Tombstones verhindern die Wiederkehr gelöschter Inhalte.
8. Lockdown beendet den Worker und verwirft aktive Cloudtokens aus dem Arbeitsspeicher.

### Exit-Kriterien

- Nutzer A kann keine Zeile von Nutzer B lesen, schreiben, verändern oder löschen.
- Nicht authentifizierte Requests erhalten keine JARVIS-Daten.
- Ein widerrufenes Gerät kann keine neuen Sync-Daten schreiben.
- Supabase sieht bei Inhaltsfeldern ausschließlich Ciphertext.
- Kein Service-Role-Schlüssel ist im Client, Repository, Log, Backup oder Artefakt vorhanden.
- Supabase Security Advisors melden keinen ungeklärten Befund.
- Offlinebetrieb, Retry, Konflikt und Löschung sind getestet.

## Epic 5 – Desktop-Shell und Onboarding

### Arbeitsschritte

1. Ruhige Fluent-UI mit System-, Hell- und Dunkelmodus implementieren.
2. Cyan-blauen Orb als nicht exklusiven Statusindikator verwenden.
3. Ersten Start mit nicht vorausgewählten Entscheidungen für Chat-Aufbewahrung, Memory-Modus und Supabase-Sync versehen.
4. Windows Hello, Mikrofon, Audioausgabe, lokalen Speicher und Backendvertrauen prüfen.
5. Google-Cloud-Einrichtung als klaren, separaten Preflight darstellen.
6. Tray-Betrieb, vollständiges Beenden und standardmäßig deaktivierten Autostart umsetzen.
7. Tastatur, sichtbare Fokuszustände, Screenreader, hohe DPI und Reduced Motion vollständig unterstützen.

### Exit-Kriterien

- Keine Datenschutzoption ist vorausgewählt.
- Fehlende Cloudkonfiguration lässt lokale Funktionen nutzbar.
- Sicherheitszustände sind nie nur über Farbe oder Animation erkennbar.

## Epic 6 – Sicherer Textchat und Projektkontext

### Arbeitsschritte

1. Zuerst einen vollständig deterministischen Testprovider implementieren.
2. Streaming, Abbruch, Timeout und ehrliche Fehlerzustände integrieren.
3. Danach den einzelnen Gemini-Adapter mit gepinnter Modell-ID ergänzen.
4. Jede Cloudanfrage an exakten Text, Modell, Provider und Kontext binden.
5. Modellantworten immer als nicht vertrauenswürdige Daten behandeln.
6. Nur registrierte Projektordner und ausgewählte Textdateien lesen.
7. Pfadnormalisierung, Symlink- und Reparse-Point-Schutz implementieren.
8. Versteckte Dateien, versteckte Ordner und `.git` ausschließen.
9. Vor dem Senden Secret-Scan und sichtbare Dateiliste anzeigen.
10. Grenzen von 1 MB je Datei und 5 MB je Anfrage durchsetzen.

### Exit-Kriterien

- Textchat funktioniert vollständig mit dem Testprovider.
- Cloudfehler werden niemals als Erfolg dargestellt.
- Nicht ausgewählte oder zwischen Vorschau und Versand geänderte Dateien werden nicht übertragen.
- Prompt Injection löst keine Aktion aus.

## Epic 7 – Automatisches Langzeitgedächtnis

### Betriebsmodi

Beim ersten Start gibt es keine vorausgewählte Option:

- `Aus`: nur flüchtiger Sitzungskontext
- `Automatisch erkennen`: geeignete Memory-Kandidaten werden selbständig erkannt und vorbereitet, aber erst nach einer exakt gebundenen Einzelbestätigung dauerhaft gespeichert

Die Auswahl ist jederzeit änderbar. Die neue Scope-Entscheidung fügt automatische Erkennung und Aufbereitung hinzu; sie hebt die bereits genehmigte Regel für eine separate Bestätigung jedes dauerhaften `Memory.Write` nicht stillschweigend auf. Vollständig unsichtbares automatisches Speichern ist deshalb nicht Bestandteil dieses Plans, solange es nicht ausdrücklich als Sicherheitsregeländerung genehmigt wird.

### Zulässige Kandidatenkategorien

- stabile Benutzerpräferenzen
- ausdrücklich genannte Arbeitsweisen
- wiederkehrende, nicht sensible Ziele
- bestätigte Projektkonventionen
- bevorzugte Darstellungs-, Sprach- und Interaktionsoptionen

### Niemals vorschlagen oder automatisch übernehmen

- Passwörter, Tokens, Schlüssel oder Zugangsdaten
- Zahlungs- und Bankdaten
- Gesundheits-, biometrische oder intime Daten
- genaue Privatadressen oder amtliche Identifikatoren
- vertrauliche Daten Dritter
- einmalige Codes oder temporäre Sicherheitsinformationen
- Inhalte, deren Ursprung oder Bedeutung unsicher ist

### Arbeitsschritte

1. Providerunabhängigen Memory-Candidate-Contract definieren.
2. Kandidaten aus einer bereits freigegebenen Chatanfrage ableiten; keine versteckte zusätzliche Cloudanfrage ausführen.
3. Kandidaten lokal schema-, policy- und kategoriebasiert validieren.
4. Herkunft, Konfidenz, Erstellungsgrund, Version und letzte Bestätigung speichern.
5. Jeden Kandidaten mit Quelle, Kategorie, Aufbewahrung und Cloud-Sync-Status sichtbar zur Prüfung anzeigen.
6. Bestätigungen an den exakten Inhalts-Hash binden; jede Bearbeitung invalidiert die vorherige Freigabe.
7. Änderungen versionieren; Löschung entfernt Inhalt und Versionen.
8. Retrieval lokal, permission-aware und ohne Embeddings durchführen.
9. Nur nach einer separaten Sync-Freigabe clientseitig verschlüsselte Memory-Envelopes hochladen.
10. Tombstones auch offline zuverlässig weitergeben.
11. Regelmäßige Review-Ansicht für alte, widersprüchliche oder selten genutzte Memories bereitstellen.

### Exit-Kriterien

- Geheimnis- und sensible Testkorpora erzeugen keine automatische Erinnerung.
- Kein Kandidat wird ohne exakt gebundene Einzelbestätigung zu einer dauerhaften Erinnerung.
- Jede bestätigte Erinnerung besitzt nachvollziehbare Herkunft und sichtbaren Zustand.
- Löschen entfernt lokalen Inhalt und synchronisierte Ciphertexte, ohne rekonstruktionsfähigen Auditinhalt.
- Deaktivierter Memory-Modus hinterlässt nach Sitzungsende keine dauerhaften Inhalte.

## Epic 8 – Voice, Whisper und TTS

### Arbeitsschritte

1. Quantisierte multilingual Small- und Base-Modelle pinnen und hashen.
2. CPU-Benchmarks auf dem dokumentierten Ziel-PC ausführen.
3. Push-to-Talk mit konfigurierbarem `Ctrl+Shift+Space` implementieren.
4. Nach Transkription eine sichtbare Zwei-Sekunden-Vorschau anzeigen.
5. Tippen, Bearbeiten oder Escape stoppt; Senden überspringt den Countdown.
6. Bei niedriger Konfidenz immer manuelle Bestätigung verlangen.
7. TTS bei Spracheingaben automatisch und bei Texteingaben nur auf Wunsch starten.
8. Erneutes Push-to-Talk unterbricht laufende Wiedergabe sofort.
9. Audio nur flüchtig im Arbeitsspeicher verarbeiten.
10. In Lockdown Mikrofon, Hotkey und TTS vollständig deaktivieren.

### Exit-Kriterien

- Deutsch und Englisch funktionieren unter realistischen Bedingungen.
- Zehn Sekunden Audio werden im Median innerhalb von fünf Sekunden transkribiert oder das Base-Modell wird als dokumentierter Releaseentscheid gewählt.
- STT überschreitet zwei GB zusätzlichen Arbeitsspeicher nicht.

## Epic 9 – Backup, Wiederherstellung und Lockdown

### Arbeitsschritte

1. Versioniertes `.jarvisbackup`-Format definieren.
2. Argon2id-Parameter in einem Security-ADR festlegen und benchmarken.
3. Backupinhalt komprimieren und anschließend mit AES-256-GCM verschlüsseln.
4. DPAPI-Schlüssel und Cloudsecrets niemals exportieren.
5. Restore in Staging durchführen, vollständig validieren und atomar aktivieren.
6. Standardmäßig manuellen Backupbetrieb anbieten.
7. Optional sieben tägliche und vier wöchentliche Generationen verwalten.
8. Lockdown lokal sofort aktivieren, Grants widerrufen und Cloud-/Audioarbeit abbrechen.
9. Unlock ausschließlich über Windows Hello erlauben.
10. Eine vollständige Wiederherstellung auf einem sauberen Profil nachweisen.

### Exit-Kriterien

- Falsche Passphrase, beschädigtes Archiv oder unterbrochener Restore verändert den aktiven Zustand nicht.
- Lockdown überlebt App- und Windows-Neustart.
- Restore erzeugt neue lokale Schlüssel und fordert Cloudsecrets erneut an.

## Epic 10 – Sicherheits-, Qualitäts- und Performance-Härtung

### Pflichtprüfungen

- Unit-, Integrations-, Contract-, End-to-End-, Recovery- und Regressionstests
- RLS-Matrix mit zwei getrennten Testidentitäten
- Prompt-Injection- und manipulierte-Modellantwort-Tests
- Pfad-, Symlink-, Reparse-Point- und TOCTOU-Tests
- Token-, Session-, Grant- und Geräte-Replay-Tests
- Datenbank-, Audit-, Backup- und Sync-Manipulationstests
- Secret Scan, SAST, Dependency-/CVE-Scan, SBOM und Lizenzprüfung
- Accessibility-, High-DPI-, Reduced-Motion- und Screenreader-Tests

### Provisorische Alpha-Budgets

- Kaltstart bis betriebsbereit: höchstens 8 Sekunden
- lokale UI-Reaktion: p95 unter 100 Millisekunden
- zehn Sekunden STT: Median höchstens 5 Sekunden
- Leerlauf: höchstens 500 MB RAM
- STT: höchstens 2 GB RAM
- Wiederanlauf nach normalem Prozessabsturz: höchstens 15 Sekunden

### Exit-Kriterien

- Keine offenen Critical- oder High-Sicherheitsbefunde.
- Alle Pflichtprüfungen sind grün und nicht übersprungen.
- Vollständiges Evidence Bundle und aktuelle Traceability-Matrix liegen vor.

## Epic 11 – Signierte private Alpha und Baseline

### Arbeitsschritte

1. Reproduzierbaren Release-Build erzeugen.
2. Selbstsigniertes Alpha-Zertifikat nur auf dem Ziel-PC als vertrauenswürdig installieren.
3. Privaten Signierschlüssel nicht exportierbar im Benutzerzertifikatspeicher halten.
4. MSIX signieren und SHA-256-Prüfsumme dokumentieren.
5. Release Notes, SBOM, bekannte Grenzen und Restore-/Rollback-Anleitung beilegen.
6. Clean Install, Upgrade, Rollback und Deinstallation validieren.
7. Nach Installation vollständigen Smoke-Test ausführen.
8. Sieben Tage private Alpha ohne Critical-/High-Incident oder Datenverlust beobachten.

### Exit-Kriterien

- Artefakte entsprechen exakt dem freigegebenen Commit.
- Signatur, Prüfsumme, Installation, Upgrade, Restore und Lockdown sind nachgewiesen.
- Nutzer erteilt die finale Alpha-Freigabe.

## 7. Milestone-1-Gesamtabnahme

Milestone 1 ist erst abgeschlossen, wenn folgende Benutzerabläufe auf dem Ziel-PC nachweislich funktionieren:

1. JARVIS installieren, starten und ohne Cloud lokal bedienen.
2. Textnachricht freigeben, Gemini-Antwort streamen und bei Bedarf abbrechen.
3. Push-to-Talk verwenden, Transkript prüfen und Antwort anhören.
4. Automatische Erinnerung entsprechend dem gewählten Modus erzeugen, prüfen und löschen.
5. Freigegebene Projektdatei sichtbar als Chatkontext verwenden.
6. Offline arbeiten und später ausschließlich verschlüsselte Änderungen synchronisieren.
7. Lockdown sofort aktivieren und nur per Windows Hello beenden.
8. Verschlüsseltes Backup erstellen, prüfen und auf sauberem Profil wiederherstellen.
9. Gespräch und Memory löschen, ohne rekonstruierbaren Inhalt im Audit zu hinterlassen.
10. Signiertes Upgrade sowie dokumentierten Rollback erfolgreich durchführen.

Kein einzelnes Epic und kein Gesamtmilestone gilt ohne die zugehörigen Tests, Dokumentation, Security-Nachweise und Abnahmebelege als Done.
