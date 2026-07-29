# ADR-M1-007 – Supabase als E2EE-Synchronisationsspeicher

Status: Vorgeschlagen  
Datum: 2026-07-20  
Gültiges Projekt: `Jarvis_Assistant` (`xnoiazfiofnhvgxgkpgs`)  
Region: `eu-central-1`

## Kontext

Milestone 1 soll Supabase enthalten, ohne Local-first, Offlinebetrieb, Windows-basierte Benutzerkontrolle oder die Vertraulichkeit persönlicher Daten aufzugeben. Das bereits vorhandene Supabase-Projekt mit AngelPilot- und Wemmby-Daten ist ausdrücklich außerhalb des JARVIS-Scopes und darf nicht gelesen, getestet, migriert oder verändert werden.

FastAPI bleibt das lokale operative Backend. SQLite bleibt die lokale Quelle der Wahrheit. Supabase soll ausschließlich verschlüsselte Synchronisationsdaten speichern.

## Entscheidung

### 1. Harte Projektgrenze

- Produktionszugriffe sind ausschließlich für Project Ref `xnoiazfiofnhvgxgkpgs` erlaubt.
- Konfiguration, Deployment und Migration prüfen Project Ref, Host und Region vor jeder Aktion.
- Jede Abweichung führt vor dem ersten Schreibzugriff zu einem Abbruch.
- CI verwendet eine lokale oder ausdrücklich getrennte Testinstanz und besitzt keine Management- oder Produktionssecrets.
- AngelPilot, Wemmby und andere Projekte werden nicht als Test- oder Fallbackziele verwendet.

### 2. Autoritätsgrenzen

```text
WinUI
-> lokales Policy Gateway
-> FastAPI
-> Supabase-Adapter
-> Supabase Auth/Data API
```

- WinUI kommuniziert nie direkt mit Supabase.
- Supabase enthält keine JARVIS-Geschäftslogik.
- Ein Supabase-Ausfall beeinträchtigt nur Sync, nicht lokalen Chat, lokale Memory oder lokale Verwaltung.
- Jede Sync-Ausführung benötigt eine eigene, an ein sichtbares Manifest gebundene Freigabe.

### 3. Technische Cloudidentität

- Das Windows-Konto bleibt die einzige menschliche Identität.
- Beim erstmaligen Aktivieren von Sync erzeugt FastAPI über Supabase Anonymous Auth eine pseudonyme technische Identität für genau diese Installation.
- Es gibt keine zusätzliche sichtbare Anmeldung, keine E-Mail und kein JARVIS-Passwort.
- Der Publishable Key ist zentral konfiguriert; Legacy-`anon`, `service_role` und Secret Keys sind im Client verboten.
- Access Tokens verbleiben nur im Arbeitsspeicher.
- Refresh Tokens werden ausschließlich im Windows Credential Manager gespeichert.
- Die Zuordnung zwischen Windows-SID, Installation und `auth.uid()` wird lokal geschützt gespeichert.
- Nach Verlust der Installation erfolgt Recovery über das portable JARVIS-Backup und eine neue technische Identität; Tokens werden nicht gesichert oder übertragen.

### 4. Minimales Cloudschema

JARVIS verwendet ein eigenes exponiertes Schema `jarvis_api`. Interne, nicht exponierte Objekte dürfen in `jarvis_private` liegen. `public` enthält keine JARVIS-Anwendungstabellen.

Der erste Slice enthält nur:

- `devices`: unveränderliche Geräte-/Installationsregistrierung mit Besitzer-ID und öffentlichen Geräteinformationen
- `device_revocations`: append-only Widerrufe
- `sync_records`: append-only verschlüsselte Objekt-Revisionen
- `sync_tombstones`: nicht rückrechenbare Löschmarker

Zulässige synchronisierte Objektarten sind zunächst:

- gespeicherte Conversations
- gespeicherte Messages
- bestätigte Memories und Memory-Versionen
- ausgewählte nicht geheime Einstellungen

Nicht synchronisiert werden:

- API-Schlüssel, Tokens und Credentials
- Audioaufnahmen
- Betriebslogs
- vollständige Auditdatensätze
- Projektdateien und Projektpfade
- Freigabe- und Execution-Grant-Tokens
- Modellartefakte oder Caches

### 5. Ende-zu-Ende-Verschlüsselung

- FastAPI verschlüsselt vor jeder Übertragung und entschlüsselt erst nach dem Download.
- Ein separater zufälliger 256-Bit-Sync-Root-Key wird DPAPI-geschützt lokal gespeichert.
- Inhalte werden mit AES-256-GCM verschlüsselt.
- Jeder Datensatz verwendet unter seinem Schlüssel einen eindeutigen zufälligen 96-Bit-Nonce.
- AAD bindet Protokollversion, Supabase-User-ID, Objekttyp, Objekt-ID, Revision, Schema-Version und Schlüsselversion.
- Supabase erhält ausschließlich Ciphertext, Nonce, Auth-Tag und minimierte Synchronisationsmetadaten.
- Memory- und Chattext, Titel, Projektbezeichnungen und semantische Inhalte werden niemals serverseitig im Klartext gespeichert oder indiziert.
- Manipulierte Ciphertexte, Tags, Nonces, AAD oder unbekannte Versionen werden vor lokaler Anwendung verworfen.

### 6. RLS und Datenbankrechte

Für jede exponierte Tabelle gelten gleichzeitig:

- `ENABLE ROW LEVEL SECURITY`
- `FORCE ROW LEVEL SECURITY`
- widerrufene Default Privileges
- keine Rechte und keine Policies für `anon`
- ausschließlich explizite Minimalrechte für `authenticated`
- Eigentumsbindung über `(select auth.uid()) = user_id`
- `INSERT` ausschließlich mit `WITH CHECK`
- falls Updates später nötig werden: immer `USING` und `WITH CHECK`
- Geräteoperationen nur für ein aktives, nicht widerrufenes Gerät desselben Besitzers
- keine Autorisierung über `user_metadata`
- kein `auth.role()`
- keine exponierte `SECURITY DEFINER`-Funktion
- Views nur mit `security_invoker = true`; im ersten Slice werden keine Views benötigt
- Indizes beginnen bei RLS- und Cursorabfragen mit `user_id`

`sync_records`, `device_revocations` und Tombstones werden durch Clients nicht aktualisiert. Neue Zustände sind neue Revisionen. Inhaltliche Löschung legt zuerst einen Tombstone an und entfernt anschließend die zugehörigen alten Ciphertexte über einen ausdrücklich freigegebenen, getesteten Bereinigungspfad.

### 7. Synchronisationsablauf

1. Lokale Änderung atomar in SQLite und lokaler Outbox speichern.
2. Sichtbares Sync-Manifest mit Zielprojekt, Objektarten, Anzahl, Größe und Cursor erzeugen.
3. Manifest durch Policy Gateway prüfen und exakt freigeben.
4. Nutzdaten lokal verschlüsseln.
5. Idempotent mit eindeutiger Operations-ID hochladen.
6. Serverergebnis validieren und lokalen Cursor erst danach fortschreiben.
7. Downloads authentifizieren, entschlüsseln und schema-validieren.
8. Konflikte sichtbar machen; kein stilles Last-write-wins.
9. Lockdown bricht Sync ab, widerruft die lokale Freigabe und entfernt aktive Cloudtokens aus dem Arbeitsspeicher.

Unbeaufsichtigter Hintergrund-Sync ist in Milestone 1 nicht vorgesehen.

## Sicherheitsverifikation

Vor der ersten Produktionsmigration müssen automatisierte Tests nachweisen:

1. `anon` kann keine JARVIS-Zeile lesen oder schreiben.
2. Authentifizierter Nutzer A kann keine Zeile von Nutzer B lesen, einfügen, ändern oder löschen.
3. Eine manipulierte `user_id` scheitert an `WITH CHECK`.
4. Ein widerrufenes Gerät kann keine neue Revision schreiben.
5. `UPDATE` auf append-only Tabellen ist nicht gewährt.
6. Doppelte Operations-IDs erzeugen keine Duplikate.
7. RLS- und Cursorabfragen verwenden die vorgesehenen Indizes.
8. Supabase Advisors melden keinen ungeklärten Security-Befund.
9. Netzwerk-, Datenbank- und Log-Canaries finden keinen Chat- oder Memory-Klartext.
10. Falscher Project Ref oder Host bricht vor dem Schreibzugriff ab.

## Konsequenzen

### Positiv

- Das bestehende Supabase-Projekt bleibt vollständig isoliert.
- RLS begrenzt jede technische Identität auf eigene Zeilen.
- Supabase kann persönliche Inhalte nicht lesen.
- JARVIS bleibt ohne Netzwerk nutzbar.
- Spätere Android-/Multi-Device-Unterstützung kann auf denselben Repository- und Sync-Verträgen aufbauen.

### Einschränkungen

- Anonymous Auth ist nach Verlust der Installation nicht selbständig wiederherstellbar.
- M1 benötigt deshalb weiterhin ein geprüftes portables Backup.
- Serverseitige Suche, RAG und Auswertung verschlüsselter Inhalte sind nicht möglich.
- Sync ist zunächst bewusst manuell und sichtbar.

## Nicht entschieden

- Hintergrund-Sync, Android-Pairing und Multi-Device-Key-Sharing
- serverseitige Realtime-Verarbeitung
- RAG, Embeddings oder semantische Cloudsuche
- öffentliches Account-Recovery

Diese Punkte benötigen spätere eigene ADRs und erweitern Milestone 1 nicht.
