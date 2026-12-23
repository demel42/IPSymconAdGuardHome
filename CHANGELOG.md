# Versions-Historie

- 2.0.1 @ 23.12.2026 15:43
  - Neu: Passwort im Formular verdeckt, mit _einblenden_ lesbar
  - Änderung: Schaltflächen _Modul-Informationen_ und _Ressourcenverbrauch_ nur noch im Panel „Protokollierung und Debug“
  - interne Änderungen
    - `curl_close()` entfernt (ohne Wirkung seit PHP 8.0)
    - Übersetzungsdateien: eindeutige Gliederungs-Marker (gültiges JSON)
  - update submodule CommonStubs
    - Panel „Protokollierung und Debug“ mit Modul-Informationen/Ressourcenverbrauch, verdeckte Felder mit _einblenden_, Zuordnung des WebHooks prüfbar, Datenfluss-Helfer, Listen im Formular (Referenzen, Ressourcenverbrauch) 5 bis 20 Zeilen hoch

- 2.0 @ 19.12.2026 14:17
  - Änderung: Umstellung auf die Basisklasse `IPSModuleStrict`
    - die Statusvariablen sind schreibgeschützt, `SetValue()` aus eigenen Skripten ist nicht mehr möglich
  - Änderung: Mindestversion Symcon 8.2
  - interne Änderungen
  - update submodule CommonStubs
    - Unterstützung von `IPSModuleStrict`

- 1.11 @ 18.12.2026 15:01
  - Neu: optional Darstellungen statt Variablenprofilen (ab Symcon 9.0; Voreinstellung bei neuen Instanzen); bei Darstellungen werden keine Variablenprofile mehr angelegt, nicht mehr benutzte lassen sich im Experten-Bereich löschen
  - Änderung: Konfigurationsformular: Panel „Protokollierung und Debug“ (Geheimnisse unmaskiert im Debug), Modul-Informationen und Ressourcenverbrauch im Experten-Bereich, Version in der Kopfzeile
  - Änderung: Variablenprofile werden erst beim Übernehmen der Konfiguration angelegt
  - Änderung: Mindestversion Symcon 8.0
  - Änderung: Voreinstellung „Darstellungen statt Variablenprofilen“ jetzt über `Migrate()`: bestehende Instanzen behalten beim Update verlässlich die Variablenprofile, neue Instanzen erhalten Darstellungen
  - update submodule CommonStubs
    - Darstellungen statt Variablenprofilen
    - Formular: Panel „Protokollierung und Debug“, Modul-Informationen als Dialog und auch im Debug
    - Darstellungen: negative Werte in roter Schrift (nicht bei dBm), Wertanzeige mit Abstufung der Einheit bzw. als Dauer
    - Prüfung von Werten gegen die Profil-Definition auch ohne angelegtes Variablenprofil
    - ApiCallCollect(): wechselnde Zahlen im Fehlertext von curl vereinheitlicht
    - Darstellungen: Hilfsfunktion für eine Datenrate mit Abstufung der Einheit
    - bestehende Instanzen behalten beim Update die Variablenprofile (über `Migrate()`)

- 1.10 @ 07.12.2026 10:49
  - Änderung: Geheimnisse (z. B. Schlüssel in Adressen von Filterlisten) werden im Debug maskiert; im Panel „Information“ lassen sie sich für eine begrenzte Zeit einblenden
  - update submodule CommonStubs
    - MaskSecrets(), optional unmaskierte Ausgabe im Panel „Information“
    - GetOAuthState(), CheckOAuthState(), ClearOAuthState(), UnregisterOAuth()
    - Fix UnregisterHook()

- 1.9 @ 30.11.2026 07:50
  - Fix: Update-Intervall beim Systemstart nur noch bei aktiver Instanz gesetzt (nicht bei deaktivierter oder fehlerhaft konfigurierter)
  - Fix: leere oder ungültige Antworten von AdGuard Home setzen die Werte nicht mehr auf 0, sondern den Status "ungültige Daten"
  - Fix: Absicherung gegen fehlende Felder bei Filtern und leere Statistik-Daten
  - Änderung: Versions-Historie aus README.md nach CHANGELOG.md verschoben
  - interne Änderungen
    - GitHub-Action (Style-Check) entfernt
  - update submodule CommonStubs
    - GetArrayElem() korrigiert
    - GitHub-Action und Submodul .style entfernt

- 1.8 @ 09.05.2026 11:36
  - Fix: Änderung von deprecated php code
  - update submodule CommonStubs

- 1.7 @ 27.03.2026 09:02
  - Änderung: Anpassung an IPS 9
  - update submodule CommonStubs

- 1.6 @ 03.09.2025 16:55
  - Fix: Angabe zum "vendor" fehlte

- 1.5 @ 02.01.2025 14:28
  - Fix: Link zur Dokumentation korrigiert
  - interne Änderung
  - update submodule CommonStubs

- 1.4 @ 29.01.2024 11:49
  - Fix: Absicherung von UC_FindReferences()

- 1.3 @ 03.11.2023 11:06
  - Neu: Ermittlung von Speicherbedarf und Laufzeit (aktuell und für 31 Tage) und Anzeige im Panel "Information"
  - update submodule CommonStubs

- 1.2 @ 04.07.2023 14:40
  - Vorbereitung auf IPS 7 / PHP 8.2
  - update submodule CommonStubs
    - Absicherung bei Zugriff auf Objekte und Inhalte

- 1.1.1 @ 07.10.2022 13:59
  - update submodule CommonStubs
    Fix: Update-Prüfung wieder funktionsfähig

- 1.1 @ 14.07.2022 17:48
  - Fix: Division durch Null (vorzugsweise um 0 Uhr)

- 1.0 @ 12.07.2022 18:09
  - Initiale Version
