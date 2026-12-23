# IPSymconAdGuardHome

[![IPS-Version](https://img.shields.io/badge/Symcon_Version-8.2+-red.svg)](https://www.symcon.de/service/dokumentation/entwicklerbereich/sdk-tools/sdk-php/)
![Code](https://img.shields.io/badge/Code-PHP-blue.svg)
[![License](https://img.shields.io/badge/License-CC%20BY--NC--SA%204.0-green.svg)](https://creativecommons.org/licenses/by-nc-sa/4.0/)

## Dokumentation

**Inhaltsverzeichnis**

1. [Funktionsumfang](#1-funktionsumfang)
2. [Voraussetzungen](#2-voraussetzungen)
3. [Installation](#3-installation)
4. [Funktionsreferenz](#4-funktionsreferenz)
5. [Konfiguration](#5-konfiguration)
6. [Anhang](#6-anhang)
7. [Versions-Historie](#7-versions-historie)

## 1. Funktionsumfang

Mittels dieses Moduls kann man den Werbeblocker [AdGuradHome](https://adguard.com/de/adguard-home/overview.html) in IP-Symcon einbinden.<br>
Das umfasst:
- Aktivieren/Deaktivierne des Schutzes
- Anzeige einiger wichtiger Variablen

Siehe auch [hier](https://github.com/AdguardTeam/AdGuardHome).

## 2. Voraussetzungen

- Symcon ab Version 8.2
- Instanz vom AdGuard Home

Hinweis: Die Statusvariablen werden ausschließlich vom Modul beschrieben; ein `SetValue()` aus eigenen Skripten auf diese Variablen ist nicht möglich (ab Version 2.0).

## 3. Installation

### a. Installation des Moduls

Im [Module Store](https://www.symcon.de/service/dokumentation/komponenten/verwaltungskonsole/module-store/) ist das Modul unter dem Suchbegriff *AdGuard Home* zu finden.<br>
Alternativ kann das Modul über [Module Control](https://www.symcon.de/service/dokumentation/modulreferenz/module-control/) unter Angabe der URL `https://github.com/demel42/IPSymcomAdGuardHome` installiert werden.

### b. Einrichtung in IPS

## 4. Funktionsreferenz

alle Funktionen sind über _RequestAction_ der jew. Variablen ansteuerbar

`AdGuardHome_SwitchEnableProtection(int $InstanzID, bool $mode)`
Aktiviert/deaktiviert den Schutz; liefert _true_ bei Erfolg, sonst _false_.

## 5. Konfiguration

### IPSymcomAdGuardHome

#### Properties

| Eigenschaft               | Typ      | Standardwert | Beschreibung |
| :------------------------ | :------  | :----------- | :----------- |
| Instanz deaktivieren      | boolean  | false        | Instanz temporär deaktivieren |
|                           |          |              | |
| Host                      | string   |              | Hostname/IP-Adresse der AdGuardHome-Instanz |
| HTTPS benutzen            | boolean  | false        | HTTPS benutzen |
|                           |          |              | |
| Benutzer                  | string   |              | AdGuard-Benutzer mit entsprechender Berechtigung |
| Passwort                  | string   |              | zugehöriges Passwort; verdeckt, mit _einblenden_ lesbar |
|                           |          |              | |
| Aktualisierungsintervall  | integer  | 60           | Intervall in Sekunden |
|                           |          |              | |
| Darstellungen statt Variablenprofilen verwenden | boolean | _[1]_ | ab Symcon 9.0 _[1]_ |
|                           |          |              | |
| Protokollierung und Debug |          |              | Panel: _Geheimnisse im Debug anzeigen_: Passwort und Schlüssel in Adressen von Filterlisten erscheinen im Debug normalerweise maskiert (`***`); hiermit für eine wählbare Dauer im Klartext; außerdem die Schaltflächen _Modul-Informationen_ und _Ressourcenverbrauch_ |

_[1]_: Darstellungen statt Variablenprofilen<br>
Variablen erhalten statt der Variablenprofile eine Darstellung (_Wertanzeige_), ebenso die Variablen mit Standardprofilen (`~Switch` als _Schalter_, `~UnixTimestamp` als _Datum/Uhrzeit_).
Bei Darstellungen legt das Modul keine Variablenprofile an; vorhandene bleiben erhalten und lassen sich im Experten-Bereich mit „Nicht mehr benutzte Variablenprofile löschen“ entfernen (nur Profile, die keine Variable mehr verwendet; Verwendung z. B. in Skripten wird nicht geprüft).
Voreinstellung: bei einer neu angelegten Instanz Darstellungen, bei bestehenden Instanzen weiterhin Variablenprofile. Eine eigene Darstellung bzw. ein eigenes Profil an einer Variable hat Vorrang.

#### Aktionen

| Bezeichnung                | Beschreibung |
| :------------------------- | :----------- |
| Aktualisiere Status        | Daten abrufen |
| Experten-Bereich           | Variablenprofile erneut einrichten bzw. nicht mehr benutzte löschen |

### Variablenprofile

Es werden folgende Variablenprofile angelegt (nur ohne Darstellungen, s. _[1]_):
* Float<br>
AdGuardHome.ms,
AdGuardHome.Rate

## 6. Anhang

### GUIDs
- Modul: `{F411A1B4-EE35-BCF6-41A3-0B6247381842}`
- Instanzen:
  - AdGuardHome: `{FE7566FC-ECA0-78E8-5114-C4C217231642}`
- Nachrichten:

### Quellen

## 7. Versions-Historie

Siehe [CHANGELOG.md](CHANGELOG.md).
