# PVE Cloud Appliance 2.0

Zentrale Verwaltung für Proxmox-VE-Hosts und -Cluster nach dem Vorbild der vCenter Server
Appliance – als **Docker-Container**: Self-Service-Oberfläche, eigenes Single Sign-on mit 2FA,
Inventar über mehrere Hosts/Cluster, Platzierungsempfehlung, Migration zwischen Hosts, Mandanten.

**C-Infrastruktur** ist der Fork von `c-cloud` mit direkter **pfSense-Anbindung**: Regeln,
Portweiterleitungen, DHCP und DNS der Firewall neben den Instanzen verwalten ([Einrichtung](#pfsense)).

Von außen wird **nur die IP-Adresse** vergeben – durch den Container-Host. Alle weiteren
Einstellungen (Administrator, Name, Zertifikat, erster Proxmox-VE-Host) nimmt der
**Einrichtungsassistent der Weboberfläche** beim ersten Start auf. Er läuft nur ein einziges Mal.

## Bereitstellen

### A) Auf einem Proxmox-VE-Host – Docker-Host wird mit angelegt

```sh
git clone git@github.com:blackefect/C-Infrastruktur.git && cd C-Infrastruktur
deploy/create-docker-host.sh --ip 172.20.40.252/24 --gw 172.20.40.1
```

Das Skript legt einen unprivilegierten Debian-13-Container mit Docker an (768 MiB RAM, 8 GiB,
`nesting`/`keyctl`), überträgt den Code, baut das Image und startet die Appliance. Die Adresse des
Containers ist die Adresse der Appliance. Optionen: `--help`.

### B) Auf einem vorhandenen Docker-Host

Voraussetzungen: Docker mit Compose (Debian: `apt install docker.io docker-cli docker-buildx docker-compose`).

```sh
git clone git@github.com:blackefect/C-Infrastruktur.git && cd C-Infrastruktur
./deploy.sh
```

oder ohne Klon direkt aus dem privaten Repository (Fine-grained Token mit „Contents: Read-only“
für nur dieses Repository, abgelegt mit `install -m 0600 /dev/stdin /root/.github-token`):

```sh
curl -fsSL -H "Authorization: Bearer $(cat /root/.github-token)" \
  https://raw.githubusercontent.com/blackefect/C-Infrastruktur/main/deploy.sh \
  | bash -s -- --token-file /root/.github-token
```

`deploy.sh` baut das Image `pve-cloud-appliance:<version>`, legt `/opt/pve-cloud/docker-compose.yml`
und `.env` an und startet den Container `pve-cloud` (HTTPS auf Port 443, HTTP 80 leitet auf HTTPS
um, Daten im Volume `pve-cloud-data`). Nur eine bestimmte Adresse des Docker-Hosts verwenden:
`--bind 172.20.40.252`; andere Ports: `--https-port`, `--http-port`. Am Ende zeigt es Adresse,
Zertifikats-Fingerabdruck und den Einrichtungscode.

Ohne Skript geht es auch von Hand:

```sh
docker build -t pve-cloud-appliance .
docker run -d --name pve-cloud --restart unless-stopped -p 443:8443 -p 80:8080 \
  -v pve-cloud-data:/data --read-only --tmpfs /tmp --cap-drop ALL \
  --security-opt no-new-privileges pve-cloud-appliance
docker logs pve-cloud          # Einrichtungscode
```

## Ersteinrichtung

1. `https://<IP-Adresse>/` öffnen und das selbst signierte Zertifikat bestätigen.
2. **Einrichtungscode** eingeben (`docker logs pve-cloud`; er schützt die frische Appliance davor,
   dass jemand anderes im Netz sie zuerst einrichtet) und den ersten Administrator anlegen –
   oder **„Aus Sicherung wiederherstellen“** wählen.
3. Der Assistent fragt nacheinander ab: Name der Appliance · Adressen und Zertifikat (selbst
   signiert für die angegebenen Namen/IPs oder eigenes Zertifikat) · ersten Proxmox-VE-Host oder
   -Cluster (kann übersprungen werden) · Abschluss.

Danach erscheint der Assistent nicht mehr; alle Einstellungen lassen sich unter **Appliance** und
**Hosts & Cluster** ändern.

## Aktualisieren

```sh
cd C-Infrastruktur && git pull && ./deploy.sh --update
```

Das Image wird neu gebaut und der Container neu erstellt; Volume, Benutzer, Hosts und Einstellungen
bleiben erhalten, die Ersteinrichtung läuft nicht erneut.

## Weitere Hosts und Cluster

Oberfläche → **Hosts & Cluster → Host hinzufügen**: Adresse, Zertifikat prüfen, mit `root@pam`
(Passwort, ggf. 2FA) oder einem API-Token anmelden. Das Passwort wird nur für die Einrichtung
verwendet und nicht gespeichert. Ohne Passwort-Eingabe: auf dem Host `deploy/register-host.sh`
ausführen und das ausgegebene Token verwenden. Der Docker-Host muss die Hosts auf Port 8006
erreichen.

Ein Cluster wird als **eine** Verbindung eingetragen; die Appliance kennt alle Knoten und weicht
automatisch auf einen anderen Knoten aus, wenn einer ausfällt. Jeder Host bzw. Cluster kann nur von
einer Appliance verwaltet werden (Kennzeichnung am Dienstkonto, Übernahme ist ausdrücklich möglich).

## Host-Wartung und Instanzordner

Auf der Host-Detailseite startet **Wartungsmodus** eine Drain-Migration. Sie wählen den Zielhost und,
bei Bedarf, den Ziel-Speicher sowie die Ziel-Bridge. Die Appliance verfolgt alle gestarteten Aufgaben;
der Host wird erst nach erfolgreichem Abschluss als wartungsbereit markiert. Während Drain und
Wartungsmodus wird der Host von Platzierungsempfehlungen ausgeschlossen und die Appliance lehnt neue
VMs/Container auf diesem Host ab. Schlägt eine Migration fehl, bleibt der Host gesperrt und die
Fehlerliste wird angezeigt. Nach Behebung kann der Wartungsmodus beendet werden.

Unter **Instanzen** wechselt **Baum** zwischen Tabellen- und Baumansicht. Ordner können beliebig
verschachtelt angelegt werden; Instanzen lassen sich aus der Tabelle oder direkt im Baum zuordnen.
Ordner und Zuordnungen werden pro SSO-Benutzer in der Appliance gespeichert.

## Proxmox Backup Server

Oberfläche → **Backup Server → PBS hinzufügen**: Adresse, Zertifikat prüfen, API-Token des PBS
angeben. Danach zeigt die Appliance Datastores, Sicherungen und Aufgaben, startet Prüfung und
Speicherbereinigung und bindet Datastores als Speicher auf den Hosts ein. Sicherungen lassen sich
so auch auf einem anderen Host oder Cluster wiederherstellen.

## pfSense

Die Appliance spricht mit der REST-API des Community-Pakets
[pfSense-pkg-RESTAPI](https://github.com/pfrest/pfSense-pkg-RESTAPI) (Version 2); pfSense selbst
bringt keine API mit. Das Paket stammt nicht von Netgate und muss **nach jedem Update der pfSense
neu installiert werden**.

1. Auf der pfSense (Diagnostics → Command Prompt oder SSH) das zur eigenen Version passende Paket
   von der [Release-Seite](https://github.com/pfrest/pfSense-pkg-RESTAPI/releases) installieren, z. B.:

   ```sh
   pkg-static add https://github.com/pfrest/pfSense-pkg-RESTAPI/releases/latest/download/pfSense-2.8.1-pkg-RESTAPI.pkg
   ```

2. **System → REST API → Settings**: bei den Anmeldeverfahren „API Key“ erlauben. „Read Only“ darf
   nur eingeschaltet sein, wenn die Appliance nichts ändern soll.
3. **System → REST API → Keys**: Schlüssel erstellen. Er hat die Rechte des Benutzers, der ihn anlegt.
4. Appliance → **pfSense → pfSense hinzufügen**: Adresse eingeben, Fingerabdruck des Zertifikats
   vergleichen, Schlüssel eintragen.

Danach lassen sich verwalten: Regeln (je Schnittstelle und übergreifend, mit Reihenfolge),
Portweiterleitungen, Aliase, DHCP-Server und Reservierungen, DNS-Einträge, Schnittstellen und VLANs
sowie Dienste. Änderungen werden wie in pfSense erst gespeichert und dann über **Jetzt anwenden**
aktiv; VLANs, das Löschen einer Schnittstelle und Dienste wirken sofort.

Bei einer Instanz bietet **Ressourcen → Netzwerkkarte → …** Portweiterleitung, DHCP-Reservierung und
DNS-Eintrag an; Name, MAC- und IP-Adresse sind schon eingetragen.

* Ansehen erfordert `Sys.Audit`, Ändern `Sys.Modify` auf „Gesamt“; Mandanten haben keinen Zugriff.
* Einwahlverbindungen (PPPoE, PPTP, L2TP) kennt die REST-API nicht. Die Appliance sperrt ihre
  Bearbeitung, damit die Zugangsdaten nicht verloren gehen.
* Die Regel, die der Appliance selbst den Zugriff auf die pfSense erlaubt, nicht sperren. Antwortet
  die pfSense nach dem Anwenden nicht mehr, meldet die Appliance das.

## Anmeldung und Berechtigungen (SSO)

* Eigene Benutzer und Gruppen der Appliance, Passwörter mit scrypt, optional TOTP (2FA) mit
  Wiederherstellungscodes.
* Rollen und Berechtigungen auf **Gesamt / Verbindung / Host / Instanz / Speicher / Projekt /
  Netzwerkzone** (Oberfläche → Zugriff (SSO)).
* Die Appliance spiegelt Benutzer, Gruppen, Rollen und Berechtigungen auf jeden verbundenen Host
  (Realm `pvecloud`, Gruppen `sso-*`) und arbeitet dort mit einem Token pro Benutzer. Proxmox VE
  setzt die Berechtigungen also selbst durch, auch für Konsolen.

## Sicherung

* Oberfläche → **Appliance → Sicherung herunterladen**: verschlüsselte Datei (`.pvecbak`) mit der
  kompletten Konfiguration. Wiederherstellen: neuen Container mit leerem Volume starten und im
  Einrichtungsassistenten „Aus Sicherung wiederherstellen“ wählen.
* Zusätzlich das Docker-Volume `pve-cloud-data` bzw. den Docker-Host sichern (z. B. per
  Proxmox-Backup, wenn er ein Proxmox-Gast ist).

Die Instanzen laufen unabhängig von der Appliance weiter; fällt sie aus, sind die Hosts weiter über
ihre eigene Oberfläche (Port 8006) erreichbar.

## Betrieb

| | |
| --- | --- |
| Container | `pve-cloud`, Image `pve-cloud-appliance:<version>` (Alpine, Python 3.13, ~50 MB) |
| Daten | Volume `pve-cloud-data` → `/data` |
| Ports | 443 → 8443 (HTTPS), 80 → 8080 (Weiterleitung) |
| Protokoll | `docker logs pve-cloud` |
| Steuerung | `cd /opt/pve-cloud && docker compose restart \| down \| up -d` |
| Sicherheit | UID 10001, schreibgeschützt, keine Capabilities, `no-new-privileges`, Healthcheck |

## Entwicklung

* `python3 -I tests/run.py` – Unit- und Integrationstests (gegen simulierte Hosts und eine simulierte
  pfSense, ohne Netz)
* Architektur: `ARCHITEKTUR.md`
