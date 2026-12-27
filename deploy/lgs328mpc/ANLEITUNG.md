# Linksys LGS328MPC in UniFi anzeigen

Nur Anzeige: Am Switch wird nichts verändert. VLANs, Ports und PoE stellst du
weiter in der Linksys-Oberfläche ein.

## 1. SNMP am Linksys einschalten
SNMP aktivieren und eine Community mit **nur Lesezugriff** anlegen (eigener Name,
nicht `public`). Wenn möglich, auf die IP deines Docker-Servers beschränken. Danach die
Konfiguration im Switch speichern.

## 2. Auf dem Docker-Server
```sh
git clone https://github.com/matzZz/switch-inform-bridge-linksys.git
cd switch-inform-bridge-linksys/deploy/lgs328mpc
cp .env.example .env && chmod 600 .env
nano .env                  # SNMP-Community eintragen
nano config/config.toml    # Zeilen mit ANPASSEN
docker compose build
```
Optional: Für Watt pro Port, CPU, Speicher und Temperatur in der `.env` zusätzlich einen
Web-Benutzer des Switches eintragen, der **nur lesen** darf. Die Anmeldung läuft
unverschlüsselt (HTTP), also nur im eigenen Netz verwenden.

## 3. Erst nur lesen (UniFi wird noch nicht kontaktiert)
```sh
docker compose run --rm switch-inform-bridge --config /config/config.toml read-once
```
Es muss `"ok": true` erscheinen. Vergleiche `up` und `speed_mbps` mit den
tatsächlich belegten Ports. Stimmt die Zuordnung nicht, hier aufhören.

## 4. Starten und übernehmen
```sh
docker compose up -d
docker compose logs -f
```
In UniFi erscheint nach etwa einer Minute ein **USW Pro HD 24 PoE**: "Adopt" klicken.
Meldungen `HTTP 404` vor der Übernahme sind normal.

## Wieder entfernen
Gerät in UniFi entfernen ("Forget"), dann `docker compose down -v`.
