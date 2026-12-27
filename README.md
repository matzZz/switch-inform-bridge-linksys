# switch-inform-bridge-linksys

**Shows a Linksys LGS328MPC in UniFi Network. Read-only: nothing is changed on the switch.**

This is a modified version of [JohanDevl/switch-inform-bridge](https://github.com/JohanDevl/switch-inform-bridge) (based on v0.1.1).
The original speaks the UniFi *inform* protocol on behalf of NETGEAR Plus switches.
This version adds a driver for the Linksys LGS328MPC.

🇩🇪 Deutsche Anleitung: [deploy/lgs328mpc/ANLEITUNG.md](deploy/lgs328mpc/ANLEITUNG.md)

> Not affiliated with Ubiquiti, Linksys or NETGEAR. The names are trademarks of
> their owners and only describe compatibility.

## What UniFi shows

| Data | Source |
|---|---|
| Link, speed and traffic of all 28 ports | SNMPv2c |
| Packet, multicast, broadcast, error and drop counters | SNMPv2c |
| Which device is on which port (MAC address table) | SNMPv2c |
| PoE on/off per port | SNMPv2c |
| PoE watts per port, CPU, memory, temperature | web API of the switch, optional |

The switch appears as a UniFi model with the same port layout (USW Pro HD 24 PoE).

## Limits

* **Display only.** VLANs, port settings, PoE and firmware set in UniFi are not applied.
* Tested on **one** LGS328MPC. Other Linksys models are untested and may not work.
* The bridge logs `this model is UNTESTED with this bridge` at start. This is expected.
* SNMPv2c and the web login are **not encrypted**. Use the bridge only in your own
  trusted network, with a read-only community and a read-only web user.
* No ports need to be opened, and it must not be exposed to the internet.
* There are no ready-made images. You build the image yourself.

## Quick start

1. On the switch: enable SNMP and create a **read-only** community with its own name
   (not `public`), if possible limited to the IP of your Docker host.
2. On the Docker host:

   ```sh
   git clone https://github.com/matzZz/switch-inform-bridge-linksys.git
   cd switch-inform-bridge-linksys/deploy/lgs328mpc
   cp .env.example .env && chmod 600 .env
   nano .env                  # SNMP community, optional web user
   nano config/config.toml    # lines marked ANPASSEN (= adjust)
   docker compose build
   ```

3. Test reading first. UniFi is not contacted yet:

   ```sh
   docker compose run --rm switch-inform-bridge --config /config/config.toml read-once
   ```

   It must print `"ok": true`, and the ports must match reality. If not, stop here.
4. Start it with `docker compose up -d` and click **Adopt** in UniFi.

`HTTP 404` messages before the adoption are normal. All configuration options are
described in [README.upstream.md](README.upstream.md#configuration).

**Never publish your `.env` or your filled-in `config.toml`.**

## Tests

```sh
cargo test --workspace --locked
```

## Credits and license

The bridge, the inform protocol part and the NETGEAR driver are the work of
[Johan Devlaminck](https://github.com/JohanDevl/switch-inform-bridge) and the projects
[credited there](README.upstream.md#credits). The Linksys driver was written with the
help of Claude (Anthropic).

[MIT](LICENSE) © 2026 Johan Devlaminck.
