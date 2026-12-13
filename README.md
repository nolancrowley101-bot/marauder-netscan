# Marauder NetScan

A Flipper Zero app that drives the **ESP32 Marauder** firmware on the Flipper WiFi dev board over UART to join a WiFi network, discover hosts, and run TCP port scans. Results are saved to the SD card.

> **Not nmap.** nmap can't run on an ESP32. This app uses Marauder's built-in ping scan, ARP scan and port scan, so there is no service/version detection or OS fingerprinting.

> **Authorised use only.** Only scan networks you own or have explicit permission to test.

## Flow

1. **Scan WiFi networks** (`scanall` / `list -a`). Press Back to stop scanning.
2. Pick a network and enter its password (leave empty for open networks; passwords containing spaces are not supported by the Marauder CLI).
3. Choose **Ping scan** or **ARP scan** for host discovery. Press Back to stop and list the hosts found.
4. Pick one host, or **ALL hosts**, for a full TCP port scan (`portscan -a -t N`). Press Back to stop.

Reports are written to `/ext/apps_data/marauder_netscan/<ssid>_<YYYYMMDD>_<HHMMSS>.txt`.

## Requirements

- Flipper Zero (official firmware 1.x; built against API 88.2)
- Flipper WiFi dev board flashed with [ESP32 Marauder](https://github.com/justcallmekoko/ESP32Marauder) (Flipper variant)
- SD card

The app uses the GPIO header UART (pins 13/14, 115200 baud) and enables 5V on the header to power the board. Close other apps that use these pins first.

## Build

Uses [ufbt](https://github.com/flipperdevices/flipperzero-ufbt):

```
pip install ufbt
ufbt
```

The `.fap` is written to `dist/marauder_netscan.fap`. Copy it to `SD:/apps/GPIO/`, or run `ufbt launch` with the Flipper connected.

## Status and limitations

- Early version, compile-tested only so far. Hardware reports and fixes welcome.
- Marauder prints no "scan finished" marker over serial, so scans run until you press Back (the port scan log notes when it passes port 65000).
- Output parsing follows the current Marauder source. Firmware versions that word their output differently may need parser tweaks in `netscan.c`.

## License

MIT, see [LICENSE](LICENSE).
