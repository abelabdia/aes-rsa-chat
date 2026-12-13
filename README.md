# AES + RSA Secure Chat

Peer-to-peer encrypted chat app for **Android** and **Windows**, built with **Flet** (`0.28.3`) and a custom pure-Python cryptography core (AES-CBC + HMAC-SHA256 and RSA-OAEP). Works directly over a local Wi-Fi network or an Android hotspot — no central server required.

> **Prototype notice:** This project implements custom AES/RSA cryptography for learning and experimentation (`crypto_lib.py`). It is **not** audited or hardened for production security (e.g., side-channel/timing attacks).

## Download

Prebuilt binaries are available on the [Releases page](https://github.com/abelabdia/aes-rsa-chat/releases/latest):

- **Android (`.apk`):** Download the latest APK (e.g. `AES-0.5.7.apk`) from [Releases](https://github.com/abelabdia/aes-rsa-chat/releases/latest) and install it on your device (requires Android 6.0 / API 23+).
- **Windows:** Download the latest Windows release archive from [Releases](https://github.com/abelabdia/aes-rsa-chat/releases/latest), extract it, and run the app.

## Features

- **Hybrid encryption:** RSA-OAEP key exchange (`P` / `S` frames) wraps an AES-128 / 192 / 256 session key used for Encrypt-then-MAC (`AES-CBC` + `HMAC-SHA256`).
- **Device identity & safety number:** Long-term RSA device identity keys (stored locally under `storage/`) sign the session key exchange (`K` frame) so both sides can compare a safety number to rule out a man-in-the-middle.
- **Connection requests:** Always-listening host (`Listener`) receives incoming join requests (`R`) with display names (`N`) and lets the user accept (`Y`) or decline (`D`).
- **Rich encrypted media:** Send and receive encrypted **text** (`M`), **images** (`I`), and **voice recordings** (`V`, AAC-LC `.m4a` via `flet-audio-recorder` and `flet-audio`).
- **Tamper simulation & key epochs:** Key epochs keep in-flight messages decryptable during rekeys. A simulated bit-flip attack triggers HMAC failure (`A`) and steps up the AES key size (`128 → 192 → 256`).
- **Local network discovery:** UDP host discovery (`discover_hosts`) helps find waiting hosts on the same LAN or hotspot.
- **Background & notifications:**
  - **Android:** Local Flet extension (`extensions/flet_bg`) provides a foreground keep-alive service and message notifications.
  - **Windows:** Native `ctypes` system-tray icon and toast notifications (`desktop_notify.py`).
- **Benchmark tab:** Built-in timing comparison for AES-128/192/256 (and optional RSA key generation/encryption/decryption).

## Project Structure

| Path | Description |
| --- | --- |
| `main.py` | Main Flet UI (Android APK & Windows desktop) |
| `secure_node.py` | TCP networking, framing protocol, identity proofs, and discovery |
| `crypto_lib.py` | Pure-Python AES-128/192/256 (CBC, T-table optimized) and RSA-OAEP |
| `desktop_notify.py` | Native Windows tray icon & toast notifications (`ctypes`) |
| `extensions/flet_bg/` | Local Flet extension for Android foreground service & notifications |
| `pyproject.toml` | Flet build config, pinned versions (`flet==0.28.3`, audio plugins), and Android overrides |
| `AES.spec` | PyInstaller spec for Windows packaging |
| `assets/`, `tools/` | App logos, icons, and icon-generation scripts |
| `chat_app.py`, `chat_cli.py`, `AES.py` | Older/alternate Tkinter, CLI, and standalone reference scripts |

## Running Locally

```powershell
# Run the Flet app on desktop
python main.py

# Or run the CLI client
python chat_cli.py host
python chat_cli.py join <HOST_IP>
```

## Building the Android APK

Pinned dependencies and Android settings (including `min_sdk_version = 23`, microphone permission, and `record` dependency overrides) are defined in `pyproject.toml`:

```powershell
flet build apk
```

> **Networking note:** Both devices need to be able to reach each other directly over TCP (default port `5000`). If your Wi-Fi router or mobile hotspot enforces **AP/Client Isolation** (common on public Wi-Fi and iPhone hotspots), connect one Android phone to the other Android phone’s Wi-Fi hotspot instead.
