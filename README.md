# amaran (Sidus Bluetooth Mesh) for Home Assistant

A Home Assistant integration that controls Aputure amaran lights over their Sidus Bluetooth Mesh, using Home Assistant's own Bluetooth adapter. No bridge, no ESP32 and no cloud at runtime.

Each light shows up as an ordinary Home Assistant light with on/off, brightness and colour temperature, so it works in automations, scenes, dashboards and voice assistants like anything else.

## How it works

amaran lights form a standard Bluetooth Mesh network, and each one also exposes the Mesh Proxy GATT service (`0x1828`). That's how the phone apps talk to them: the phone connects to one light over plain Bluetooth LE, and sends mesh messages it has encrypted itself through that light, which relays them to the rest of the mesh.

This integration does the same thing. It connects to whichever of your lights Home Assistant hears best, encrypts mesh messages with your mesh's network and application keys, and sends the Telink vendor commands (opcode `0x26`) that amaran fixtures use for power, intensity and CCT. If that light loses power it simply connects to another one. It polls each light for its state every 30 seconds, and reads a light back immediately after changing it.

It uses its own mesh address (`0x7F02` by default), so it coexists with the phone apps rather than impersonating them, and it reserves sequence numbers ahead of use so a restart never trips the lights' replay protection.

## Requirements

- Home Assistant 2026.10 or later, with a working Bluetooth adapter (or Bluetooth proxy) that can make connections, within range of at least one of your lights.
- Your lights added to the **amaran** app. Lights that only exist in Sidus Link don't appear in the amaran cloud sync; the amaran app can import them from Sidus Link.
- The lights need power to be controlled. If you currently switch them with smart sockets, leave the sockets on.

## Installation

Via HACS: add `https://github.com/Arachnid/ha-amaran-mesh` as a custom repository (category: Integration), install it and restart Home Assistant.

Manually: copy `custom_components/amaran_mesh` into your Home Assistant `config/custom_components/` folder and restart.

Then go to **Settings → Devices & services → Add integration → amaran (Sidus Bluetooth Mesh)** and sign in with your amaran account. The integration downloads your mesh keys and light list once, the same way the amaran apps do, and stores them in the config entry. Your password is used for that one sign-in and is not stored.

## What's supported

Tested on three amaran P60x panels. The vendor command set is shared across Sidus Mesh fixtures, so other models should work, but only the P60x and P60c have colour temperature ranges in `const.py`; anything else gets a generic 2700-6500 K range until it's added.

| Feature | Supported |
|---|---|
| On/off | yes |
| Brightness | yes (the lights use 0-1000 internally) |
| Colour temperature | yes |
| HSI colour (P60c and other colour fixtures) | not yet; the encoder exists in `mesh.py` |
| Green/magenta | read, but not exposed |
| Effects, presets, gels | no |
| Adding new lights | remove and re-add the integration to re-sync |

One practical caveat: a light that a phone app is currently connected to stops advertising its proxy service, so Home Assistant can't use it as the relay. With several lights that rarely matters, but if every light is connected to a phone, Home Assistant can't reach the mesh.

## Tools

`tools/` has the scripts used to work this out, which are handy for debugging:

- `scan.py` lists nearby amaran lights and their Mesh Proxy adverts. The service data is `00` followed by the 8-byte network ID of the light's mesh.
- `fetch_keys.py` signs in to your amaran account, downloads your meshes and lights to `mesh_keys.json` (mode 600), and prints each mesh's network ID so you can check it against `scan.py`.
- `mesh_cli.py` reads and sets lights from a computer through one light's proxy.

`pip install -r tools/requirements.txt` first. Never commit `mesh_keys.json`: anyone with those keys can control your lights.

## Credits

The amaran vendor payload format and the cloud endpoints come from [clwill/amble-home](https://github.com/clwill/amble-home), which does the same job from an ESP32 that joins the mesh as a node, and from [wesbos/amaran-BLE-control](https://github.com/wesbos/amaran-BLE-control), which first found where the keys live. If you'd rather not have Home Assistant hold a Bluetooth connection open, amble-home is a good alternative.

The mesh key derivation (k2, k3, k4) is checked against the sample data in the Bluetooth Mesh Profile specification.

This is not affiliated with Aputure or amaran.
