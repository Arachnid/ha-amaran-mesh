#!/usr/bin/env python3
"""Fetch the amaran/Sidus mesh keys for your lights from your amaran account.

Run it yourself in a terminal:  python fetch_keys.py [--region us|eu|cn]
It asks for your email and password (the password is not echoed or stored), signs in to
sidus.link the way the amaran apps do, downloads your meshes and fixtures, and writes them to
mesh_keys.json (mode 600) beside this script. It prints no keys, only which lights it found and
each mesh's network ID; scan.py shows the network ID your lights broadcast, so you can
check the keys belong to them.

Endpoints and headers as documented by clwill/amble-home spikes/04-cloud (MIT).
"""
import argparse
import getpass
import json
import os
import ssl
import sys
import urllib.error
import urllib.request
import uuid

from cryptography.hazmat.primitives.cmac import CMAC
from cryptography.hazmat.primitives.ciphers import algorithms

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "mesh_keys.json")

HEADERS = {
    "Content-Type": "application/json",
    "platform": "7",
    "request_source": "4",
    "product_version": "1.1.03",
    "device_ui_type": "0",
    "device_language": "en",
    "device_name": "ha-amaran-mesh",
    "phone_model": "ha-amaran-mesh",
    "device_identifier": str(uuid.uuid4()),
    "User-Agent": "amaran-desktop/1.1.03",
}
SYNC_CURSORS = ("mesh", "fixture", "scene", "group", "quickshot", "preset", "scene_detail",
                "group_detail", "quickshot_detail", "camera", "camera_preset")


def aes_cmac(key: bytes, msg: bytes) -> bytes:
    c = CMAC(algorithms.AES(key))
    c.update(msg)
    return c.finalize()


def mesh_k3(net_key: bytes) -> bytes:
    """Bluetooth Mesh k3: the 64-bit Network ID a node advertises for this NetKey."""
    salt = aes_cmac(bytes(16), b"smk3")
    t = aes_cmac(salt, net_key)
    return aes_cmac(t, b"id64\x01")[-8:]


def call(method: str, url: str, body=None, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={**HEADERS, **(headers or {})})
    try:
        with urllib.request.urlopen(req, context=ssl.create_default_context(), timeout=30) as r:
            raw = r.read()
    except urllib.error.HTTPError as e:
        raw = e.read()
    try:
        return json.loads(raw)
    except ValueError:
        return {"code": None, "msg": f"unparseable reply ({len(raw)} bytes)"}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--region", default="us", choices=("us", "eu", "cn"))
    args = ap.parse_args()
    base = f"https://{args.region}.sidus.link"

    email = input("amaran / Sidus account email: ").strip()
    password = getpass.getpass("password (not echoed, not stored): ")
    login = call("POST", base + "/uc/user/login",
                 {"email": email, "password": password, "area": args.region.upper()})
    del password
    token = (login.get("data") or {}).get("token") if isinstance(login, dict) else None
    if login.get("code") != 20000 or not token:
        print(f"Sign-in failed: code {login.get('code')}, {login.get('msg')!r}. "
              "Try another --region if your account was created elsewhere.")
        return 1

    query = "&".join(f"{k}_update_time=0" for k in SYNC_CURSORS) + "&attr_tags=fixture,camera,microphone"
    pack = call("GET", base + "/amaran/pack/query?" + query, headers={"token": token})
    if pack.get("code") != 20000:
        print(f"Sync failed: code {pack.get('code')}, {pack.get('msg')!r}")
        return 1
    data = pack.get("data") or {}
    meshes = (data.get("meshs") or {}).get("existing") or []
    fixtures = (data.get("fixtures") or {}).get("existing") or []

    out = {"region": args.region, "meshes": [], "fixtures": []}
    print(f"Found {len(meshes)} mesh(es) and {len(fixtures)} light(s).")
    for m in meshes:
        net_key = bytes.fromhex(m["net_key"])
        nid = mesh_k3(net_key).hex()
        print(f"  mesh {m.get('mesh_uuid', '?')[:8]}…  network ID {nid}  (compare with scan.py's mesh-proxy service data)")
        out["meshes"].append({"mesh_uuid": m.get("mesh_uuid"), "net_key": m["net_key"],
                              "app_key": m["app_key"], "network_id": nid, "iv_index": 0})
    for f in fixtures:
        print(f"  light {f.get('name') or f.get('node_name')!r}: address 0x{int(f['node_address']):04x}, "
              f"MAC {f.get('mac_address')}, model code {f.get('code')}, mesh {str(f.get('mesh_uuid'))[:8]}…")
        out["fixtures"].append({k: f.get(k) for k in ("mesh_uuid", "node_address", "mac_address", "code",
                                                      "name", "node_name", "device_key")})
    if not meshes:
        print("No meshes on this account yet. Add the lights to the amaran app (it can import from "
              "Sidus Link), then run this again.")
        return 2

    fd = os.open(OUT, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(out, fh, indent=2)
    print(f"Saved to {OUT} (readable only by you).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
