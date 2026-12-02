"""Scan for amaran/Sidus lights and print their Mesh Proxy adverts.

The mesh-proxy service data is 00 followed by the 8-byte network ID of the light's mesh.
"""
import asyncio

from bleak import BleakScanner

MESH_PROXY = "00001828-0000-1000-8000-00805f9b34fb"
MESH_PROV = "00001827-0000-1000-8000-00805f9b34fb"


async def main(seconds: float = 15.0) -> None:
    found = await BleakScanner.discover(timeout=seconds, return_adv=True)
    for addr, (dev, adv) in sorted(found.items()):
        uuids = adv.service_uuids or []
        if MESH_PROXY not in uuids and MESH_PROV not in uuids and not (adv.local_name or "").startswith("Color"):
            continue
        print(f"{addr}  name={adv.local_name!r}  rssi={adv.rssi}")
        for uuid, data in adv.service_data.items():
            tag = {MESH_PROXY: "mesh-proxy", MESH_PROV: "mesh-prov"}.get(uuid, uuid)
            print(f"    service_data[{tag}] = {data.hex()}")
        for cid, data in adv.manufacturer_data.items():
            print(f"    manufacturer[0x{cid:04x}] = {data.hex()}")


if __name__ == "__main__":
    asyncio.run(main())
