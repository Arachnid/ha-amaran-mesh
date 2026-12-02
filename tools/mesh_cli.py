"""Drive amaran lights from a computer through one light's Mesh Proxy (development tool).

Needs mesh_keys.json from fetch_keys.py beside it, and the MAC address of one powered light
that is advertising the Mesh Proxy service (see scan.py):

  AMARAN_PROXY=AA:BB:CC:DD:EE:FF python mesh_cli.py status             beacon + status of every light
  AMARAN_PROXY=... python mesh_cli.py nudge ADDR                       brightness to 20% for 3 s, then restore
  AMARAN_PROXY=... python mesh_cli.py set ADDR on|off
  AMARAN_PROXY=... python mesh_cli.py set ADDR cct KELVIN PERCENT
"""
import asyncio
import os
import sys

import mesh

HERE = os.path.dirname(os.path.abspath(__file__))
PROXY = os.environ.get("AMARAN_PROXY", "")
SRC = int(os.environ.get("AMARAN_SRC", "0x7F01"), 0)  # our own unicast address, clear of the app (0x0001) and lights


def parse_beacon(b: bytes) -> tuple[bytes, int] | None:
    if len(b) >= 22 and b[0] == 0x01:
        return b[2:10], int.from_bytes(b[10:14], "big")
    return None


async def status_of(link: mesh.ProxyLink, addr: int, wait: float = 2.5) -> mesh.TelinkStatus | None:
    while not link.received.empty():
        link.received.get_nowait()
    await link.send_telink(addr, mesh.telink_status_request())
    loop = asyncio.get_running_loop()
    end = loop.time() + wait
    while (left := end - loop.time()) > 0:
        try:
            msg = await asyncio.wait_for(link.received.get(), left)
        except asyncio.TimeoutError:
            break
        payload = mesh.telink_payload(msg.access) if msg.access else None
        if msg.src == addr and payload:
            st = mesh.telink_decode_status(payload)
            if st:
                return st
    return None


async def main() -> None:
    net, fixtures = mesh.load_network(os.path.join(HERE, "mesh_keys.json"), SRC, os.path.join(HERE, "seq_state.json"))
    names = {int(f["node_address"]): f.get("name") or f.get("node_name") for f in fixtures}
    cmd = sys.argv[1] if len(sys.argv) > 1 else "status"
    if not PROXY:
        sys.exit("Set AMARAN_PROXY to the MAC address of a powered light (see scan.py)")

    async with mesh.ProxyLink(PROXY, net) as link:
        print(f"connected to {PROXY}, MTU {link.client.mtu_size}")
        await asyncio.sleep(1.0)
        for b in link.beacons:
            parsed = parse_beacon(b)
            if parsed:
                nid, iv = parsed
                print(f"beacon: network ID {nid.hex()} ({'ours' if nid == net.network_id else 'NOT ours'}), IV index {iv}")
                if iv != net.iv_index:
                    net.iv_index = iv
                    net.seq = net._reserved = net._load_seq()
        await link.accept_all()
        await asyncio.sleep(0.5)

        if cmd == "status":
            for addr, name in sorted(names.items()):
                st = await status_of(link, addr)
                print(f"  0x{addr:04x} {name}: {st if st else 'no reply'}")
        elif cmd == "nudge":
            addr = int(sys.argv[2], 0)
            before = await status_of(link, addr)
            print(f"before: {before}")
            if not before:
                print("no status reply; not changing anything")
                return
            await link.send_telink(addr, mesh.telink_brightness(200))
            await asyncio.sleep(3)
            print(f"during: {await status_of(link, addr)}")
            await link.send_telink(addr, mesh.telink_brightness(before.intensity))
            await asyncio.sleep(1)
            print(f"after:  {await status_of(link, addr)}")
        elif cmd == "set":
            addr, what = int(sys.argv[2], 0), sys.argv[3]
            if what in ("on", "off"):
                await link.send_telink(addr, mesh.telink_onoff(what == "on"))
            elif what == "cct":
                await link.send_telink(addr, mesh.telink_cct(int(sys.argv[4]), int(float(sys.argv[5]) * 10)))
            await asyncio.sleep(1)
            print(f"now: {await status_of(link, addr)}")

        # show anything else we overheard, for debugging
        while not link.received.empty():
            m = link.received.get_nowait()
            print(f"  overheard src 0x{m.src:04x} -> 0x{m.dst:04x} seq {m.seq} ctl {m.ctl} access {m.access.hex() if m.access else None}")


if __name__ == "__main__":
    asyncio.run(main())
