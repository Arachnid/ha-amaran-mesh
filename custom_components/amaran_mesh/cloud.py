"""One-off download of mesh keys and fixtures from the amaran/Sidus cloud.

Same two calls the amaran apps make (documented by clwill/amble-home spikes/04-cloud).
The password is used for this sign-in only and never stored.
"""
from __future__ import annotations

import uuid

import aiohttp

SYNC_CURSORS = ("mesh", "fixture", "scene", "group", "quickshot", "preset", "scene_detail",
                "group_detail", "quickshot_detail", "camera", "camera_preset")


class CloudError(Exception):
    """Sign-in or sync failed; the message is safe to show."""


def _headers() -> dict[str, str]:
    return {
        "Content-Type": "application/json",
        "platform": "7",
        "request_source": "4",
        "product_version": "1.1.03",
        "device_ui_type": "0",
        "device_language": "en",
        "device_name": "home-assistant",
        "phone_model": "home-assistant",
        "device_identifier": str(uuid.uuid4()),
    }


async def fetch_meshes(session: aiohttp.ClientSession, email: str, password: str, region: str) -> tuple[list[dict], list[dict]]:
    base = f"https://{region}.sidus.link"
    headers = _headers()
    timeout = aiohttp.ClientTimeout(total=30)
    async with session.post(base + "/uc/user/login", headers=headers, timeout=timeout,
                            json={"email": email, "password": password, "area": region.upper()}) as resp:
        login = await resp.json(content_type=None)
    token = (login.get("data") or {}).get("token") if isinstance(login, dict) else None
    if not isinstance(login, dict) or login.get("code") != 20000 or not token:
        raise CloudError(f"sign-in failed (code {login.get('code') if isinstance(login, dict) else '?'})")

    query = "&".join(f"{k}_update_time=0" for k in SYNC_CURSORS) + "&attr_tags=fixture,camera,microphone"
    async with session.get(base + "/amaran/pack/query?" + query, headers={**headers, "token": token},
                           timeout=timeout) as resp:
        pack = await resp.json(content_type=None)
    if not isinstance(pack, dict) or pack.get("code") != 20000:
        raise CloudError(f"sync failed (code {pack.get('code') if isinstance(pack, dict) else '?'})")
    data = pack.get("data") or {}
    meshes = (data.get("meshs") or {}).get("existing") or []
    fixtures = (data.get("fixtures") or {}).get("existing") or []
    return meshes, fixtures
