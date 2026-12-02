"""Keeps one GATT connection to the best-heard light and polls every fixture through it."""
from __future__ import annotations

import asyncio
import logging

from bleak.exc import BleakError
from bleak_retry_connector import BleakClientWithServiceCache, establish_connection

from homeassistant.components import bluetooth
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.storage import Store
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .const import CONF_APP_KEY, CONF_FIXTURES, CONF_IV_INDEX, CONF_NET_KEY, CONF_SRC, DOMAIN, UPDATE_INTERVAL
from .mesh import MeshNetwork, ProxyLink, TelinkStatus

_LOGGER = logging.getLogger(__name__)
STORE_VERSION = 1


class AmaranMeshCoordinator(DataUpdateCoordinator[dict[int, TelinkStatus]]):
    def __init__(self, hass: HomeAssistant, entry: ConfigEntry) -> None:
        super().__init__(hass, _LOGGER, name=DOMAIN, update_interval=UPDATE_INTERVAL, config_entry=entry)
        self.entry = entry
        self.fixtures: list[dict] = entry.data[CONF_FIXTURES]
        self._store: Store = Store(hass, STORE_VERSION, f"{DOMAIN}.{entry.entry_id}.seq")
        self.net: MeshNetwork | None = None
        self.link: ProxyLink | None = None
        self.proxy_mac: str | None = None
        self._connect_lock = asyncio.Lock()

    async def async_setup(self) -> None:
        stored = await self._store.async_load() or {}
        next_seq = int(stored.get("reserved_until", 1))
        reserved = next_seq + MeshNetwork.SEQ_BLOCK
        # Persist the reservation before using any of it: a crash then only skips numbers.
        await self._store.async_save({"reserved_until": reserved})
        self.net = MeshNetwork(
            bytes.fromhex(self.entry.data[CONF_NET_KEY]), bytes.fromhex(self.entry.data[CONF_APP_KEY]),
            int(self.entry.data[CONF_SRC]), iv_index=int(self.entry.data.get(CONF_IV_INDEX, 0)),
            next_seq=next_seq, reserved_until=reserved, on_reserve=self._reserve)

    def _reserve(self, reserved_until: int) -> None:
        self.hass.async_create_task(self._store.async_save({"reserved_until": reserved_until}))

    def _candidates(self) -> list[tuple[int, str]]:
        """Fixtures HA can currently connect to, best signal first."""
        out = []
        for f in self.fixtures:
            mac = (f.get("mac") or "").upper()
            if not mac:
                continue
            info = bluetooth.async_last_service_info(self.hass, mac, connectable=True)
            if info is not None:
                out.append((info.rssi, mac))
        return sorted(out, reverse=True)

    async def _ensure_link(self) -> ProxyLink:
        async with self._connect_lock:
            if self.link and self.link.client.is_connected:
                return self.link
            self.link = None
            errors = []
            for rssi, mac in self._candidates():
                device = bluetooth.async_ble_device_from_address(self.hass, mac, connectable=True)
                if device is None:
                    continue
                try:
                    client = await establish_connection(
                        BleakClientWithServiceCache, device, f"amaran {mac}",
                        disconnected_callback=self._on_disconnect, max_attempts=2)
                    link = ProxyLink(client, self.net)
                    await link.start()
                except (BleakError, TimeoutError, asyncio.TimeoutError) as err:
                    errors.append(f"{mac}: {err}")
                    continue
                _LOGGER.info("Connected to mesh proxy %s (RSSI %s)", mac, rssi)
                self.link, self.proxy_mac = link, mac
                return link
            raise UpdateFailed("no amaran light reachable as a mesh proxy" + (f" ({'; '.join(errors)})" if errors else ""))

    def _on_disconnect(self, _client) -> None:
        _LOGGER.debug("Mesh proxy %s disconnected", self.proxy_mac)
        self.link = None

    async def _async_update_data(self) -> dict[int, TelinkStatus]:
        link = await self._ensure_link()
        result = dict(self.data or {})
        for f in self.fixtures:
            try:
                st = await link.status(f["address"])
            except (BleakError, TimeoutError) as err:
                self.link = None
                raise UpdateFailed(f"lost the mesh proxy: {err}") from err
            if st is not None:
                result[f["address"]] = st
            else:
                result.pop(f["address"], None)  # powered off at the socket, or out of range
        return result

    async def async_command(self, address: int, payloads: list[bytes]) -> None:
        try:
            link = await self._ensure_link()
        except UpdateFailed as err:
            raise HomeAssistantError(str(err)) from err
        try:
            for p in payloads:
                await link.send_telink(address, p)
                await asyncio.sleep(0.15)
            st = await link.status(address)
        except (BleakError, TimeoutError) as err:
            self.link = None
            raise HomeAssistantError(f"lost the mesh proxy: {err}") from err
        data = dict(self.data or {})
        if st is not None:
            data[address] = st
        self.async_set_updated_data(data)

    async def async_shutdown(self) -> None:
        await super().async_shutdown()
        if self.link:
            try:
                await self.link.client.disconnect()
            except BleakError:
                pass
            self.link = None
