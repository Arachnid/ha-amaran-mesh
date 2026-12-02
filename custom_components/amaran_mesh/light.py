"""amaran fixtures as Home Assistant lights."""
from __future__ import annotations

from typing import Any

from homeassistant.components.light import ATTR_BRIGHTNESS, ATTR_COLOR_TEMP_KELVIN, ColorMode, LightEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.device_registry import CONNECTION_BLUETOOTH, DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DEFAULT_MODEL, DOMAIN, MODELS
from .coordinator import AmaranMeshCoordinator
from .mesh import telink_brightness, telink_cct, telink_onoff


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry, async_add_entities: AddEntitiesCallback) -> None:
    coordinator: AmaranMeshCoordinator = entry.runtime_data
    async_add_entities(AmaranLight(coordinator, f) for f in coordinator.fixtures)


def _to_ha(intensity: int) -> int:
    return max(1, round(intensity * 255 / 1000))


def _to_amaran(brightness: int) -> int:
    return max(1, round(brightness * 1000 / 255))


class AmaranLight(CoordinatorEntity[AmaranMeshCoordinator], LightEntity):
    _attr_has_entity_name = True
    _attr_name = None
    _attr_color_mode = ColorMode.COLOR_TEMP
    _attr_supported_color_modes = {ColorMode.COLOR_TEMP}

    def __init__(self, coordinator: AmaranMeshCoordinator, fixture: dict) -> None:
        super().__init__(coordinator)
        self._address = fixture["address"]
        model, self._attr_min_color_temp_kelvin, self._attr_max_color_temp_kelvin, _colour = MODELS.get(fixture.get("code"), DEFAULT_MODEL)
        mac = (fixture.get("mac") or "").upper()
        self._attr_unique_id = f"{coordinator.entry.unique_id}_{self._address}"
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, self._attr_unique_id)},
            connections={(CONNECTION_BLUETOOTH, mac)} if mac else set(),
            name=fixture.get("name"),
            manufacturer="Aputure / amaran",
            model=model,
        )

    @property
    def _status(self):
        return (self.coordinator.data or {}).get(self._address)

    @property
    def available(self) -> bool:
        return super().available and self._status is not None

    @property
    def is_on(self) -> bool | None:
        st = self._status
        return st.on if st else None

    @property
    def brightness(self) -> int | None:
        st = self._status
        return _to_ha(st.intensity) if st else None

    @property
    def color_temp_kelvin(self) -> int | None:
        st = self._status
        return st.kelvin if st and st.kelvin else None

    async def async_turn_on(self, **kwargs: Any) -> None:
        st = self._status
        payloads: list[bytes] = []
        if st is None or not st.on:
            payloads.append(telink_onoff(True))
        if ATTR_COLOR_TEMP_KELVIN in kwargs:
            kelvin = max(self.min_color_temp_kelvin, min(self.max_color_temp_kelvin, kwargs[ATTR_COLOR_TEMP_KELVIN]))
            intensity = _to_amaran(kwargs[ATTR_BRIGHTNESS]) if ATTR_BRIGHTNESS in kwargs else (st.intensity if st else 500)
            payloads.append(telink_cct(kelvin, intensity, (st.gm or 0) if st and st.gm is not None else 0))
        elif ATTR_BRIGHTNESS in kwargs:
            payloads.append(telink_brightness(_to_amaran(kwargs[ATTR_BRIGHTNESS])))
        if payloads:
            await self.coordinator.async_command(self._address, payloads)

    async def async_turn_off(self, **kwargs: Any) -> None:
        await self.coordinator.async_command(self._address, [telink_onoff(False)])
