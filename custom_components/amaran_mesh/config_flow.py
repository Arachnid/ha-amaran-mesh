"""Config flow: sign in to the amaran account once and store the mesh keys."""
from __future__ import annotations

from typing import Any

import voluptuous as vol

from homeassistant.config_entries import ConfigFlow, ConfigFlowResult
from homeassistant.const import CONF_EMAIL, CONF_PASSWORD
from homeassistant.helpers.aiohttp_client import async_get_clientsession

from .cloud import CloudError, fetch_meshes
from .const import (CONF_APP_KEY, CONF_FIXTURES, CONF_IV_INDEX, CONF_MESH_UUID, CONF_NET_KEY,
                    CONF_REGION, CONF_SRC, DEFAULT_SRC, DOMAIN)
from .mesh import k3

REGIONS = ["us", "eu", "cn"]


class AmaranMeshConfigFlow(ConfigFlow, domain=DOMAIN):
    VERSION = 1

    def __init__(self) -> None:
        self._meshes: list[dict] = []
        self._fixtures: list[dict] = []
        self._region = "us"

    async def async_step_user(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        errors: dict[str, str] = {}
        if user_input is not None:
            self._region = user_input[CONF_REGION]
            try:
                self._meshes, self._fixtures = await fetch_meshes(
                    async_get_clientsession(self.hass), user_input[CONF_EMAIL], user_input[CONF_PASSWORD], self._region)
            except CloudError:
                errors["base"] = "auth"
            except Exception:  # network trouble, unexpected reply
                errors["base"] = "cannot_connect"
            else:
                meshes = [m for m in self._meshes if any(f.get("mesh_uuid") == m.get("mesh_uuid") for f in self._fixtures)]
                if not meshes:
                    errors["base"] = "no_lights"
                elif len(meshes) == 1:
                    return await self._create(meshes[0])
                else:
                    self._meshes = meshes
                    return await self.async_step_mesh()
        return self.async_show_form(
            step_id="user",
            data_schema=vol.Schema({
                vol.Required(CONF_EMAIL): str,
                vol.Required(CONF_PASSWORD): str,
                vol.Required(CONF_REGION, default="us"): vol.In(REGIONS),
            }),
            errors=errors,
        )

    async def async_step_mesh(self, user_input: dict[str, Any] | None = None) -> ConfigFlowResult:
        options = {m["mesh_uuid"]: f"{m['mesh_uuid'][:8]} ({sum(f.get('mesh_uuid') == m['mesh_uuid'] for f in self._fixtures)} lights)"
                   for m in self._meshes}
        if user_input is not None:
            mesh = next(m for m in self._meshes if m["mesh_uuid"] == user_input[CONF_MESH_UUID])
            return await self._create(mesh)
        return self.async_show_form(step_id="mesh", data_schema=vol.Schema({vol.Required(CONF_MESH_UUID): vol.In(options)}))

    async def _create(self, mesh: dict) -> ConfigFlowResult:
        await self.async_set_unique_id(mesh["mesh_uuid"])
        self._abort_if_unique_id_configured()
        fixtures = [
            {"address": int(f["node_address"]), "mac": f.get("mac_address"), "code": int(f.get("code") or 0),
             "name": f.get("name") or f.get("node_name") or f"amaran {f.get('node_address')}"}
            for f in self._fixtures if f.get("mesh_uuid") == mesh["mesh_uuid"]
        ]
        network_id = k3(bytes.fromhex(mesh["net_key"])).hex()
        return self.async_create_entry(
            title=f"amaran mesh {network_id[:8]}",
            data={
                CONF_REGION: self._region,
                CONF_MESH_UUID: mesh["mesh_uuid"],
                CONF_NET_KEY: mesh["net_key"],
                CONF_APP_KEY: mesh["app_key"],
                CONF_IV_INDEX: 0,
                CONF_SRC: DEFAULT_SRC,
                CONF_FIXTURES: fixtures,
            },
        )
