"""Constants for the amaran Sidus Bluetooth Mesh integration."""
from datetime import timedelta

DOMAIN = "amaran_mesh"

CONF_REGION = "region"
CONF_MESH_UUID = "mesh_uuid"
CONF_NET_KEY = "net_key"
CONF_APP_KEY = "app_key"
CONF_IV_INDEX = "iv_index"
CONF_FIXTURES = "fixtures"
CONF_SRC = "src"

# Our own unicast address: clear of the app (0x0001) and of fixtures, which take low addresses.
DEFAULT_SRC = 0x7F02

UPDATE_INTERVAL = timedelta(seconds=30)

# Model codes from the amaran fixture table (clwill/amble-home docs/fixtures.md):
# code -> (model name, min kelvin, max kelvin, colour capable)
MODELS: dict[int, tuple[str, int, int, bool]] = {
    40005: ("amaran P60x", 3200, 6500, False),
    40015: ("amaran P60c", 2500, 7500, True),
}
DEFAULT_MODEL = ("amaran light", 2700, 6500, False)
