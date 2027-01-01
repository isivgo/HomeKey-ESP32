"""Check the supplied HA package's recovery eligibility gate; no network calls."""
from pathlib import Path
import yaml
from jinja2 import Environment, StrictUndefined

class Loader(yaml.SafeLoader):
    pass

Loader.add_constructor("!secret", lambda loader, node: loader.construct_scalar(node))
root = Path(__file__).resolve().parents[1]
package = yaml.load((root / "docs/desfire-ha-recovery-package.yaml").read_text(), Loader=Loader)
automation = package["automation"][0]
template = Environment(undefined=StrictUndefined).from_string(
    automation["actions"][1]["value_template"]
)
state = dict(otaInProgress=False, vaultExists=True, vaultUnlocked=False, mqttEnabled=False, autoPaused=False,
             reviewRequired=False, mqttReady=True, supportedReader=True, pendingSeconds=0)
def decision(**kwargs):
    response = {"status": 200, "content": {"success": True, "data": state | kwargs}}
    return template.render(status_response=response).strip() == "True"
assert decision()
assert decision(vaultUnlocked=True, mqttEnabled=False)
assert not decision(vaultUnlocked=True, mqttEnabled=True)
for field in ("vaultExists", "mqttReady", "supportedReader"):
    assert not decision(**{field: False})
for field in ("autoPaused", "reviewRequired", "otaInProgress"):
    assert not decision(**{field: True})
assert not decision(pendingSeconds=30)
assert not decision(otaInProgress=None)
assert template.render(status_response={"status":200,"content":{"success":True,"data":{k:v for k,v in state.items() if k != "otaInProgress"}}}).strip()=="False"
assert template.render().strip() == "False"
assert template.render(status_response={"status": 401, "content": {}}).strip() == "False"
assert all(command["verify_ssl"] for command in package["rest_command"].values())
assert package["rest_command"]["puerta_calle_desfire_recuperar"]["payload"] == "puerta_calle_desfire_recovery_payload"
print("HA automatic vault recovery eligibility and TLS configuration passed")
