"""Exercise the actual HA package templates and action routing without network or relays.
This is a constrained host simulator, not a running Home Assistant installation.
"""
from copy import deepcopy
from pathlib import Path
import json
import re
import yaml
from jinja2 import StrictUndefined
from jinja2.nativetypes import NativeEnvironment

root = Path(__file__).resolve().parents[1]
uid = '04112233445566'
reader_id = 'READER_TEST'
relay = 'switch.videoportero_puerta_door_1_relay'
clock = 1800000000
helper = 'input_boolean.puerta_calle_desfire_apertura'
secret_map = dict(puerta_calle_desfire_auth_topic='ESP_TEST/desfire/auth',
                  puerta_calle_desfire_reader_id=reader_id,
                  puerta_calle_desfire_autorizados={uid: 'Isi'},
                  puerta_calle_desfire_rele=relay,
                  puerta_calle_desfire_api_url='https://test.invalid/desfire/cards',
                  puerta_calle_desfire_web_user='test',
                  puerta_calle_desfire_web_password='test')
class Loader(yaml.SafeLoader):
    pass
Loader.add_constructor('!secret', lambda loader, node: secret_map[loader.construct_scalar(node)])
package = yaml.load((root / 'docs/desfire-ha-access-package.yaml').read_text(), Loader=Loader)
assert 'initial' not in package['input_boolean']['puerta_calle_desfire_apertura']
assert package['rest_command']['puerta_calle_desfire_validar_evento']['verify_ssl'] is True
assert package['rest_command']['puerta_calle_desfire_validar_evento']['authentication'] == 'basic'
assert package['rest_command']['puerta_calle_desfire_validar_evento']['headers']['X-Desfire-Admin'] == '1'
assert package['automation'][0]['triggers'][0]['topic'] == 'ESP_TEST/desfire/auth'
assert package['automation'][0]['mode'] == 'queued'
assert package['automation'][0]['trace']['stored_traces'] == 0
message = dict(schema=2, method='desfire_ev2', uid=uid, readerId=reader_id,
               eventId='A123456789ABCDEF0123456789ABCDEF', issuedAt=clock,
               authenticated=True, reason='verified', name='Untrusted MQTT name')
response = dict(status=200, content=dict(success=True, data=deepcopy(message)))

class Stop(Exception):
    pass

class Simulator:
    def __init__(self, packet=message, *, reply=response, enabled=True, relay_state='off', acl=None,
                 delay=0, relay_error=False, missing_trigger=False, before_relay_delay=0):
        self.clock = clock
        self.states = {helper: 'on' if enabled else 'off', relay: relay_state}
        self.env = NativeEnvironment(undefined=StrictUndefined)
        self.env.filters['regex_match'] = lambda value, pattern: re.match(pattern, value) is not None
        self.env.filters['to_json'] = json.dumps
        self.env.globals.update(now=lambda: self.clock, as_timestamp=lambda n: n,
                                is_state=lambda entity, state: self.states.get(entity) == state)
        self.packet = packet
        self.reply = reply
        self.delay = delay
        self.before_relay_delay = before_relay_delay
        self.relay_error = relay_error
        self.vars = {} if missing_trigger else {'trigger': {'platform': 'mqtt', 'payload_json': packet}}
        self.acl = acl
        self.calls = []

    def render(self, value):
        if isinstance(value, str) and ('{{' in value or '{%' in value):
            return self.env.from_string(value).render(**self.vars)
        if isinstance(value, dict):
            return {k: self.render(v) for k, v in value.items()}
        return value

    def condition(self, action):
        result = self.render(action['value_template'])
        return result is True or (isinstance(result, str) and result.strip().lower() == 'true')

    def run(self, sequence):
        for action in sequence:
            if 'variables' in action:
                for key, value in action['variables'].items():
                    self.vars[key] = self.render(value)
                if 'autorizados' in action['variables'] and self.acl is not None:
                    self.vars['autorizados'] = self.acl
            elif 'condition' in action:
                if not self.condition(action):
                    raise Stop()
            elif 'choose' in action:
                for branch in action['choose']:
                    if all(self.condition(c) for c in branch['conditions']):
                        if any(a.get('action') == 'switch.turn_on' for a in branch['sequence']):
                            self.clock += self.before_relay_delay
                        self.run(branch['sequence'])
                        break
                else:
                    self.run(action.get('default', []))
            else:
                service = action['action']
                self.calls.append((service, self.render(action.get('data', {})), self.render(action.get('target', {}))))
                if service == 'rest_command.puerta_calle_desfire_validar_evento':
                    self.clock += self.delay
                    if self.reply is not None:
                        self.vars[action['response_variable']] = self.reply
                if service == 'switch.turn_on' and self.relay_error:
                    raise Stop()

    def execute(self):
        try:
            self.run(package['automation'][0]['actions'])
        except Stop:
            pass
        return self.calls

claim = 'rest_command.puerta_calle_desfire_validar_evento'
open_door = 'switch.turn_on'
welcome = 'esphome.acceso_display_mostrar_homekey'
deny = 'esphome.acceso_display_mostrar_denegado'
notice = 'persistent_notification.create'
def services(**kwargs):
    return [c[0] for c in Simulator(**kwargs).execute()]

assert services() == [claim, open_door, welcome]
calls = Simulator().execute()
assert calls[1][2]['entity_id'] == relay
assert calls[2][1]['nombre'] == 'Isi'  # never the MQTT label
assert calls[0][1] == {'event_id': message['eventId'], 'uid': uid, 'reader_id': reader_id}
assert services(acl={}) == [claim, deny]
assert services(acl='not a mapping') == [claim, deny]
assert services(acl={uid: '   '}) == [claim, deny]
assert services(acl={uid: True}) == [claim, deny]
assert services(acl={uid: 'X'*41}) == [claim, deny]
assert services(enabled=False) == [claim, notice]
assert services(enabled=False, acl={}) == [claim, notice]
assert services(relay_state='unavailable') == [claim]
assert services(relay_state='on') == [claim]
assert services(relay_error=True) == [claim, open_door]
assert services(delay=6) == [claim]
assert services(before_relay_delay=6) == [claim]
assert services(missing_trigger=True) == []
for value in (None, '', [], 42, False):
    assert services(packet=value) == []
for field, bad in [('schema',1),('method','uid'),('readerId','OTHER'),('uid','D3A3E0C7'),('uid','X'*14),
                   ('eventId','0'*31),('eventId','Z'*32),('issuedAt',clock-6),('issuedAt',clock+2),
                   ('issuedAt',str(clock)),('issuedAt',True),('authenticated','true'),('reason','unknown_card')]:
    assert services(packet=message | {field: bad}) == [], (field,bad)
for reason in ['unknown_card','revoked','invalid_tag','authentication_failed','unavailable']:
    denied = message | {'authenticated':False,'reason':reason}
    reply = {'status':200,'content':{'success':True,'data':denied}}
    assert services(packet=denied,reply=reply) == [claim,deny]
for reply in (None, {}, [], {'status':409,'content':{'success':False}}, {'status':200,'content':'not JSON'},
              {'status':200,'content':{'success':'true','data':message}}):
    assert services(reply=reply) == [claim]
for field,bad in [('uid','04000000000000'),('eventId','F'*32),('readerId','OTHER'),('schema',1),
                  ('authenticated',False),('authenticated',1),('reason','revoked'),('issuedAt',clock-1)]:
    bad_reply=deepcopy(response);bad_reply['content']['data'][field]=bad
    assert services(reply=bad_reply) == [claim], (field,bad)
# REST body is constructed by JSON serialization, never by interpolating raw JSON.
service_data=calls[0][1]
body=Simulator().env.from_string(package['rest_command']['puerta_calle_desfire_validar_evento']['payload']).render(**service_data)
if isinstance(body,str): body=json.loads(body)
assert body=={'action':'claim_access','eventId':message['eventId'],'uid':uid,'readerId':reader_id}
print('HA schema-2 access package: trusted claim, allowlist, test mode, denial, stale/forged/replayed/malformed result and relay failure gates passed')
