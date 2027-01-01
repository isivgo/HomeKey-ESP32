#!/usr/bin/env python3
"""Renew a HomeKey-ESP32 HTTPS certificate from a trusted local signer.
No device key is transferred. Only an authenticated, verified TLS connection
can stage the certificate, and only the verified trial leaf can be confirmed.
"""
import argparse
import base64
import datetime as dt
import fcntl
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import stat
import subprocess
import sys
import tempfile
import time

UTC = dt.timezone.utc
MAX_PEM = 6144
DEFAULT_TOPIC = "homekey/puerta_calle/tls_renewal/status"

class RenewalError(Exception):
    pass

def openssl(*args, data=None):
    try:
        p = subprocess.run(["openssl", *map(str, args)], input=data,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           check=True, timeout=30)
        return p.stdout
    except (subprocess.SubprocessError, OSError) as exc:
        # Never log subprocess output/arguments from private-key operations.
        raise RenewalError("OpenSSL operation failed: " + str(args[0])) from exc

def private_file(path):
    path = Path(path)
    st = path.stat()
    if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077:
        raise RenewalError("Private configuration or signer key must be a regular file, mode 0600/0400")
    return path

def leaf_pem(der):
    return ssl.DER_cert_to_PEM_cert(der).encode("ascii")

def leaf_der(pem):
    return openssl("x509", "-outform", "DER", data=pem)

def expiry(pem):
    raw = openssl("x509", "-noout", "-enddate", data=pem).decode().strip()
    if not raw.startswith("notAfter="):
        raise RenewalError("Invalid certificate expiration")
    return dt.datetime.fromtimestamp(ssl.cert_time_to_seconds(raw[9:]), UTC)

def public_key(pem, csr=False):
    return openssl("req" if csr else "x509", "-noout", "-pubkey", data=pem)

def san_entries(pem):
    raw = openssl("x509", "-noout", "-ext", "subjectAltName", data=pem).decode()
    entries = []
    for item in ",".join(raw.splitlines()[1:]).split(","):
        item = item.strip()
        if item.startswith("IP Address:"):
            entries.append("IP:" + str(ipaddress.ip_address(item[11:])))
        elif item.startswith("DNS:"):
            name = item[4:]
            if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}", name):
                raise RenewalError("Unsupported DNS SAN")
            entries.append("DNS:" + name)
        else:
            raise RenewalError("Certificate must have only explicit DNS/IP SANs")
    if not entries or len(entries) > 16:
        raise RenewalError("Invalid SAN list")
    return entries

def host_verify_args(host):
    try:
        ipaddress.ip_address(host)
        return ["-verify_ip", host]
    except ValueError:
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}", host):
            raise RenewalError("Invalid device host")
        return ["-verify_hostname", host]

def make_bundle(cfg, current, work, now):
    root, issuer, key = [Path(cfg[x]) for x in ("root_ca", "issuer_cert", "issuer_key")]
    private_file(key)
    root_pem, issuer_pem = root.read_bytes(), issuer.read_bytes()
    # Direct root signing is an explicit opt-in, for a dedicated local root only.
    direct = leaf_der(root_pem) == leaf_der(issuer_pem)
    if direct and cfg.get("allow_online_root") is not True:
        raise RenewalError("Online root signing disabled; use an intermediate or explicitly opt in")
    openssl("verify", "-CAfile", root, issuer)
    csr = Path(cfg["device_csr"])
    csr_pem = csr.read_bytes()
    openssl("req", "-in", csr, "-verify", "-noout")
    if public_key(current) != public_key(csr_pem, csr=True):
        raise RenewalError("CSR public key does not match the live ESP32 certificate")
    sans = san_entries(current)
    requested = int(cfg.get("validity_days", 365))
    if not 30 <= requested <= 365:
        raise RenewalError("Certificate lifetime must be 30–365 days")
    days = min(requested, (min(expiry(root_pem), expiry(issuer_pem)) - now).days - 2)
    if days <= int(cfg.get("renew_before_days", 45)) + 7:
        raise RenewalError("Signing CA expires too soon; replace it before renewing")
    if now + dt.timedelta(days=days) <= expiry(current):
        raise RenewalError("New certificate must outlive the current certificate")
    ext = work / "extensions.cnf"
    ext.write_text("[server]\nbasicConstraints=critical,CA:FALSE\n"
                   "keyUsage=critical,digitalSignature,keyEncipherment\n"
                   "extendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\n"
                   "authorityKeyIdentifier=keyid,issuer\nsubjectAltName=" + ",".join(sans) + "\n")
    leaf = work / "leaf.pem"
    # No sequential serial file; 159-bit positive CSPRNG serial.
    serial = "0x" + format(secrets.randbits(159) or 1, "x")
    openssl("x509", "-req", "-in", csr, "-CA", issuer, "-CAkey", key,
            "-set_serial", serial, "-days", days, "-sha256",
            "-extfile", ext, "-extensions", "server", "-out", leaf)
    leaf_bytes = leaf.read_bytes()
    chain_args = [] if direct else ["-untrusted", issuer]
    openssl("verify", "-purpose", "sslserver", "-CAfile", root,
            *chain_args, *host_verify_args(cfg["host"]), leaf)
    if san_entries(leaf_bytes) != sans or public_key(leaf_bytes) != public_key(current):
        raise RenewalError("New certificate identity changed")
    bundle = leaf_bytes.rstrip() + b"\n"
    if not direct:
        bundle += issuer_pem.rstrip() + b"\n"
    if len(bundle) > MAX_PEM:
        raise RenewalError("Certificate chain exceeds ESP32 staging limit")
    return bundle, hashlib.sha256(leaf_der(leaf_bytes)).hexdigest()

class Client:
    def __init__(self, cfg):
        self.host = cfg["host"]
        host_verify_args(self.host)
        self.port = int(cfg.get("port", 443))
        self.context = ssl.create_default_context(cafile=cfg["root_ca"])
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        if not cfg["username"] or ":" in cfg["username"] or len(cfg["password"]) < 12:
            raise RenewalError("Strong web authentication is required")
        self.authorization = "Basic " + base64.b64encode(
            (cfg["username"] + ":" + cfg["password"]).encode()).decode()

    def request(self, method="GET", op=None, body=None, expected=None):
        conn = http.client.HTTPSConnection(self.host, self.port, context=self.context, timeout=8)
        try:
            # SSLContext checks trust, validity, and host/IP before credentials
            # are sent. The optional expected leaf check is on this SAME connection.
            conn.connect()
            der = conn.sock.getpeercert(binary_form=True)
            fingerprint = hashlib.sha256(der).hexdigest()
            if expected and fingerprint != expected:
                raise RenewalError("Unexpected TLS leaf fingerprint")
            headers = {"Authorization": self.authorization,
                       "X-TLS-Renew": "1", "Connection": "close"}
            if method == "POST":
                headers["Content-Type"] = "application/octet-stream"
            conn.request(method, "/tls-renew" + ("?op=" + op if op else ""), body, headers)
            resp = conn.getresponse()
            raw = resp.read(8193)
            if resp.status != 200 or len(raw) > 8192:
                raise RenewalError("Renewal endpoint returned HTTP " + str(resp.status))
            obj = json.loads(raw)
            if not isinstance(obj, dict) or obj.get("success") is not True:
                raise RenewalError("Invalid server response")
            return obj, der, fingerprint
        finally:
            conn.close()

def confirm_trial(client, token, new_fp):
    stop = time.monotonic() + 225
    confirmed = False
    while time.monotonic() < stop:
        try:
            state, _, _ = client.request(expected=new_fp)
            if state.get("phase") == "trial" and state.get("token") == token:
                client.request("POST", "confirm", token.encode(), expected=new_fp)
                confirmed = True
            elif state.get("phase") == "idle" and state.get("saved_token") == token:
                # New certificate must survive the confirmation reboot.
                return
            elif state.get("phase") == "confirmed" and state.get("saved_token") == token:
                confirmed = True
        except (OSError, ssl.SSLError, http.client.HTTPException, RenewalError, ValueError):
            # A reboot, rollback, or lost response may temporarily interrupt TLS.
            # No credentials are sent to a different or unverified peer.
            pass
        time.sleep(3)
    raise RenewalError("New certificate not confirmed after reboot" if confirmed
                       else "Trial not confirmed; device should recover the previous certificate")

def run(cfg, status, check=False, force=False, dry_run=False):
    client = Client(cfg)
    state, der, old_fp = client.request()
    current = leaf_pem(der)
    exp = expiry(current)
    now = dt.datetime.now(UTC)
    days = (exp - now).days
    status.update(expires_at=exp.isoformat(), days_remaining=days,
                  fingerprint=old_fp, device_phase=state.get("phase"),
                  device_last=state.get("last"))
    if state.get("phase") != "idle":
        raise RenewalError("Another certificate transaction is active; retry later")
    threshold = int(cfg.get("renew_before_days", 45))
    if not 7 <= threshold <= 90:
        raise RenewalError("Renewal threshold must be 7–90 days")
    if check or (days > threshold and not force and not dry_run):
        status["status"] = "ok" if days > threshold else "renewal_due"
        return
    with tempfile.TemporaryDirectory(prefix="homekey-tls-") as directory:
        bundle, new_fp = make_bundle(cfg, current, Path(directory), now)
        if dry_run:
            status.update(status="dry_run_ok", candidate_fingerprint=new_fp)
            return
        token = hashlib.sha256(bundle).hexdigest()
        # Even if the stage response is lost, the intended certificate can
        # only be promoted after verifying its fingerprint and transaction.
        try:
            state, _, _ = client.request("POST", "stage", bundle, expected=old_fp)
            if state.get("phase") != "staged" or state.get("token") != token:
                raise RenewalError("Staging response mismatch")
        except (OSError, http.client.HTTPException):
            pass
        confirm_trial(client, token, new_fp)
        state, der, fp = client.request(expected=new_fp)
        if state.get("phase") != "idle" or state.get("saved_token") != token:
            raise RenewalError("Certificate persistence verification failed")
        exp = expiry(leaf_pem(der))
        status.update(status="renewed", expires_at=exp.isoformat(),
                      days_remaining=(exp - dt.datetime.now(UTC)).days,
                      fingerprint=fp, device_phase=state.get("phase"),
                      device_last=state.get("last"))

def publish(cfg, status):
    if not cfg.get("mqtt"):
        return
    import threading
    import paho.mqtt.client as mqtt_client
    mqtt = cfg["mqtt"]
    if not mqtt.get("ca") or not mqtt.get("username") or not mqtt.get("password"):
        raise RenewalError("MQTT supervision requires TLS CA and credentials")
    context = ssl.create_default_context(cafile=mqtt["ca"])
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    connected = threading.Event()
    result = []
    client = mqtt_client.Client(mqtt_client.CallbackAPIVersion.VERSION2)
    def on_connect(client, userdata, flags, reason, properties):
        result.append(not reason.is_failure)
        connected.set()
    client.on_connect = on_connect
    client.username_pw_set(mqtt["username"], mqtt["password"])
    client.tls_set_context(context)
    client.connect_async(mqtt["host"], int(mqtt.get("port", 8883)), keepalive=15)
    client.loop_start()
    try:
        if not connected.wait(15) or not result[-1]:
            raise RenewalError("MQTT status connection failed")
        info = client.publish(mqtt.get("topic", DEFAULT_TOPIC),
                              json.dumps(status, ensure_ascii=True), qos=1, retain=True)
        info.wait_for_publish(timeout=10)
        if not info.is_published():
            raise RenewalError("MQTT status publication timed out")
    finally:
        client.disconnect()
        client.loop_stop()

def write_status(path, status):
    path = Path(path)
    tmp = path.with_suffix(path.suffix + ".tmp")
    with open(tmp, "w", encoding="utf-8") as file:
        json.dump(status, file, indent=2)
        file.write("\n")
    os.replace(tmp, path)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--check", action="store_true", help="Only check the live HTTPS certificate")
    modes.add_argument("--dry-run", action="store_true", help="Sign and validate a candidate without uploading")
    modes.add_argument("--force", action="store_true", help="Try renewal now (cannot shorten validity)")
    args = parser.parse_args()
    os.umask(0o077)
    try:
        cfg = json.loads(private_file(args.config).read_text())
        status_path = Path(cfg["status_file"])
        with open(str(status_path) + ".lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            status = {"status": "error", "checked_at": dt.datetime.now(UTC).isoformat()}
            try:
                run(cfg, status, args.check, args.force, args.dry_run)
            except Exception as exc:
                status["error"] = str(exc) if isinstance(exc, RenewalError) else type(exc).__name__
                if status.get("status") != "error":
                    status["status"] = "error"
            status["checked_at"] = dt.datetime.now(UTC).isoformat()
            write_status(status_path, status)
            try:
                publish(cfg, status)
            except Exception as exc:
                status["mqtt_error"] = type(exc).__name__
                write_status(status_path, status)
                print(json.dumps(status), file=sys.stderr)
                return 1
            print(json.dumps(status))
            return 1 if status["status"] == "error" else 0
    except Exception as exc:
        print("Renewal job could not start: " + type(exc).__name__, file=sys.stderr)
        return 1

if __name__ == "__main__":
    sys.exit(main())
