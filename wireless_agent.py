#!/usr/bin/env python3
"""HYDRA Wireless Agent -- runs on the operator's field device (Kali Linux) that
has a monitor-capable Wi-Fi adapter (e.g. Alfa AWUS036AXML / MediaTek MT7921AU).

It controls a local Kismet instance and reports wireless telemetry to HYDRA over
the VPN. Passive v1: survey + device/AP mapping + Kismet IDS alerts + pcapng
capture. No active/offensive actions are performed.

Transport: stdlib only (urllib) so it runs on a clean Kali without pip installs.

Flow:
  1. Heartbeat to HYDRA (X-Agent-Token), reporting adapter + host + Kismet status,
     and receive queued operator commands.
  2. Execute commands against the local Kismet REST API (start/stop scan, set
     channel/hop, start/stop capture, configure source).
  3. While a scan session is active, poll Kismet for devices/alerts and push them
     to HYDRA as telemetry.

Use --simulate to exercise the HYDRA protocol end-to-end without real hardware.
"""
import argparse, json, os, sys, time, subprocess, hashlib, base64, ssl, random, socket, shutil
import urllib.request, urllib.parse, urllib.error

AGENT_UA = "HYDRA-Wireless-Agent/1.0"


def http_json(method, url, token=None, basic=None, body=None, timeout=25, insecure=False):
    """Return (status_code, parsed_json_or_text). status 0 on transport failure."""
    headers = {"User-Agent": AGENT_UA}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["X-Agent-Token"] = token
    if basic:
        headers["Authorization"] = "Basic " + base64.b64encode(f"{basic[0]}:{basic[1]}".encode()).decode()
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    ctx = ssl._create_unverified_context() if insecure else None
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            raw = r.read().decode("utf-8", "replace")
            try: return r.status, json.loads(raw)
            except Exception: return r.status, raw
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try: return e.code, json.loads(raw)
        except Exception: return e.code, raw
    except Exception as e:
        return 0, {"error": str(e)}


# --------------------------------------------------------------------------
# Adapter detection
# --------------------------------------------------------------------------
def detect_adapter(prefer_iface=""):
    """Best-effort detection of a monitor-capable Wi-Fi adapter on Linux."""
    info = {"model": "", "chipset": "", "interface": prefer_iface, "monitorCapable": False}
    net = "/sys/class/net"
    candidates = []
    try:
        for iface in sorted(os.listdir(net)):
            if not os.path.isdir(os.path.join(net, iface, "wireless")) and \
               not os.path.exists(os.path.join(net, iface, "phy80211")):
                continue
            driver = ""
            try:
                driver = os.path.basename(os.readlink(os.path.join(net, iface, "device", "driver")))
            except OSError:
                pass
            candidates.append((iface, driver))
    except OSError:
        pass
    chosen = None
    for iface, driver in candidates:
        if prefer_iface and iface == prefer_iface:
            chosen = (iface, driver); break
        if "mt7921" in driver.lower() or "mt76" in driver.lower():
            chosen = (iface, driver); break
    if not chosen and candidates:
        chosen = candidates[0]
    if chosen:
        iface, driver = chosen
        info["interface"] = iface
        info["chipset"] = "MT7921AU" if ("mt7921" in driver.lower() or "mt76" in driver.lower()) else driver
        if "mt7921" in driver.lower() or "mt76" in driver.lower():
            info["model"] = "Alfa AWUS036AXML"
        # monitor capability via iw
        try:
            phy = os.listdir(os.path.join(net, iface, "phy80211", "device", "ieee80211"))
            phy = phy[0] if phy else ""
        except OSError:
            phy = ""
        try:
            out = subprocess.run(["iw", "phy", phy, "info"] if phy else ["iw", "list"],
                                 capture_output=True, text=True, timeout=8).stdout.lower()
            info["monitorCapable"] = ("* monitor" in out) or ("monitor" in out and "supported interface modes" in out)
        except Exception:
            info["monitorCapable"] = True  # mt76 family supports it; assume true if iw unavailable
    return info


# --------------------------------------------------------------------------
# Kismet REST client
# --------------------------------------------------------------------------
class Kismet:
    def __init__(self, url, user, password, insecure=False):
        self.url = url.rstrip("/"); self.auth = (user, password); self.insecure = insecure

    def _get(self, path):
        return http_json("GET", self.url + path, basic=self.auth, insecure=self.insecure)

    def _post(self, path, body):
        return http_json("POST", self.url + path, basic=self.auth, body=body, insecure=self.insecure)

    def status(self):
        code, data = self._get("/system/status.json")
        return data if code == 200 and isinstance(data, dict) else None

    def version(self):
        s = self.status() or {}
        return str(s.get("kismet.system.version", ""))

    def add_source(self, definition):
        # Kismet accepts JSON command bodies on *.cmd endpoints.
        return self._post("/datasource/add_source.cmd", {"definition": definition})

    def sources(self):
        code, data = self._get("/datasource/all_sources.json")
        return data if code == 200 and isinstance(data, list) else []

    def set_channel(self, uuid, channel=None, hoprate=None, channels=None):
        body = {}
        if channel is not None: body["channel"] = str(channel)
        if hoprate is not None: body["rate"] = hoprate
        if channels is not None: body["channels"] = channels
        return self._post(f"/datasource/by-uuid/{uuid}/set_channel.cmd", body)

    def gps(self):
        code, data = self._get("/gps/location.json")
        return data if code == 200 and isinstance(data, dict) else None

    _FIELDS = [
        "kismet.device.base.macaddr", "kismet.device.base.type", "kismet.device.base.channel",
        "kismet.device.base.frequency", "kismet.device.base.manuf", "kismet.device.base.name",
        ["kismet.device.base.signal/kismet.common.signal.last_signal", "signal"],
        "kismet.device.base.packets.total", "kismet.device.base.crypt",
    ]

    def devices_since(self, ts=0):
        body = {"fields": self._FIELDS}
        code, data = self._post(f"/devices/last-time/{int(ts)}/devices.json", body)
        return data if code == 200 and isinstance(data, list) else []

    def alerts_since(self, ts=0):
        code, data = self._get(f"/alerts/last-time/{int(ts)}/alerts.json")
        if code == 200 and isinstance(data, dict):
            return data.get("kismet.alert.list", []) or []
        if code == 200 and isinstance(data, list):
            return data
        return []


def _band_from_khz(freq):
    try:
        mhz = float(freq) / 1000.0
    except (TypeError, ValueError):
        return ""
    if 2400 <= mhz <= 2500: return "2.4GHz"
    if 4900 <= mhz < 5925: return "5GHz"
    if 5925 <= mhz <= 7125: return "6GHz"
    return ""


def _map_type(t):
    t = str(t or "").lower()
    if "ap" in t: return "AP"
    if "client" in t: return "Client"
    if "bridge" in t: return "Bridge"
    return "Unknown"


def kismet_device_to_telemetry(d):
    return {
        "mac": d.get("kismet.device.base.macaddr", ""),
        "type": _map_type(d.get("kismet.device.base.type", "")),
        "ssid": d.get("kismet.device.base.name", "") or "",
        "channel": str(d.get("kismet.device.base.channel", "") or ""),
        "band": _band_from_khz(d.get("kismet.device.base.frequency")),
        "rssi": d.get("signal") or d.get("kismet.device.base.signal/kismet.common.signal.last_signal"),
        "encryption": d.get("kismet.device.base.crypt", "") or "",
        "manufacturer": d.get("kismet.device.base.manuf", "") or "",
        "packets": d.get("kismet.device.base.packets.total", 0) or 0,
    }


# --------------------------------------------------------------------------
# Agent
# --------------------------------------------------------------------------
class Agent:
    def __init__(self, args):
        self.a = args
        self.base = args.hydra_url.rstrip("/")
        self.token = args.token
        self.kismet = Kismet(args.kismet_url, args.kismet_user, args.kismet_pass, insecure=args.insecure)
        self.active_session = None
        self.last_device_ts = 0
        self.last_alert_ts = 0
        self.source_uuid = None
        self.capture_file = None
        self.sim_macs = []
        self._kismet_proc = None
        self._autoload_kismet_creds()

    def _autoload_kismet_creds(self):
        """If the operator left --kismet-user/--pass at defaults, pick up the
        credentials that --setup provisioned into ~/.kismet/kismet_httpd.conf."""
        if (self.a.kismet_user, self.a.kismet_pass) != ("kismet", "kismet"):
            return
        paths = [os.path.expanduser("~/.kismet/kismet_httpd.conf")]
        su = os.getenv("SUDO_USER")
        if su:
            try:
                import pwd
                paths.append(os.path.join(pwd.getpwnam(su).pw_dir, ".kismet", "kismet_httpd.conf"))
            except Exception:
                pass
        for p in paths:
            try:
                u = pw = None
                for line in open(p):
                    line = line.strip()
                    if line.startswith("httpd_username="):
                        u = line.split("=", 1)[1].strip()
                    elif line.startswith("httpd_password="):
                        pw = line.split("=", 1)[1].strip()
                if u and pw:
                    self.kismet.auth = (u, pw)
                    print(f"[kismet] using REST credentials from {p}")
                    return
            except Exception:
                pass

    # --- HYDRA calls ---
    def _hy(self, method, path, body=None):
        return http_json(method, self.base + path, token=self.token, body=body, insecure=self.insecure_hydra())

    def insecure_hydra(self):
        return self.a.insecure

    def heartbeat(self, adapter):
        body = {"adapter": adapter, "host": socket.gethostname(),
                "vpnIp": self.a.vpn_ip, "kismetVersion": self._kismet_version(), "status": "Online"}
        code, data = self._hy("POST", "/api/wireless/agent/heartbeat", body)
        if code != 200:
            print(f"[hb] heartbeat failed ({code}): {data}")
            return []
        return data.get("commands", []) if isinstance(data, dict) else []

    def report_command(self, cmd_id, status, result=""):
        self._hy("POST", f"/api/wireless/agent/command/{cmd_id}/update", {"status": status, "result": result[:400]})

    def push_telemetry(self, devices, alerts):
        if not self.active_session: return
        if not devices and not alerts: return
        code, data = self._hy("POST", "/api/wireless/agent/telemetry",
                              {"sessionId": self.active_session, "devices": devices, "alerts": alerts})
        if code == 200:
            print(f"[tlm] pushed {len(devices)} devices, {len(alerts)} alerts -> {data}")
        else:
            print(f"[tlm] telemetry failed ({code}): {data}")

    def report_capture(self, filename, kind, size, sha256, note=""):
        self._hy("POST", "/api/wireless/agent/capture",
                 {"sessionId": self.active_session, "filename": filename, "kind": kind, "size": size, "sha256": sha256, "note": note})

    # --- Kismet helpers ---
    def _kismet_version(self):
        if self.a.simulate: return "2023-07-R1 (sim)"
        try: return self.kismet.version()
        except Exception: return ""

    def _kismet_port_open(self):
        from urllib.parse import urlparse
        u = urlparse(self.kismet.url)
        host, port = (u.hostname or "127.0.0.1"), (u.port or 2501)
        try:
            with socket.create_connection((host, port), timeout=2):
                return True
        except Exception:
            return False

    def ensure_kismet_running(self, iface):
        """Make sure a local Kismet with a REST API is up; launch it if not."""
        if self.a.simulate:
            return True
        if self.kismet.status():
            return True
        if self._kismet_port_open():
            print("[kismet] REST port is open but status/auth failed -- check that --kismet-user/--kismet-pass "
                  "match ~/.kismet/kismet_httpd.conf (run: sudo python3 wireless_agent.py --setup)")
            return False
        if self._kismet_proc and self._kismet_proc.poll() is None:
            print("[kismet] launched but REST not ready yet")
            return False
        if not shutil.which("kismet"):
            print("[kismet] 'kismet' is not installed -- run: sudo python3 wireless_agent.py --setup")
            return False
        if not iface:
            print("[kismet] no capture interface detected; plug in the Alfa adapter or pass --interface")
            return False
        logdir = self.a.log_dir
        try:
            os.makedirs(logdir, exist_ok=True)
        except OSError:
            logdir = "."
        cmd = ["kismet", "--no-ncurses", "-c", f"{iface}:type=linuxwifi"]
        print(f"[kismet] launching: {' '.join(cmd)} (logs: {logdir}/kismet-agent.log)")
        try:
            logf = open(os.path.join(logdir, "kismet-agent.log"), "ab")
            self._kismet_proc = subprocess.Popen(cmd, stdout=logf, stderr=subprocess.STDOUT, cwd=logdir)
        except Exception as exc:
            print(f"[kismet] failed to launch ({exc}). If this is a permissions error, run --setup and re-login so "
                  "your user is in the 'kismet' group, or run the agent with sudo.")
            return False
        for _ in range(45):
            time.sleep(1)
            if self._kismet_proc.poll() is not None:
                print(f"[kismet] process exited early (code {self._kismet_proc.returncode}); see {logdir}/kismet-agent.log")
                return False
            if self.kismet.status():
                print("[kismet] REST API is up")
                return True
        print(f"[kismet] did not become ready on {self.kismet.url} within 45s; see {logdir}/kismet-agent.log")
        return False

    def ensure_source(self, iface):
        if self.a.simulate:
            self.source_uuid = "sim-uuid"; return True
        if not self.ensure_kismet_running(iface):
            return False
        srcs = self.kismet.sources()
        for s in srcs:
            if s.get("kismet.datasource.interface") == iface or s.get("kismet.datasource.definition", "").startswith(iface):
                self.source_uuid = s.get("kismet.datasource.uuid"); return True
        code, data = self.kismet.add_source(f"{iface}:type=linuxwifi")
        if code == 200:
            for s in self.kismet.sources():
                if s.get("kismet.datasource.interface", "").startswith(iface.replace("mon", "")):
                    self.source_uuid = s.get("kismet.datasource.uuid")
            return True
        print(f"[kismet] add_source failed ({code}): {data}")
        return False

    # --- command dispatch ---
    def handle_command(self, cmd, adapter):
        name = cmd.get("command"); args = cmd.get("args") or {}; cid = cmd.get("id")
        print(f"[cmd] {name} {args}")
        try:
            if name == "configure_source":
                ok = self.ensure_source(args.get("interface") or adapter.get("interface") or self.a.interface)
                self.report_command(cid, "Done" if ok else "Error", "source configured" if ok else "add_source failed")
            elif name == "start_scan":
                self.active_session = args.get("sessionId")
                self.last_device_ts = 0; self.last_alert_ts = 0
                self.ensure_source(args.get("interface") or adapter.get("interface") or self.a.interface)
                self.report_command(cid, "Done", f"scanning session {self.active_session}")
            elif name == "stop_scan":
                self.active_session = None
                self.report_command(cid, "Done", "scan stopped")
            elif name == "set_channel":
                if not self.a.simulate and self.source_uuid:
                    self.kismet.set_channel(self.source_uuid, channel=args.get("channel"))
                self.report_command(cid, "Done", f"channel set {args.get('channel')}")
            elif name == "set_hop":
                if not self.a.simulate and self.source_uuid:
                    self.kismet.set_channel(self.source_uuid, hoprate=args.get("rate"), channels=args.get("channels"))
                self.report_command(cid, "Done", "hop set")
            elif name == "start_capture":
                self.capture_file = args.get("filename") or f"capture-{int(time.time())}.pcapng"
                self.report_command(cid, "Done", f"capture started {self.capture_file}")
            elif name == "stop_capture":
                self._finalize_capture()
                self.report_command(cid, "Done", "capture stopped")
            elif name == "status":
                self.report_command(cid, "Done", json.dumps({"session": self.active_session, "source": self.source_uuid}))
            else:
                self.report_command(cid, "Error", f"unsupported command {name}")
        except Exception as e:
            self.report_command(cid, "Error", str(e)[:300])

    def _finalize_capture(self):
        if not self.capture_file: return
        path = os.path.join(self.a.log_dir, self.capture_file)
        size, sha = 0, ""
        if os.path.exists(path):
            h = hashlib.sha256()
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(65536), b""):
                    h.update(chunk); size += len(chunk)
            sha = h.hexdigest()
        self.report_capture(self.capture_file, "pcapng", size, sha, note="finalized by agent")
        self.capture_file = None

    # --- telemetry collection ---
    def collect(self):
        if self.a.simulate:
            return self._sim_collect()
        now = time.time()
        devs_raw = self.kismet.devices_since(self.last_device_ts)
        self.last_device_ts = now
        devices = [kismet_device_to_telemetry(d) for d in devs_raw if d.get("kismet.device.base.macaddr")]
        gps = self.kismet.gps() or {}
        lat = gps.get("kismet.common.location.geopoint", [None, None])[1] if isinstance(gps.get("kismet.common.location.geopoint"), list) else None
        lon = gps.get("kismet.common.location.geopoint", [None, None])[0] if isinstance(gps.get("kismet.common.location.geopoint"), list) else None
        if lat is not None and lon is not None:
            for d in devices: d["lat"], d["lon"] = lat, lon
        alerts_raw = self.kismet.alerts_since(self.last_alert_ts)
        self.last_alert_ts = now
        alerts = [{"type": a.get("kismet.alert.header", "alert"), "severity": "Medium",
                   "detail": a.get("kismet.alert.text", "")} for a in alerts_raw]
        return devices, alerts

    def _sim_collect(self):
        if not self.sim_macs:
            self.sim_macs = [":".join(f"{random.randint(0,255):02x}" for _ in range(6)) for _ in range(5)]
        ssids = ["CORP-WIFI", "GUEST", "", "VENDOR-IOT", "PACIFICARE-SEC"]
        devices = []
        for i, mac in enumerate(self.sim_macs):
            devices.append({"mac": mac.upper(), "type": "AP" if i % 2 == 0 else "Client",
                            "ssid": ssids[i], "channel": random.choice(["1", "6", "36", "149"]),
                            "band": random.choice(["2.4GHz", "5GHz"]), "rssi": -random.randint(40, 85),
                            "encryption": random.choice(["WPA2", "WPA3", "Open", "WPA2-Enterprise"]),
                            "manufacturer": random.choice(["Cisco", "Aruba", "Ubiquiti", "Apple"]),
                            "packets": random.randint(10, 5000)})
        alerts = []
        if random.random() < 0.3:
            alerts.append({"type": "DEAUTHFLOOD", "severity": "High", "detail": "Simulated deauth flood observed"})
        return devices, alerts

    # --- main loop ---
    def run(self):
        print(f"[agent] starting -> HYDRA {self.base} | simulate={self.a.simulate}")
        cycles = 0
        while True:
            adapter = detect_adapter(self.a.interface) if not self.a.simulate else \
                {"model": "Alfa AWUS036AXML (simulated)", "chipset": "MT7921AU", "interface": self.a.interface or "wlan1", "monitorCapable": True}
            cmds = self.heartbeat(adapter)
            for cmd in cmds:
                self.handle_command(cmd, adapter)
            if self.active_session:
                devices, alerts = self.collect()
                self.push_telemetry(devices, alerts)
            cycles += 1
            if self.a.max_cycles and cycles >= self.a.max_cycles:
                print(f"[agent] reached max-cycles={self.a.max_cycles}, exiting")
                return
            time.sleep(self.a.interval)


# --------------------------------------------------------------------------
# One-time setup: install + provision Kismet for the operator
# --------------------------------------------------------------------------
def _run(cmd, dry=False, **kw):
    print("[setup] $ " + " ".join(cmd))
    if dry:
        return 0, "(dry-run)"
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, **kw)
        if r.stdout.strip(): print("    " + r.stdout.strip()[:600].replace("\n", "\n    "))
        if r.returncode != 0 and r.stderr.strip(): print("    ! " + r.stderr.strip()[:400])
        return r.returncode, r.stdout
    except Exception as e:
        print("    ! exception:", e); return 1, str(e)


def install_kismet(user, dry=False, use_official_repo=False):
    if not shutil.which("apt-get"):
        print("[setup] apt-get not found -- automatic install supports Debian/Kali/Ubuntu only.")
        print("        Install Kismet manually: https://www.kismetwireless.net/docs/readme/installing/")
        return False
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    if use_official_repo:
        print("[setup] adding official Kismet APT repo (latest release)")
        _run(["bash", "-lc",
              "wget -qO /usr/share/keyrings/kismet-archive-keyring.gpg https://www.kismetwireless.net/repos/kismet-release.gpg.key && "
              ". /etc/os-release && "
              "echo \"deb [signed-by=/usr/share/keyrings/kismet-archive-keyring.gpg] https://www.kismetwireless.net/repos/apt/release/$VERSION_CODENAME $VERSION_CODENAME main\" "
              "> /etc/apt/sources.list.d/kismet.list"], dry)
    # Preseed debconf so the install is non-interactive and grants capture rights to the operator.
    preseed = ("kismet-capture-common kismet-capture-common/install-setuid boolean true\n"
               f"kismet-capture-common kismet-capture-common/install-users string {user}\n")
    print("[setup] debconf preseed:\n    " + preseed.replace("\n", "\n    ").rstrip())
    if not dry:
        try: subprocess.run(["debconf-set-selections"], input=preseed, text=True)
        except Exception as e: print("    ! debconf-set-selections:", e)
    _run(["apt-get", "update"], dry, env=env)
    code, _ = _run(["apt-get", "install", "-y", "kismet"], dry, env=env)
    return code == 0


def write_httpd_conf(home, user, password, dry=False):
    conf_dir = os.path.join(home, ".kismet")
    conf = os.path.join(conf_dir, "kismet_httpd.conf")
    content = f"httpd_username={user}\nhttpd_password={password}\n"
    print(f"[setup] writing Kismet REST credentials -> {conf}")
    if dry:
        print("    " + content.replace("\n", "\n    ").rstrip()); return conf
    os.makedirs(conf_dir, exist_ok=True)
    with open(conf, "w") as f: f.write(content)
    os.chmod(conf, 0o600)
    return conf


def run_setup(args):
    import getpass, secrets as _secrets
    dry = args.dry_run
    user = os.getenv("SUDO_USER") or getpass.getuser()
    try:
        import pwd; home = pwd.getpwnam(user).pw_dir
    except Exception:
        home = os.path.expanduser("~")
    is_root = (os.geteuid() == 0) if hasattr(os, "geteuid") else False
    print(f"[setup] HYDRA Wireless Agent provisioning | user={user} home={home} root={is_root} dry_run={dry}")
    if not is_root and not dry:
        print("[setup] Installation needs root. Re-run with:  sudo python3 wireless_agent.py --setup")
        return
    if shutil.which("kismet"):
        print("[setup] Kismet already installed ->", shutil.which("kismet"))
    else:
        print("[setup] Kismet not found; installing ...")
        install_kismet(user, dry=dry, use_official_repo=args.kismet_official_repo)
    _run(["usermod", "-aG", "kismet", user], dry)  # ensure capture-group membership
    pw = args.kismet_pass if (args.kismet_pass and args.kismet_pass != "kismet") else _secrets.token_urlsafe(12)
    conf = write_httpd_conf(home, args.kismet_user, pw, dry=dry)
    if not dry and is_root:
        try:
            import pwd; rec = pwd.getpwnam(user)
            os.chown(conf, rec.pw_uid, rec.pw_gid); os.chown(os.path.dirname(conf), rec.pw_uid, rec.pw_gid)
        except Exception: pass
    adapter = detect_adapter(args.interface)
    print(f"[setup] Wi-Fi adapter detected: {adapter}")
    if not adapter.get("monitorCapable"):
        print("[setup] WARNING: could not confirm monitor-mode support. Ensure the Alfa AWUS036AXML is plugged in and the mt7921u driver is loaded (modern Kali kernels include it).")
    print("\n[setup] DONE. Next steps:")
    print(f"  1. Re-login (or run 'newgrp kismet') so '{user}' gains capture rights.")
    print("  2. Plug in the Alfa AWUS036AXML.")
    print("  3. Start the agent (token comes from HYDRA > Wireless > enroll):")
    print(f"       KISMET_USER={args.kismet_user} KISMET_PASS={pw} \\")
    print("       python3 wireless_agent.py --hydra-url <HYDRA_URL> --token <ENROLL_TOKEN>")
    print(f"\n  Kismet REST credentials provisioned: {args.kismet_user} / {pw}")


def main():
    p = argparse.ArgumentParser(description="HYDRA Wireless Agent (Kismet bridge for field Wi-Fi assessment)")
    p.add_argument("--hydra-url", default=os.getenv("HYDRA_URL", "http://127.0.0.1:8891"), help="HYDRA base URL")
    p.add_argument("--token", default=os.getenv("HYDRA_AGENT_TOKEN", ""), help="agent enrollment token")
    p.add_argument("--kismet-url", default=os.getenv("KISMET_URL", "http://127.0.0.1:2501"))
    p.add_argument("--kismet-user", default=os.getenv("KISMET_USER", "kismet"))
    p.add_argument("--kismet-pass", default=os.getenv("KISMET_PASS", "kismet"))
    p.add_argument("--interface", default=os.getenv("WIRELESS_IFACE", ""), help="capture interface (auto-detected if blank)")
    p.add_argument("--vpn-ip", default=os.getenv("VPN_IP", ""))
    p.add_argument("--log-dir", default=os.getenv("KISMET_LOGDIR", os.path.expanduser("~/.kismet/logs")))
    p.add_argument("--interval", type=float, default=float(os.getenv("AGENT_INTERVAL", "10")))
    p.add_argument("--max-cycles", type=int, default=0, help="stop after N cycles (0=forever); for testing")
    p.add_argument("--insecure", action="store_true", help="skip TLS verification (self-signed HYDRA)")
    p.add_argument("--simulate", action="store_true", help="fabricate adapter+telemetry; no real Kismet")
    p.add_argument("--setup", action="store_true", help="one-time: install + provision Kismet for the operator, then exit")
    p.add_argument("--kismet-official-repo", action="store_true", help="during --setup, add the official Kismet APT repo for the latest release")
    p.add_argument("--dry-run", action="store_true", help="with --setup, print the steps without executing them")
    args = p.parse_args()
    if args.setup:
        run_setup(args); return
    if not args.token:
        print("ERROR: --token (agent enrollment token) is required", file=sys.stderr); sys.exit(2)
    try:
        Agent(args).run()
    except KeyboardInterrupt:
        print("\n[agent] stopped")


if __name__ == "__main__":
    main()
