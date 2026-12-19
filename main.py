"""
Modular Threat Detection Engine
Engineered by Sohail Khan | SOC Analyst

Windows-focused local endpoint monitoring application.
Requires: Python 3.10+, customtkinter, psutil
Run: python main.py

Important:
- This is a defensive endpoint monitoring tool, not a replacement for EDR/antivirus.
- Findings are heuristic and require analyst validation.
- Response actions are intentionally approval-based and limited.
"""
from __future__ import annotations

import csv
import hashlib
import json
import os
import platform
import queue
import re
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import uuid
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

try:
    import customtkinter as ctk
    import psutil
except ImportError as exc:
    raise SystemExit(
        "Missing dependency. Run: pip install -r requirements.txt\n"
        f"Details: {exc}"
    )

APP_DIR = Path(__file__).resolve().parent
DATA_DIR = APP_DIR / "data"
RULE_DIR = APP_DIR / "detection_rules"
DB_PATH = DATA_DIR / "security_events.db"
CONFIG_PATH = DATA_DIR / "config.json"
LOG_PATH = DATA_DIR / "application.log"
for p in (DATA_DIR, RULE_DIR):
    p.mkdir(parents=True, exist_ok=True)

DEFAULT_CONFIG = {
    "poll_interval_seconds": 5,
    "max_events_in_memory": 2000,
    "trusted_processes": ["explorer.exe", "svchost.exe", "services.exe", "lsass.exe"],
    "blocked_sha256": [],
    "trusted_sha256": [],
    "trusted_remote_ips": ["127.0.0.1", "::1"],
    "learn_baseline": True
}

def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")

def log(message: str) -> None:
    try:
        with LOG_PATH.open("a", encoding="utf-8") as f:
            f.write(f"{now_iso()} {message}\n")
    except OSError:
        pass

def safe_text(value: Any) -> str:
    return str(value or "")

def sha256_file(path: str) -> str | None:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for block in iter(lambda: f.read(1024 * 1024), b""):
                h.update(block)
        return h.hexdigest()
    except (OSError, PermissionError):
        return None

class Store:
    def __init__(self, path: Path):
        self.path = path
        self.lock = threading.RLock()
        self._init()

    def connect(self):
        con = sqlite3.connect(self.path, timeout=15)
        con.row_factory = sqlite3.Row
        return con

    def _init(self):
        with self.connect() as c:
            c.executescript("""
            CREATE TABLE IF NOT EXISTS events(
                id TEXT PRIMARY KEY, timestamp TEXT, event_type TEXT,
                process_name TEXT, pid INTEGER, ppid INTEGER, username TEXT,
                executable TEXT, command_line TEXT, remote_ip TEXT,
                remote_port INTEGER, local_ip TEXT, local_port INTEGER,
                details TEXT
            );
            CREATE TABLE IF NOT EXISTS alerts(
                id TEXT PRIMARY KEY, timestamp TEXT, verdict TEXT,
                severity TEXT, score INTEGER, title TEXT, process_name TEXT,
                pid INTEGER, summary TEXT, evidence TEXT, votes TEXT,
                status TEXT DEFAULT 'Open', event_data TEXT DEFAULT '{}'
            );
            CREATE TABLE IF NOT EXISTS baseline(
                item_type TEXT, item_value TEXT, first_seen TEXT, last_seen TEXT,
                count INTEGER DEFAULT 1, PRIMARY KEY(item_type,item_value)
            );
            CREATE TABLE IF NOT EXISTS audit(
                id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT,
                action TEXT, details TEXT
            );
            """)
            # Safe migration for databases created by earlier application versions.
            alert_columns = {row[1] for row in c.execute("PRAGMA table_info(alerts)").fetchall()}
            if "event_data" not in alert_columns:
                c.execute("ALTER TABLE alerts ADD COLUMN event_data TEXT DEFAULT '{}'")

    def add_event(self, e):
        with self.lock, self.connect() as c:
            c.execute("""INSERT OR IGNORE INTO events VALUES
            (?,?,?,?,?,?,?,?,?,?,?,?,?,?)""", (
                e["id"], e["timestamp"], e["event_type"], e.get("process_name"),
                e.get("pid"), e.get("ppid"), e.get("username"), e.get("executable"),
                e.get("command_line"), e.get("remote_ip"), e.get("remote_port"),
                e.get("local_ip"), e.get("local_port"),
                json.dumps(e.get("details", {}), ensure_ascii=False)
            ))

    def recent_events(self, limit=500):
        with self.connect() as c:
            rows = c.execute("SELECT * FROM events ORDER BY timestamp DESC LIMIT ?", (limit,)).fetchall()
            return [dict(r) for r in rows]

    def add_alert(self, a):
        with self.lock, self.connect() as c:
            c.execute("""INSERT INTO alerts
            (id,timestamp,verdict,severity,score,title,process_name,pid,summary,evidence,votes,status,event_data)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,'Open',?)""", (
                a["id"], a["timestamp"], a["verdict"], a["severity"], a["score"],
                a["title"], a.get("process_name"), a.get("pid"), a["summary"],
                json.dumps(a["evidence"], ensure_ascii=False),
                json.dumps(a["votes"], ensure_ascii=False),
                json.dumps(a.get("event", {}), ensure_ascii=False)
            ))

    def recent_alerts(self, limit=500):
        with self.connect() as c:
            return [dict(r) for r in c.execute(
                "SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ?", (limit,)
            ).fetchall()]

    def update_alert_status(self, alert_id, status):
        with self.connect() as c:
            c.execute("UPDATE alerts SET status=? WHERE id=?", (status, alert_id))
            c.execute("INSERT INTO audit(timestamp,action,details) VALUES(?,?,?)",
                      (now_iso(), "Alert status changed", f"{alert_id}: {status}"))

    def baseline_seen(self, item_type, value):
        with self.connect() as c:
            row = c.execute("SELECT count FROM baseline WHERE item_type=? AND item_value=?",
                            (item_type, value)).fetchone()
            return int(row["count"]) if row else 0

    def baseline_add(self, item_type, value):
        if not value:
            return
        with self.connect() as c:
            c.execute("""INSERT INTO baseline(item_type,item_value,first_seen,last_seen,count)
            VALUES(?,?,?,?,1)
            ON CONFLICT(item_type,item_value) DO UPDATE SET
            last_seen=excluded.last_seen,count=count+1""",
            (item_type, value, now_iso(), now_iso()))

    def baseline_rows(self):
        with self.connect() as c:
            return [dict(r) for r in c.execute(
                "SELECT * FROM baseline ORDER BY count DESC LIMIT 1000").fetchall()]

    def audit(self, action, details):
        with self.connect() as c:
            c.execute("INSERT INTO audit(timestamp,action,details) VALUES(?,?,?)",
                      (now_iso(), action, details))

    def reset_monitoring_data(self):
        """Delete monitoring records while preserving rules and settings."""
        with self.lock, self.connect() as c:
            c.execute("DELETE FROM events")
            c.execute("DELETE FROM alerts")
            c.execute("DELETE FROM baseline")
            c.execute("DELETE FROM audit")
            c.execute(
                "DELETE FROM sqlite_sequence WHERE name='audit'"
            )
class RuleManager:
    REQUIRED = {"rule_id", "rule_name", "enabled", "severity", "conditions"}

    def __init__(self, folder: Path):
        self.folder = folder
        self.folder.mkdir(exist_ok=True)
        self.rules = []
        self.reload()

    def validate(self, rule):
        if not isinstance(rule, dict):
            raise ValueError("Rule must be a JSON object.")
        missing = self.REQUIRED - set(rule)
        if missing:
            raise ValueError("Missing fields: " + ", ".join(sorted(missing)))
        if not isinstance(rule["conditions"], dict) or not rule["conditions"]:
            raise ValueError("conditions must be a non-empty object.")
        if rule["severity"] not in ("Informational", "Low", "Medium", "High", "Critical"):
            raise ValueError("Invalid severity.")
        if not isinstance(rule["enabled"], bool):
            raise ValueError("enabled must be true or false.")
        return True

    def reload(self):
        loaded = []
        for path in sorted(self.folder.glob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                items = data if isinstance(data, list) else [data]
                for item in items:
                    self.validate(item)
                    item["_source_file"] = path.name
                    loaded.append(item)
            except Exception as exc:
                log(f"Rule load error {path.name}: {exc}")
        self.rules = loaded
        return len(loaded)

    def import_file(self, source: str):
        raw = json.loads(Path(source).read_text(encoding="utf-8"))
        items = raw if isinstance(raw, list) else [raw]
        for item in items:
            self.validate(item)
        existing = {r["rule_id"] for r in self.rules}
        for item in items:
            if item["rule_id"] in existing:
                raise ValueError(f"Rule ID already exists: {item['rule_id']}")
        target = self.folder / (Path(source).stem + "_" + datetime.now().strftime("%Y%m%d%H%M%S") + ".json")
        target.write_text(json.dumps(items if len(items) > 1 else items[0], indent=2), encoding="utf-8")
        self.reload()
        return len(items)

    def export_all(self, destination):
        clean = [{k:v for k,v in r.items() if not k.startswith("_")} for r in self.rules]
        Path(destination).write_text(json.dumps(clean, indent=2), encoding="utf-8")

    def set_enabled(self, rule_id, enabled):
        for path in self.folder.glob("*.json"):
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
                items = raw if isinstance(raw, list) else [raw]
                changed = False
                for item in items:
                    if item.get("rule_id") == rule_id:
                        item["enabled"] = bool(enabled)
                        changed = True
                if changed:
                    path.write_text(json.dumps(items if isinstance(raw, list) else items[0], indent=2), encoding="utf-8")
            except Exception:
                continue
        self.reload()

    def remove(self, rule_id):
        for path in self.folder.glob("*.json"):
            try:
                raw = json.loads(path.read_text(encoding="utf-8"))
                items = raw if isinstance(raw, list) else [raw]
                kept = [x for x in items if x.get("rule_id") != rule_id]
                if len(kept) != len(items):
                    if not kept:
                        path.unlink()
                    else:
                        path.write_text(json.dumps(kept if isinstance(raw, list) else kept[0], indent=2), encoding="utf-8")
                    self.reload()
                    return True
            except Exception:
                continue
        return False

    @staticmethod
    def matches(event, conditions):
        for key, expected in conditions.items():
            actual = event.get(key)
            if key == "command_contains":
                cmd = safe_text(event.get("command_line")).lower()
                terms = expected if isinstance(expected, list) else [expected]
                if not any(safe_text(term).lower() in cmd for term in terms):
                    return False
            elif key == "process_name":
                names = expected if isinstance(expected, list) else [expected]
                if safe_text(actual).lower() not in [safe_text(x).lower() for x in names]:
                    return False
            elif key == "remote_ip":
                ips = expected if isinstance(expected, list) else [expected]
                if safe_text(actual) not in [safe_text(x) for x in ips]:
                    return False
            elif key == "event_type":
                types = expected if isinstance(expected, list) else [expected]
                if safe_text(actual) not in types:
                    return False
            elif key == "executable_contains":
                if safe_text(expected).lower() not in safe_text(event.get("executable")).lower():
                    return False
            elif key == "command_regex":
                if not re.search(safe_text(expected), safe_text(event.get("command_line")), re.I):
                    return False
            elif key == "min_remote_port":
                if not event.get("remote_port") or int(event["remote_port"]) < int(expected):
                    return False
            else:
                # Unknown condition keys are rejected instead of silently ignored.
                return False
        return True

    def evaluate(self, event):
        matches = []
        for rule in self.rules:
            if rule.get("enabled") and self.matches(event, rule["conditions"]):
                matches.append({
                    "rule_id": rule["rule_id"], "rule_name": rule["rule_name"],
                    "severity": rule["severity"], "reason": rule.get("description", rule["rule_name"]),
                    "mitre_attack": rule.get("mitre_attack", "")
                })
        return matches

class WindowsCollector:
    def __init__(self, store: Store, config: dict, output_queue: queue.Queue):
        self.store, self.config, self.q = store, config, output_queue
        self.stop_event = threading.Event()
        self.thread = None
        self.previous_processes = set()
        self.previous_connections = set()
        self.initialized = False

    def start(self):
        if self.thread and self.thread.is_alive():
            return
        self.stop_event.clear()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def stop(self):
        self.stop_event.set()

    def _emit(self, event):
        self.store.add_event(event)
        try:
            self.q.put_nowait(event)
        except queue.Full:
            pass

    def _run(self):
        log("Monitoring collector started")
        # Establish a starting snapshot so already-running processes are not
        # falsely reported as newly launched when monitoring first starts.
        try:
            self.previous_processes = set(psutil.pids())
            self.initialized = True
        except Exception as exc:
            log(f"Initial process snapshot unavailable: {exc}")
        while not self.stop_event.is_set():
            try:
                self.collect_processes()
                self.collect_connections()
            except Exception as exc:
                log(f"Collector error: {exc}")
            self.stop_event.wait(max(2, int(self.config.get("poll_interval_seconds", 5))))
        log("Monitoring collector stopped")

    def collect_processes(self):
        current = set()
        for proc in psutil.process_iter(["pid", "ppid", "name", "exe", "cmdline", "username"]):
            try:
                info = proc.info
                pid = int(info.get("pid") or 0)
                name = safe_text(info.get("name"))
                current.add(pid)
                if pid not in self.previous_processes:
                    event = {
                        "id": str(uuid.uuid4()), "timestamp": now_iso(),
                        "event_type": "process_start", "process_name": name,
                        "pid": pid, "ppid": info.get("ppid"),
                        "username": info.get("username"), "executable": info.get("exe"),
                        "command_line": " ".join(info.get("cmdline") or []),
                        "remote_ip": None, "remote_port": None,
                        "local_ip": None, "local_port": None, "details": {}
                    }
                    self._emit(event)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                continue
        self.previous_processes = current

    def collect_connections(self):
        for conn in psutil.net_connections(kind="inet"):
            try:
                if not conn.raddr or not conn.pid:
                    continue
                remote_ip = conn.raddr.ip
                remote_port = conn.raddr.port
                key = (conn.pid, remote_ip, remote_port, conn.status)
                if key in self.previous_connections:
                    continue
                self.previous_connections.add(key)
                try:
                    proc = psutil.Process(conn.pid)
                    name = proc.name()
                    exe = proc.exe()
                    cmd = " ".join(proc.cmdline())
                    user = proc.username()
                    ppid = proc.ppid()
                except (psutil.Error, OSError):
                    name, exe, cmd, user, ppid = "Unknown", "", "", "", None
                event = {
                    "id": str(uuid.uuid4()), "timestamp": now_iso(),
                    "event_type": "network_connection", "process_name": name,
                    "pid": conn.pid, "ppid": ppid, "username": user,
                    "executable": exe, "command_line": cmd,
                    "remote_ip": remote_ip, "remote_port": remote_port,
                    "local_ip": getattr(conn.laddr, "ip", None),
                    "local_port": getattr(conn.laddr, "port", None),
                    "details": {"connection_status": conn.status}
                }
                self._emit(event)
            except Exception:
                continue
        # Bound memory used for deduplication.
        if len(self.previous_connections) > 10000:
            self.previous_connections = set(list(self.previous_connections)[-5000:])

class FiveVoterEngine:
    def __init__(self, rules: RuleManager, store: Store, config: dict):
        self.rules, self.store, self.config = rules, store, config
        self.seen_recent = defaultdict(list)
        self.alerted_keys = set()

    def _vote(self, name, verdict, reason, evidence=None, confidence=50):
        return {"voter": name, "verdict": verdict, "reason": reason,
                "evidence": evidence or [], "confidence": int(confidence)}

    def evaluate(self, event):
        votes = []
        evidence_all = []
        matches = self.rules.evaluate(event)
        if matches:
            severity_order = {"Informational": 1, "Low": 2, "Medium": 3, "High": 4, "Critical": 5}
            strongest = max(matches, key=lambda x: severity_order.get(x["severity"], 1))
            votes.append(self._vote("Rule-based detection", "MALICIOUS",
                f"{len(matches)} enabled detection rule(s) matched; strongest: {strongest['rule_name']}.",
                matches, 95 if strongest["severity"] in ("Critical", "High") else 80))
            evidence_all.extend(matches)
        else:
            votes.append(self._vote("Rule-based detection", "INCONCLUSIVE",
                                    "No enabled rule matched this event.", [], 20))

        name = safe_text(event.get("process_name")).lower()
        cmd = safe_text(event.get("command_line")).lower()
        suspicious_terms = ["-encodedcommand", " -enc ", "frombase64string", "downloadstring",
                            "invoke-expression", " iwr ", " iex ", "bitsadmin", "certutil -urlcache"]
        hits = [term.strip() for term in suspicious_terms if term in cmd]
        if hits:
            votes.append(self._vote("Behavioral analysis", "MALICIOUS",
                "Command line contains suspicious script or download indicators.",
                hits, 82))
            evidence_all.extend([{"behavior_indicator": x} for x in hits])
        elif name in ("winword.exe", "excel.exe", "powerpnt.exe") and event.get("event_type") == "process_start":
            votes.append(self._vote("Behavioral analysis", "INCONCLUSIVE",
                "Office process observed; parent-process telemetry is not sufficient here to label it malicious.",
                [], 35))
        else:
            votes.append(self._vote("Behavioral analysis", "INCONCLUSIVE",
                "No high-confidence suspicious command-line behavior identified in this event.", [], 45))

        pid = event.get("pid")
        if event.get("event_type") == "network_connection" and pid:
            # Correlate the network event with recently observed process starts for this PID.
            related = [x for x in self.seen_recent.get(pid, []) if x.get("event_type") == "process_start"]
            if related and (name in ("powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe")):
                votes.append(self._vote("Event correlation", "MALICIOUS",
                    "A script-capable or LOLBin process started and then opened a network connection.",
                    [{"process": name, "remote_ip": event.get("remote_ip"),
                      "remote_port": event.get("remote_port")}], 78))
            else:
                votes.append(self._vote("Event correlation", "INCONCLUSIVE",
                    "No suspicious multi-event sequence was established.", [], 40))
        else:
            votes.append(self._vote("Event correlation", "INCONCLUSIVE",
                                    "Waiting for related events; this event alone is insufficient.", [], 30))

        baseline_key = f"{name}|{safe_text(event.get('executable')).lower()}"
        known = self.store.baseline_seen("process", baseline_key) > 0
        if known:
            votes.append(self._vote("Baseline learning", "LEGITIMATE",
                "This process name and executable path have been observed before on this device.",
                [{"baseline_key": baseline_key}], 65))
        elif event.get("event_type") == "process_start":
            votes.append(self._vote("Baseline learning", "INCONCLUSIVE",
                "This process/path combination is new to the local baseline; new does not mean malicious.",
                [{"baseline_key": baseline_key}], 45))
        else:
            votes.append(self._vote("Baseline learning", "INCONCLUSIVE",
                                    "No comparable baseline entry is available.", [], 35))

        trusted_names = [x.lower() for x in self.config.get("trusted_processes", [])]
        trusted_hashes = [x.lower() for x in self.config.get("trusted_sha256", [])]
        blocked_hashes = [x.lower() for x in self.config.get("blocked_sha256", [])]
        digest = sha256_file(event.get("executable") or "") if event.get("event_type") == "process_start" else None
        if digest and digest.lower() in blocked_hashes:
            votes.append(self._vote("Trust and reputation", "MALICIOUS",
                "Executable SHA-256 matches the locally configured blocklist.",
                [{"sha256": digest}], 100))
            evidence_all.append({"blocked_sha256": digest})
        elif (name in trusted_names) or (digest and digest.lower() in trusted_hashes) or (
            event.get("remote_ip") in self.config.get("trusted_remote_ips", [])
        ):
            votes.append(self._vote("Trust and reputation", "LEGITIMATE",
                "Process name, file hash or remote IP is present in the local trusted list.",
                [{"process": name, "sha256": digest, "remote_ip": event.get("remote_ip")}], 70))
        else:
            votes.append(self._vote("Trust and reputation", "INCONCLUSIVE",
                "No matching local trust or blocklist entry; reputation is not checked against an online service.",
                [], 40))

        self.seen_recent[pid].append(event)
        if event.get("event_type") == "process_start" and self.config.get("learn_baseline", True):
            self.store.baseline_add("process", baseline_key)
        if event.get("event_type") == "network_connection" and self.config.get("learn_baseline", True):
            self.store.baseline_add("remote", safe_text(event.get("remote_ip")))

        counts = Counter(v["verdict"] for v in votes)
        mal, legit, inc = counts["MALICIOUS"], counts["LEGITIMATE"], counts["INCONCLUSIVE"]
        if mal > legit:
            verdict = "MALICIOUS"
        elif legit > mal:
            verdict = "LEGITIMATE"
        else:
            verdict = "UNDETERMINED"

        # Critical evidence override: verified local blocklist hash cannot be outvoted.
        if any(v["voter"] == "Trust and reputation" and v["verdict"] == "MALICIOUS"
               and v["confidence"] == 100 for v in votes):
            verdict = "MALICIOUS"

        agreement = round(max(mal, legit) / max(1, len(votes)) * 100)
        avg_conf = round(sum(v["confidence"] for v in votes) / max(1, len(votes)))
        score = min(100, round((mal * 20) + (avg_conf * 0.35) + (len(evidence_all) * 5)))
        severity = "Critical" if verdict == "MALICIOUS" and score >= 85 else (
            "High" if verdict == "MALICIOUS" and score >= 65 else (
            "Medium" if verdict == "MALICIOUS" else "Informational"))
        return {
            "id": str(uuid.uuid4()), "timestamp": now_iso(), "verdict": verdict,
            "severity": severity, "score": score,
            "title": f"{verdict.title()} activity: {event.get('process_name') or event.get('event_type')}",
            "process_name": event.get("process_name"), "pid": event.get("pid"),
            "summary": f"Votes: {mal} malicious, {legit} legitimate, {inc} inconclusive. Voting agreement: {agreement}%.",
            "evidence": evidence_all, "votes": votes, "event": event,
            "counts": {"malicious": mal, "legitimate": legit, "inconclusive": inc},
            "agreement": agreement
        }

class DetectionApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")
        self.title("Modular Threat Detection Engine | Engineered by Sohail Khan")
        self.geometry("1450x900")
        self.minsize(1050, 700)
        self.config_data = self.load_config()
        self.store = Store(DB_PATH)
        self.rules = RuleManager(RULE_DIR)
        self.engine = FiveVoterEngine(self.rules, self.store, self.config_data)
        self.event_queue = queue.Queue(maxsize=5000)
        self.collector = WindowsCollector(self.store, self.config_data, self.event_queue)
        self.monitoring = False
        self.last_alerts = {}
        self._build_ui()
        self.refresh_all()
        self.after(500, self.process_queue)
        self.protocol("WM_DELETE_WINDOW", self.on_close)

    def load_config(self):
        if CONFIG_PATH.exists():
            try:
                data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
                return {**DEFAULT_CONFIG, **data}
            except Exception:
                pass
        CONFIG_PATH.write_text(json.dumps(DEFAULT_CONFIG, indent=2), encoding="utf-8")
        return DEFAULT_CONFIG.copy()

    def save_config(self):
        CONFIG_PATH.write_text(json.dumps(self.config_data, indent=2), encoding="utf-8")

    def _build_ui(self):
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self.sidebar = ctk.CTkFrame(self, width=205, corner_radius=0)
        self.sidebar.grid(row=0, column=0, sticky="nsew")
        self.sidebar.grid_propagate(False)
        ctk.CTkLabel(self.sidebar, text="THREAT ENGINE", font=ctk.CTkFont(size=20, weight="bold")).pack(padx=14, pady=(24, 4))
        ctk.CTkLabel(self.sidebar, text="Endpoint Defense Platform", text_color="#8B949E").pack(padx=12, pady=(0, 20))
        self.nav_buttons = {}
        for key, label in [
            ("Dashboard", "Dashboard"), ("Live Events", "Live Monitoring"),
            ("Alerts", "Alert Center"), ("Rules", "Detection Rules"),
            ("Investigation", "Investigation"), ("Baseline", "Normal Activity"),
            ("Trust", "Trusted Items"), ("Reports", "Reports & Export"),
            ("Settings", "Settings & Help")
        ]:
            b = ctk.CTkButton(self.sidebar, text=label, anchor="w", height=39,
                              fg_color="transparent", hover_color="#263342",
                              command=lambda k=key: self.show_page(k))
            b.pack(fill="x", padx=10, pady=3)
            self.nav_buttons[key] = b
        self.sidebar_bottom = ctk.CTkFrame(self.sidebar, fg_color="transparent")
        self.sidebar_bottom.pack(side="bottom", fill="x", padx=12, pady=16)
        self.status_label = ctk.CTkLabel(self.sidebar_bottom, text="● MONITORING STOPPED", text_color="#D29922")
        self.status_label.pack(anchor="w")
        ctk.CTkLabel(self.sidebar_bottom, text="Engineered by Sohail Khan\nSOC Analyst",
                     text_color="#8B949E", justify="left").pack(anchor="w", pady=(8, 0))

        self.content = ctk.CTkFrame(self, corner_radius=0, fg_color="#0D1117")
        self.content.grid(row=0, column=1, sticky="nsew")
        self.content.grid_rowconfigure(0, weight=1)
        self.content.grid_columnconfigure(0, weight=1)
        self.pages = {}
        self.current_page = None
        self._make_pages()
        self.show_page("Dashboard")

    def scroll_page(self, parent):
        """Every page gets both vertical and horizontal scrollbars."""
        wrapper = ctk.CTkFrame(parent, fg_color="transparent")
        wrapper.pack(fill="both", expand=True, padx=12, pady=12)
        canvas = __import__("tkinter").Canvas(wrapper, bg="#0D1117", highlightthickness=0)
        vbar = ctk.CTkScrollbar(wrapper, orientation="vertical", command=canvas.yview)
        hbar = ctk.CTkScrollbar(wrapper, orientation="horizontal", command=canvas.xview)
        canvas.configure(yscrollcommand=vbar.set, xscrollcommand=hbar.set)
        vbar.pack(side="right", fill="y")
        hbar.pack(side="bottom", fill="x")
        canvas.pack(side="left", fill="both", expand=True)
        inner = ctk.CTkFrame(canvas, fg_color="transparent")
        window_id = canvas.create_window((0, 0), window=inner, anchor="nw")
        inner.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(window_id, width=max(e.width, inner.winfo_reqwidth())))
        def wheel(event):
            canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")
        canvas.bind("<MouseWheel>", wheel)
        inner.bind("<MouseWheel>", wheel)
        return inner

    def _make_pages(self):
        import tkinter as tk
        for key in ["Dashboard", "Live Events", "Alerts", "Rules", "Investigation", "Baseline", "Trust", "Reports", "Settings"]:
            page = ctk.CTkFrame(self.content, fg_color="#0D1117")
            self.pages[key] = page
        self._dashboard_page()
        self._events_page()
        self._alerts_page()
        self._rules_page()
        self._investigation_page()
        self._baseline_page()
        self._trust_page()
        self._reports_page()
        self._settings_page()

    def show_page(self, key):
        for p in self.pages.values():
            p.grid_forget()
        self.pages[key].grid(row=0, column=0, sticky="nsew")
        self.current_page = key
        self.refresh_page(key)

    def header(self, parent, title, subtitle):
        ctk.CTkLabel(parent, text=title, font=ctk.CTkFont(size=25, weight="bold")).pack(anchor="w", pady=(8, 2))
        ctk.CTkLabel(parent, text=subtitle, text_color="#9DA7B3", wraplength=1050, justify="left").pack(anchor="w", pady=(0, 15))

    def _dashboard_page(self):
        p = self.scroll_page(self.pages["Dashboard"])
        self.header(p, "Security Dashboard", "A live overview of events collected and decisions made by the five detection voters.")
        bar = ctk.CTkFrame(p)
        bar.pack(fill="x", pady=8)
        self.monitor_button = ctk.CTkButton(bar, text="▶ Start Monitoring", command=self.toggle_monitoring, height=40)
        self.monitor_button.pack(side="left", padx=10, pady=10)
        ctk.CTkButton(bar, text="↻ Refresh", command=self.refresh_all).pack(side="left", padx=5, pady=10)
        self.stat_frame = ctk.CTkFrame(p, fg_color="transparent")
        self.stat_frame.pack(fill="x", pady=10)
        self.stat_labels = {}
        for i, (key, label) in enumerate([
            ("events", "Events collected"), ("malicious", "Malicious verdicts"),
            ("legitimate", "Legitimate verdicts"), ("undetermined", "Undetermined"),
            ("rules", "Enabled detection rules")
        ]):
            card = ctk.CTkFrame(self.stat_frame, corner_radius=10)
            card.grid(row=0, column=i, padx=5, sticky="nsew")
            self.stat_frame.grid_columnconfigure(i, weight=1)
            ctk.CTkLabel(card, text=label, text_color="#9DA7B3").pack(padx=12, pady=(12, 4))
            val = ctk.CTkLabel(card, text="0", font=ctk.CTkFont(size=25, weight="bold"))
            val.pack(padx=12, pady=(0, 12))
            self.stat_labels[key] = val
        ctk.CTkLabel(p, text="How the five voters work", font=ctk.CTkFont(size=18, weight="bold")).pack(anchor="w", pady=(20, 8))
        descriptions = [
            ("1. Rule-based detection", "Checks events against the detection rules you import."),
            ("2. Behavioral analysis", "Looks for suspicious command-line patterns and process behavior."),
            ("3. Event correlation", "Connects related process and network events to identify suspicious sequences."),
            ("4. Baseline learning", "Compares activity with previously observed activity on this computer."),
            ("5. Trust and reputation", "Checks local trusted items and SHA-256 block/trust lists. No online reputation lookup is performed.")
        ]
        for title, desc in descriptions:
            row = ctk.CTkFrame(p)
            row.pack(fill="x", pady=3)
            ctk.CTkLabel(row, text=title, width=230, anchor="w", font=ctk.CTkFont(weight="bold")).pack(side="left", padx=12, pady=10)
            ctk.CTkLabel(row, text=desc, anchor="w", justify="left", wraplength=850).pack(side="left", padx=8, pady=10)

    def _events_page(self):
        p = self.scroll_page(self.pages["Live Events"])
        self.header(p, "Live Monitoring", "New process starts and newly observed outbound network connections are collected while monitoring is running.")
        self.event_text = ctk.CTkTextbox(p, height=600, wrap="none")
        self.event_text.pack(fill="both", expand=True)

    def _alerts_page(self):
        p = self.scroll_page(self.pages["Alerts"])
        self.header(p, "Alert Center", "Review classifications, voting counts and alert status. Select an alert to inspect the full evidence.")
        row = ctk.CTkFrame(p, fg_color="transparent")
        row.pack(fill="x", pady=5)
        ctk.CTkButton(row, text="Refresh Alerts", command=self.refresh_alerts).pack(side="left")
        self.alert_text = ctk.CTkTextbox(p, height=600, wrap="none")
        self.alert_text.pack(fill="both", expand=True)

    def _rules_page(self):
        p = self.scroll_page(self.pages["Rules"])
        self.header(p, "Detection Rule Library", "Import JSON rules, enable or disable them, remove obsolete rules, and export your rule collection.")
        bar = ctk.CTkFrame(p)
        bar.pack(fill="x", pady=6)
        ctk.CTkButton(bar, text="Import Rule JSON", command=self.import_rule).pack(side="left", padx=5, pady=8)
        ctk.CTkButton(bar, text="Export All Rules", command=self.export_rules).pack(side="left", padx=5, pady=8)
        ctk.CTkButton(bar, text="Refresh", command=self.refresh_rules).pack(side="left", padx=5, pady=8)
        self.rule_text = ctk.CTkTextbox(p, height=480, wrap="none")
        self.rule_text.pack(fill="both", expand=True)
        edit = ctk.CTkFrame(p)
        edit.pack(fill="x", pady=8)
        self.rule_id_entry = ctk.CTkEntry(edit, placeholder_text="Enter exact Rule ID", width=260)
        self.rule_id_entry.pack(side="left", padx=6, pady=8)
        ctk.CTkButton(edit, text="Enable", command=lambda: self.set_rule(True)).pack(side="left", padx=4)
        ctk.CTkButton(edit, text="Disable", command=lambda: self.set_rule(False)).pack(side="left", padx=4)
        ctk.CTkButton(edit, text="Remove", fg_color="#8B2525", hover_color="#A83232", command=self.remove_rule).pack(side="left", padx=4)

    def _investigation_page(self):
        p = self.scroll_page(self.pages["Investigation"])
        self.header(p, "Investigation Workspace", "Enter an alert ID from the Alert Center to view its five voter decisions and supporting evidence.")
        row = ctk.CTkFrame(p)
        row.pack(fill="x", pady=6)
        self.investigation_id = ctk.CTkEntry(row, placeholder_text="Alert ID", width=430)
        self.investigation_id.pack(side="left", padx=8, pady=8)
        ctk.CTkButton(row, text="Open Investigation", command=self.open_investigation).pack(side="left", padx=5)
        self.investigation_text = ctk.CTkTextbox(p, height=650, wrap="none")
        self.investigation_text.pack(fill="both", expand=True)

    def _baseline_page(self):
        p = self.scroll_page(self.pages["Baseline"])
        self.header(p, "Normal Activity Baseline", "The baseline records process paths and remote IPs observed on this computer. A new item is not automatically malicious.")
        ctk.CTkButton(p, text="Refresh Baseline", command=self.refresh_baseline).pack(anchor="w", pady=6)
        self.baseline_text = ctk.CTkTextbox(p, height=600, wrap="none")
        self.baseline_text.pack(fill="both", expand=True)

    def _trust_page(self):
        p = self.scroll_page(self.pages["Trust"])
        self.header(p, "Trusted Items and Local Blocklists", "Manage local trust lists. Trusting a process name is broad; prefer trusted SHA-256 hashes for stronger identification.")
        self.trust_text = ctk.CTkTextbox(p, height=350, wrap="none")
        self.trust_text.pack(fill="both", expand=True, pady=6)
        form = ctk.CTkFrame(p)
        form.pack(fill="x", pady=8)
        self.trust_kind = ctk.CTkOptionMenu(form, values=["trusted_processes", "trusted_sha256", "blocked_sha256", "trusted_remote_ips"])
        self.trust_kind.pack(side="left", padx=6, pady=8)
        self.trust_value = ctk.CTkEntry(form, placeholder_text="Process name, SHA-256 hash, or IP address", width=420)
        self.trust_value.pack(side="left", padx=6, pady=8)
        ctk.CTkButton(form, text="Add Item", command=self.add_trust_item).pack(side="left", padx=5)
        ctk.CTkButton(form, text="Remove Item", command=self.remove_trust_item).pack(side="left", padx=5)

    def _reports_page(self):
        p = self.scroll_page(self.pages["Reports"])
        self.header(p, "Reports and Export", "Export collected events and alerts as CSV for review, evidence handling and portfolio demonstrations.")
        ctk.CTkButton(p, text="Export Events CSV", command=self.export_events).pack(anchor="w", pady=6)
        ctk.CTkButton(p, text="Export Alerts CSV", command=self.export_alerts).pack(anchor="w", pady=6)
        self.report_text = ctk.CTkTextbox(p, height=450)
        self.report_text.pack(fill="both", expand=True, pady=8)
        self.report_text.insert("end", "Exports are saved to the reports folder beside this application.\n")

    def _settings_page(self):
        p = self.scroll_page(self.pages["Settings"])
        self.header(p, "Settings and Help", "Configure polling and read the scope and limitations of this endpoint monitor.")
        self.interval_entry = ctk.CTkEntry(p, placeholder_text="Polling interval in seconds", width=250)
        self.interval_entry.insert(0, str(self.config_data.get("poll_interval_seconds", 5)))
        self.interval_entry.pack(anchor="w", pady=6)
        self.learn_var = ctk.BooleanVar(value=bool(self.config_data.get("learn_baseline", True)))
        ctk.CTkCheckBox(p, text="Update baseline while monitoring is running", variable=self.learn_var).pack(anchor="w", pady=6)
        ctk.CTkButton(p, text="Save Settings", command=self.save_settings).pack(anchor="w", pady=8)
        ctk.CTkButton(
            p,
            text="Reset Monitoring Data",
            command=self.reset_monitoring_data,
            fg_color="#8B2525",
            hover_color="#A83232",
            height=40
        ).pack(anchor="w", pady=12)
        help_text = (
            "WHAT THIS VERSION MONITORS\n"
            "• New process starts, including process name, PID, parent PID, user, executable path and command line when accessible.\n"
            "• Newly observed outbound network connections with owning PID and remote IP/port when permissions allow.\n\n"
            "IMPORTANT LIMITATIONS\n"
            "• This application does not currently collect every Windows Event Log channel, packet payload, DNS query, USB event, registry change or file operation.\n"
            "• It does not use a cloud reputation service. Reputation is based only on local trusted/block lists.\n"
            "• Baseline learning is local and can learn malicious activity if enabled during an infection. Review and clear the database before relying on a clean baseline.\n"
            "• Process and network telemetry may be incomplete without running with appropriate permissions. Run only on systems you own or are authorized to monitor.\n"
            "• A majority vote is an explainable heuristic, not proof. Malicious/legitimate classifications require analyst validation.\n"
            "• The application does not automatically kill processes or block connections. Response actions require separate review and approval.\n\n"
            "RULE FORMAT\n"
            "Rules are JSON files in detection_rules/. Supported conditions: process_name, event_type, command_contains, command_regex, executable_contains, remote_ip, min_remote_port.\n"
        )
        box = ctk.CTkTextbox(p, height=500, wrap="word")
        box.pack(fill="both", expand=True, pady=8)
        box.insert("end", help_text)
        box.configure(state="disabled")

    def toggle_monitoring(self):
        if not self.monitoring:
            self.collector.start()
            self.monitoring = True
            self.monitor_button.configure(text="■ Stop Monitoring", fg_color="#8B2525", hover_color="#A83232")
            self.status_label.configure(text="● MONITORING RUNNING", text_color="#3FB950")
            self.store.audit("Monitoring started", "Local process and network connection monitoring")
        else:
            self.collector.stop()
            self.monitoring = False
            self.monitor_button.configure(text="▶ Start Monitoring", fg_color=["#3B8ED0", "#1F6AA5"])
            self.status_label.configure(text="● MONITORING STOPPED", text_color="#D29922")
            self.store.audit("Monitoring stopped", "User stopped local monitoring")

    def process_queue(self):
        processed = 0
        while processed < 100:
            try:
                event = self.event_queue.get_nowait()
            except queue.Empty:
                break
            processed += 1
            try:
                result = self.engine.evaluate(event)
                # Store a verdict for each observed event; legitimate/undetermined entries are retained too.
                self.store.add_alert(result)
                self.last_alerts[result["id"]] = result
                if self.current_page == "Live Events":
                    self.append_text(self.event_text, self.format_event(event))
                if self.current_page == "Alerts":
                    self.refresh_alerts()
            except Exception as exc:
                log(f"Detection error: {exc}")
        self.refresh_stats()
        self.after(500, self.process_queue)

    def append_text(self, widget, text):
        widget.insert("end", text + "\n")
        widget.see("end")
        # Keep the live view bounded.
        try:
            lines = int(widget.index("end-1c").split(".")[0])
            if lines > 1500:
                widget.delete("1.0", "300.0")
        except Exception:
            pass

    def format_event(self, e):
        return (f"[{e['timestamp']}] {e['event_type']} | {e.get('process_name')} "
                f"| PID={e.get('pid')} | User={e.get('username')} "
                f"| Remote={e.get('remote_ip')}:{e.get('remote_port')} "
                f"| Command={e.get('command_line')}")

    def refresh_stats(self):
        events = self.store.recent_events(100000)
        alerts = self.store.recent_alerts(100000)
        counts = Counter(a["verdict"] for a in alerts)
        vals = {"events": len(events), "malicious": counts["MALICIOUS"],
                "legitimate": counts["LEGITIMATE"], "undetermined": counts["UNDETERMINED"],
                "rules": sum(1 for r in self.rules.rules if r.get("enabled"))}
        for key, value in vals.items():
            self.stat_labels[key].configure(text=str(value))

    def refresh_all(self):
        self.refresh_stats()
        self.refresh_rules()
        self.refresh_alerts()
        self.refresh_baseline()
        self.refresh_trust()

    def refresh_page(self, key):
        if key == "Dashboard":
            self.refresh_stats()
        elif key == "Rules":
            self.refresh_rules()
        elif key == "Alerts":
            self.refresh_alerts()
        elif key == "Baseline":
            self.refresh_baseline()
        elif key == "Trust":
            self.refresh_trust()

    def refresh_rules(self):
        if not hasattr(self, "rule_text"):
            return
        self.rules.reload()
        self.rule_text.delete("1.0", "end")
        for r in self.rules.rules:
            self.rule_text.insert("end",
                f"{r['rule_id']} | {r['rule_name']} | {r['severity']} | "
                f"{'ENABLED' if r['enabled'] else 'DISABLED'} | {r.get('description','')}\n"
                f"  Conditions: {json.dumps(r['conditions'], ensure_ascii=False)}\n"
                f"  Source file: {r.get('_source_file')}\n\n")

    def refresh_alerts(self):
        if not hasattr(self, "alert_text"):
            return
        self.alert_text.delete("1.0", "end")
        for tag, color in (("malicious", "#F85149"), ("legitimate", "#3FB950"), ("undetermined", "#D29922")):
            self.alert_text._textbox.tag_configure(tag, foreground=color)
        self.alert_text._textbox.tag_configure("muted", foreground="#9DA7B3")
        self.alert_text.insert("end", "Select an alert ID and open it in Investigation for full event details, voter reasoning and evidence.\n\n", "muted")
        for a in self.store.recent_alerts(500):
            votes = json.loads(a["votes"])
            counts = Counter(v["verdict"] for v in votes)
            verdict = a["verdict"]
            tag = "malicious" if verdict == "MALICIOUS" else "legitimate" if verdict == "LEGITIMATE" else "undetermined"
            self.alert_text.insert("end", f"ID: {a['id']} | {a['timestamp']} | ")
            self.alert_text.insert("end", f"{verdict}", tag)
            self.alert_text.insert("end", f" | {a['severity']} | {a['title']} | Votes M/L/I: "
                f"{counts['MALICIOUS']}/{counts['LEGITIMATE']}/{counts['INCONCLUSIVE']} | Status: {a['status']}\n")

    def refresh_baseline(self):
        if not hasattr(self, "baseline_text"):
            return
        self.baseline_text.delete("1.0", "end")
        for row in self.store.baseline_rows():
            self.baseline_text.insert("end",
                f"{row['item_type']} | {row['item_value']} | Seen: {row['count']} | "
                f"First: {row['first_seen']} | Last: {row['last_seen']}\n")

    def refresh_trust(self):
        if not hasattr(self, "trust_text"):
            return
        self.trust_text.delete("1.0", "end")
        for key in ["trusted_processes", "trusted_sha256", "blocked_sha256", "trusted_remote_ips"]:
            self.trust_text.insert("end", f"{key}:\n")
            for value in self.config_data.get(key, []):
                self.trust_text.insert("end", f"  • {value}\n")
            self.trust_text.insert("end", "\n")

    def import_rule(self):
        from tkinter import filedialog, messagebox
        path = filedialog.askopenfilename(filetypes=[("JSON files", "*.json")])
        if not path:
            return
        try:
            count = self.rules.import_file(path)
            self.store.audit("Rules imported", f"{count} rule(s) from {path}")
            self.refresh_rules()
            messagebox.showinfo("Import complete", f"Imported {count} rule(s).")
        except Exception as exc:
            messagebox.showerror("Rule import failed", str(exc))

    def export_rules(self):
        from tkinter import filedialog, messagebox
        path = filedialog.asksaveasfilename(defaultextension=".json", filetypes=[("JSON", "*.json")])
        if path:
            try:
                self.rules.export_all(path)
                messagebox.showinfo("Export complete", "Detection rules exported.")
            except Exception as exc:
                messagebox.showerror("Export failed", str(exc))

    def set_rule(self, enabled):
        from tkinter import messagebox
        rid = self.rule_id_entry.get().strip()
        if not rid:
            messagebox.showwarning("Rule ID required", "Enter the exact Rule ID.")
            return
        self.rules.set_enabled(rid, enabled)
        self.store.audit("Rule status changed", f"{rid}: {enabled}")
        self.refresh_rules()

    def remove_rule(self):
        from tkinter import messagebox
        rid = self.rule_id_entry.get().strip()
        if not rid:
            messagebox.showwarning("Rule ID required", "Enter the exact Rule ID.")
            return
        if not messagebox.askyesno("Confirm removal", f"Remove rule {rid}?"):
            return
        if self.rules.remove(rid):
            self.store.audit("Rule removed", rid)
            self.refresh_rules()
            messagebox.showinfo("Rule removed", rid)
        else:
            messagebox.showwarning("Not found", "No rule with that ID was found.")

    def open_investigation(self):
        from tkinter import messagebox
        aid = self.investigation_id.get().strip()
        alert = next((a for a in self.store.recent_alerts(10000) if a["id"] == aid), None)
        self.investigation_text.delete("1.0", "end")
        if not alert:
            messagebox.showwarning("Alert not found", "Copy an exact alert ID from the Alert Center.")
            return

        # Color-coded verdict and voter labels make the decision easy to scan.
        for tag, color in (("malicious", "#F85149"), ("legitimate", "#3FB950"),
                           ("undetermined", "#D29922"), ("heading", "#58A6FF"),
                           ("muted", "#9DA7B3")):
            self.investigation_text._textbox.tag_configure(tag, foreground=color)
        verdict = alert["verdict"]
        verdict_tag = "malicious" if verdict == "MALICIOUS" else "legitimate" if verdict == "LEGITIMATE" else "undetermined"
        votes = json.loads(alert["votes"])
        evidence = json.loads(alert["evidence"])
        counts = Counter(v["verdict"] for v in votes)
        try:
            event = json.loads(alert.get("event_data") or "{}")
        except (TypeError, json.JSONDecodeError):
            event = {}

        # Older alerts did not retain the original event payload; recover a best-effort match.
        if not event:
            candidates = self.store.recent_events(5000)
            event = next((e for e in candidates if e.get("pid") == alert.get("pid")
                          and e.get("timestamp") == alert.get("timestamp")), {})

        def put(text, tag=None):
            self.investigation_text.insert("end", text + "\n", tag or "")

        put("FINAL CLASSIFICATION", "heading")
        put(f"{verdict}  |  Severity: {alert['severity']}  |  Suspicion score: {alert['score']}/100", verdict_tag)
        put(f"Alert ID: {alert['id']}")
        put(f"Detected at: {alert['timestamp']}")
        put(f"Summary: {alert['summary']}")
        put("")
        put("VOTING SUMMARY", "heading")
        put(f"Total voters: {len(votes)}")
        put(f"Malicious votes: {counts['MALICIOUS']}   |   Legitimate votes: {counts['LEGITIMATE']}   |   Inconclusive votes: {counts['INCONCLUSIVE']}")
        put("The verdict is based on the count of malicious versus legitimate votes. Inconclusive votes do not count for either side.", "muted")
        put("")
        put("ACTIVITY / PROCESS DETAILS", "heading")
        if event:
            details = [
                ("Event type", event.get("event_type")), ("Process name", event.get("process_name")),
                ("Process ID (PID)", event.get("pid")), ("Parent process ID (PPID)", event.get("ppid")),
                ("User account", event.get("username")), ("Executable path", event.get("executable")),
                ("Command line", event.get("command_line")), ("Local address", event.get("local_ip")),
                ("Local port", event.get("local_port")), ("Remote address", event.get("remote_ip")),
                ("Remote port", event.get("remote_port")), ("Event time", event.get("timestamp"))
            ]
            for label, value in details:
                if value not in (None, "", []):
                    put(f"{label}: {value}")
            if event.get("details"):
                put("Additional event data: " + json.dumps(event["details"], ensure_ascii=False))
        else:
            put("The original event details are not available for this older alert record.", "muted")
        put("")
        put("INDIVIDUAL VOTER DECISIONS AND REASONS", "heading")
        for index, v in enumerate(votes, 1):
            vote_verdict = v.get("verdict", "INCONCLUSIVE")
            vote_tag = "malicious" if vote_verdict == "MALICIOUS" else "legitimate" if vote_verdict == "LEGITIMATE" else "undetermined"
            put(f"{index}. {v.get('voter', 'Unknown voter')} — {vote_verdict} — Evidence confidence: {v.get('confidence', 0)}/100", vote_tag)
            put("   Why: " + safe_text(v.get("reason")))
            vote_evidence = v.get("evidence") or []
            put("   Evidence: " + (json.dumps(vote_evidence, ensure_ascii=False) if vote_evidence else "No supporting evidence recorded."))
        put("")
        put("MATCHED DETECTION EVIDENCE", "heading")
        put(json.dumps(evidence, indent=2, ensure_ascii=False) if evidence else "No explicit rule evidence was recorded.")
        put("")
        put("ANALYST NOTE", "heading")
        put("A classification is an automated triage result, not proof of compromise. Review the process, account, command line and network destination. A legitimate verdict also does not guarantee safety.", "muted")
        self.store.update_alert_status(aid, "Under Investigation")
        self.refresh_alerts()

    def add_trust_item(self):
        from tkinter import messagebox
        key = self.trust_kind.get()
        value = self.trust_value.get().strip()
        if not value:
            return
        if key.endswith("sha256") and not re.fullmatch(r"[a-fA-F0-9]{64}", value):
            messagebox.showerror("Invalid SHA-256", "A SHA-256 hash must contain exactly 64 hexadecimal characters.")
            return
        if value not in self.config_data.setdefault(key, []):
            self.config_data[key].append(value)
            self.save_config()
            self.store.audit("Trust list updated", f"Added {value} to {key}")
        self.trust_value.delete(0, "end")
        self.refresh_trust()

    def remove_trust_item(self):
        key = self.trust_kind.get()
        value = self.trust_value.get().strip()
        if value in self.config_data.get(key, []):
            self.config_data[key].remove(value)
            self.save_config()
            self.store.audit("Trust list updated", f"Removed {value} from {key}")
            self.refresh_trust()

    def reset_monitoring_data(self):
        from tkinter import messagebox

        if self.monitoring:
            messagebox.showwarning(
                "Monitoring is Running",
                "Stop monitoring before resetting data."
            )
            return

        confirm = messagebox.askyesno(
            "Confirm Data Reset",
            "This will permanently delete:\n\n"
            "• All collected events\n"
            "• All detection alerts\n"
            "• Investigation history\n"
            "• Learned baseline data\n"
            "• Audit history\n"
            "• Generated Events and Alerts CSV reports\n\n"
            "Detection rules, trusted items and settings "
            "will be preserved.\n\n"
            "Continue?"
        )

        if not confirm:
            return

        try:
            if self.collector.thread and self.collector.thread.is_alive():
                self.collector.stop()
                self.collector.thread.join(timeout=10)

                if self.collector.thread.is_alive():
                    messagebox.showerror(
                        "Reset Failed",
                        "The monitoring collector has not stopped. Try again."
                    )
                    return

            self.store.reset_monitoring_data()

            while True:
                try:
                    self.event_queue.get_nowait()
                except queue.Empty:
                    break

            self.engine.seen_recent.clear()
            self.engine.alerted_keys.clear()
            self.last_alerts.clear()

            self.collector.previous_processes.clear()
            self.collector.previous_connections.clear()

            self.event_text.delete("1.0", "end")
            self.investigation_id.delete(0, "end")
            self.investigation_text.delete("1.0", "end")

            reports_dir = APP_DIR / "reports"

            if reports_dir.exists():
                for pattern in ("events_*.csv", "alerts_*.csv"):
                    for report in reports_dir.glob(pattern):
                        report.unlink()

            self.refresh_all()

            log("Monitoring data reset by user.")

            messagebox.showinfo(
                "Reset Complete",
                "Monitoring data cleared successfully.\n\n"
                "Detection rules, trusted items and settings "
                "remain unchanged."
            )

        except Exception as exc:
            log(f"Monitoring data reset failed: {exc}")

            messagebox.showerror(
                "Reset Failed",
                f"Could not complete the reset:\n{exc}"
            )
    def save_settings(self):
        from tkinter import messagebox
        try:
            interval = int(self.interval_entry.get())
            if interval < 2 or interval > 300:
                raise ValueError("Polling interval must be between 2 and 300 seconds.")
            self.config_data["poll_interval_seconds"] = interval
            self.config_data["learn_baseline"] = bool(self.learn_var.get())
            self.save_config()
            self.collector.config = self.config_data
            messagebox.showinfo("Settings saved", "Settings saved. Restart monitoring for the new polling interval.")
        except Exception as exc:
            messagebox.showerror("Invalid settings", str(exc))

    def export_events(self):
        self.export_table("events", ["id","timestamp","event_type","process_name","pid","ppid","username","executable","command_line","remote_ip","remote_port","local_ip","local_port"])

    def export_alerts(self):
        self.export_table("alerts", ["id","timestamp","verdict","severity","score","title","process_name","pid","summary","evidence","votes","status"])

    def export_table(self, table, fields):
        from tkinter import messagebox
        out = APP_DIR / "reports"
        out.mkdir(exist_ok=True)
        path = out / f"{table}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        with self.store.connect() as c:
            rows = c.execute(f"SELECT {','.join(fields)} FROM {table} ORDER BY timestamp DESC").fetchall()
        with path.open("w", newline="", encoding="utf-8-sig") as f:
            writer = csv.writer(f)
            writer.writerow(fields)
            for row in rows:
                writer.writerow([row[x] for x in fields])
        messagebox.showinfo("Export complete", f"Saved report:\n{path}")

    def on_close(self):
        if self.monitoring:
            self.collector.stop()
        self.destroy()

if __name__ == "__main__":
    if platform.system() != "Windows":
        print("Note: This version is designed for Windows. Some telemetry may be unavailable on other platforms.")
    app = DetectionApp()
    app.mainloop()
