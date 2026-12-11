#!/usr/bin/env python3
"""Narrow, idempotent device enrollment gateway for the stock Komari backend.

Only new device registration is public. No administrator or existing device
credential is shipped to the client. Request bodies and issued tokens are never
logged. The local state holds identity hashes and UUID references, not task data.
"""
import argparse
import contextlib
import hashlib
import http.cookiejar
import time
import urllib.error
import json
import re
import socketserver
import sqlite3
import threading
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path


class LocalOnlyRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, file, code, message, headers, new_url):
        # Private Native credentials must never follow a redirect elsewhere.
        return None


class EnrollmentStore:
    def __init__(self, settings):
        self.settings = settings
        self.state_path = settings["state_db"]
        self.main_path = settings["komari_db"]
        self.locks = [threading.Lock() for _ in range(64)]
        self.admin_lock = threading.Lock()
        self.admin_logged_at = 0
        self.admin_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()), LocalOnlyRedirect())
        with self.state() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("CREATE TABLE IF NOT EXISTS identities (identity_hash TEXT PRIMARY KEY, client_uuid TEXT, pending_name TEXT NOT NULL)")

    @contextlib.contextmanager
    def state(self):
        db = sqlite3.connect(self.state_path, timeout=20)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    @contextlib.contextmanager
    def main(self):
        db = sqlite3.connect(Path(self.main_path).as_uri()+"?mode=ro", uri=True, timeout=10)
        db.row_factory = sqlite3.Row
        try:
            yield db
        finally:
            db.close()

    def existing_client(self, uuid=None, name=None):
        with self.main() as db:
            if uuid:
                row = db.execute("SELECT uuid,token FROM clients WHERE uuid=?", (uuid,)).fetchone()
            else:
                row = db.execute("SELECT uuid,token FROM clients WHERE name=? LIMIT 1", (name,)).fetchone()
        return dict(row) if row and row["token"] else None

    def create_gpt_client(self, name):
        # Native auto-discovery always adds Auto-. Use its local authenticated
        # create API only for the GPT fork, without restarting the device plane.
        credential_file = self.settings.get("gpt_admin_credentials_file")
        if not credential_file:
            raise RuntimeError("GPT enrollment is not configured")
        backend = self.settings["backend"].rstrip("/")
        parsed = urllib.parse.urlsplit(backend)
        if parsed.scheme not in {"http","https"} or parsed.hostname not in {"127.0.0.1", "localhost", "::1"} or parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in {"","/"}:
            raise RuntimeError("GPT registration requires the local backend")
        headers = {"Content-Type":"application/json", "Origin":backend,
                   "X-Forwarded-Host":parsed.netloc, "X-Forwarded-Proto":parsed.scheme}
        def post(path, body):
            req = urllib.request.Request(backend+path, data=json.dumps(body).encode(), headers=headers, method="POST")
            with self.admin_opener.open(req, timeout=12) as response:
                return json.loads(response.read(16384))
        with self.admin_lock:
            for attempt in range(2):
                if time.monotonic()-self.admin_logged_at > 3600 or not self.admin_logged_at:
                    credentials = json.loads(Path(credential_file).read_text())
                    post("/api/login", {k:credentials[k] for k in ("username","password")})
                    self.admin_logged_at = time.monotonic()
                try:
                    result = post("/api/rpc2", {"jsonrpc":"2.0","id":1,"method":"admin:addClient","params":{"name":name}})
                except urllib.error.HTTPError as error:
                    if error.code == 401 and attempt == 0:
                        self.admin_logged_at = 0
                        continue
                    raise
                if (result.get("error") or {}).get("code") in {-32040,-32041} and attempt == 0:
                    self.admin_logged_at = 0
                    continue
                data = result.get("result") or {}
                if result.get("error") or not data.get("uuid") or not data.get("token"):
                    raise RuntimeError("GPT registration failed")
                return {"uuid":data["uuid"],"token":data["token"]}
        raise RuntimeError("GPT authentication failed")

    def create_client(self, name):
        if name.startswith("gpt-"):
            return self.create_gpt_client(name)
        url = self.settings["backend"].rstrip("/")+"/api/clients/register?"+urllib.parse.urlencode({"name": name})
        req = urllib.request.Request(url, data=b"{}", method="POST", headers={
            "Authorization": "Bearer "+self.settings["auto_discovery_key"],
            "Content-Type": "application/json",
        })
        # Never send the backend-only credential through a process-wide proxy.
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=12) as response:
            result = json.loads(response.read(16384))
        data = result.get("data") or {}
        if result.get("status") != "success" or not data.get("uuid") or not data.get("token"):
            raise RuntimeError("backend registration failed")
        return {"uuid": data["uuid"], "token": data["token"]}

    def enroll(self, install_key, hostname):
        if not isinstance(install_key,str) or re.fullmatch(r"[0-9a-f]{64}",install_key) is None:
            raise ValueError("invalid installation identity")
        if not isinstance(hostname,str) or len(hostname)>255:
            raise ValueError("invalid hostname")
        digest = hashlib.sha256(install_key.encode("ascii")).hexdigest()
        safe_name = re.sub(r"[^A-Za-z0-9_.-]","-",hostname)[:20] or "linux"
        proposed_name = safe_name+"-"+digest[:24]
        with self.locks[int(digest[:2],16)%len(self.locks)]:
            with self.state() as db:
                fresh = db.execute("INSERT OR IGNORE INTO identities(identity_hash,pending_name) VALUES (?,?)",(digest,proposed_name)).rowcount == 1
                row = db.execute("SELECT client_uuid,pending_name FROM identities WHERE identity_hash=?",(digest,)).fetchone()
            if row["client_uuid"]:
                client = self.existing_client(uuid=row["client_uuid"])
                if client:
                    return client
            # A previous process/request may have committed native registration
            # and lost its response before saving the mapping. Reconcile it by
            # the deterministic pending name before issuing another create.
            client = None if fresh else self.existing_client(name=row["pending_name"] if row["pending_name"].startswith("gpt-") else "Auto-"+row["pending_name"])
            if client is None:
                client = self.create_client(row["pending_name"])
            with self.state() as db:
                db.execute("UPDATE identities SET client_uuid=? WHERE identity_hash=?",(client["uuid"],digest))
            return client


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def setup(self):
        super().setup()
        self.connection.settimeout(15)

    def reply(self, status, result):
        body = json.dumps(result,separators=(",",":")).encode()
        self.send_response(status)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(body)))
        self.send_header("Cache-Control","no-store")
        self.send_header("Connection","close")
        if status == 503:
            self.send_header("Retry-After","3")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def do_GET(self):
        if self.path == "/health":
            self.reply(200,{"status":"ok"})
        else:
            self.reply(405,{"status":"error","message":"POST required"})

    def do_POST(self):
        if self.path != "/api/agent/enroll":
            self.reply(404,{"status":"error"})
            return
        try:
            size=int(self.headers.get("Content-Length","0"))
            if size < 1 or size > 4096 or self.headers.get("Transfer-Encoding"):
                self.reply(413,{"status":"error","message":"invalid request size"})
                return
            body=json.loads(self.rfile.read(size))
            if not isinstance(body,dict):
                raise ValueError("invalid JSON object")
            result=self.server.store.enroll(body.get("install_key"),body.get("name",""))
        except (ValueError,UnicodeError):
            self.reply(400,{"status":"error","message":"invalid enrollment request"})
            return
        except Exception:
            self.reply(503,{"status":"error","message":"enrollment temporarily unavailable"})
            return
        self.reply(200,{"status":"success","data":result})


class EnrollmentServer(socketserver.ThreadingMixIn,HTTPServer):
    daemon_threads=True
    request_queue_size=128

    def __init__(self, address, store):
        self.store=store
        self.slots=threading.BoundedSemaphore(24)
        super().__init__(address,Handler)

    def process_request(self, request, address):
        if not self.slots.acquire(blocking=False):
            try:
                request.sendall(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nRetry-After: 3\r\nConnection: close\r\n\r\n")
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request,address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request,address)
        finally:
            self.slots.release()

    def handle_error(self, request, address):
        pass


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--config",required=True)
    args=parser.parse_args()
    settings=json.loads(Path(args.config).read_text())
    server=EnrollmentServer(("127.0.0.1",int(settings.get("port",25775))),EnrollmentStore(settings))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__=="__main__":
    main()
