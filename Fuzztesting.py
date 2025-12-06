#!/usr/bin/env python3

from __future__ import annotations
import argparse
import random
import socket
import time
from datetime import datetime, timezone
from pathlib import Path
import sys
import json

# Optional requests for auth bruteforce
try:
    import requests  # type: ignore
    HAS_REQUESTS = True
except Exception:
    HAS_REQUESTS = False


# Targets and Iterations
DEFAULT_ITERATIONS = 10
DEFAULT_TIMEOUT = 3.0
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8000

# SQL Injection Payloads
SQLI_PAYLOADS = ["' OR '1'='1", "'; DROP TABLE users; --", "' UNION SELECT NULL--",
    "' OR SLEEP(5)--", "\" OR \"\" = \"", "admin'--",]
#Cross‑Site Scripting (XSS) Payloads
XSS_PAYLOADS = ["<script>alert(1)</script>", "\"><svg/onload=alert(1)>",
    "<img src=x onerror=alert(1)>", "<iframe srcdoc=\"<script>alert(1)</script>\"></iframe>",]
#Long Payloads for Buffer Overflow / Stress Testing
LONG_STRINGS = ["A" * 1024, "A" * 4096, "A" * 16384, "B" * 65536,]
#Header Names for Fuzzing Sensitive Areas
HEADER_NAMES_TO_TEST = ["X-Forwarded-For", "X-User-Id", "X-Auth-Token", "Referer", "X-Custom"]

def rand_token(n=8):
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~"
    return "".join(random.choice(alphabet) for _ in range(n))

def create_random_request(enable_sqli=False, enable_xss=False, enable_long=False):
    methods = ["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "TRACE"]
    method = random.choice(methods)
    path = "/" + rand_token(random.randint(0, 40))
    if random.random() < 0.15:
        path = path.replace("/", "//")
    if random.random() < 0.08:
        path = path + " " + rand_token(5)

    injection_marker = None
    if enable_sqli and random.random() < 0.25:
        inj = random.choice(SQLI_PAYLOADS)
        marker = f"INJ{random.randint(1000,9999)}"
        inj = marker + inj
        path = f"/search?q={inj}" if random.random() < 0.6 else f"/{rand_token(6)}/{inj}"
        injection_marker = marker
    elif enable_xss and random.random() < 0.25:
        inj = random.choice(XSS_PAYLOADS)
        marker = f"INJ{random.randint(1000,9999)}"
        inj = marker + inj
        path = f"/search?q={inj}"
        injection_marker = marker
    elif enable_long and random.random() < 0.08:
        path = path + "/" + random.choice(LONG_STRINGS)

    http_version = random.choice(["HTTP/1.1", "HTTP/1.0", "HTP/1.1", "HTTP/2"])

    headers = []
    for _ in range(random.randint(1, 12)):
        k = rand_token(random.randint(3, 12))
        v = rand_token(random.randint(0, 50))
        if random.random() < 0.12:
            k = ""
        if random.random() < 0.08:
            v = v + "\r\n" + rand_token(5) + ": " + rand_token(5)
        headers.append(f"{k}: {v}")

    # targeted header injection
    if (enable_sqli or enable_xss) and random.random() < 0.3:
        chosen = random.choice(HEADER_NAMES_TO_TEST)
        if enable_sqli and random.random() < 0.5:
            val = random.choice(SQLI_PAYLOADS)
            marker = f"INJ{random.randint(1000,9999)}"
            val = marker + val
            headers.append(f"{chosen}: {val}")
            injection_marker = injection_marker or marker
        else:
            val = random.choice(XSS_PAYLOADS)
            marker = f"INJ{random.randint(1000,9999)}"
            val = marker + val
            headers.append(f"{chosen}: {val}")
            injection_marker = injection_marker or marker

    if random.random() < 0.9:
        headers.append(f"Host: {rand_token(random.randint(3, 20))}")
    if random.random() < 0.12:
        headers.append("Host ")  # malformed

    if enable_long and random.random() < 0.02:
        headers.append("X-Very-Long: " + ("A" * 200000))

    body = b""
    if method in ("POST", "PUT"):
        if enable_sqli and random.random() < 0.4:
            text = random.choice(SQLI_PAYLOADS)
            marker = f"INJ{random.randint(1000,9999)}"
            text = marker + text
            body = text.encode("utf-8", "ignore")
            injection_marker = injection_marker or marker
        elif enable_xss and random.random() < 0.4:
            text = random.choice(XSS_PAYLOADS)
            marker = f"INJ{random.randint(1000,9999)}"
            text = marker + text
            body = text.encode("utf-8", "ignore")
            injection_marker = injection_marker or marker
        elif enable_long and random.random() < 0.3:
            body = random.choice(LONG_STRINGS).encode("latin1", "ignore")
        else:
            blen = random.randint(0, 2048)
            body = bytes(random.getrandbits(8) for _ in range(blen))
        clen = len(body) + random.randint(-64,64) if random.random() < 0.3 else len(body)
        headers.append(f"Content-Length: {max(0,clen)}")

    if random.random() < 0.12:
        path = path + chr(random.randint(0,31))

    request_line = f"{method} {path} {http_version}\r\n"
    header_block = "\r\n".join(headers) + "\r\n\r\n"
    payload = request_line.encode("latin1", "ignore") + header_block.encode("latin1", "ignore") + body
    return payload, injection_marker

def send_once_tcpreq(host: str, port: int, payload: bytes, timeout: float):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((host, port))
        start = time.time()
        s.sendall(payload)
        data = b""
        while True:
            try:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
                if time.time() - start > timeout:
                    break
            except socket.timeout:
                break
        elapsed = time.time() - start
        return data, None, elapsed
    except Exception as e:
        return b"", e, None
    finally:
        s.close()

def classify_response(resp_bytes: bytes, payload_marker: str | None = None, elapsed: float | None = None, timeout_threshold: float = 3.0):
    text = resp_bytes[:4096].decode("latin1", "ignore")
    if payload_marker and payload_marker in text:
        return "REFLECTS_PAYLOAD"
    if "500" in text or "Exception" in text or "Traceback" in text:
        return "SERVER_ERROR"
    if text.startswith("HTTP/") and "200" in text:
        if elapsed and elapsed > timeout_threshold:
            return "SLOW_RESPONSE"
        return "OK"
    if len(resp_bytes) == 0:
        return "NO_RESPONSE"
    if elapsed and elapsed > timeout_threshold:
        return "SLOW_RESPONSE"
    return "UNUSUAL"

def auth_bruteforce_http(auth_url: str, usernames: list[str], passwords: list[str], timeout: float = 5.0):
    results = []
    print(f"[*] Starting auth bruteforce against {auth_url}")
    for u in usernames:
        for p in passwords:
            try:
                if HAS_REQUESTS:
                    r = requests.post(auth_url, data={"username": u, "password": p}, timeout=timeout, allow_redirects=False)
                    ok = (r.status_code in (200, 302)) and ("invalid" not in r.text.lower())
                    results.append((u, p, r.status_code, ok, len(r.content)))
                    print(f"[auth] {u}:{p} -> {r.status_code} len={len(r.content)} ok={ok}")
            except Exception as e:
                print(f"[auth] error {e}")
    return results

def main():
    p = argparse.ArgumentParser(description="Enhanced HTTP Fuzzer (Structured JSON Output)")
    p.add_argument("--host", default=DEFAULT_HOST)
    p.add_argument("--port", type=int, default=DEFAULT_PORT)
    p.add_argument("--iters", type=int, default=DEFAULT_ITERATIONS)
    p.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT)
    p.add_argument("--enable-sqli", action="store_true")
    p.add_argument("--enable-xss", action="store_true")
    p.add_argument("--enable-long", action="store_true")
    p.add_argument("--auth-url", default=None)
    p.add_argument("--auth-users", default=None)
    p.add_argument("--auth-pass", default=None)
    p.add_argument("--logfile", default="fuzz_results.jsonl")
    args = p.parse_args()

    host, port, iters, timeout, logfile = args.host, args.port, args.iters, args.timeout, Path(args.logfile)
    anomalies = []

    # Optional auth
    if args.auth_url:
        usernames = open(args.auth_users).read().splitlines() if args.auth_users else ["admin","root","user","test"]
        passwords = open(args.auth_pass).read().splitlines() if args.auth_pass else ["", "admin","password","123456"]
        auth_results = auth_bruteforce_http(args.auth_url, usernames, passwords, timeout=timeout)
        for u,p,code,ok,length in auth_results:
            if ok:
                anomalies.append({
                    "type": "AUTH_POSSIBLE",
                    "username": u,
                    "password": p,
                    "status_code": code,
                    "response_len": length,
                    "timestamp": datetime.now(timezone.utc).isoformat()
                })

    # Fuzzing loop
    for i in range(1, iters+1):
        payload, marker = create_random_request(enable_sqli=args.enable_sqli, enable_xss=args.enable_xss, enable_long=args.enable_long)
        ts = datetime.now(timezone.utc).isoformat()
        resp, err, elapsed = send_once_tcpreq(host, port, payload, timeout)
        status = "ERROR" if err else classify_response(resp, payload_marker=marker, elapsed=elapsed, timeout_threshold=timeout)
        resp_len = len(resp) if resp else 0
        print(f"[{ts}] Iter {i:04d} -> {status}, resp_len={resp_len}, elapsed={elapsed if elapsed else 'N/A'}s")

        if err or status in ("SERVER_ERROR", "UNUSUAL", "REFLECTS_PAYLOAD", "SLOW_RESPONSE", "NO_RESPONSE"):
            entry = {
                "iteration": i,
                "status": status,
                "error": str(err) if err else None,
                "resp_len": resp_len,
                "elapsed": elapsed,
                "timestamp": ts,
                "payload_sample": payload[:800].decode("latin1","ignore"),
                "resp_sample": resp[:800].decode("latin1","ignore"),
                "marker": marker,
                "enabled": {"sqli": args.enable_sqli,"xss": args.enable_xss,"long": args.enable_long}
            }
            anomalies.append(entry)
            with logfile.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")

    # Structured JSON summary
    summary = {
        "host": host,
        "port": port,
        "iterations": iters,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "summary": {"total_anomalies": len(anomalies), "by_type": {}},
        "anomalies": anomalies
    }
    for a in anomalies:
        st = a.get("status","UNKNOWN")
        summary["summary"]["by_type"][st] = summary["summary"]["by_type"].get(st,0)+1
    structured_file = logfile.with_suffix(".structured.json")
    with structured_file.open("w", encoding="utf-8") as f:
        json.dump(summary,f,ensure_ascii=False,indent=2)

    # Console summary
    print("\n=== Fuzzing Summary ===")
    print(f"Host: {host}:{port}")
    print(f"Iterations: {iters}")
    print(f"Total anomalies: {len(anomalies)}")
    print("\nAnomalies by type:")
    for t,c in summary["summary"]["by_type"].items():
        print(f"{t:<18} {c}")
    if anomalies:
        print("\nTop 5 anomalies:")
        for a in anomalies[:5]:
            print(f"#{a['iteration']} {a['status']} elapsed={a['elapsed']}s marker={a['marker']}")
    print(f"\nStructured JSON report saved to: {structured_file.resolve()}")


if __name__ == "__main__":
    main()
