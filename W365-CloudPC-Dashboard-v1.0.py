# ============================================================
# Script       : W365-CloudPC-Dashboard-v1.0.py
# Description  : Live Windows 365 Cloud PC dashboard (stdlib only - nothing to pip install).
#                Reads Cloud PCs and the Cloud PC usage report straight from Microsoft
#                Graph and serves a local, read-only web dashboard in your browser.
#                Tabs: Overview | Cloud PCs | Not Used XXd+ | Grace Period | Connection Health |
#                      Inaccessible Cloud PCs | Right-sizing | Actions | Frontline Licences |
#                      Cloud Apps | Resilience (DR) | Configuration | Audit Log   (+ an 'API check' panel)
#                Every table has search + filters and exports to CSV or a colour-graded
#                Excel file whose name reflects the active filters. A floating report
#                assistant (rule-based - no language model) builds the same reports from
#                typed requests or one-click options.
# Author       : Vigneshwaran
# Version      : 1.0
# Prerequisites: Python 3.8+ (standard library only).
#                Microsoft Graph permission: CloudPC.Read.All
#                  - Browser sign-in (delegated): the signed-in account needs an Intune /
#                    Windows 365 role that can read Cloud PCs and reports, and consent
#                    for CloudPC.Read.All.
#                  - App registration (application): grant CloudPC.Read.All + admin consent.
# Usage        : python W365-CloudPC-Dashboard-v1.0.py
#                Choose a sign-in method, then the browser opens http://localhost:8085
#                Option [3] runs on built-in sample data (no sign-in, nothing leaves
#                this machine) - handy for a demo.
# Data & privacy:
#                * Read-only: the script only issues GET / report POST requests that
#                  read data. It never changes a Cloud PC.
#                * Nothing is written to disk. Data lives in memory until you stop the script.
#                * The page is served on 127.0.0.1 only, with no cross-origin access.
#                * Credentials are NEVER stored in this file. Tenant ID / Client ID /
#                  Client Secret are typed at start-up (secret hidden) or taken from the
#                  environment variables TENANT_ID, CLIENT_ID, CLIENT_SECRET.
# Environment  : PORT (default 8085), AUTH_METHOD (1/2/3), TENANT_ID, CLIENT_ID,
#                CLIENT_SECRET, AUTHORITY_HOST, GRAPH_HOST (sovereign clouds),
#                ALLOW_INSECURE_SSL=1 (last resort only: turns certificate checking off).
# ============================================================

import json, threading, webbrowser, time, sys, os, ssl, re, random, datetime
import urllib.parse, urllib.request, urllib.error
from http.server import BaseHTTPRequestHandler
try:
    from http.server import ThreadingHTTPServer as _DashServer
except ImportError:                                              # pragma: no cover
    from socketserver import ThreadingMixIn
    from http.server import HTTPServer
    class _DashServer(ThreadingMixIn, HTTPServer):
        daemon_threads = True

APP_VERSION = "1.0"
APP_AUTHOR  = "Vigneshwaran"
PORT        = int(os.environ.get("PORT", "8085"))

AUTHORITY_HOST = os.environ.get("AUTHORITY_HOST", "https://login.microsoftonline.com").rstrip("/")
GRAPH_HOST     = os.environ.get("GRAPH_HOST", "https://graph.microsoft.com").rstrip("/")
GRAPH_SCOPE    = GRAPH_HOST + "/CloudPC.Read.All offline_access openid profile"

# Public client used for browser sign-in (Microsoft Graph Explorer - a published Microsoft
# application ID, not a secret). http://localhost is a registered redirect URI on it.
DEFAULT_PUBLIC_CLIENT_ID = "14d82eec-204b-4c2f-b7e8-296a70dab67e"

# ── TLS: certificate checking is ON ──────────────────────────
def _build_ssl_context():
    """TLS verification stays ON. Python on a Mac ignores the system keychain, so on a company Mac
    (where a security proxy re-signs HTTPS with a corporate root certificate) every request fails with
    CERTIFICATE_VERIFY_FAILED. To fix that without turning verification off, the certificates the Mac
    itself trusts (System + login keychains) are added to Python's trust list. Read-only, nothing is
    changed on the Mac."""
    ctx = ssl.create_default_context()
    try:
        import certifi                       # used only if the machine already has it
        ctx.load_verify_locations(cafile=certifi.where())
    except Exception:
        pass
    if sys.platform == "darwin":
        import subprocess
        added = 0
        for kc in ("/Library/Keychains/System.keychain",
                   "/System/Library/Keychains/SystemRootCertificates.keychain",
                   os.path.expanduser("~/Library/Keychains/login.keychain-db")):
            if not os.path.exists(kc):
                continue
            try:
                pem = subprocess.run(["/usr/bin/security", "find-certificate", "-a", "-p", kc],
                                     capture_output=True, text=True, timeout=20).stdout
                if "BEGIN CERTIFICATE" in pem:
                    ctx.load_verify_locations(cadata=pem)
                    added += 1
            except Exception:
                pass
    if os.environ.get("ALLOW_INSECURE_SSL", "").strip() == "1":
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        print("  [WARNING] ALLOW_INSECURE_SSL=1 - TLS certificates are NOT being verified.")
    return ctx


_SSL_CTX = _build_ssl_context()

# ── AUTH CONFIG (filled in by configure_auth) ────────────────
TENANT_ID = CLIENT_ID = CLIENT_SECRET = ""
AUTH_METHOD = "1"          # 1 = app registration, 2 = browser sign-in (PKCE), 3 = demo data

_AUTH_DONE  = threading.Event()
_TOKEN_INFO = {"access": None, "refresh": None, "acquired": 0.0}
# Python's default "Python-urllib/3.x" agent is blocked by some web gateways, so identify as a normal API client.
# Override with the USER_AGENT environment variable if your network requires a specific value.
_UA = os.environ.get("USER_AGENT", "").strip() or "W365-CloudPC-Dashboard/1.0 (read-only; Microsoft Graph client)"

_state = {
    "rows": [], "token": None, "loading": False, "error": None, "warning": None,
    "refreshed": None, "demo": False,
    "progress": {"pct": 0, "msg": "Initialising...", "done": False},
}


def _get_val(label, env_key, secret=False, default=""):
    env_val = os.environ.get(env_key, "").strip()
    if env_val:
        # Never print any part of a secret; IDs show only the last 4 characters.
        masked = "*" * 12 if secret else ("*" * 8 + env_val[-4:] if len(env_val) > 8 else "****")
        print(f"  {label}: [using env var {env_key}: {masked}]")
        return env_val
    print(f"  {label}: ", end="", flush=True)
    try:
        if secret:
            import getpass
            val = getpass.getpass("").strip()
        else:
            val = input("").strip()
    except Exception:
        val = input("").strip()
    return val or default


def configure_auth():
    global TENANT_ID, CLIENT_ID, CLIENT_SECRET, AUTH_METHOD
    print("\n─────────────────────────────────────────────────────────")
    print("  Windows 365 Cloud PC Dashboard - Sign-in")
    print("─────────────────────────────────────────────────────────")
    print("  [1] App Registration (Client ID + Secret)")
    print("  [2] Browser Sign-In (opens Microsoft login) - no App Reg needed")
    print("  [3] Demo mode (sample data, no sign-in)\n")
    m = os.environ.get("AUTH_METHOD", "").strip()
    if not m:
        if all(os.environ.get(k, "").strip() for k in ("TENANT_ID", "CLIENT_ID", "CLIENT_SECRET")):
            m = "1"
            print("  [Auto] All credentials found in environment - using App Registration.\n")
        else:
            try:
                m = input("  Enter 1, 2 or 3 [default: 2]: ").strip() or "2"
            except Exception:
                m = "2"
    AUTH_METHOD = m if m in ("1", "2", "3") else "2"
    if AUTH_METHOD == "3":
        return
    if AUTH_METHOD == "2":
        TENANT_ID = _get_val("Tenant ID or domain (Enter = 'organizations')", "TENANT_ID", default="organizations")
        CLIENT_ID = os.environ.get("CLIENT_ID", "").strip() or DEFAULT_PUBLIC_CLIENT_ID
        CLIENT_SECRET = ""
        print("  [Browser Sign-In] Your browser will open for sign-in shortly.\n")
    else:
        print("  [App Registration] Needs the CloudPC.Read.All APPLICATION permission (admin consent).\n")
        TENANT_ID = _get_val("Tenant ID     ", "TENANT_ID")
        CLIENT_ID = _get_val("Client ID     ", "CLIENT_ID")
        CLIENT_SECRET = _get_val("Client Secret ", "CLIENT_SECRET", secret=True)
        if not all([TENANT_ID, CLIENT_ID, CLIENT_SECRET]):
            print("\n[ERROR] All three values are required for App Registration. Exiting.")
            sys.exit(1)
    print("")


# ── GRAPH TOKEN: browser sign-in (Authorization Code + PKCE) ─
# Same flow Connect-MgGraph uses: the browser opens, you sign in normally, and Microsoft
# redirects to a short-lived listener on localhost. No code to type, no client secret.
def _post_token(body):
    req = urllib.request.Request(
        f"{AUTHORITY_HOST}/{TENANT_ID}/oauth2/v2.0/token",
        data=urllib.parse.urlencode(body).encode("utf-8"),
        headers={"Content-Type": "application/x-www-form-urlencoded", "User-Agent": _UA}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30, context=_SSL_CTX) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        try:
            err = json.loads(e.read().decode("utf-8")).get("error_description", "")
        except Exception:
            err = str(e.code)
        raise RuntimeError(f"Token request failed: {err}")
    except (urllib.error.URLError, OSError, ValueError) as e:
        why = getattr(e, 'reason', e)
        if isinstance(why, ssl.SSLCertVerificationError):
            raise RuntimeError("Your network re-signs HTTPS traffic with a certificate this script does not trust "
                               f"({why.verify_message}). Ask IT for the proxy root certificate and set SSL_CERT_FILE=<that .pem>, "
                               "or as a last resort start with ALLOW_INSECURE_SSL=1 (turns certificate checking off).")
        raise RuntimeError(f"Could not reach the Microsoft sign-in service: {why}")


def _get_token_browser():
    import base64, hashlib, secrets
    from http.server import HTTPServer

    verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode("ascii")).digest()).decode().rstrip("=")
    state = secrets.token_urlsafe(16)
    captured = {}

    class _CB(BaseHTTPRequestHandler):
        def log_message(self, *a): pass
        def do_GET(self):
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            captured["code"] = (q.get("code") or [""])[0]
            captured["state"] = (q.get("state") or [""])[0]
            captured["error"] = (q.get("error_description") or q.get("error") or [""])[0]
            ok = bool(captured["code"]) and captured["state"] == state
            msg = ("<h2 style='color:#15803d;'>Signed in successfully</h2><p>You can close this tab and return to the terminal.</p>"
                   if ok else "<h2 style='color:#c0392b;'>Sign-in failed</h2><p>Check the terminal for details.</p>")
            body = ("<!DOCTYPE html><html><head><meta charset='utf-8'><title>Cloud PC Dashboard</title></head>"
                    "<body style=\"font-family:system-ui,sans-serif;text-align:center;padding:60px;\">"
                    + msg + "</body></html>").encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            threading.Thread(target=self.server.shutdown, daemon=True).start()

    srv = HTTPServer(("127.0.0.1", 0), _CB)
    redirect_uri = f"http://localhost:{srv.server_port}"
    auth_url = (f"{AUTHORITY_HOST}/{TENANT_ID}/oauth2/v2.0/authorize?" + urllib.parse.urlencode({
        "client_id": CLIENT_ID, "response_type": "code", "redirect_uri": redirect_uri,
        "response_mode": "query", "scope": GRAPH_SCOPE, "state": state,
        "code_challenge": challenge, "code_challenge_method": "S256", "prompt": "select_account"}))

    print("[2/4] Opening browser for sign-in...")
    print(f"      If it does not open, paste this into your browser:\n      {auth_url}\n")
    try: webbrowser.open(auth_url)
    except Exception: pass

    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start(); t.join(timeout=300)
    try: srv.server_close()
    except Exception: pass

    if captured.get("error"):
        raise RuntimeError(f"Sign-in failed: {captured['error']}")
    if not captured.get("code"):
        raise RuntimeError("Sign-in timed out - no authorization code received.")
    if captured.get("state") != state:
        raise RuntimeError("State mismatch - possible CSRF, aborting.")

    tok = _post_token({"client_id": CLIENT_ID, "grant_type": "authorization_code",
                       "code": captured["code"], "redirect_uri": redirect_uri,
                       "code_verifier": verifier, "scope": GRAPH_SCOPE})
    print("      Signed in successfully.")
    _TOKEN_INFO.update({"access": tok["access_token"], "refresh": tok.get("refresh_token"), "acquired": time.time()})
    print("      " + _token_summary())
    return tok["access_token"]


def get_graph_token():
    if AUTH_METHOD == "2":
        tok = _get_token_browser()
        _AUTH_DONE.set()
        return tok
    print("[2/4] Acquiring Graph API token...")
    data = _post_token({"client_id": CLIENT_ID, "client_secret": CLIENT_SECRET,
                        "scope": GRAPH_HOST + "/.default", "grant_type": "client_credentials"})
    token = data["access_token"]
    try:
        import base64
        p = token.split(".")[1]; p += "=" * (-len(p) % 4)
        roles = json.loads(base64.urlsafe_b64decode(p)).get("roles", [])
        print(f"      Token acquired. Roles: {roles if roles else 'NONE'}")
        if "CloudPC.Read.All" not in roles and "CloudPC.ReadWrite.All" not in roles:
            print("      WARNING: CloudPC.Read.All is missing from the token - grant it and consent.")
    except Exception:
        print("      Token acquired.")
    _AUTH_DONE.set()
    _TOKEN_INFO.update({"access": token, "refresh": None, "acquired": time.time()})
    return token


def _token_summary():
    """What the current access token says about itself (IDs masked to the last 4 characters). Helps diagnose 403s."""
    try:
        import base64
        p = (_TOKEN_INFO.get("access") or "").split(".")[1]; p += "=" * (-len(p) % 4)
        c = json.loads(base64.urlsafe_b64decode(p))
        m = lambda v: ("..." + str(v)[-4:]) if v else "none"
        who = "app-only" if c.get("roles") or not c.get("scp") else "signed-in user"
        return (f"token type={who}, audience={c.get('aud')}, tenant={m(c.get('tid'))}, app={m(c.get('appid') or c.get('azp'))}, "
                f"app roles={c.get('roles') or 'NONE'}, delegated scopes={c.get('scp') or 'NONE'}")
    except Exception:
        return "token details unavailable"


def _refresh_token_silent():
    try:
        if AUTH_METHOD == "2":
            rt = _TOKEN_INFO.get("refresh")
            if not rt: return None
            data = _post_token({"client_id": CLIENT_ID, "grant_type": "refresh_token",
                                "refresh_token": rt, "scope": GRAPH_SCOPE})
        else:
            data = _post_token({"client_id": CLIENT_ID, "client_secret": CLIENT_SECRET,
                                "scope": GRAPH_HOST + "/.default", "grant_type": "client_credentials"})
        token = data.get("access_token")
        if not token: return None
        _TOKEN_INFO.update({"access": token, "refresh": data.get("refresh_token") or _TOKEN_INFO.get("refresh"),
                            "acquired": time.time()})
        _state["token"] = token
        return token
    except Exception as e:
        print(f"      Silent token refresh failed: {e}")
        return None


# ── GRAPH HTTP ───────────────────────────────────────────────
def _graph_request(url, body=None, max_attempts=6):
    """GET (body None) or POST JSON. Retries throttling / transient errors, renews an expired token once."""
    if _TOKEN_INFO.get("acquired") and time.time() - _TOKEN_INFO["acquired"] > 2700:
        _refresh_token_silent()
    refreshed = False
    for attempt in range(max_attempts):
        hdrs = {"Authorization": f"Bearer {_TOKEN_INFO['access']}", "Accept": "application/json", "User-Agent": _UA}
        data = None
        if body is not None:
            hdrs["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=hdrs, method="POST" if body is not None else "GET")
        try:
            with urllib.request.urlopen(req, timeout=60, context=_SSL_CTX) as r:
                raw = r.read().decode("utf-8")
                return json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as e:
            if e.code == 429 or e.code in (502, 503, 504):
                try: wait = int(e.headers.get("Retry-After") or 0)
                except Exception: wait = 0
                wait = min(max(wait, (attempt + 1) * 3), 60)
                print(f"      HTTP {e.code} - waiting {wait}s (attempt {attempt + 1}/{max_attempts})...")
                time.sleep(wait)
            elif e.code == 401 and not refreshed:
                refreshed = True
                if _refresh_token_silent(): continue
                raise RuntimeError("401 Unauthorized - the session expired and could not be renewed. Restart the script.")
            elif e.code == 401:
                raise RuntimeError("401 Unauthorized - restart the script to sign in again.")
            elif e.code == 403:
                said, body = "", ""
                try:
                    body = e.read().decode("utf-8", "replace")
                    err = json.loads(body).get("error", {})
                    said = f"{err.get('code', '')}: {str(err.get('message', ''))[:300]}".strip(": ")
                except Exception:
                    pass
                tail = url.split(VE)[-1].split("?")[0] if VE in url else url[-60:]
                if body.lstrip()[:1] == "<":                      # an HTML page, so a gateway/proxy answered, not Microsoft Graph
                    gw = re.sub(r"<[^>]+>", " ", body); gw = " ".join(gw.split())[:120]
                    msg = (f"403 on '{tail}' came from a WEB GATEWAY, not from Microsoft Graph (its page says: \"{gw}\"; server: {e.headers.get('Server') or 'unknown'}). "
                           f"This is not a Graph permission problem [{_token_summary()}]. Something between this computer and Graph blocked the request: "
                           "a company proxy / firewall / VPN rule, or a PPE endpoint that needs another address. "
                           "Test: open the same address in Graph Explorer or run it with curl on this computer. Ask your network team to allow graph.microsoft.com "
                           "(path /beta/deviceManagement/virtualEndpoint/*) from this machine, or run the script from a network that can reach it.")
                    print("      " + msg)
                    raise PermissionError(msg)
                msg = (f"403 Forbidden on '{tail}'. Microsoft says: {said or 'no detail returned'}. [{_token_summary()}] "
                       "Check: (1) the token above shows CloudPC.Read.All (app roles for option 1, delegated scopes for option 2); "
                       "(2) the app and tenant IDs match the app you granted consent to; (3) for sign-in as a user, the account has an Intune / Windows 365 role; "
                       "(4) Windows 365 / Intune is enabled for this tenant.")
                print("      " + msg)
                raise PermissionError(msg)
            else:
                detail = ""
                try: detail = e.read().decode("utf-8", "replace")[:400]
                except Exception: pass
                raise RuntimeError(f"HTTP {e.code}: {e.reason}" + (f" - {detail}" if detail else ""))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, ConnectionError) as ex:
            reason = getattr(ex, "reason", ex)
            if isinstance(reason, ssl.SSLCertVerificationError):
                raise RuntimeError("TLS certificate check failed. This computer's trusted certificates (incl. any company proxy certificate) "
                                   "were already loaded; if it still fails, ask IT for the proxy root certificate, or as a last resort "
                                   "start with ALLOW_INSECURE_SSL=1 (turns certificate checking off).")
            wait = (attempt + 1) * 3
            print(f"      {ex} - retrying in {wait}s...")
            time.sleep(wait)
    raise RuntimeError("Graph request kept failing (throttled or timing out). Try again in a few minutes.")


def graph_get_all(url, page_size=200):
    plain = url
    if "$top=" not in url:
        url += ("&" if "?" in url else "?") + f"$top={page_size}"
    out, page = [], 0
    while url:
        page += 1
        try:
            data = _graph_request(url)
        except RuntimeError as e:
            # Some endpoints (e.g. provisioningPolicies) reject $top with HTTP 400 - retry once without it.
            if page == 1 and str(e).startswith("HTTP 400") and "$top=" in url and url != plain:
                url = plain
                data = _graph_request(url)
            else:
                raise
        out.extend(data.get("value", []))
        url = data.get("@odata.nextLink")
        _set_progress(min(45, 12 + page * 4), f"Reading Cloud PCs... {len(out)} so far")
    return out


USAGE_COLUMNS = ["CloudPcId", "ManagedDeviceName", "UserPrincipalName", "TotalUsageInHour",
                 "DaysSinceLastSignIn", "LastActiveTime", "PcType", "CreatedDate"]
VE = "/beta/deviceManagement/virtualEndpoint/"


# ── GENERIC REPORT ENGINE ────────────────────────────────────
# Windows 365 reports are POST "stream" APIs returning {TotalRowCount, Schema:[{Column}], Values:[[...]]}.
# Most are beta, some have been retired or renamed, and availability depends on licences/roles - so every
# report is tried through a list of variants (old path, new 'report/' path, different bodies) and the
# first one that answers wins. If none works the tab shows a clear message instead of failing.
def _page_report(path, base_body, top=200, max_rows=30000, on_page=None):
    url = GRAPH_HOST + VE + path
    cols, out, skip = None, [], 0
    while True:
        body = dict(base_body); body["top"] = top; body["skip"] = skip
        data = _graph_request(url, body)
        if "Values" not in data and "Schema" not in data:
            raise RuntimeError("unexpected response (no Schema/Values)")
        schema = [c.get("Column") for c in data.get("Schema", [])]
        cols = cols or schema
        vals = data.get("Values", [])
        for v in vals: out.append(dict(zip(schema, v)))
        skip += len(vals)
        total = data.get("TotalRowCount") or 0
        if on_page: on_page(skip, total)
        if not vals or (total and skip >= total) or len(out) >= max_rows or (not total and len(vals) < top):
            break
    return cols or [], out


def run_report(variants, top=200, on_page=None, max_rows=30000):
    errs = []
    for path, body in variants:
        try:
            cols, rows = _page_report(path, body, top, max_rows, on_page)
            return {"cols": cols, "rows": rows, "source": path, "error": None}
        except PermissionError as e:
            return {"cols": [], "rows": [], "source": path, "error": str(e)}
        except Exception as e:
            errs.append(f"{path.split('/')[-1]}: {str(e)[:160]}")
    return {"cols": [], "rows": [], "source": "", "error":
            "This report is not available (it may need a licence/feature you do not have, an extra role, or Microsoft changed the API). "
            "Last error - " + (errs[-1] if errs else "none")}


def _dual(method, bodies):
    """Old 'reports/' path first (works until Microsoft retires it), then the newer 'report/' path."""
    return [("reports/" + method, b) for b in bodies] + [("report/" + method, b) for b in bodies]


def fetch_usage_report():
    """Cloud PC utilization report -> {cloudPcId: {...}}."""
    sel_full = {"select": USAGE_COLUMNS}
    sel_min = {"select": ["CloudPcId", "UserPrincipalName", "TotalUsageInHour", "DaysSinceLastSignIn", "LastActiveTime"]}
    res = run_report(_dual("getTotalAggregatedRemoteConnectionReports", [sel_full, sel_min, {}]), top=500,
                     on_page=lambda n, t: _set_progress(min(80, 50 + int(30 * n / max(t, 1))), f"Reading usage report... {n}/{t or '?'}"))
    if res["error"]:
        raise RuntimeError(res["error"])
    return {str(r["CloudPcId"]).lower(): r for r in res["rows"] if r.get("CloudPcId")}


# ── LAZY REPORTS (one per tab, loaded when the tab is first opened) ──
_reports = {}
_reports_lock = threading.Lock()


def _iso_ago(days, fmt):
    d = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days)
    return d.strftime(fmt)


def _enrich_view(view):
    """Add Cloud PC name / user columns next to a CloudPcId column."""
    if not view.get("rows") or "CloudPcId" not in view.get("cols", []): return view
    idx = {r["id"].lower(): r for r in _state["rows"]}
    has_upn = "UserPrincipalName" in view["cols"]
    for r in view["rows"]:
        c = idx.get(str(r.get("CloudPcId", "")).lower())
        r["Cloud PC"] = c["name"] if c else (r.get("ManagedDeviceName") or r.get("CloudPCDeviceDisplayName") or "")
        if not has_upn: r["User (UPN)"] = c["upn"] if c else ""
    view["cols"] = ["Cloud PC"] + ([] if has_upn else ["User (UPN)"]) + view["cols"]
    return view


def _aggregate_daily(res):
    """Daily connection rows -> one row per Cloud PC (averages), used when the quality report is unavailable."""
    by = {}
    for r in res["rows"]:
        k = r.get("CloudPcId")
        if not k: continue
        g = by.setdefault(k, {"CloudPcId": k, "ManagedDeviceName": r.get("ManagedDeviceName"), "UserPrincipalName": r.get("UserPrincipalName"),
                              "_n": 0, "UsageInHour": 0.0, "_rtt": [], "_bw": [], "_si": []})
        g["_n"] += 1; g["UsageInHour"] += _num(r.get("UsageInHour")) or 0
        for src, dst in (("RoundTripTimeInMsP50", "_rtt"), ("AvailableBandwidthInMBpsP50", "_bw"), ("RemoteSignInTimeInSecP50", "_si")):
            v = _num(r.get(src))
            if v is not None: g[dst].append(v)
    avg = lambda a: round(sum(a) / len(a), 1) if a else None
    rows = [{"CloudPcId": g["CloudPcId"], "ManagedDeviceName": g["ManagedDeviceName"], "UserPrincipalName": g["UserPrincipalName"],
             "DaysReported": g["_n"], "UsageInHour": round(g["UsageInHour"], 1), "RoundTripTimeInMsP50": avg(g["_rtt"]),
             "AvailableBandwidthInMBpsP50": avg(g["_bw"]), "RemoteSignInTimeInSecP50": avg(g["_si"])} for g in by.values()]
    return {"cols": ["CloudPcId", "ManagedDeviceName", "UserPrincipalName", "DaysReported", "UsageInHour", "RoundTripTimeInMsP50",
                     "AvailableBandwidthInMBpsP50", "RemoteSignInTimeInSecP50"], "rows": rows, "source": res["source"] + " (averaged per Cloud PC, last 28 days)", "error": None}


def load_connection():
    res = run_report(_dual("retrieveConnectionQualityReports", [{"reportName": "remoteConnectionQualityReports", "filter": ""}]))
    if res["error"] and "403" not in res["error"]:
        f1 = "EventDateTime gt " + _iso_ago(28, "%Y-%m-%d")
        f2 = "EventDateTime gt datetime'" + _iso_ago(28, "%Y-%m-%dT00:00:00Z") + "'"
        sel = ["EventDateTime", "CloudPcId", "ManagedDeviceName", "UserPrincipalName", "UsageInHour",
               "RoundTripTimeInMsP50", "AvailableBandwidthInMBpsP50", "RemoteSignInTimeInSecP50"]
        d = run_report(_dual("getDailyAggregatedRemoteConnectionReports", [{"filter": f1, "select": sel}, {"filter": f2, "select": sel}]), top=500)
        res = _aggregate_daily(d) if not d["error"] else res
    return {"main": _enrich_view(res)}


def load_inaccessible():
    return {"main": _enrich_view(run_report(_dual("getInaccessibleCloudPcReports", [{}])))}


def load_recommendations():
    bodies = [{"reportName": "cloudPcUsageCategoryReports"}, {}]
    v = [("report/retrieveCloudPcRecommendationReports", b) for b in bodies] + \
        [("reports/retrieveCloudPcRecommendationReports", b) for b in bodies] + \
        [("reports/getCloudPcRecommendationReports", b) for b in bodies]
    return {"main": _enrich_view(run_report(v))}


def load_actions():
    single = run_report(_dual("getActionStatusReports", [{}, {"reportName": "actionStatusReport"}]))
    bulk = run_report(_dual("retrieveBulkActionStatusReport", [{}]) + _dual("getBulkActionStatusReports", [{}]))
    return {"device": _enrich_view(single), "bulk": bulk}


def load_licences():
    since = _iso_ago(7, "%Y-%m-%dT00:00:00Z")
    sel = ["ServicePlanId", "LicenseCount", "ClaimedLicenseCount", "DateTimeUTC"]
    res = run_report(_dual("getFrontlineReport", [
        {"reportName": "frontlineLicenseUsageRealTimeReport", "select": sel},
        {"reportName": "frontlineLicenseUsageRealTimeReport"},
        {"reportName": "frontlineLicenseUsageReport", "filter": f"DateTimeUTC gt datetime'{since}'", "select": sel}]))
    names = {r["planId"]: r["plan"] for r in _state["rows"] if r.get("planId")}
    if res["rows"] and "ServicePlanId" in res["cols"]:
        for r in res["rows"]: r["Service plan"] = names.get(r.get("ServicePlanId"), "")
        res["cols"] = ["Service plan"] + res["cols"]
    return {"main": res}


def load_resilience():
    return {"main": _enrich_view(run_report(_dual("retrieveCrossRegionDisasterRecoveryReport", [{"reportName": "crossRegionDisasterRecoveryReport"}, {}])))}


def _get_view(url, mapper, cols):
    try:
        rows = [mapper(x) for x in graph_get_all(url)]
        return {"cols": cols, "rows": rows, "source": url.split(VE)[-1].split("?")[0], "error": None}
    except PermissionError as e:
        return {"cols": [], "rows": [], "source": "", "error": str(e)}
    except Exception as e:
        return {"cols": [], "rows": [], "source": "", "error": "Not available: " + str(e)[:220]}


def load_config():
    def pol(x):
        dj = (x.get("domainJoinConfigurations") or [{}])[0] if x.get("domainJoinConfigurations") else (x.get("domainJoinConfiguration") or {})
        return {"Policy": x.get("displayName"), "Description": x.get("description"), "Image": x.get("imageDisplayName"), "Image type": x.get("imageType"),
                "Provisioning type": x.get("provisioningType"), "Join type": dj.get("type") or dj.get("domainJoinType"),
                "Region": dj.get("regionName") or dj.get("geographicLocationType"), "Naming template": x.get("cloudPcNamingTemplate"),
                "Single sign-on": x.get("enableSingleSignOn"), "Last modified": _short_dt(x.get("lastModifiedDateTime"))}
    def conn(x):
        return {"Connection": x.get("displayName"), "Health check status": x.get("healthCheckStatus"), "In use": x.get("inUse"),
                "Join type": x.get("type"), "Subscription": x.get("subscriptionName"), "AD domain": x.get("adDomainName")}
    def img(x):
        return {"Image": x.get("displayName"), "Status": x.get("status"), "OS status": x.get("osStatus"), "Version": x.get("version"),
                "OS build": x.get("osBuildNumber"), "Expires": _short_dt(x.get("expirationDate")), "Last modified": _short_dt(x.get("lastModifiedDateTime"))}
    pc = ["Policy", "Description", "Image", "Image type", "Provisioning type", "Join type", "Region", "Naming template", "Single sign-on", "Last modified"]
    cc = ["Connection", "Health check status", "In use", "Join type", "Subscription", "AD domain"]
    ic = ["Image", "Status", "OS status", "Version", "OS build", "Expires", "Last modified"]
    return {"policies": _get_view(GRAPH_HOST + VE + "provisioningPolicies", pol, pc),
            "network": _get_view(GRAPH_HOST + VE + "onPremisesConnections", conn, cc),
            "images": _get_view(GRAPH_HOST + VE + "deviceImages", img, ic)}


def load_cloudapps():
    """Windows 365 Cloud Apps (app-only sessions from a Cloud PC): GET /beta/deviceManagement/virtualEndpoint/cloudApps"""
    pols = {}
    try:                                   # policy names make the table readable; fine if this lookup fails
        for p in graph_get_all(GRAPH_HOST + VE + "provisioningPolicies?$select=id,displayName"):
            pols[p.get("id")] = p.get("displayName")
    except Exception:
        pass
    def app(x):
        d = x.get("appDetail") or {}
        yn = lambda v: "Yes" if v is True else ("No" if v is False else "")
        return {"Cloud App": x.get("displayName"), "Discovered app": x.get("discoveredAppName"), "Status": x.get("appStatus"),
                "Available to users": yn(x.get("availableToUser")),
                "Provisioning policy": pols.get(x.get("provisioningPolicyId")) or x.get("provisioningPolicyId") or "",
                "Last published": _short_dt(x.get("lastPublishedDateTime")), "Added": _short_dt(x.get("addedDateTime")),
                "File path": d.get("filePath") or "", "Description": x.get("description")}
    cols = ["Cloud App", "Discovered app", "Status", "Available to users", "Provisioning policy", "Last published", "Added", "File path", "Description"]
    return {"main": _get_view(GRAPH_HOST + VE + "cloudApps", app, cols)}


def _short_dt(s):
    d = _parse_dt(s)
    return d.strftime("%Y-%m-%d %H:%M") if d else ""


def load_audit():
    since = _iso_ago(30, "%Y-%m-%dT00:00:00Z")
    def ev(x):
        a = x.get("actor") or {}
        res = (x.get("resources") or [{}])[0] if x.get("resources") else {}
        return {"Time (UTC)": _short_dt(x.get("activityDateTime")), "Activity": x.get("activity") or x.get("displayName"),
                "Operation": x.get("activityOperationType"), "Result": x.get("activityResult"), "Actor": a.get("userPrincipalName") or a.get("applicationDisplayName") or "",
                "Component": x.get("componentName"), "Category": x.get("category"), "Resource": res.get("displayName") or "", "Resource type": res.get("resourceType") or ""}
    cols = ["Time (UTC)", "Activity", "Operation", "Result", "Actor", "Component", "Category", "Resource", "Resource type"]
    v = _get_view(GRAPH_HOST + VE + "auditEvents?$filter=" + urllib.parse.quote(f"activityDateTime gt {since}"), ev, cols)
    if v["error"] and "Not available" in v["error"]:      # some tenants reject the filter; retry unfiltered
        v = _get_view(GRAPH_HOST + VE + "auditEvents", ev, cols)
    v["rows"].sort(key=lambda r: r.get("Time (UTC)") or "", reverse=True)
    return {"main": v}


LOADERS = {"conn": load_connection, "health": load_inaccessible, "usage": load_recommendations, "actions": load_actions,
           "lic": load_licences, "dr": load_resilience, "config": load_config, "audit": load_audit, "apps": load_cloudapps}


def _run_loader(key):
    try:
        views = demo_report(key) if AUTH_METHOD == "3" else LOADERS[key]()
        _reports[key] = {"status": "done", "views": views, "error": None}
    except Exception as e:
        _reports[key] = {"status": "done", "views": {}, "error": str(e)}


def start_report(key, force=False):
    if key not in LOADERS: return None
    with _reports_lock:
        cur = _reports.get(key)
        if cur and cur["status"] == "loading": return cur
        if cur and not force: return cur
        _reports[key] = {"status": "loading", "views": {}, "error": None}
    threading.Thread(target=_run_loader, args=(key,), daemon=True).start()
    return _reports[key]


# ── DATA SHAPING ─────────────────────────────────────────────
def _set_progress(pct, msg, done=False):
    _state["progress"] = {"pct": pct, "msg": msg, "done": done}


def _iso(s):
    return (str(s).strip() if s else "")


def _parse_dt(s):
    s = _iso(s)
    if not s or s.startswith("0001"): return None
    try:
        s = re.sub(r"(\.\d{6})\d+", r"\1", s.replace("Z", "+00:00"))
        d = datetime.datetime.fromisoformat(s)
        if d.tzinfo is None: d = d.replace(tzinfo=datetime.timezone.utc)
        return d
    except Exception:
        return None


def _num(v):
    try:
        if v is None or v == "": return None
        return float(v)
    except Exception:
        return None


STATUS_LABELS = {
    "provisioned": "Provisioned", "ingraceperiod": "In grace period", "failed": "Failed",
    "provisionedwithwarnings": "Provisioned with warnings", "provisioning": "Provisioning",
    "notprovisioned": "Not provisioned", "deprovisioning": "Deprovisioning", "resizing": "Resizing",
    "restoring": "Restoring", "pendingprovision": "Pending provision", "upgrading": "Upgrading",
}


def _display_name_from_upn(upn):
    local = re.sub(r"\d+", "", (upn or "").split("@")[0])
    parts = [p for p in re.split(r"[._\-]+", local) if p and not p.isdigit()]
    return " ".join(p.capitalize() for p in parts)


def build_rows(cpcs, usage):
    now = datetime.datetime.now(datetime.timezone.utc)
    rows = []
    for c in cpcs:
        cid = str(c.get("id", ""))
        st = c.get("status") or ""
        u = usage.get(cid.lower())
        days = last_active = hours = None
        if u is not None:
            days = _num(u.get("DaysSinceLastSignIn"))
            hours = _num(u.get("TotalUsageInHour"))
            la = _parse_dt(u.get("LastActiveTime"))
            last_active = la.strftime("%Y-%m-%d %H:%M") if la else ""
            if days is not None and days < 0: days = None
            if days is None and la: days = max(0, (now - la).days)
            if days is not None: days = int(days)
        ge = _parse_dt(c.get("gracePeriodEndDateTime")) if st == "inGracePeriod" else None
        upn = c.get("userPrincipalName") or ""
        rows.append({
            "id": cid, "name": c.get("displayName") or c.get("managedDeviceName") or cid,
            "device": c.get("managedDeviceName") or "", "upn": upn, "user": _display_name_from_upn(upn),
            "status": st, "statusLabel": STATUS_LABELS.get(st.lower(), st or "Unknown"),
            "plan": c.get("servicePlanName") or "", "planId": c.get("servicePlanId") or "", "planType": c.get("servicePlanType") or "",
            "policy": c.get("provisioningPolicyName") or "", "image": c.get("imageDisplayName") or "",
            "provType": c.get("provisioningType") or "",
            "usageKnown": u is not None, "days": days, "lastActive": last_active or "",
            "hours": round(hours, 1) if hours is not None else None,
            "neverUsed": bool(u is not None and days is None and not last_active),
            "graceEnd": ge.strftime("%Y-%m-%d %H:%M") if ge else "",
            "graceDays": (ge - now).days if ge else None,
            "modified": (_parse_dt(c.get("lastModifiedDateTime")) or now).strftime("%Y-%m-%d %H:%M") if c.get("lastModifiedDateTime") else "",
        })
    return rows


def fetch_all_data():
    if _state["loading"]: return
    _state.update(loading=True, error=None, warning=None)
    try:
        if AUTH_METHOD == "3":
            _set_progress(30, "Generating sample data...")
            time.sleep(0.6)
            _state["rows"] = demo_rows(); _state["demo"] = True
        else:
            if not _TOKEN_INFO.get("access"):
                _set_progress(5, "Signing in...")
                print("[1/4] Authenticating...")
                _state["token"] = get_graph_token()
            _set_progress(12, "Reading Cloud PCs...")
            print("[3/4] Fetching Cloud PCs...")
            cpcs = graph_get_all(f"{GRAPH_HOST}/beta/deviceManagement/virtualEndpoint/cloudPCs")
            print(f"      {len(cpcs)} Cloud PCs.")
            usage = {}
            try:
                _set_progress(50, "Reading usage report...")
                print("[4/4] Fetching Cloud PC usage report...")
                usage = fetch_usage_report()
                print(f"      {len(usage)} usage records.")
            except Exception as e:
                _state["warning"] = ("The Cloud PC usage report could not be read, so last sign-in / usage columns are empty "
                                     "and 'Not Used' results are unavailable. " + str(e))
                print("      Usage report skipped:", e)
            _state["rows"] = build_rows(cpcs, usage); _state["demo"] = False
        _state["refreshed"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
        _set_progress(100, "Done", True)
        if AUTH_METHOD != "3" and _probe["status"] == "idle": start_probe()
    except Exception as e:
        _state["error"] = str(e)
        _set_progress(100, "Failed", True)
        print("[ERROR]", e)
    finally:
        _state["loading"] = False


# ── DEMO DATA (fictional) ────────────────────────────────────
def demo_rows(n=260):
    rnd = random.Random(7)
    first = ["Ava", "Liam", "Noah", "Mia", "Zoe", "Ethan", "Ivy", "Leo", "Nora", "Omar", "Priya", "Sven", "Tara", "Uma", "Vik", "Wen", "Yara", "Zane"]
    last = ["Stone", "Rivera", "Khan", "Novak", "Larsen", "Mehta", "Okafor", "Silva", "Tanaka", "Weber", "Young", "Costa"]
    plans = [("Cloud PC Enterprise 2vCPU/8GB/128GB", "enterprise"), ("Cloud PC Enterprise 4vCPU/16GB/256GB", "enterprise"),
             ("Cloud PC Enterprise 8vCPU/32GB/512GB", "enterprise"), ("Cloud PC Frontline 2vCPU/8GB/128GB", "enterprise")]
    pols = ["Standard Knowledge Worker", "Developer Workstation", "Contractor Access", "Frontline Shared"]
    imgs = ["Windows 11 Enterprise + Microsoft 365 Apps 24H2", "Windows 11 Enterprise 23H2", "Custom image - Dev tools"]
    stats = ["provisioned"] * 82 + ["inGracePeriod"] * 9 + ["failed"] * 3 + ["provisionedWithWarnings"] * 4 + ["provisioning"] * 2
    now = datetime.datetime.now(datetime.timezone.utc)
    cpcs, usage = [], {}
    for i in range(n):
        fn, ln = rnd.choice(first), rnd.choice(last)
        upn = f"{fn.lower()}.{ln.lower()}{i if i % 7 == 0 else ''}@example.com"
        pl, pt = rnd.choice(plans)
        st = rnd.choice(stats)
        cid = f"00000000-0000-4000-8000-{i:012d}"
        c = {"id": cid, "displayName": f"CPC-{fn} {ln}", "managedDeviceName": f"CPC-{fn[:3].upper()}{ln[:3].upper()}-{i:03d}",
             "userPrincipalName": upn, "status": st, "servicePlanName": pl, "servicePlanType": pt,
             "servicePlanId": "00000000-0000-4000-9000-%012d" % [p[0] for p in plans].index(pl),
             "provisioningPolicyName": rnd.choice(pols), "imageDisplayName": rnd.choice(imgs),
             "provisioningType": rnd.choice(["dedicated", "dedicated", "shared"]),
             "lastModifiedDateTime": (now - datetime.timedelta(days=rnd.randint(0, 200))).isoformat()}
        if st == "inGracePeriod":
            c["gracePeriodEndDateTime"] = (now + datetime.timedelta(days=rnd.randint(-1, 20), hours=rnd.randint(0, 23))).isoformat()
        cpcs.append(c)
        r = rnd.random()
        if r < 0.07: d = None
        elif r < 0.30: d = rnd.randint(31, 240)
        elif r < 0.45: d = rnd.randint(15, 30)
        else: d = rnd.randint(0, 14)
        if d is None:
            usage[cid] = {"CloudPcId": cid, "DaysSinceLastSignIn": None, "LastActiveTime": None, "TotalUsageInHour": 0}
        else:
            usage[cid] = {"CloudPcId": cid, "DaysSinceLastSignIn": d,
                          "LastActiveTime": (now - datetime.timedelta(days=d, hours=rnd.randint(0, 20))).isoformat(),
                          "TotalUsageInHour": round(max(0.2, rnd.gauss(60 if d < 15 else 8, 25)), 1)}
    return build_rows(cpcs, usage)


def demo_report(key):
    """Fictional data shaped like each report, so every tab can be demonstrated offline."""
    time.sleep(0.4)
    rnd = random.Random(key)
    rows = _state["rows"]
    now = datetime.datetime.now(datetime.timezone.utc)
    def dt(days, h=0): return (now - datetime.timedelta(days=days, hours=h)).strftime("%Y-%m-%d %H:%M")
    def view(cols, data): return _enrich_view({"cols": cols, "rows": data, "source": "sample data", "error": None})
    if key == "conn":
        data = []
        for r in rows:
            if not r["usageKnown"] or r["neverUsed"]: continue
            bad = rnd.random() < 0.12
            data.append({"CloudPcId": r["id"], "ManagedDeviceName": r["device"], "UserPrincipalName": r["upn"], "DaysReported": rnd.randint(3, 28),
                         "UsageInHour": r["hours"] or 0, "RoundTripTimeInMsP50": round(rnd.uniform(210, 380) if bad else rnd.uniform(25, 180), 1),
                         "AvailableBandwidthInMBpsP50": round(rnd.uniform(2, 14) if bad else rnd.uniform(15, 90), 1),
                         "RemoteSignInTimeInSecP50": round(rnd.uniform(62, 120) if rnd.random() < 0.08 else rnd.uniform(9, 55), 1)})
        return {"main": view(["CloudPcId", "ManagedDeviceName", "UserPrincipalName", "DaysReported", "UsageInHour", "RoundTripTimeInMsP50",
                              "AvailableBandwidthInMBpsP50", "RemoteSignInTimeInSecP50"], data)}
    if key == "health":
        states = ["Unhealthy - health check failed", "Unavailable - connection failures", "Degraded - warning"]
        data = [{"CloudPcId": r["id"], "ManagedDeviceName": r["device"], "UserPrincipalName": r["upn"], "LatestHealthState": rnd.choice(states),
                 "FailedHealthCheckCount": rnd.randint(1, 5), "FailedConnectionCount": rnd.randint(0, 9), "SystemStatus": rnd.choice(["Running", "Stopped", "Unknown"]),
                 "SystemStatusDateTime": dt(rnd.randint(0, 6), rnd.randint(0, 20))} for r in rnd.sample(rows, 14)]
        return {"main": view(["CloudPcId", "ManagedDeviceName", "UserPrincipalName", "LatestHealthState", "FailedHealthCheckCount",
                              "FailedConnectionCount", "SystemStatus", "SystemStatusDateTime"], data)}
    if key == "usage":
        cats = ["Rightsized"] * 6 + ["Underutilized"] * 2 + ["Oversized"] * 2 + ["Undersized"]
        skus = ["2vCPU/4GB/128GB", "2vCPU/8GB/256GB", "4vCPU/16GB/256GB", "8vCPU/32GB/512GB"]
        data = []
        for r in rows:
            c = rnd.choice(cats)
            data.append({"CloudPcId": r["id"], "ManagedDeviceName": r["device"], "UserPrincipalName": r["upn"], "UsageInsight": c,
                         "CurrentSku": r["plan"].replace("Cloud PC ", ""), "RecommendedSku": "" if c == "Rightsized" else rnd.choice(skus),
                         "ActiveHours28d": round(rnd.uniform(0, 38) if c == "Underutilized" else rnd.uniform(40, 160), 1)})
        return {"main": view(["CloudPcId", "ManagedDeviceName", "UserPrincipalName", "UsageInsight", "CurrentSku", "RecommendedSku", "ActiveHours28d"], data)}
    if key == "actions":
        acts = ["Restart", "Restart", "Restart", "Reprovision", "Resize", "Restore", "Create Snapshot", "Place Under Review", "Move Region"]
        st = ["Succeeded"] * 60 + ["Failed"] * 3 + ["In progress"] * 2 + ["Review required"] + ["Scheduled"]
        data = []
        for i in range(320):
            r = rnd.choice(rows); d = rnd.randint(0, 89)
            data.append({"CloudPcId": r["id"], "CloudPCDeviceDisplayName": r["device"], "InitiatedByUserPrincipalName": "admin.%d@example.com" % rnd.randint(1, 3),
                         "UserPrincipalName": r["upn"], "Action": rnd.choice(acts), "ActionState": rnd.choice(st), "StartDateTime": dt(d, rnd.randint(0, 23))})
        bulk = []
        for i in range(24):
            n = rnd.randint(5, 80); bad = rnd.random() < 0.15
            bulk.append({"BulkActionId": "bulk-%03d" % i, "BulkActionDisplayName": "Batch %s %d" % (rnd.choice(["restart", "resize", "restore", "reprovision"]), i),
                         "InitiatedByUserPrincipalName": "admin.%d@example.com" % rnd.randint(1, 3), "ActionType": rnd.choice(["Restart", "Resize", "Restore", "Reprovision"]),
                         "ActionState": rnd.choice(["Failed", "Review required"]) if bad else rnd.choice(["Succeeded"] * 6 + ["In progress", "Scheduled"]),
                         "TotalCount": n, "SucceededCount": n if not bad else n - rnd.randint(1, 5), "StartDateTime": dt(rnd.randint(0, 89))})
        return {"device": view(["CloudPcId", "CloudPCDeviceDisplayName", "InitiatedByUserPrincipalName", "UserPrincipalName", "Action", "ActionState", "StartDateTime"], data),
                "bulk": {"cols": ["BulkActionId", "BulkActionDisplayName", "InitiatedByUserPrincipalName", "ActionType", "ActionState", "TotalCount", "SucceededCount", "StartDateTime"],
                         "rows": bulk, "source": "sample data", "error": None}}
    if key == "lic":
        names = sorted({(r["planId"], r["plan"]) for r in rows if "Frontline" in r["plan"]}) or [("00000000-0000-4000-9000-000000000003", "Cloud PC Frontline 2vCPU/8GB/128GB")]
        data = []
        for pid, nm in names:
            total = rnd.choice([40, 60, 100])
            for d in range(7):
                data.append({"Service plan": nm, "ServicePlanId": pid, "LicenseCount": total, "ClaimedLicenseCount": int(total * rnd.uniform(0.45, 0.97)), "DateTimeUTC": dt(6 - d)})
        return {"main": {"cols": ["Service plan", "ServicePlanId", "LicenseCount", "ClaimedLicenseCount", "DateTimeUTC"], "rows": data, "source": "sample data", "error": None}}
    if key == "dr":
        data = []
        for r in rnd.sample(rows, 30):
            h = rnd.choice(["Healthy"] * 8 + ["Warning", "Unhealthy"]); out = rnd.random() < 0.04
            data.append({"CloudPcId": r["id"], "CloudPCDeviceDisplayName": r["device"], "UserPrincipalName": r["upn"], "EnabledDRType": rnd.choice(["Cross region", "Cross region"]),
                         "DisasterRecoveryStatus": "Active outage" if out else "Not active", "DRHealthStatus": h, "LicenseType": "Enterprise",
                         "CurrentRestorePointDateTime": dt(rnd.randint(0, 3), rnd.randint(0, 20)), "BackupCloudPcStatus": rnd.choice(["Ready", "Ready", "Pending"])})
        return {"main": view(["CloudPcId", "CloudPCDeviceDisplayName", "UserPrincipalName", "EnabledDRType", "DisasterRecoveryStatus", "DRHealthStatus", "LicenseType",
                              "CurrentRestorePointDateTime", "BackupCloudPcStatus"], data)}
    if key == "config":
        pols = [{"Policy": p, "Description": "Sample policy", "Image": rnd.choice(["Windows 11 Enterprise 24H2", "Custom image - Dev tools"]), "Image type": rnd.choice(["Gallery", "Custom"]),
                 "Provisioning type": t, "Join type": rnd.choice(["Microsoft Entra join", "Hybrid join"]), "Region": rnd.choice(["West Europe", "East US", "UK South"]),
                 "Naming template": "CPC-%USERNAME:5%-%RAND:5%", "Single sign-on": True, "Last modified": dt(rnd.randint(1, 120))}
                for p, t in [("Standard Knowledge Worker", "dedicated"), ("Developer Workstation", "dedicated"), ("Contractor Access", "dedicated"), ("Frontline Shared", "shared")]]
        conns = [{"Connection": n, "Health check status": s, "In use": u, "Join type": "Hybrid join", "Subscription": "Sample subscription", "AD domain": "corp.example.com"}
                 for n, s, u in [("Network West Europe", "passed", True), ("Network East US", "passed", True), ("Network UK South", "failed", False)]]
        imgs = [{"Image": n, "Status": s, "OS status": "supported", "Version": v, "OS build": b, "Expires": dt(-e), "Last modified": dt(rnd.randint(5, 90))}
                for n, s, v, b, e in [("Custom image - Dev tools", "ready", "2024.11", "26100.2605", 200), ("Legacy image 22H2", "ready", "2023.05", "22621.1992", 12), ("Test image", "failed", "2024.03", "22631.3447", -20)]]
        return {"policies": {"cols": list(pols[0]), "rows": pols, "source": "sample data", "error": None},
                "network": {"cols": list(conns[0]), "rows": conns, "source": "sample data", "error": None},
                "images": {"cols": list(imgs[0]), "rows": imgs, "source": "sample data", "error": None}}
    if key == "apps":
        pol = {"Frontline Shared": ["Microsoft Edge", "Notepad", "Paint", "Calculator", "Company CRM", "Finance Portal"], "Contractor Access": ["Microsoft Edge", "Notepad", "Remote Tools"]}
        data = []
        for p, names in pol.items():
            for n in names:
                st = rnd.choice(["published", "published", "published", "unpublished"])
                data.append({"Cloud App": n, "Discovered app": n, "Status": st, "Available to users": "Yes" if st == "published" else "No",
                             "Provisioning policy": p, "Last published": dt(rnd.randint(1, 90)) if st == "published" else "", "Added": dt(rnd.randint(30, 200)),
                             "File path": "C:\\Program Files\\" + n.replace(" ", "") + "\\app.exe", "Description": "Sample app"})
        return {"main": {"cols": list(data[0]), "rows": data, "source": "sample data", "error": None}}
    if key == "audit":
        acts = [("Create Cloud PC provisioning policy", "Create"), ("Update user settings", "Patch"), ("Reprovision Cloud PC", "Action"), ("Resize Cloud PC", "Action"),
                ("Delete device image", "Delete"), ("End grace period", "Action"), ("Restart Cloud PC", "Action")]
        data = []
        for i in range(160):
            a, op = rnd.choice(acts)
            data.append({"Time (UTC)": dt(rnd.randint(0, 29), rnd.randint(0, 23)), "Activity": a, "Operation": op, "Result": rnd.choice(["Success"] * 14 + ["Failure"]),
                         "Actor": "admin.%d@example.com" % rnd.randint(1, 4), "Component": rnd.choice(["CloudPC", "ProvisioningPolicy", "DeviceImage"]),
                         "Category": "CloudPC", "Resource": rnd.choice(rows)["name"], "Resource type": "CloudPC"})
        data.sort(key=lambda r: r["Time (UTC)"], reverse=True)
        return {"main": {"cols": list(data[0]), "rows": data, "source": "sample data", "error": None}}
    return {}


# ── API CHECK ────────────────────────────────────────────────
# Microsoft is moving Windows 365 reports from /reports/ to /report/ (the old entity is deprecated from
# 2026-12-31). This probes every endpoint the dashboard uses on BOTH paths with a 1-row request and
# reports what answers. Meaning of the codes: 200 = works, 400 = endpoint exists (my minimal test request
# was rejected - normal for reports that need filters), 403 = no permission/role, 404 = not found.
PROBES = [
    ("Usage / last sign-in", "getTotalAggregatedRemoteConnectionReports", {}),
    ("Connection quality", "retrieveConnectionQualityReports", {"reportName": "remoteConnectionQualityReports"}),
    ("Daily connection data (fallback)", "getDailyAggregatedRemoteConnectionReports", {}),
    ("Inaccessible Cloud PCs", "getInaccessibleCloudPcReports", {}),
    ("Right-sizing recommendations", "retrieveCloudPcRecommendationReports", {"reportName": "cloudPcUsageCategoryReports"}),
    ("Device actions", "getActionStatusReports", {}),
    ("Bulk actions", "retrieveBulkActionStatusReport", {}),
    ("Frontline licences", "getFrontlineReport", {"reportName": "frontlineLicenseUsageRealTimeReport"}),
    ("Disaster recovery", "retrieveCrossRegionDisasterRecoveryReport", {"reportName": "crossRegionDisasterRecoveryReport"}),
]
PROBE_RESOURCES = [("Cloud PCs", "cloudPCs"), ("Cloud Apps", "cloudApps"), ("Provisioning policies", "provisioningPolicies"),
                   ("Network connections", "onPremisesConnections"), ("Device images", "deviceImages"), ("Audit events", "auditEvents")]
_probe = {"status": "idle", "rows": [], "when": None}
_probe_lock = threading.Lock()


def _http_code(url, body=None):
    for attempt in range(3):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        hdrs = {"Authorization": f"Bearer {_TOKEN_INFO['access']}", "Accept": "application/json", "User-Agent": _UA}
        if data is not None: hdrs["Content-Type"] = "application/json"
        req = urllib.request.Request(url, data=data, headers=hdrs, method="POST" if body is not None else "GET")
        try:
            with urllib.request.urlopen(req, timeout=45, context=_SSL_CTX) as r:
                return r.status
        except urllib.error.HTTPError as e:
            if e.code == 429 and attempt < 2:
                time.sleep(5 * (attempt + 1)); continue
            if e.code == 401 and attempt < 2 and _refresh_token_silent(): continue
            return e.code
        except Exception:
            return 0
    return 0


def _verdict(old, new):
    ok = lambda c: c in (200, 400)
    if ok(old) and ok(new): return "ok", "Works on both paths"
    if ok(old): return "warn", "Old path only - Microsoft retires it on 2026-12-31; the dashboard will switch to the new path if it appears"
    if ok(new): return "info", "Moved - the new path works and the dashboard uses it automatically"
    if old == 0 and new == 0: return "bad", "No response (network error or timeout) - run the check again"
    if 403 in (old, new): return "bad", "Permission or role missing (CloudPC.Read.All consent / Intune role)"
    return "bad", "Not found on either path - feature not licensed or enabled, or Microsoft renamed it"


def run_probe():
    with _probe_lock:
        if _probe["status"] == "running": return
        _probe.update(status="running", rows=[])
    rows = []
    try:
        for label, method, extra in PROBES:
            if AUTH_METHOD == "3":
                old, new = DEMO_PROBE.get(method, (200, 404))
            else:
                body = dict(extra, top=1, skip=0)
                old = _http_code(GRAPH_HOST + VE + "reports/" + method, body)
                new = _http_code(GRAPH_HOST + VE + "report/" + method, body)
            lvl, msg = _verdict(old, new)
            rows.append({"name": label, "method": method, "kind": "report", "old": old, "new": new, "level": lvl, "note": msg})
        for label, path in PROBE_RESOURCES:
            code = 200 if AUTH_METHOD == "3" else _http_code(GRAPH_HOST + VE + path + "?$top=1")
            if code == 400 and AUTH_METHOD != "3":        # some lists do not accept $top - ask again without it
                code = _http_code(GRAPH_HOST + VE + path)
            lvl = "ok" if code == 200 else ("bad" if code == 403 else "warn")
            msg = {200: "Works", 403: "Permission or role missing", 404: "Not found - feature not available in this tenant", 0: "No response (network error or timeout)"}.get(code, f"HTTP {code}")
            rows.append({"name": label, "method": path, "kind": "resource", "old": None, "new": code, "level": lvl, "note": msg})
    finally:
        _probe.update(status="done", rows=rows, when=datetime.datetime.now().strftime("%Y-%m-%d %H:%M"))
    print("\n  API check (old /reports/ path | new /report/ path):")
    for r in rows:
        mark = {"ok": "OK  ", "info": "MOVE", "warn": "WARN", "bad": "FAIL"}[r["level"]]
        codes = f"{r['old']} | {r['new']}" if r["kind"] == "report" else f"{r['new']}"
        print(f"   [{mark}] {r['name']:<34} {codes:<10} {r['note']}")
    print("")


def start_probe():
    if _probe["status"] != "running":
        threading.Thread(target=run_probe, daemon=True).start()


DEMO_PROBE = {"getTotalAggregatedRemoteConnectionReports": (200, 404), "retrieveConnectionQualityReports": (200, 200),
              "getDailyAggregatedRemoteConnectionReports": (200, 404), "getInaccessibleCloudPcReports": (200, 404),
              "retrieveCloudPcRecommendationReports": (404, 200), "getActionStatusReports": (200, 404),
              "retrieveBulkActionStatusReport": (200, 404), "getFrontlineReport": (404, 404),
              "retrieveCrossRegionDisasterRecoveryReport": (403, 403)}


# ── HTTP SERVER ──────────────────────────────────────────────
class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args): pass

    def _host_ok(self):
        h = (self.headers.get("Host") or "").lower()
        return h in (f"localhost:{PORT}", f"127.0.0.1:{PORT}")

    def _send(self, code, ctype, body):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                         "img-src data:; connect-src 'self'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code=200):
        self._send(code, "application/json", json.dumps(obj).encode("utf-8"))

    def do_GET(self):
        if not self._host_ok():
            return self._json({"error": "bad host"}, 403)
        path = urllib.parse.urlparse(self.path).path
        if path == "/":
            self._send(200, "text/html; charset=utf-8", DASHBOARD_HTML.encode("utf-8"))
        elif path == "/api/data":
            if _state["error"]:
                self._json({"error": _state["error"]})
            else:
                self._json({"rows": _state["rows"], "warning": _state["warning"], "refreshed": _state["refreshed"],
                            "demo": _state["demo"], "version": APP_VERSION, "author": APP_AUTHOR})
        elif path == "/api/progress":
            self._json(_state["progress"])
        elif path == "/api/probe":
            if _probe["status"] == "idle": start_probe()
            self._json({"status": _probe["status"], "rows": _probe["rows"], "when": _probe["when"]})
        elif path == "/api/report":
            q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
            key = (q.get("key") or [""])[0]
            cur = start_report(key, force=(q.get("force") or [""])[0] == "1")
            if cur is None: return self._json({"error": "unknown report"}, 404)
            self._json({"status": cur["status"], "views": cur["views"], "error": cur["error"]})
        else:
            self._json({"error": "not found"}, 404)

    def do_POST(self):
        if not self._host_ok():
            return self._json({"error": "bad host"}, 403)
        if self.path == "/api/probe":
            start_probe(); self._json({"status": "running"})
        elif self.path == "/api/refresh":
            if not _state["loading"]:
                _reports.clear()
                _set_progress(2, "Starting refresh...")
                threading.Thread(target=fetch_all_data, daemon=True).start()
            self._json({"status": "refreshing"})
        else:
            self._json({"error": "not found"}, 404)


DASHBOARD_HTML = r'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>Windows 365 Cloud PC Dashboard</title>
<style>
:root{
  --bg:#F2F7F3;--surface:#FFFFFF;--surface2:#EAF5EC;--border:#D3E4D7;--text:#10241A;--muted:#5B7266;
  --accent:#15803D;--accent2:#166534;--accent-soft:#DCF2E2;--on-accent:#FFFFFF;
  --ok:#15803D;--ok-bg:#DCF2E2;--warn:#A15C07;--warn-bg:#FDF0D0;--bad:#B42318;--bad-bg:#FDE4E1;--info:#2563A8;--info-bg:#E2EEFB;
  --grey-bg:#EDEFEE;--bar:#2E9D55;--shadow:0 1px 3px rgba(16,36,26,.08),0 4px 14px rgba(16,36,26,.05);--radius:12px;
  --mono:'Consolas','Courier New',monospace;
}
:root[data-theme="dark"]{
  --bg:#0B1710;--surface:#12251A;--surface2:#183223;--border:#25412F;--text:#E8F3EB;--muted:#93AE9D;
  --accent:#3DBE6C;--accent2:#34A85E;--accent-soft:#173824;--on-accent:#06150C;
  --ok:#4BD27D;--ok-bg:#12331F;--warn:#F0B14A;--warn-bg:#3A2B0E;--bad:#FF8A7E;--bad-bg:#431A16;--info:#7FB4F0;--info-bg:#14304F;
  --grey-bg:#223229;--bar:#3DBE6C;--shadow:0 1px 3px rgba(0,0,0,.4);
}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;background:var(--bg);color:var(--text);font-size:14px;line-height:1.45}
header{background:linear-gradient(120deg,#0F5C2E,#15803D 55%,#2E9D55);color:#fff;padding:16px 28px;display:flex;align-items:center;gap:16px;flex-wrap:wrap}
header h1{font-size:20px;font-weight:700;letter-spacing:.2px}
header .sub{font-size:12px;opacity:.85}
header .sp{flex:1}
.hbtn{background:rgba(255,255,255,.16);border:1px solid rgba(255,255,255,.35);color:#fff;border-radius:8px;padding:6px 12px;font-size:12.5px;cursor:pointer}
.hbtn:hover{background:rgba(255,255,255,.28)}
.demo-pill{background:#FDF0D0;color:#7A4A05;border-radius:99px;padding:2px 10px;font-size:11.5px;font-weight:600}
nav{display:flex;gap:4px;padding:10px 28px 0;border-bottom:1px solid var(--border);background:var(--surface);position:sticky;top:0;z-index:50;flex-wrap:wrap}
nav button{background:none;border:0;border-bottom:3px solid transparent;padding:10px 16px;font-size:14px;color:var(--muted);cursor:pointer;font-weight:600;border-radius:8px 8px 0 0}
nav button:hover{color:var(--text);background:var(--surface2)}
nav button.on{color:var(--accent);border-bottom-color:var(--accent)}
nav .badge{background:var(--accent-soft);color:var(--accent);border-radius:99px;font-size:11px;padding:1px 8px;margin-left:6px}
main{padding:20px 28px 90px;max-width:1700px;margin:0 auto}
.tab{display:none}.tab.on{display:block}
.banner{border-radius:10px;padding:10px 14px;margin-bottom:14px;font-size:13px}
.banner.warn{background:var(--warn-bg);color:var(--warn);border:1px solid var(--warn)}
.banner.err{background:var(--bad-bg);color:var(--bad);border:1px solid var(--bad)}
.kpis{display:grid;grid-template-columns:repeat(auto-fill,minmax(170px,1fr));gap:12px;margin-bottom:18px}
.kpi{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);padding:14px 16px;box-shadow:var(--shadow);text-align:left;font:inherit;color:inherit;border-left:4px solid var(--accent)}
button.kpi{cursor:pointer}button.kpi:hover{transform:translateY(-1px);border-color:var(--accent)}
button.kpi.sel{outline:2px solid var(--accent)}
.kpi .l{font-size:11.5px;color:var(--muted);text-transform:uppercase;letter-spacing:.5px;font-weight:600}
.kpi .v{font-size:28px;font-weight:700;margin-top:2px}
.kpi .s{font-size:12px;color:var(--muted)}
.kpi.warn{border-left-color:var(--warn)}.kpi.bad{border-left-color:var(--bad)}.kpi.info{border-left-color:var(--info)}
.panel{background:var(--surface);border:1px solid var(--border);border-radius:var(--radius);box-shadow:var(--shadow);padding:16px 18px;margin-bottom:18px}
.panel h2{font-size:15px;margin-bottom:2px}.panel .hint{font-size:12.5px;color:var(--muted);margin-bottom:10px}
.charts{display:grid;grid-template-columns:repeat(auto-fit,minmax(340px,1fr));gap:14px;margin-bottom:18px}
.charts .panel{margin:0}
.bars{display:flex;flex-direction:column;gap:7px}
.brow{display:grid;grid-template-columns:minmax(110px,190px) 1fr 74px;gap:10px;align-items:center;font-size:12.5px;background:none;border:0;color:inherit;text-align:left;font-family:inherit;cursor:pointer;padding:2px 0;border-radius:6px}
.brow:hover{background:var(--surface2)}
.brow .lb{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.brow .tr{height:10px;background:var(--grey-bg);border-radius:5px;overflow:hidden}
.brow .fl{height:10px;border-radius:0 4px 4px 0;background:var(--bar);min-width:2px}
.brow .vl{text-align:right;color:var(--muted);font-variant-numeric:tabular-nums}
.toolbar{display:flex;gap:10px;align-items:flex-end;flex-wrap:wrap;margin-bottom:12px}
.toolbar label{display:flex;flex-direction:column;font-size:11px;color:var(--muted);gap:3px;font-weight:600;text-transform:uppercase;letter-spacing:.4px}
.toolbar label.chk{flex-direction:row;align-items:center;gap:6px;text-transform:none;font-size:13px;color:var(--text);padding-bottom:7px}
.toolbar input[type=search],.toolbar select,.toolbar input[type=number]{border:1px solid var(--border);background:var(--surface);color:var(--text);border-radius:8px;padding:7px 10px;font-size:13px;min-width:140px}
.toolbar input[type=search]{min-width:240px}
.toolbar .sp{flex:1}.toolbar .cnt{font-size:12.5px;color:var(--muted);padding-bottom:8px}
.btn{background:var(--accent);color:var(--on-accent);border:0;border-radius:8px;padding:8px 14px;font-size:13px;font-weight:600;cursor:pointer}
.btn:hover{background:var(--accent2)}.btn.alt{background:var(--surface);color:var(--accent);border:1px solid var(--accent)}
.btn.alt:hover{background:var(--accent-soft)}
.chips{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
.chip{background:var(--surface);border:1px solid var(--border);color:var(--text);border-radius:99px;padding:5px 13px;font-size:13px;cursor:pointer}
.chip:hover{border-color:var(--accent)}.chip.on{background:var(--accent);color:var(--on-accent);border-color:var(--accent);font-weight:600}
.tablewrap{overflow:auto;border:1px solid var(--border);border-radius:var(--radius);background:var(--surface);max-height:640px}
table{border-collapse:collapse;width:100%;font-size:13px}
th{position:sticky;top:0;background:var(--surface2);text-align:left;padding:9px 12px;font-size:11.5px;text-transform:uppercase;letter-spacing:.4px;color:var(--muted);cursor:pointer;white-space:nowrap;border-bottom:1px solid var(--border);user-select:none;z-index:2}
th:hover{color:var(--text)}th .ar{margin-left:4px;color:var(--accent)}
td{padding:8px 12px;border-bottom:1px solid var(--border);white-space:nowrap;max-width:340px;overflow:hidden;text-overflow:ellipsis}
tr:hover td{background:var(--surface2)}
td.num{text-align:right;font-variant-numeric:tabular-nums}
.empty{padding:34px;text-align:center;color:var(--muted)}
.pager{display:flex;gap:10px;align-items:center;justify-content:flex-end;margin-top:10px;font-size:12.5px;color:var(--muted)}
.pager select{border:1px solid var(--border);background:var(--surface);color:var(--text);border-radius:6px;padding:3px 6px}
.pager button{border:1px solid var(--border);background:var(--surface);color:var(--text);border-radius:6px;padding:4px 10px;cursor:pointer}
.pager button:disabled{opacity:.4;cursor:default}
.pill{display:inline-block;border-radius:99px;padding:1px 10px;font-size:12px;font-weight:600}
.pill.ok{background:var(--ok-bg);color:var(--ok)}.pill.warn{background:var(--warn-bg);color:var(--warn)}
.pill.bad{background:var(--bad-bg);color:var(--bad)}.pill.grey{background:var(--grey-bg);color:var(--muted)}.pill.info{background:var(--info-bg);color:var(--info)}
.dim{color:var(--muted)}
#loader{position:sticky;top:0;z-index:50;background:var(--surface);border-bottom:1px solid var(--border);padding:10px 24px;box-shadow:0 2px 8px rgba(0,0,0,.06)}
#loader .box{max-width:1200px;margin:0 auto;display:flex;align-items:center;gap:16px;flex-wrap:wrap}
#loader .track{height:8px;background:var(--grey-bg);border-radius:4px;overflow:hidden;flex:1;min-width:160px}
#loader .fill{height:100%;width:2%;background:var(--accent);transition:width .4s}
#loader .lt{font-weight:700;white-space:nowrap}
#lmsg{white-space:nowrap}
#toast{position:fixed;left:50%;bottom:28px;transform:translateX(-50%);background:var(--text);color:var(--bg);padding:9px 18px;border-radius:99px;font-size:13px;opacity:0;pointer-events:none;transition:opacity .25s;z-index:1200}
#toast.on{opacity:1}
footer{text-align:center;color:var(--muted);font-size:12px;padding:10px 0 30px}
/* chat */
.chat-fab{position:fixed;right:22px;bottom:22px;width:58px;height:58px;border-radius:50%;border:0;cursor:pointer;z-index:900;font-size:26px;background:linear-gradient(135deg,#34c768,#15803D);color:#fff;animation:chatGlow 2.4s infinite}
@keyframes chatGlow{0%{box-shadow:0 0 0 0 rgba(46,157,85,.65),0 6px 20px rgba(21,128,61,.5)}70%{box-shadow:0 0 0 18px rgba(46,157,85,0),0 6px 26px rgba(21,128,61,.6)}100%{box-shadow:0 0 0 0 rgba(46,157,85,0),0 6px 20px rgba(21,128,61,.5)}}
.chat-panel{position:fixed;right:22px;bottom:92px;width:min(430px,94vw);height:min(600px,76vh);background:var(--surface);border:1px solid var(--border);border-radius:16px;box-shadow:0 12px 40px rgba(0,0,0,.25);z-index:901;display:none;flex-direction:column;overflow:hidden}
.chat-panel.on{display:flex}
.chat-hdr{background:linear-gradient(120deg,#0F5C2E,#15803D);color:#fff;padding:12px 14px;display:flex;justify-content:space-between;align-items:center;font-weight:700}
.chat-hdr small{display:block;font-weight:400;opacity:.85;font-size:11.5px}
.chat-x{background:none;border:0;color:#fff;font-size:22px;cursor:pointer}
.chat-body{flex:1;overflow:auto;padding:12px;display:flex;flex-direction:column;gap:10px;font-size:13px}
.msg{max-width:94%;padding:9px 12px;border-radius:12px}
.msg.bot{background:var(--surface2);align-self:flex-start}.msg.me{background:var(--accent);color:var(--on-accent);align-self:flex-end}
.chat-note{font-size:11.5px;color:var(--muted);margin-top:4px}
.chat-chips{display:flex;flex-wrap:wrap;gap:6px;margin-top:8px}
.chat-chip{background:var(--surface);border:1px solid var(--accent);color:var(--accent);border-radius:99px;padding:4px 11px;font-size:12.5px;cursor:pointer}
.chat-chip:hover{background:var(--accent-soft)}
.chat-opts{border-top:1px solid var(--border);padding:8px 12px;max-height:150px;overflow:auto;display:none}
.chat-opts.on{display:block}
.chat-in{display:flex;gap:6px;padding:10px;border-top:1px solid var(--border)}
.chat-in input{flex:1;border:1px solid var(--border);background:var(--surface);color:var(--text);border-radius:8px;padding:8px 10px;font-size:13px}
.chat-more{background:var(--surface2);border:1px solid var(--border);border-radius:8px;width:36px;cursor:pointer;color:var(--text);font-size:18px}
.chat-tbl{border-collapse:collapse;font-size:11.5px;margin-top:6px;width:100%}
.chat-tbl th{position:static;padding:4px 6px;font-size:10.5px}.chat-tbl td{padding:4px 6px;max-width:130px}
.chat-tblwrap{overflow:auto;max-height:200px;border:1px solid var(--border);border-radius:8px;background:var(--surface)}
nav{overflow-x:auto}
.modal{position:fixed;inset:0;background:rgba(0,0,0,.45);z-index:1100;display:flex;align-items:center;justify-content:center}
.modal-box{background:var(--surface);color:var(--text);border-radius:14px;padding:18px 20px;width:min(980px,94vw);max-height:86vh;overflow:auto;box-shadow:0 20px 60px rgba(0,0,0,.4)}
#probeBadge:not(:empty){background:#FDF0D0;color:#7A4A05;border-radius:99px;padding:0 7px;margin-left:6px;font-size:11px;font-weight:700}.rv-banner .banner{display:flex;gap:12px;align-items:center}
.brow[style]{cursor:default}
</style>
</head>
<body>
<header>
  <div><h1>&#9729; Windows 365 Cloud PC Dashboard</h1><div class="sub">Created by Vigneshwaran &middot; v1.0 &middot; read-only, live from Microsoft Graph <span id="demoPill"></span></div></div>
  <div class="sp"></div>
  <span class="sub" id="refreshed"></span>
  <button class="hbtn" id="btnProbe" title="Check which Microsoft report endpoints answer">&#128269; API check<span id="probeBadge"></span></button>
  <button class="hbtn" id="btnRefresh">&#8635; Refresh</button>
  <button class="hbtn" id="btnTheme">&#9790; Theme</button>
</header>
<div id="loader"><div class="box"><span class="lt">&#9729; Loading from Microsoft Graph...</span><div class="track"><div class="fill" id="lfill"></div></div><span id="lmsg" class="dim">Starting...</span></div>
<div id="lerr" style="display:none;margin-top:10px"></div></div>


<nav id="nav">
  <button data-tab="overview" class="on">Overview</button>
  <button data-tab="cpcs">Cloud PCs</button>
  <button data-tab="notused" id="navNU">Not Used 30d+</button>
  <button data-tab="grace">Grace Period<span class="badge" id="graceBadge">0</span></button>
</nav>
<main>
  <div id="banner"></div>

  <section class="tab on" id="tab-overview">
    <div class="kpis" id="kpis"></div>
    <div class="charts" id="charts"></div>
    <div class="panel"><h2 id="ovTitle">Cloud PCs</h2><div class="hint">Click a card above to filter this table. Click a column header to sort.</div><div id="gridOv"></div></div>
  </section>

  <section class="tab" id="tab-cpcs">
    <div class="panel"><h2>All Cloud PCs</h2><div class="hint">Search and filter; the Excel / CSV export follows exactly what is on screen, and the file name records the filters.</div><div id="gridAll"></div></div>
  </section>

  <section class="tab" id="tab-notused">
    <div class="panel">
      <h2>Cloud PCs not used for a while</h2>
      <div class="hint">Based on the Windows 365 usage report (days since last sign-in). Pick a threshold or type your own.</div>
      <div class="chips" id="nuChips"></div>
    </div>
    <div class="kpis" id="nuKpis"></div>
    <div class="panel"><div id="gridNU"></div></div>
  </section>

  <section class="tab" id="tab-grace">
    <div class="kpis" id="grKpis"></div>
    <div class="panel"><h2>Cloud PCs in grace period</h2><div class="hint">When the grace period ends, the Cloud PC is deprovisioned (or reprovisioned if the licence is restored). Sorted by the soonest end date.</div><div id="gridGr"></div></div>
  </section>
</main>
<footer>Created by Vigneshwaran &middot; Windows 365 Cloud PC Dashboard v1.0 &middot; data stays on this computer</footer>

<button class="chat-fab" id="chatFab" title="Report assistant" aria-label="Open report assistant">&#128172;</button>
<div class="chat-panel" id="chatPanel" role="dialog" aria-label="Report assistant">
  <div class="chat-hdr"><div>&#128172; Report assistant<small>Pick an option or type a request</small></div><button class="chat-x" id="chatX" aria-label="Close">&times;</button></div>
  <div class="chat-body" id="chatBody" aria-live="polite"></div>
  <div class="chat-opts" id="chatOpts"></div>
  <form class="chat-in" id="chatForm" autocomplete="off">
    <button type="button" class="chat-more" id="chatMore" title="Ready-made reports" aria-label="Ready-made reports">&#8943;</button>
    <input id="chatInput" type="text" placeholder="e.g. not used for 45 days, export excel" aria-label="Type your request">
    <button class="btn" type="submit">Send</button>
  </form>
</div>
<div id="probeModal" class="modal" style="display:none"><div class="modal-box">
  <div style="display:flex;align-items:center;gap:12px"><h2 style="flex:1">API check</h2><button class="btn alt" id="probeRun">Run again</button><button class="btn" id="probeClose">Close</button></div>
  <div class="hint" style="margin:6px 0 10px">Tests every Microsoft endpoint this dashboard uses on the old <b>/reports/</b> path and the new <b>/report/</b> path (the old one is retired on 2026-12-31).
    <b>200</b> works &middot; <b>400</b> endpoint exists (my 1-row test request was rejected, normal) &middot; <b>403</b> permission/role missing &middot; <b>404</b> not found.</div>
  <div id="probeBody" class="dim">Checking...</div></div></div>
<div id="toast"></div>

<script>
var D={rows:[],author:'Vigneshwaran'}, NU_DAYS=30, grids={};
var NU_PRESETS=[20,30,45,60,90,120,180];

function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}
function $(id){return document.getElementById(id);}
function toast(m){var t=$('toast');t.textContent=m;t.className='on';clearTimeout(toast._t);toast._t=setTimeout(function(){t.className='';},3200);}
function today(){var d=new Date();return d.getFullYear()+'-'+('0'+(d.getMonth()+1)).slice(-2)+'-'+('0'+d.getDate()).slice(-2);}
function slug(s,n){return String(s).replace(/[^A-Za-z0-9._]+/g,'-').replace(/^-+|-+$/g,'').slice(0,n||24);}

/* ---------- classification helpers ---------- */
function isNotUsed(r,n,incNever){return r.usageKnown && ((r.days!=null && r.days>=n) || (incNever && r.neverUsed));}
function isProblem(r){return r.status==='failed'||r.status==='provisionedWithWarnings';}
function bucketOf(r){
  if(!r.usageKnown) return 'No usage data';
  if(r.neverUsed) return 'Never signed in';
  var d=r.days; if(d==null) return 'No usage data';
  return d<=7?'0-7 days':d<=14?'8-14 days':d<=30?'15-30 days':d<=60?'31-60 days':d<=90?'61-90 days':'Over 90 days';
}
var BUCKETS=['0-7 days','8-14 days','15-30 days','31-60 days','61-90 days','Over 90 days','Never signed in','No usage data'];
function statusClass(s){
  if(s==='provisioned') return 'ok';
  if(s==='failed'||s==='notProvisioned') return 'bad';
  if(s==='inGracePeriod'||s==='provisionedWithWarnings') return 'warn';
  return 'info';
}
function daysClass(r,warn,bad){
  if(r.neverUsed) return 'bad'; if(r.days==null) return 'grey';
  return r.days>=bad?'bad':r.days>=warn?'warn':'ok';
}

/* ---------- column catalogue ---------- */
var COLS={
 name:{h:'Cloud PC',sv:function(r){return r.name.toLowerCase();},cell:function(r){return '<b>'+esc(r.name)+'</b>';},x:function(r){return r.name;}},
 device:{h:'Device name',sv:function(r){return r.device.toLowerCase();},cell:function(r){return esc(r.device);},x:function(r){return r.device;}},
 upn:{h:'User (UPN)',sv:function(r){return r.upn.toLowerCase();},cell:function(r){return esc(r.upn);},x:function(r){return r.upn;}},
 status:{h:'Status',sv:function(r){return r.statusLabel;},cell:function(r){return '<span class="pill '+statusClass(r.status)+'">'+esc(r.statusLabel)+'</span>';},x:function(r){return r.statusLabel;}},
 plan:{h:'Service plan',sv:function(r){return r.plan.toLowerCase();},cell:function(r){return esc(r.plan);},x:function(r){return r.plan;}},
 planType:{h:'Plan type',sv:function(r){return r.planType;},cell:function(r){return esc(r.planType);},x:function(r){return r.planType;}},
 policy:{h:'Provisioning policy',sv:function(r){return r.policy.toLowerCase();},cell:function(r){return esc(r.policy);},x:function(r){return r.policy;}},
 image:{h:'Image',sv:function(r){return r.image.toLowerCase();},cell:function(r){return esc(r.image);},x:function(r){return r.image;}},
 provType:{h:'Provisioning type',sv:function(r){return r.provType;},cell:function(r){return esc(r.provType);},x:function(r){return r.provType;}},
 last:{h:'Last sign-in (UTC)',sv:function(r){return r.lastActive||null;},cell:function(r){return r.lastActive?esc(r.lastActive):(r.neverUsed?'<span class="dim">Never</span>':'<span class="dim">&mdash;</span>');},x:function(r){return r.lastActive||(r.neverUsed?'Never':'');}},
 days:{h:'Days since last sign-in',num:1,sv:function(r){return r.neverUsed?1e9:r.days;},
   cell:function(r,c){if(r.neverUsed) return '<span class="pill bad">Never</span>'; if(r.days==null) return '<span class="dim">&mdash;</span>';
     return '<span class="pill '+daysClass(r,c.warn,c.bad)+'">'+r.days+'</span>';},x:function(r){return r.neverUsed?'Never':(r.days==null?'':r.days);}},
 hours:{h:'Usage (hours)',num:1,sv:function(r){return r.hours;},cell:function(r){return r.hours==null?'<span class="dim">&mdash;</span>':r.hours;},x:function(r){return r.hours==null?'':r.hours;}},
 graceEnd:{h:'Grace period ends (UTC)',sv:function(r){return r.graceEnd||null;},cell:function(r){return esc(r.graceEnd);},x:function(r){return r.graceEnd;}},
 graceDays:{h:'Days left in grace period',num:1,sv:function(r){return r.graceDays;},
   cell:function(r){if(r.graceDays==null) return '';var c=r.graceDays<=3?'bad':r.graceDays<=7?'warn':'ok';return '<span class="pill '+c+'">'+(r.graceDays<0?'Ended':r.graceDays)+'</span>';},
   x:function(r){return r.graceDays==null?'':r.graceDays;}},
 modified:{h:'Last modified (UTC)',sv:function(r){return r.modified||null;},cell:function(r){return esc(r.modified);},x:function(r){return r.modified;}}
};
var ALL_COLS=['name','device','upn','status','plan','planType','policy','image','provType','last','days','hours','graceEnd','graceDays','modified'];

/* ---------- Excel / CSV export ---------- */
function csvCell(v){
  if(v==null) v=''; var s=String(v);
  if(typeof v==='string' && /^[=+\-@\t\r]/.test(s)) s="'"+s;
  return /[",\r\n]/.test(s)?'"'+s.replace(/"/g,'""')+'"':s;
}
function saveBlob(blob,name){
  var a=document.createElement('a'); a.href=URL.createObjectURL(blob); a.download=name;
  document.body.appendChild(a); a.click(); document.body.removeChild(a);
  setTimeout(function(){URL.revokeObjectURL(a.href);},1500);
}
function exportTable(head,rows,fname,ext,cfg){
  if(!rows.length){toast('Nothing to export for the current filters.');return;}
  if(ext==='csv'){
    var t='﻿'+[head].concat(rows).map(function(r){return r.map(csvCell).join(',');}).join('\r\n')+'\r\n';
    saveBlob(new Blob([t],{type:'text/csv;charset=utf-8'}),fname+'.csv'); toast('CSV saved: '+fname+'.csv'); return;
  }
  xlsxSave(head,rows,fname+'.xlsx',cfg||{}); toast('Excel saved - colour key is on the second sheet');
}

/* colour grading: 0 none, 1 green, 2 amber, 3 red, 4 grey */
function gradeCell(h,v,cfg){
  h=String(h).toLowerCase(); var s=String(v==null?'':v).trim().toLowerCase(); if(s==='') return 0;
  var warn=cfg.warn||30, bad=cfg.bad||60, n=parseFloat(s);
  if(cfg.rg) return rgGrade(h,s,n);
  if(h==='status'){
    if(/^(failed|not provisioned)/.test(s)) return 3;
    if(/^provisioned$/.test(s)) return 1;
    return 2;
  }
  if(h==='days since last sign-in'){ if(s==='never') return 3; if(isNaN(n)) return 0; return n>=bad?3:n>=warn?2:1; }
  if(h==='last sign-in (utc)'){
    if(s==='never') return 3; var t=Date.parse(s.replace(' ','T')+'Z'); if(isNaN(t)) return 0;
    var d=(Date.now()-t)/86400000; return d>=bad?3:d>=warn?2:1;
  }
  if(h==='days left in grace period'){ if(isNaN(n)) return 0; return n<=3?3:n<=7?2:1; }
  if(h==='usage (hours)'){ if(isNaN(n)) return 0; return n<=0?3:n<5?2:1; }
  return 0;
}
function colL(i){var s='';i++;while(i>0){var m=(i-1)%26;s=String.fromCharCode(65+m)+s;i=Math.floor((i-1)/26);}return s;}
function xml(s){return String(s).replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g,'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');}
function xcell(ref,v,style){
  var s=style?(' s="'+style+'"'):'';
  if(typeof v==='number'&&isFinite(v)) return '<c r="'+ref+'"'+s+'><v>'+v+'</v></c>';
  if((v===''||v==null)&&!style) return '';
  return '<c r="'+ref+'"'+s+' t="inlineStr"><is><t xml:space="preserve">'+xml(v==null?'':v)+'</t></is></c>';
}
function xsheet(head,rows,grade,cfg){
  var all=[head].concat(rows), widths=head.map(function(h){return String(h).length+4;}), body='';
  all.forEach(function(r,ri){
    var cells='';
    for(var ci=0;ci<head.length;ci++){
      var v=r[ci]; var style=0;
      if(ri===0) style=1; else if(grade) style=[0,2,3,4,5][gradeCell(head[ci],v,cfg)];
      if(ri<300){var l=String(v==null?'':v).length+2; if(l>widths[ci]) widths[ci]=Math.min(l,60);}
      cells+=xcell(colL(ci)+(ri+1),v,style);
    }
    body+='<row r="'+(ri+1)+'">'+cells+'</row>';
  });
  var cols='<cols>'+widths.map(function(w,i){return '<col min="'+(i+1)+'" max="'+(i+1)+'" width="'+Math.max(8,Math.min(w,60))+'" customWidth="1"/>';}).join('')+'</cols>';
  return '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'+
    '<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>'+
    cols+'<sheetData>'+body+'</sheetData>'+(grade?'<autoFilter ref="A1:'+colL(head.length-1)+all.length+'"/>':'')+'</worksheet>';
}
var XSTYLES='<?xml version="1.0" encoding="UTF-8" standalone="yes"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'+
 '<fonts count="6"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font>'+
 '<font><sz val="11"/><color rgb="FF006100"/><name val="Calibri"/></font><font><sz val="11"/><color rgb="FF9C5700"/><name val="Calibri"/></font>'+
 '<font><sz val="11"/><color rgb="FF9C0006"/><name val="Calibri"/></font><font><sz val="11"/><color rgb="FF595959"/><name val="Calibri"/></font></fonts>'+
 '<fills count="7"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill>'+
 '<fill><patternFill patternType="solid"><fgColor rgb="FF15803D"/><bgColor indexed="64"/></patternFill></fill>'+
 '<fill><patternFill patternType="solid"><fgColor rgb="FFC6EFCE"/><bgColor indexed="64"/></patternFill></fill>'+
 '<fill><patternFill patternType="solid"><fgColor rgb="FFFFEB9C"/><bgColor indexed="64"/></patternFill></fill>'+
 '<fill><patternFill patternType="solid"><fgColor rgb="FFFFC7CE"/><bgColor indexed="64"/></patternFill></fill>'+
 '<fill><patternFill patternType="solid"><fgColor rgb="FFEDEDED"/><bgColor indexed="64"/></patternFill></fill></fills>'+
 '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'+
 '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'+
 '<cellXfs count="6"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'+
 '<xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/>'+
 '<xf numFmtId="0" fontId="2" fillId="3" borderId="0" xfId="0" applyFont="1" applyFill="1"/>'+
 '<xf numFmtId="0" fontId="3" fillId="4" borderId="0" xfId="0" applyFont="1" applyFill="1"/>'+
 '<xf numFmtId="0" fontId="4" fillId="5" borderId="0" xfId="0" applyFont="1" applyFill="1"/>'+
 '<xf numFmtId="0" fontId="5" fillId="6" borderId="0" xfId="0" applyFont="1" applyFill="1"/></cellXfs>'+
 '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>';
var _crcT=null;
function crc32(b){if(!_crcT){_crcT=[];for(var n=0;n<256;n++){var c=n;for(var k=0;k<8;k++)c=(c&1)?(0xEDB88320^(c>>>1)):(c>>>1);_crcT[n]=c>>>0;}}
  var x=0xFFFFFFFF;for(var i=0;i<b.length;i++)x=_crcT[(x^b[i])&255]^(x>>>8);return(x^0xFFFFFFFF)>>>0;}
function zipStore(files){
  var enc=new TextEncoder(),parts=[],cen=[],off=0;
  function u16(v){return [v&255,(v>>>8)&255];} function u32(v){return [v&255,(v>>>8)&255,(v>>>16)&255,(v>>>24)&255];}
  files.forEach(function(f){
    var nm=enc.encode(f.name),data=enc.encode(f.text),crc=crc32(data),sz=data.length;
    var lh=[].concat(u32(0x04034b50),u16(20),u16(0x0800),u16(0),u16(0),u16(0x21),u32(crc),u32(sz),u32(sz),u16(nm.length),u16(0));
    parts.push(new Uint8Array(lh),nm,data);
    cen.push(new Uint8Array([].concat(u32(0x02014b50),u16(20),u16(20),u16(0x0800),u16(0),u16(0),u16(0x21),u32(crc),u32(sz),u32(sz),u16(nm.length),u16(0),u16(0),u16(0),u16(0),u32(0),u32(off))),nm);
    off+=lh.length+nm.length+sz;
  });
  var cs=0;cen.forEach(function(p){cs+=p.length;});
  var end=new Uint8Array([].concat(u32(0x06054b50),u16(0),u16(0),u16(files.length),u16(files.length),u32(cs),u32(off),u16(0)));
  return new Blob(parts.concat(cen,[end]),{type:'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'});
}
function legendRows(cfg){
  var w=cfg.warn||30,b=cfg.bad||60;
  return [['Colour key','Meaning'],
   ['Green','Healthy: provisioned, signed in recently, plenty of grace period left, or good usage'],
   ['Amber','Needs a look: warnings / in grace period / provisioning, idle for '+w+'-'+(b-1)+' days, 4-7 days of grace left, under 5 usage hours'],
   ['Red','Needs action: failed or not provisioned, idle '+b+'+ days or never signed in, grace period ended or 3 days or less left, zero usage'],
   ['Grey','No guidance for this column'],
   ['Status','Provisioned = green; failed / not provisioned = red; everything else = amber'],
   ['Days since last sign-in','Under '+w+' = green; '+w+' to '+(b-1)+' = amber; '+b+' and over, or Never = red'],
   ['Days left in grace period','Over 7 = green; 4-7 = amber; 3 or fewer (or ended) = red'],
   ['Usage (hours)','0 = red; under 5 = amber; 5 and over = green']].concat(cfg.rg?[
   ['Report tabs',''],['Round trip (ms)','Up to 100 = green; 101-200 = amber; over 200 = red'],['Sign-in time (s)','Up to 30 = green; 31-60 = amber; over 60 = red'],
   ['Health / state / result','Healthy, succeeded, passed, rightsized = green; warning, pending, in progress, review required, oversized, underutilized = amber; failed, unhealthy, unavailable, undersized, outage = red; scheduled = grey'],
   ['Failed counts','0 = green; above 0 = red'],['Utilization %','Under 70 = green; 70-89 = amber; 90+ = red'],['Expires','Past = red; within 30 days = amber; otherwise green']]:[]);
}
function xlsxSave(head,rows,fname,cfg){
  var sheetName=fname.replace(/\.xlsx$/i,'').replace(/-\d{4}-\d{2}-\d{2}$/,'').replace(/[\\\/?*\[\]:_]/g,' ').slice(0,31)||'Export';
  var legend=xsheet(legendRows(cfg)[0],legendRows(cfg).slice(1),false,cfg)
    .replace('<c r="A2" t=','<c r="A2" s="2" t=').replace('<c r="A3" t=','<c r="A3" s="3" t=').replace('<c r="A4" t=','<c r="A4" s="4" t=').replace('<c r="A5" t=','<c r="A5" s="5" t=');
  var H='<?xml version="1.0" encoding="UTF-8" standalone="yes"?>';
  var ct=H+'<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'+
    '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'+
    '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'+
    '<Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'+
    '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/></Types>';
  var rels=H+'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>';
  var wb=H+'<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="'+xml(sheetName)+'" sheetId="1" r:id="rId1"/><sheet name="Colour key" sheetId="2" r:id="rId2"/></sheets></workbook>';
  var wbr=H+'<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'+
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'+
    '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/>'+
    '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>';
  saveBlob(zipStore([{name:'[Content_Types].xml',text:ct},{name:'_rels/.rels',text:rels},{name:'xl/workbook.xml',text:wb},{name:'xl/_rels/workbook.xml.rels',text:wbr},
    {name:'xl/styles.xml',text:XSTYLES},{name:'xl/worksheets/sheet1.xml',text:xsheet(head,rows,true,cfg)},{name:'xl/worksheets/sheet2.xml',text:legend}]),fname);
}

/* ---------- reusable table with search, filters, sort, paging, export ---------- */
function Grid(o){
  var g=this; g.o=o; g.F={}; g.sort=o.sort||{k:'name',d:1}; g.page=0; g.ps=50; g.cache=[];
  g.root=$(o.mount); g.cols=o.cols; g.exp=o.exp||ALL_COLS;
  o.filters.forEach(function(f){g.F[f.id]=f.def===undefined?'':f.def;});
  var h='<div class="toolbar">';
  o.filters.forEach(function(f){
    if(f.type==='search') h+='<label>'+esc(f.label)+'<input type="search" data-f="'+f.id+'" placeholder="'+esc(f.ph||'')+'"></label>';
    else if(f.type==='select') h+='<label>'+esc(f.label)+'<select data-f="'+f.id+'"></select></label>';
    else if(f.type==='check') h+='<label class="chk"><input type="checkbox" data-f="'+f.id+'"'+(f.def?' checked':'')+'> '+esc(f.label)+'</label>';
  });
  h+='<div class="sp"></div><span class="cnt" data-r="cnt"></span><button class="btn" data-x="xlsx">&#8659; Excel</button><button class="btn alt" data-x="csv">&#8659; CSV</button></div>'+
     '<div class="tablewrap"><table><thead></thead><tbody></tbody></table></div>'+
     '<div class="pager"><span data-r="range"></span><select data-r="ps"><option>25</option><option selected>50</option><option>100</option><option>250</option></select>'+
     '<button data-r="prev">&lsaquo; Prev</button><button data-r="next">Next &rsaquo;</button></div>';
  g.root.innerHTML=h;
  g.root.addEventListener('input',function(e){var f=e.target.getAttribute&&e.target.getAttribute('data-f'); if(f&&e.target.type==='search'){g.F[f]=e.target.value;g.page=0;g.update();}});
  g.root.addEventListener('change',function(e){
    var t=e.target,f=t.getAttribute('data-f');
    if(f&&t.type!=='search'){g.F[f]=t.type==='checkbox'?t.checked:t.value;g.page=0;g.update();if(o.onFilter)o.onFilter(f,g.F[f]);}
    if(t.getAttribute('data-r')==='ps'){g.ps=parseInt(t.value,10);g.page=0;g.update();}
  });
  g.root.addEventListener('click',function(e){
    var t=e.target.closest('[data-x],[data-r],th[data-k]'); if(!t) return;
    if(t.getAttribute('data-x')) return g.doExport(t.getAttribute('data-x'));
    var r=t.getAttribute('data-r'); if(r==='prev'&&g.page>0){g.page--;g.update();} if(r==='next'){g.page++;g.update();}
    var k=t.getAttribute('data-k'); if(k){g.sort=(g.sort.k===k)?{k:k,d:-g.sort.d}:{k:k,d:1};g.update();}
  });
  g.syncOptions();
}
Grid.prototype.syncOptions=function(){
  var g=this;
  g.o.filters.forEach(function(f){
    if(f.type!=='select') return;
    var sel=g.root.querySelector('select[data-f="'+f.id+'"]'), cur=g.F[f.id];
    var opts=f.opts(g.base()), h='';
    opts.forEach(function(p){h+='<option value="'+esc(p[0])+'">'+esc(p[1])+'</option>';});
    sel.innerHTML=h; if(!opts.some(function(p){return p[0]===cur;})){cur='';g.F[f.id]='';} sel.value=cur;
  });
};
Grid.prototype.base=function(){return this.o.base();};
Grid.prototype.setFilter=function(id,v){
  var g=this,el=g.root.querySelector('[data-f="'+id+'"]'); g.F[id]=v;
  if(el){ if(el.type==='checkbox') el.checked=!!v; else el.value=v; }
  g.page=0; g.update();
};
Grid.prototype.reset=function(){var g=this; g.kpi=null; g.kpiF=null; g.kpiLabel=''; g.o.filters.forEach(function(f){g.F[f.id]=f.def===undefined?'':f.def;
  var el=g.root.querySelector('[data-f="'+f.id+'"]'); if(el){ if(el.type==='checkbox') el.checked=!!f.def; else el.value=g.F[f.id]; }}); g.page=0;};
Grid.prototype.filtered=function(){
  var g=this, rows=g.base();
  g.o.filters.forEach(function(f){var v=g.F[f.id]; if(v===''||v===false||v==null) { if(!f.always) return; } rows=rows.filter(function(r){return f.pred(r,v,g);});});
  if(g.kpiF) rows=rows.filter(g.kpiF);
  var c=g.cols[g.sort.k]||COLS[g.sort.k]; var sv=c?c.sv:null, d=g.sort.d;
  if(sv) rows=rows.slice().sort(function(a,b){var x=sv(a),y=sv(b);
    if(x==null&&y==null) return 0; if(x==null) return 1; if(y==null) return -1;
    return (x<y?-1:x>y?1:0)*d;});
  return rows;
};
Grid.prototype.update=function(){
  var g=this, rows=g.filtered(); g.cache=rows;
  var keys=g.o.show, cfg=g.o.cfg?g.o.cfg():{};
  var pages=Math.max(1,Math.ceil(rows.length/g.ps)); if(g.page>=pages) g.page=pages-1;
  var from=g.page*g.ps, slice=rows.slice(from,from+g.ps);
  g.root.querySelector('thead').innerHTML='<tr>'+keys.map(function(k){var c=COLS[k];
    return '<th data-k="'+k+'">'+esc(c.h)+(g.sort.k===k?'<span class="ar">'+(g.sort.d>0?'&#9650;':'&#9660;')+'</span>':'')+'</th>';}).join('')+'</tr>';
  g.root.querySelector('tbody').innerHTML=slice.length?slice.map(function(r){
    return '<tr>'+keys.map(function(k){var c=COLS[k];return '<td'+(c.num?' class="num"':'')+'>'+c.cell(r,cfg)+'</td>';}).join('')+'</tr>';}).join(''):
    '<tr><td colspan="'+keys.length+'" class="empty">No Cloud PCs match the current filters.</td></tr>';
  g.root.querySelector('[data-r="cnt"]').textContent=rows.length.toLocaleString()+' of '+g.base().length.toLocaleString()+' Cloud PCs';
  g.root.querySelector('[data-r="range"]').textContent=rows.length?((from+1)+'-'+Math.min(from+g.ps,rows.length)+' of '+rows.length.toLocaleString()):'0';
  g.root.querySelector('[data-r="prev"]').disabled=g.page<=0; g.root.querySelector('[data-r="next"]').disabled=g.page>=pages-1;
  if(g.o.afterUpdate) g.o.afterUpdate(g);
};
Grid.prototype.fileName=function(){
  var g=this, parts=['W365',g.o.scope]; if(g.kpiLabel) parts.push(slug(g.kpiLabel,24));
  g.o.filters.forEach(function(f){
    var v=g.F[f.id]; if(f.slug){var s=f.slug(v,g); if(s) parts.push(s); return;}
    if(v===''||v===false||v==null||f.type==='check') return;
    parts.push(slug(f.id)+'-'+slug(f.type==='select'?(f.opts(g.base()).filter(function(p){return p[0]===v;})[0]||[0,v])[1]:v,22));
  });
  return slug(parts.join('_'),150).replace(/-{2,}/g,'-')+'_'+today();
};
Grid.prototype.doExport=function(ext){
  var g=this, rows=g.cache, cfg=g.o.cfg?g.o.cfg():{};
  var head=g.exp.map(function(k){return COLS[k].h;});
  var data=rows.map(function(r){return g.exp.map(function(k){return COLS[k].x(r);});});
  exportTable(head,data,g.fileName(),ext,cfg);
};
function countsOpts(label,key){return function(rows){
  var m={}; rows.forEach(function(r){var v=r[key]||''; if(v) m[v]=(m[v]||0)+1;});
  return [['','All '+label]].concat(Object.keys(m).sort().map(function(v){return [v,v+' ('+m[v]+')'];}));};}
function searchPred(r,v){
  var q=String(v).toLowerCase().split(/\s+/).filter(Boolean); var hay=(r.name+' '+r.device+' '+r.upn+' '+r.user+' '+r.plan+' '+r.policy+' '+r.statusLabel+' '+r.image).toLowerCase();
  return q.every(function(t){return hay.indexOf(t)>-1;});
}
var SEARCH={id:'q',label:'Search',type:'search',ph:'Cloud PC, device, user, plan...',pred:searchPred,slug:function(v){return v?'q-'+slug(v,20):'';}};
var STATUS_F={id:'status',label:'Status',type:'select',opts:function(rows){var m={};rows.forEach(function(r){m[r.status]=r.statusLabel;});
  var c={};rows.forEach(function(r){c[r.status]=(c[r.status]||0)+1;});
  return [['','All statuses']].concat(Object.keys(m).sort().map(function(k){return [k,m[k]+' ('+c[k]+')'];}));},
  pred:function(r,v){return r.status===v;},slug:function(v,g){return v?'status-'+slug(v,22):'';}};
var PLAN_F={id:'plan',label:'Service plan',type:'select',opts:countsOpts('plans','plan'),pred:function(r,v){return r.plan===v;},slug:function(v){return v?'plan-'+slug(v,26):'';}};
var POLICY_F={id:'policy',label:'Provisioning policy',type:'select',opts:countsOpts('policies','policy'),pred:function(r,v){return r.policy===v;},slug:function(v){return v?'policy-'+slug(v,26):'';}};
var PROV_F={id:'provType',label:'Provisioning type',type:'select',opts:countsOpts('types','provType'),pred:function(r,v){return r.provType===v;},slug:function(v){return v?'type-'+slug(v,14):'';}};
var BUCKET_F={id:'bucket',label:'Last sign-in',type:'select',opts:function(rows){var c={};rows.forEach(function(r){var b=bucketOf(r);c[b]=(c[b]||0)+1;});
  return [['','Any time']].concat(BUCKETS.filter(function(b){return c[b];}).map(function(b){return [b,b+' ('+c[b]+')'];}));},
  pred:function(r,v){return bucketOf(r)===v;},slug:function(v){return v?'signin-'+slug(v,18):'';}};
var QUICK_F={id:'quick',label:'Quick view',type:'select',
  opts:function(){return [['','All Cloud PCs'],['provisioned','Provisioned'],['grace','In grace period'],['problem','Failed / with warnings'],['notused','Not used '+NU_DAYS+'d+'],['never','Never signed in']];},
  pred:function(r,v){return v==='provisioned'?r.status==='provisioned':v==='grace'?r.status==='inGracePeriod':v==='problem'?isProblem(r):v==='notused'?isNotUsed(r,NU_DAYS,true):v==='never'?r.neverUsed:true;},
  slug:function(v){return v==='notused'?'not-used-'+NU_DAYS+'d-plus':v?v:'';}};

/* ---------- views ---------- */
function allRows(){return D.rows;}
var G_SHOW=['name','device','upn','status','plan','policy','provType','last','days','hours'];

function buildGrids(){
  grids.ov=new Grid({mount:'gridOv',scope:'CloudPCs',base:allRows,cols:COLS,show:G_SHOW,filters:[SEARCH,QUICK_F,PLAN_F],cfg:function(){return {warn:30,bad:60};},
    afterUpdate:function(g){var q=g.F.quick;$('ovTitle').textContent='Cloud PCs'+(q?' - '+(QUICK_F.opts()||[]).filter(function(p){return p[0]===q;})[0][1]:'');markKpi(q);}});
  grids.all=new Grid({mount:'gridAll',scope:'CloudPCs',base:allRows,cols:COLS,show:G_SHOW.concat(['graceDays']),filters:[SEARCH,STATUS_F,PLAN_F,POLICY_F,PROV_F,BUCKET_F],cfg:function(){return {warn:30,bad:60};}});
  grids.nu=new Grid({mount:'gridNU',scope:'NotUsed',base:allRows,cols:COLS,sort:{k:'days',d:-1},show:['name','device','upn','status','plan','policy','last','days','hours'],
    exp:['name','device','upn','status','plan','policy','last','days','hours'],
    filters:[{id:'nu',type:'hidden',always:true,def:true,pred:function(r,v,g){return isNotUsed(r,NU_DAYS,g.F.never);},slug:function(){return NU_DAYS+'d-plus';}},
      SEARCH,Object.assign({},STATUS_F),PLAN_F,{id:'never',label:'Include never signed in',type:'check',def:true,pred:function(){return true;},slug:function(v){return v?'':'excl-never';}}],
    cfg:function(){return {warn:NU_DAYS,bad:NU_DAYS*2};},afterUpdate:nuKpis});
  grids.gr=new Grid({mount:'gridGr',scope:'GracePeriod',base:function(){return D.rows.filter(function(r){return r.status==='inGracePeriod';});},cols:COLS,sort:{k:'graceDays',d:1},
    show:['name','device','upn','plan','policy','graceEnd','graceDays','last','days','hours'],exp:['name','device','upn','status','plan','policy','graceEnd','graceDays','last','days','hours','modified'],
    filters:[SEARCH,{id:'window',label:'Grace ends',type:'select',def:'',opts:function(){return [['','Any time'],['ended','Already ended'],['3','Within 3 days'],['7','Within 7 days'],['14','Within 14 days'],['30','Within 30 days']];},
      pred:function(r,v){if(r.graceDays==null) return false; return v==='ended'?r.graceDays<0:r.graceDays<=parseInt(v,10);},slug:function(v){return v?'ends-'+(v==='ended'?'ended':'within-'+v+'d'):'';}},PLAN_F],
    cfg:function(){return {warn:30,bad:60};},afterUpdate:grKpis});
  // 'hidden' filters have no control; nothing to render
}

var KPREG={}, KPCTX='';
function gridForCtx(c){return c==='nu'?grids.nu:c==='gr'?grids.gr:(RPT[c]?RPT[c].grid:null);}
function kpId(label,spec){var id=KPCTX+'|'+label; KPREG[id]=spec; return id;}
function kpSel(id){var g=gridForCtx(id.split('|')[0]); return !!(g&&g.kpi===id);}
function kpiApply(g,id,spec,label){
  if(spec.all||g.kpi===id){g.kpi=null;g.kpiF=null;g.kpiLabel='';}
  else{g.kpi=id;g.kpiF=spec.f||null;g.kpiLabel=label;if(spec.s) g.sort={k:spec.s,d:spec.d||-1};}
  g.page=0; g.update();
}
function markKp(g){var s=g.root.closest('section.tab'); if(!s) return;
  Array.prototype.forEach.call(s.querySelectorAll('[data-kp]'),function(b){b.classList.toggle('sel',!!g.kpi&&b.getAttribute('data-kp')===g.kpi);});}
function kpiHtml(label,val,sub,cls,key){
  if(key&&typeof key==='object'){
    var id=kpId(label,key);
    return '<button class="kpi '+(cls||'')+(kpSel(id)?' sel':'')+'" data-kp="'+esc(id)+'" title="Click to show these in the table below"><div class="l">'+esc(label)+'</div><div class="v">'+val+'</div><div class="s">'+esc(sub||'')+'</div></button>';
  }
  var tag=(key===null||key===undefined)?'div':'button';
  return '<'+tag+' class="kpi '+(cls||'')+'"'+((key===null||key===undefined)?'':' data-kpi="'+key+'"')+'><div class="l">'+esc(label)+'</div><div class="v">'+val+'</div><div class="s">'+esc(sub||'')+'</div></'+tag+'>';
}
function markKpi(q){Array.prototype.forEach.call(document.querySelectorAll('#kpis [data-kpi]'),function(b){b.classList.toggle('sel',(b.getAttribute('data-kpi')||'')===(q||''));});}
function pct(a,b){return b?Math.round(a*100/b)+'%':'0%';}
function renderOverview(){
  var R=D.rows, n=R.length, prov=R.filter(function(r){return r.status==='provisioned';}).length,
      gr=R.filter(function(r){return r.status==='inGracePeriod';}).length, pr=R.filter(isProblem).length,
      nu=R.filter(function(r){return isNotUsed(r,NU_DAYS,true);}).length, nv=R.filter(function(r){return r.neverUsed;}).length,
      users={}, dsum=0, dn=0; R.forEach(function(r){if(r.upn) users[r.upn.toLowerCase()]=1; if(r.days!=null){dsum+=r.days;dn++;}});
  $('kpis').innerHTML=kpiHtml('Total Cloud PCs',n,'click to show all','','')
    +kpiHtml('Provisioned',prov,pct(prov,n)+' of fleet','','provisioned')+kpiHtml('In grace period',gr,'about to be removed','warn','grace')
    +kpiHtml('Failed / warnings',pr,'need attention','bad','problem')+kpiHtml('Not used '+NU_DAYS+'d+',nu,pct(nu,n)+' of fleet','warn','notused')
    +kpiHtml('Never signed in',nv,'no sign-in recorded','bad','never')+kpiHtml('Users',Object.keys(users).length,'distinct assigned users','info',null)
    +kpiHtml('Avg days since sign-in',dn?Math.round(dsum/dn):'-','where usage is known','info',null);
  var C=[];
  C.push(chartHtml('Status','How many Cloud PCs are in each state',countBy(R,function(r){return r.statusLabel;},function(r){return r.status;}),'status',true));
  C.push(chartHtml('Last sign-in','Days since the user last connected',BUCKETS.map(function(b){return {label:b,value:R.filter(function(r){return bucketOf(r)===b;}).length,key:b};}).filter(function(x){return x.value;}),'bucket',false));
  C.push(chartHtml('Service plan','Top plans by Cloud PC count',countBy(R,function(r){return r.plan||'(none)';},function(r){return r.plan;}).slice(0,8),'plan',false));
  C.push(chartHtml('Provisioning policy','Top policies by Cloud PC count',countBy(R,function(r){return r.policy||'(none)';},function(r){return r.policy;}).slice(0,8),'policy',false));
  $('charts').innerHTML=C.join('');
}
function countBy(R,lab,key){var m={},k={};R.forEach(function(r){var l=lab(r);m[l]=(m[l]||0)+1;k[l]=key(r);});
  return Object.keys(m).map(function(l){return {label:l,value:m[l],key:k[l]};}).sort(function(a,b){return b.value-a.value;});}
function chartHtml(title,hint,items,filter,semantic){
  var tot=0,mx=1; items.forEach(function(i){tot+=i.value;if(i.value>mx)mx=i.value;});
  var h='<div class="panel"><h2>'+esc(title)+'</h2><div class="hint">'+esc(hint)+(filter==='rf'||!filter?'':' &middot; click a bar to open it in Cloud PCs')+'</div><div class="bars">';
  items.forEach(function(i){
    var cl=(i.cls!==undefined)?i.cls:statusClass(i.key);
    var col=semantic?{ok:'var(--ok)',bad:'var(--bad)',warn:'var(--warn)',info:'var(--info)',grey:'#9AA6A0'}[cl]:'';
    h+=(filter?'<button class="brow" data-chart="'+filter+'" data-key="'+esc(i.key)+'"':'<div class="brow" style="cursor:default"')+' title="'+esc(i.label)+': '+i.value+' ('+pct(i.value,tot)+')"><span class="lb">'+esc(i.label)+'</span>'+
       '<span class="tr"><span class="fl" style="display:block;width:'+Math.max(1,i.value*100/mx)+'%;'+(col?'background:'+col:'')+'"></span></span><span class="vl">'+i.value+' &middot; '+pct(i.value,tot)+'</span>'+(filter?'</button>':'</div>');
  });
  return h+(items.length?'':'<div class="dim">No data</div>')+'</div></div>';
}

function nuKpis(){
  var base=D.rows.filter(function(r){return isNotUsed(r,NU_DAYS,true);}), n=D.rows.length;
  var nv=base.filter(function(r){return r.neverUsed;}).length, prov=base.filter(function(r){return r.status==='provisioned';}).length;
  var d=base.filter(function(r){return r.days!=null;}), avg=d.length?Math.round(d.reduce(function(a,r){return a+r.days;},0)/d.length):'-';
  var hrs=base.reduce(function(a,r){return a+(r.hours||0);},0);
  KPCTX='nu';
  $('nuKpis').innerHTML=kpiHtml('Not used '+NU_DAYS+'d+',base.length,pct(base.length,n)+' of fleet','warn',ALL)+kpiHtml('Provisioned & idle',prov,'still costing licence','bad',KF(function(r){return r.status==='provisioned';}))
    +kpiHtml('Never signed in',nv,'included above','bad',KF(function(r){return !!r.neverUsed;}))+kpiHtml('Avg days idle',avg,'excluding never (click: longest idle first)','info',KS('days',-1))+kpiHtml('Usage hours',Math.round(hrs),'by these Cloud PCs (click: most hours first)','info',KS('hours',-1));
}
function grKpis(){
  var R=D.rows.filter(function(r){return r.status==='inGracePeriod';});
  function c(f){return R.filter(f).length;}
  KPCTX='gr';
  var p1=function(r){return r.graceDays!=null&&r.graceDays<0;}, p2=function(r){return r.graceDays!=null&&r.graceDays>=0&&r.graceDays<=3;}, p3=function(r){return r.graceDays>=4&&r.graceDays<=7;}, p4=function(r){return r.graceDays>=8;};
  $('grKpis').innerHTML=kpiHtml('In grace period',R.length,'total','warn',ALL)+kpiHtml('Already ended',c(p1),'awaiting removal','bad',KF(p1))
    +kpiHtml('Ends within 3 days',c(p2),'urgent','bad',KF(p2))+kpiHtml('Ends in 4-7 days',c(p3),'soon','warn',KF(p3))
    +kpiHtml('Ends in 8+ days',c(p4),'time left','',KF(p4));
}
function nuChips(){
  var h='';NU_PRESETS.forEach(function(d){h+='<button class="chip'+(d===NU_DAYS?' on':'')+'" data-nu="'+d+'">'+d+'+ days</button>';});
  h+='<label class="dim" style="margin-left:8px">Custom <input type="number" min="1" max="3650" id="nuCustom" style="width:84px;border:1px solid var(--border);background:var(--surface);color:var(--text);border-radius:8px;padding:5px 8px" value="'+(NU_PRESETS.indexOf(NU_DAYS)<0?NU_DAYS:'')+'"></label>';
  $('nuChips').innerHTML=h;
}
function setNU(d){
  d=Math.max(1,Math.min(3650,parseInt(d,10)||30)); NU_DAYS=d;
  $('navNU').textContent='Not Used '+d+'d+'; nuChips();
  grids.nu.update(); grids.ov.syncOptions(); renderOverview(); grids.ov.update();
}

/* ---------- chat (rule-based, local only) ---------- */
var chatOn=false;
var CHAT_OPTS=[['notused','&#128564; Not used for N days'],['never','&#128683; Never signed in'],['grace','&#9203; Grace period ending soon'],['problem','&#9888; Failed / with warnings'],
  ['byplan','&#128202; Cloud PCs by service plan'],['bypolicy','&#128202; Cloud PCs by policy'],['bystatus','&#128202; Cloud PCs by status'],['user','&#128100; Cloud PCs for a user'],
  ['rconn','&#128246; Poor connection quality'],['rhealth','&#129658; Inaccessible Cloud PCs'],['rusage','&#128207; Right-sizing candidates'],['ractions','&#9881; Failed actions (90 days)'],
  ['rbulk','&#128230; Bulk action batches'],['rlic','&#127915; Frontline licence usage'],['rapps','&#129513; Cloud Apps'],['rdr','&#128737; Disaster recovery'],['raudit','&#128220; Recent admin changes']];
function chatAdd(cls,h){var d=document.createElement('div');d.className='msg '+cls;d.innerHTML=h;$('chatBody').appendChild(d);$('chatBody').scrollTop=1e9;return d;}
function chip(label,call){return '<button type="button" class="chat-chip" data-call="'+call+'">'+label+'</button>';}
function chatWelcome(){
  chatAdd('bot','Hi! I build reports from the data on this page - nothing leaves your computer. Pick one below or type a request such as <i>not used for 45 days</i>, <i>grace period ending in 7 days</i> or <i>cloud pcs for sam</i>. Add <i>excel</i> or <i>csv</i> to download straight away.'+
    '<div class="chat-chips">'+CHAT_OPTS.map(function(o){return chip(o[1],'opt:'+o[0]);}).join('')+'</div>');
}
function chatTable(head,rows){
  var h='<div class="chat-tblwrap"><table class="chat-tbl"><thead><tr>'+head.map(function(x){return '<th>'+esc(x)+'</th>';}).join('')+'</tr></thead><tbody>';
  rows.slice(0,10).forEach(function(r){h+='<tr>'+r.map(function(x){return '<td>'+esc(x)+'</td>';}).join('')+'</tr>';});
  return h+'</tbody></table></div>'+(rows.length>10?'<div class="chat-note">Showing 10 of '+rows.length+' - the download has all of them.</div>':'');
}
var CHAT_RES=[], CHAT_TGT=null;
function chatResult(title,sub,head,rows,fname,cfg,auto){
  var id=CHAT_RES.push({head:head,rows:rows,fname:fname,cfg:cfg||{}})-1;
  if(auto){exportTable(head,rows,fname,auto,cfg);}
  chatAdd('bot','<b>'+esc(title)+'</b><div class="chat-note">'+esc(sub)+'</div>'+(rows.length?chatTable(head,rows.slice(0,10)):'<div class="chat-note">Nothing matched.</div>')+
    (rows.length?'<div class="chat-chips"><button type="button" class="btn" data-call="dl:'+id+':xlsx">&#8659; Excel (colour graded)</button><button type="button" class="btn alt" data-call="dl:'+id+':csv">&#8659; CSV</button><button type="button" class="chat-chip" data-call="open:'+id+'">Open in table</button></div>':''));
}
function emptyFleet(title){
  if(D.rows.length) return false;
  chatAdd('bot','<b>'+esc(title)+'</b><div class="chat-note">0 results - this tenant has no Cloud PCs yet (or none are visible to this account), so there is nothing to report.</div>');
  return true;
}
function cpcReport(title,sub,rows,tag,cfg,auto,cols){
  if(emptyFleet(title)) return;
  cols=cols||['name','upn','status','days','last'];
  var head=ALL_COLS.map(function(k){return COLS[k].h;}), data=rows.map(function(r){return ALL_COLS.map(function(k){return COLS[k].x(r);});});
  var idx=CHAT_RES.length; chatResult(title,sub,cols.map(function(k){return COLS[k].h;}),rows.map(function(r){return cols.map(function(k){return COLS[k].x(r);});}),'W365-'+tag+'_'+today(),cfg,null);
  // swap the stored export payload for the full-column version
  CHAT_RES[idx].head=head; CHAT_RES[idx].rows=data; CHAT_RES[idx].tab=tag;
  CHAT_RES[idx].ids={}; rows.forEach(function(r){CHAT_RES[idx].ids[r.id]=1;}); CHAT_RES[idx].tgt=CHAT_TGT||{tab:'cpcs',g:'all'}; CHAT_RES[idx].title=title; CHAT_TGT=null;
  if(auto) exportTable(head,data,CHAT_RES[idx].fname,auto,cfg);
}
function summaryReport(title,key,label,tag,auto){
  if(emptyFleet(title)) return;
  var m={}; D.rows.forEach(function(r){var k=key(r)||'(none)';m[k]=(m[k]||0)+1;});
  var rows=Object.keys(m).sort(function(a,b){return m[b]-m[a];}).map(function(k){return [k,m[k],(D.rows.length?Math.round(m[k]*1000/D.rows.length)/10:0)+'%'];});
  chatResult(title,D.rows.length+' Cloud PCs',[label,'Cloud PCs','Share'],rows,'W365-'+tag+'_'+today(),{},auto);
}
function chatExport(t){var m=/\b(excel|xlsx|csv)\b/i.exec(t); if(m) return /csv/i.test(m[1])?'csv':'xlsx'; if(/\b(export|download|save)\b/i.test(t)) return 'xlsx'; return null;}
function chatRun(kind,arg,auto){
  var R=D.rows;
  if(kind==='notused'){var n=arg||NU_DAYS; var rows=R.filter(function(r){return isNotUsed(r,n,true);}).sort(function(a,b){return (b.neverUsed?1e9:b.days)-(a.neverUsed?1e9:a.days);});
    CHAT_TGT={tab:'notused',g:'nu',days:n};
    return cpcReport('Not used for '+n+'+ days','Includes Cloud PCs that never signed in',rows,'NotUsed_'+n+'d-plus',{warn:n,bad:n*2},auto);}
  if(kind==='never') return cpcReport('Never signed in','No sign-in recorded in the usage report',R.filter(function(r){return r.neverUsed;}),'NeverSignedIn',{},auto);
  if(kind==='grace'){var n2=arg; var g=R.filter(function(r){return r.status==='inGracePeriod'&&(!n2||(r.graceDays!=null&&r.graceDays<=n2));}).sort(function(a,b){return a.graceDays-b.graceDays;});
    CHAT_TGT={tab:'grace',g:'gr'};
    return cpcReport(n2?'Grace period ends within '+n2+' days':'All Cloud PCs in grace period','Soonest first',g,'GracePeriod'+(n2?'_within-'+n2+'d':''),{},auto,['name','upn','graceEnd','graceDays','days']);}
  if(kind==='problem') return cpcReport('Failed / provisioned with warnings','',R.filter(isProblem),'FailedOrWarnings',{},auto,['name','upn','status','plan','policy']);
  if(kind==='byplan') return summaryReport('Cloud PCs by service plan',function(r){return r.plan;},'Service plan','ByPlan',auto);
  if(kind==='bypolicy') return summaryReport('Cloud PCs by provisioning policy',function(r){return r.policy;},'Provisioning policy','ByPolicy',auto);
  if(kind==='bystatus') return summaryReport('Cloud PCs by status',function(r){return r.statusLabel;},'Status','ByStatus',auto);
  if(kind==='user'){var q=String(arg||'').toLowerCase().trim(); var ms=R.filter(function(r){return q&&(r.upn.toLowerCase().indexOf(q)>-1||r.user.toLowerCase().indexOf(q)>-1||r.name.toLowerCase().indexOf(q)>-1||r.device.toLowerCase().indexOf(q)>-1);});
    return cpcReport('Cloud PCs matching "'+arg+'"',ms.length+' found',ms,'Search_'+slug(arg,20),{},auto,['name','upn','status','plan','days']);}
}
function chatCount(){
  var R=D.rows, n=R.length;
  if(!n) return chatAdd('bot','<b>0 Cloud PCs</b><div class="chat-note">The connection works, but this tenant has no Cloud PCs yet (or none are visible to this account).</div>');
  var st={}; R.forEach(function(r){st[r.statusLabel]=(st[r.statusLabel]||0)+1;});
  var users={}; R.forEach(function(r){if(r.upn) users[r.upn]=1;});
  chatAdd('bot','<b>'+n+' Cloud PC'+(n===1?'':'s')+'</b> across '+Object.keys(users).length+' user'+(Object.keys(users).length===1?'':'s')+'.'+
    '<div class="chat-note">'+Object.keys(st).sort(function(a,b){return st[b]-st[a];}).map(function(k){return esc(k)+': '+st[k];}).join(' &middot; ')+'</div>'+
    '<div class="chat-chips">'+chip('&#128202; By service plan','opt:byplan')+chip('&#128202; By status','opt:bystatus')+'</div>');
}
function chatParse(t){
  var s=t.toLowerCase(), auto=chatExport(s), m;
  if(/\b(how many|number of|count|total)\b/.test(s)&&/(cloud ?pcs?|pcs?|devices?|machines?|fleet)/.test(s)&&!/(not used|unused|idle|inactive|grace|fail|never)/.test(s)) return chatCount();
  if((m=/(\d+)\s*(?:\+\s*)?(?:d\b|day)/.exec(s))&&/(not used|unused|idle|inactive|no sign|haven|older|over|more than|\+|days)/.test(s)&&!/grace/.test(s)) return chatRun('notused',parseInt(m[1],10),auto);
  if(/not used|unused|idle|inactive/.test(s)) return chatRun('notused',null,auto);
  if(/bulk/.test(s)) return chatReportKind('rbulk',auto);
  if(/action|restart|resize|reprovision|restore/.test(s)&&!/grace/.test(s)) return chatReportKind('ractions',auto);
  if(/connect|latency|rtt|bandwidth|slow|quality/.test(s)) return chatReportKind('rconn',auto);
  if(/inaccessible|unhealthy|health|unreach/.test(s)) return chatReportKind('rhealth',auto);
  if(/right.?siz|oversiz|undersiz|underutil|recommend/.test(s)) return chatReportKind('rusage',auto);
  if(/licen[cs]e|frontline|shared use/.test(s)) return chatReportKind('rlic',auto);
  if(/cloud ?apps?|published apps?|app-only/.test(s)) return chatReportKind('rapps',auto);
  if(/disaster|recovery|\bdr\b/.test(s)) return chatReportKind('rdr',auto);
  if(/audit|admin change|who changed|recent change/.test(s)) return chatReportKind('raudit',auto);
  if(/never/.test(s)) return chatRun('never',null,auto);
  if(/grace|expir/.test(s)){m=/(\d+)/.exec(s);return chatRun('grace',m?parseInt(m[1],10):null,auto);}
  if(/fail|error|warning|problem/.test(s)) return chatRun('problem',null,auto);
  if(/by plan|per plan|service plan/.test(s)) return chatRun('byplan',null,auto);
  if(/by polic|per polic/.test(s)) return chatRun('bypolicy',null,auto);
  if(/by status|per status|status/.test(s)&&/by|per|breakdown/.test(s)) return chatRun('bystatus',null,auto);
  var who=/(?:for|user|of|owner)\s+([^\s,]+(?:\s+[^\s,]+)?)$/.exec(s.replace(/\b(excel|xlsx|csv|export|download|save|and|to|as|in)\b/g,' ').trim());
  var term=who?who[1].trim():s.replace(/\b(excel|xlsx|csv|export|download|save|show|me|find|cloud|pcs?|list|all|the)\b/g,' ').trim();
  if(term.length>=2) return chatRun('user',term,auto);
  chatAdd('bot','I did not catch that. Try one of these:<div class="chat-chips">'+CHAT_OPTS.map(function(o){return chip(o[1],'opt:'+o[0]);}).join('')+'</div>');
}
function chatOption(id){
  if(id==='notused') return chatAdd('bot','How many days?<div class="chat-chips">'+NU_PRESETS.map(function(d){return chip(d+'+ days','nu:'+d);}).join('')+'</div><div class="chat-note">Or type e.g. <i>not used 75 days</i>.</div>');
  if(id==='grace') return chatAdd('bot','Which window?<div class="chat-chips">'+chip('All in grace','grace:0')+chip('Within 3 days','grace:3')+chip('Within 7 days','grace:7')+chip('Within 14 days','grace:14')+'</div>');
  if(id==='user') return chatAdd('bot','Type a name, email or Cloud PC name (for example <i>cloud pcs for ava</i>).');
  if(/^r[a-z]+$/.test(id)&&id!=='rhealth_') return chatReportKind(id,null);
  chatRun(id,null,null);
}
function chatCall(c){
  var p=c.split(':');
  if(p[0]==='opt'){chatAdd('me',(CHAT_OPTS.filter(function(o){return o[0]===p[1];})[0]||['',''])[1].replace(/&#\d+;|&\w+;/g,'').trim());chatOption(p[1]);}
  else if(p[0]==='nu'){chatAdd('me','Not used '+p[1]+'+ days');chatRun('notused',parseInt(p[1],10),null);}
  else if(p[0]==='grace'){chatAdd('me','Grace period '+(p[1]==='0'?'(all)':'within '+p[1]+' days'));chatRun('grace',parseInt(p[1],10)||null,null);}
  else if(p[0]==='dl'){var r=CHAT_RES[parseInt(p[1],10)];exportTable(r.head,r.rows,r.fname,p[2],r.cfg);}
  else if(p[0]==='open'){
    var r=CHAT_RES[parseInt(p[1],10)], t=r&&r.tgt;
    if(!t||!r.ids){switchTab('cpcs');toast('Use the filters on the Cloud PCs tab for the full table');return;}
    if(t.days) setNU(t.days);
    var g=grids[t.g]; g.reset&&g.reset();
    g.kpi='chat';g.kpiLabel=r.title;g.kpiF=function(x){return !!r.ids[x.id];};g.page=0;
    switchTab(t.tab); g.update();
    toast('Showing: '+r.title+' ('+Object.keys(r.ids).length+')');
  }
}
function initChat(){
  $('chatFab').onclick=function(){chatOn=!chatOn;$('chatPanel').classList.toggle('on',chatOn);if(chatOn&&!$('chatBody').children.length)chatWelcome();if(chatOn)$('chatInput').focus();};
  $('chatX').onclick=function(){chatOn=false;$('chatPanel').classList.remove('on');};
  $('chatMore').onclick=function(){var o=$('chatOpts');o.classList.toggle('on');o.innerHTML='<div class="chat-chips">'+CHAT_OPTS.map(function(x){return chip(x[1],'opt:'+x[0]);}).join('')+'</div>';};
  $('chatBody').addEventListener('click',function(e){var b=e.target.closest('[data-call]');if(b)chatCall(b.getAttribute('data-call'));});
  $('chatOpts').addEventListener('click',function(e){var b=e.target.closest('[data-call]');if(b){$('chatOpts').classList.remove('on');chatCall(b.getAttribute('data-call'));}});
  $('chatForm').addEventListener('submit',function(e){e.preventDefault();var v=$('chatInput').value.trim();if(!v)return;$('chatInput').value='';chatAdd('me',esc(v));
    if(!D.ready){chatAdd('bot','Data is still loading - try again in a moment.');return;} chatParse(v);});
}

/* ---------- report tabs (loaded on first open) ---------- */
var RPT={}, RT={}, CUR_RPT=null;
function pretty(c){
  return String(c).replace(/([a-z0-9])([A-Z])/g,'$1 $2').replace(/([A-Z]+)([A-Z][a-z])/g,'$1 $2').replace(/\bCloud Pc\b/g,'Cloud PC').replace(/\bCloud PC Device\b/,'Cloud PC device')
    .replace(/\bIn Ms\b/,'(ms)').replace(/\bIn Sec\b/,'(s)').replace(/\bIn Hour\b/,'(hours)').replace(/\bM Bps\b/,'MBps').replace(/User Principal Name/g,'User UPN').replace(/Date Time/g,'date/time').replace(/\bUpn\b/g,'UPN').replace(/\bDr\b/g,'DR').replace(/\bSku\b/g,'SKU').replace(/\bP50\b/g,'(P50)').replace(/\s+/g,' ').trim();
}
function isIdCol(c){return /(^|[a-z])Id$/.test(c)||c==='id';}
function visCols(cols){return cols.filter(function(c){return !isIdCol(c);});}
function fmtV(v){
  if(v==null||v==='') return '';
  if(typeof v==='boolean') return v?'Yes':'No';
  if(typeof v==='number') return Math.abs(v)>=100?Math.round(v*10)/10:Math.round(v*100)/100;
  var s=String(v); if(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}/.test(s)) return s.slice(0,10)+' '+s.slice(11,16);
  return s;
}
function stateGrade(t){
  t=String(t).toLowerCase();
  if(/fail|error|unhealthy|unavailable|unreachable|critical|outage|undersized|poor|blocked|denied|inaccessible|expired|stopped/.test(t) && !/not active/.test(t)) return 3;
  if(/review|pending|progress|running|warning|degrad|oversized|underutil|partial|unknown|queued|retry|started/.test(t)) return 2;
  if(/schedul|not active/.test(t)) return /not active/.test(t)?1:4;
  if(/succe|complete|done|healthy|pass|ok$|^ok|available|ready|rightsized|good|active|supported|running ok|enabled/.test(t)) return 1;
  return 0;
}
function rgGrade(h,s,n){
  var isNum=!isNaN(n)&&/^-?[\d.]+$/.test(s);
  if(/round trip/.test(h)) return isNum?(n<=100?1:n<=200?2:3):0;
  if(/sign.?in/.test(h)&&/(time|sec)/.test(h)) return isNum?(n<=30?1:n<=60?2:3):0;
  if(/utili[sz]ation/.test(h)) return isNum?(n>=90?3:n>=70?2:1):0;
  if(/fail/.test(h)&&isNum) return n>0?3:1;
  if(/expire/.test(h)){var t=Date.parse(s.replace(' ','T')+'Z'); if(isNaN(t)) return 0; var d=(t-Date.now())/86400000; return d<0?3:d<=30?2:1;}
  if(/(health|status|state|result|category|insight|outcome|rating)/.test(h)&&!isNum) return stateGrade(s);
  return 0;
}
function colOf(cols,re){for(var i=0;i<cols.length;i++) if(re.test(cols[i])) return cols[i]; return null;}
function nums(rows,c){return c?rows.map(function(r){return parseFloat(r[c]);}).filter(function(x){return !isNaN(x);}):[];}
function avg(a){return a.length?Math.round(a.reduce(function(x,y){return x+y;},0)/a.length*10)/10:'-';}
function sum(a){return a.reduce(function(x,y){return x+y;},0);}
function distinct(rows,c){var m={};rows.forEach(function(r){var v=r[c];if(v!==''&&v!=null) m[v]=(m[v]||0)+1;});return m;}
function K(l,v,s,c,spec){return kpiHtml(l,v,s||'',c||'',spec||null);}
var ALL={all:true};
function KF(f,s,d){return {f:f,s:s,d:d};} function KS(s,d){return {s:s,d:d||-1};}
function distBars(title,hint,rows,col,top){
  if(!col) return '';
  var m=distinct(rows,col), items=Object.keys(m).map(function(k){return {label:fmtV(k),value:m[k],key:col+'|||'+k,cls:/(health|status|state|result|category|insight)/i.test(col)?(['','ok','warn','bad','grey'][stateGrade(k)]||''):''};})
    .sort(function(a,b){return b.value-a.value;}).slice(0,top||8);
  return chartHtml(title,hint,items,'rf',true);
}
function stackBar(items){
  var tot=sum(items.map(function(i){return i.value;}))||1;
  return '<div class="panel"><div style="display:flex;height:22px;border-radius:5px;overflow:hidden;gap:2px">'+items.filter(function(i){return i.value;}).map(function(i){
    return '<div title="'+esc(i.label)+': '+i.value+'" style="flex:'+i.value+' 1 0;background:'+i.color+';min-width:3px"></div>';}).join('')+'</div></div>';
}

/* generic grid for any report columns */
function RGrid(mount,scope){
  var g=this; g.root=$(mount); g.scope=scope; g.sort={k:null,d:1}; g.q=''; g.F={}; g.page=0; g.ps=50; g.cols=[]; g.rows=[]; g.vc=[]; g.fc=[]; g.view='';
  g.root.innerHTML='<div class="toolbar"><label>Search<input type="search" data-q placeholder="Type to filter..."></label><span data-fsel style="display:contents"></span>'+
    '<div class="sp"></div><span class="cnt" data-cnt></span><button class="btn" data-x="xlsx">&#8659; Excel</button><button class="btn alt" data-x="csv">&#8659; CSV</button></div>'+
    '<div class="tablewrap"><table><thead></thead><tbody></tbody></table></div><div class="pager"><span data-range></span><select data-ps><option>25</option><option selected>50</option><option>100</option><option>250</option></select><button data-prev>&lsaquo; Prev</button><button data-next>Next &rsaquo;</button></div>';
  g.root.addEventListener('input',function(e){if(e.target.hasAttribute('data-q')){g.q=e.target.value.toLowerCase();g.page=0;g.update();}});
  g.root.addEventListener('change',function(e){var t=e.target;
    if(t.hasAttribute('data-f')){g.F[t.getAttribute('data-f')]=t.value;g.page=0;g.update();}
    if(t.hasAttribute('data-ps')){g.ps=parseInt(t.value,10);g.page=0;g.update();}});
  g.root.addEventListener('click',function(e){
    var t=e.target.closest('[data-x],[data-prev],[data-next],th[data-k]'); if(!t) return;
    if(t.getAttribute('data-x')) return g.doExport(t.getAttribute('data-x'));
    if(t.hasAttribute('data-prev')&&g.page>0){g.page--;g.update();} if(t.hasAttribute('data-next')){g.page++;g.update();}
    var k=t.getAttribute('data-k'); if(k){g.sort=(g.sort.k===k)?{k:k,d:-g.sort.d}:{k:k,d:1};g.update();}
  });
}
RGrid.prototype.setData=function(cols,rows,view){
  var g=this; g.kpi=null; g.kpiF=null; g.kpiLabel=''; g.cols=cols; g.rows=rows; g.view=view||''; g.vc=visCols(cols); g.F={}; g.q=''; g.page=0; g.sort={k:null,d:1};
  g.root.querySelector('[data-q]').value='';
  g.fc=g.vc.filter(function(c){ if(!/(health|status|state|result|category|insight|action|type|outcome|operation)/i.test(c)) return false;
    var n=Object.keys(distinct(rows,c)).length; return n>=2&&n<=20; }).slice(0,2);
  g.root.querySelector('[data-fsel]').innerHTML=g.fc.map(function(c){
    var m=distinct(rows,c);
    return '<label>'+esc(pretty(c))+'<select data-f="'+esc(c)+'"><option value="">All</option>'+Object.keys(m).sort().map(function(k){return '<option value="'+esc(k)+'">'+esc(fmtV(k))+' ('+m[k]+')</option>';}).join('')+'</select></label>';}).join('');
  g.update();
};
RGrid.prototype.setFilterByCol=function(col,val){
  var g=this,el=g.root.querySelector('select[data-f="'+col.replace(/"/g,'')+'"]'); if(!el) return false;
  g.F[col]=val; el.value=val; g.page=0; g.update(); return true;
};
RGrid.prototype.filtered=function(){
  var g=this, rows=g.rows; if(g.kpiF) rows=rows.filter(g.kpiF);
  Object.keys(g.F).forEach(function(c){if(g.F[c]!=='') rows=rows.filter(function(r){return String(r[c])===g.F[c];});});
  if(g.q) rows=rows.filter(function(r){return g.vc.some(function(c){return String(r[c]==null?'':r[c]).toLowerCase().indexOf(g.q)>-1;});});
  var k=g.sort.k; if(k){var d=g.sort.d; rows=rows.slice().sort(function(a,b){var x=a[k],y=b[k]; if(x==null||x==='') return 1; if(y==null||y==='') return -1;
    var nx=parseFloat(x),ny=parseFloat(y); if(!isNaN(nx)&&!isNaN(ny)&&/^-?[\d.]+$/.test(String(x))&&/^-?[\d.]+$/.test(String(y))) return (nx-ny)*d; return String(x)<String(y)?-d:String(x)>String(y)?d:0;});}
  return rows;
};
RGrid.prototype.update=function(){
  var g=this, rows=g.filtered(); g.cache=rows;
  var pages=Math.max(1,Math.ceil(rows.length/g.ps)); if(g.page>=pages) g.page=pages-1; var from=g.page*g.ps, slice=rows.slice(from,from+g.ps);
  g.root.querySelector('thead').innerHTML='<tr>'+g.vc.map(function(c){return '<th data-k="'+esc(c)+'">'+esc(pretty(c))+(g.sort.k===c?'<span class="ar">'+(g.sort.d>0?'&#9650;':'&#9660;')+'</span>':'')+'</th>';}).join('')+'</tr>';
  g.root.querySelector('tbody').innerHTML=slice.length?slice.map(function(r){return '<tr>'+g.vc.map(function(c){
    var v=fmtV(r[c]), gr=v===''?0:rgGrade(pretty(c).toLowerCase(),String(v).toLowerCase(),parseFloat(v));
    var num=typeof r[c]==='number';
    return '<td'+(num?' class="num"':'')+'>'+(gr?'<span class="pill '+['','ok','warn','bad','grey'][gr]+'">'+esc(v)+'</span>':esc(v))+'</td>';}).join('')+'</tr>';}).join(''):
    '<tr><td colspan="'+Math.max(1,g.vc.length)+'" class="empty">No rows to show.</td></tr>';
  g.root.querySelector('[data-cnt]').textContent=rows.length.toLocaleString()+' of '+g.rows.length.toLocaleString()+' rows';
  g.root.querySelector('[data-range]').textContent=rows.length?((from+1)+'-'+Math.min(from+g.ps,rows.length)+' of '+rows.length.toLocaleString()):'0';
  g.root.querySelector('[data-prev]').disabled=g.page<=0; g.root.querySelector('[data-next]').disabled=g.page>=pages-1;
};
RGrid.prototype.fileName=function(){
  var g=this, p=['W365',g.scope]; if(g.view&&g.view!=='main') p.push(g.view); if(g.kpiLabel) p.push(g.kpiLabel);
  Object.keys(g.F).forEach(function(c){if(g.F[c]!=='') p.push(slug(pretty(c),12)+'-'+slug(g.F[c],20));}); if(g.q) p.push('q-'+slug(g.q,18));
  return slug(p.join('_'),150).replace(/-{2,}/g,'-')+'_'+today();
};
(function(){var gu=Grid.prototype.update; Grid.prototype.update=function(){gu.call(this); markKp(this);};
  var ru=RGrid.prototype.update; RGrid.prototype.update=function(){ru.call(this); markKp(this);};})();
document.addEventListener('click',function(e){var b=e.target.closest('button[data-kp]'); if(!b) return;
  var id=b.getAttribute('data-kp'), g=gridForCtx(id.split('|')[0]), spec=KPREG[id]; if(!g||!spec) return;
  kpiApply(g,id,spec,b.querySelector('.l').textContent); g.root.scrollIntoView({behavior:'smooth',block:'start'});});
function rptTable(cols,rows){return {head:cols.map(pretty),data:rows.map(function(r){return cols.map(function(c){var v=r[c];return typeof v==='number'?v:fmtV(v);});})};}
RGrid.prototype.doExport=function(ext){var t=rptTable(this.cols,this.cache); exportTable(t.head,t.data,this.fileName(),ext,{rg:true});};

/* tab definitions */
var ST_COL={Succeeded:'var(--ok)',Failed:'var(--bad)','Review required':'#C27A1B','In progress':'var(--info)',Scheduled:'#9AA6A0',Other:'#C9D1CD'};
function actClass(v){v=String(v).toLowerCase();
  return /succe|complete/.test(v)?'Succeeded':/fail|error/.test(v)?'Failed':/review/.test(v)?'Review required':/progress|running|pending|started/.test(v)?'In progress':/schedul|queue|not ?started/.test(v)?'Scheduled':'Other';}
var REPORT_TABS=[
 {key:'conn',label:'Connection Health',title:'Connection quality per Cloud PC',
  hint:'Round-trip time, bandwidth and sign-in time. Ratings follow the Windows 365 report: round trip good up to 100 ms, average up to 200 ms, poor above; sign-in good up to 30 s, average up to 60 s, poor above.',
  views:[['main','Per Cloud PC']],
  kpis:function(v,R){var rt=nums(R,colOf(v.cols,/RoundTrip.*P50|RoundTrip/i)),bw=nums(R,colOf(v.cols,/Bandwidth/i)),si=nums(R,colOf(v.cols,/SignIn.*(Sec|Time)|RemoteSignIn/i));
    var rc=colOf(v.cols,/RoundTrip.*P50|RoundTrip/i),bc=colOf(v.cols,/Bandwidth/i),sc=colOf(v.cols,/SignIn.*(Sec|Time)|RemoteSignIn/i);
    return K('Cloud PCs in report',R.length,'with connection data','',ALL)+K('Avg round trip (ms)',avg(rt),'click: slowest first','info',rc?KS(rc,-1):null)+K('Poor round trip',rt.filter(function(x){return x>200;}).length,'over 200 ms','bad',rc?KF(function(r){return parseFloat(r[rc])>200;},rc,-1):null)
      +K('Avg bandwidth (MB/s)',avg(bw),'click: lowest first','info',bc?KS(bc,1):null)+K('Avg sign-in time (s)',avg(si),'click: slowest first','info',sc?KS(sc,-1):null)+K('Slow sign-in',si.filter(function(x){return x>60;}).length,'over 60 s','warn',sc?KF(function(r){return parseFloat(r[sc])>60;},sc,-1):null);},
  bars:function(v,R){function rate(arr,a,b){return [{label:'Good',value:arr.filter(function(x){return x<=a;}).length,key:'g',cls:'ok'},{label:'Average',value:arr.filter(function(x){return x>a&&x<=b;}).length,key:'a',cls:'warn'},{label:'Poor',value:arr.filter(function(x){return x>b;}).length,key:'p',cls:'bad'}];}
    return [chartHtml('Round trip rating','Good <=100 ms, average <=200 ms, poor above',rate(nums(R,colOf(v.cols,/RoundTrip/i)),100,200),null,true),
            chartHtml('Sign-in time rating','Good <=30 s, average <=60 s, poor above',rate(nums(R,colOf(v.cols,/SignIn.*(Sec|Time)|RemoteSignIn/i)),30,60),null,true)];}},
 {key:'health',label:'Inaccessible Cloud PCs',title:'Inaccessible Cloud PCs',
  hint:'Cloud PCs Windows 365 considers unavailable: at least one health check failed, or users hit repeated connection failures. Shows the latest health state, failed counts and system status.',
  views:[['main','Inaccessible']],
  kpis:function(v,R){var fh=nums(R,colOf(v.cols,/FailedHealth/i)),fc=nums(R,colOf(v.cols,/FailedConn/i));
    var hc=colOf(v.cols,/FailedHealth/i),cc=colOf(v.cols,/FailedConn/i);
    return K('Inaccessible Cloud PCs',R.length,pct(R.length,D.rows.length)+' of fleet',R.length?'bad':'',ALL)+K('Failed health checks',sum(fh),'total across these','bad',hc?KF(function(r){return parseFloat(r[hc])>0;},hc,-1):null)+K('Failed connections',sum(fc),'total across these','warn',cc?KF(function(r){return parseFloat(r[cc])>0;},cc,-1):null)
      +K('Worst: health checks',fh.length?Math.max.apply(null,fh):'-','most failures on one Cloud PC','info',hc?KS(hc,-1):null);},
  bars:function(v,R){return [distBars('Latest health state','Click a bar to filter',R,colOf(v.cols,/Health.*State|HealthState|Health/i)),distBars('System status','Click a bar to filter',R,colOf(v.cols,/SystemStatus$|System.?Status/i))];}},
 {key:'usage',label:'Right-sizing',title:'Usage category and right-sizing recommendations',
  hint:'Microsoft classifies each Cloud PC as Undersized, Oversized, Rightsized or Underutilized and recommends a size when it is not rightsized. Under 40 active hours in 28 days counts as underutilized.',
  views:[['main','Recommendations']],
  kpis:function(v,R){var c=colOf(v.cols,/Insight|Category/i),m=c?distinct(R,c):{};
    var k=K('Cloud PCs assessed',R.length,'in the recommendation report','',ALL);
    ['Rightsized','Underutilized','Oversized','Undersized'].forEach(function(n){var cnt=0;Object.keys(m).forEach(function(x){if(x.toLowerCase().replace(/[^a-z]/g,'')===n.toLowerCase()) cnt+=m[x];});
      k+=K(n,cnt,pct(cnt,R.length)+' of assessed',{Rightsized:'',Underutilized:'warn',Oversized:'warn',Undersized:'bad'}[n],c?KF(function(r){return String(r[c]).toLowerCase().replace(/[^a-z]/g,'')===n.toLowerCase();}):null);});
    var low=D.rows.filter(function(r){return r.hours!=null&&r.hours<40;}).length, idc=colOf(v.cols,/CloudPcId/i), lowIds={};
    D.rows.forEach(function(r){if(r.hours!=null&&r.hours<40) lowIds[r.id]=1;});
    return k+K('Under 40 usage hours',low,'from the usage report','info',idc?KF(function(r){return !!lowIds[r[idc]];}):null);},
  bars:function(v,R){var rc=colOf(v.cols,/Recommended/i);var m=rc?distinct(R,rc):{};
    var items=Object.keys(m).map(function(k){return {label:k,value:m[k],key:rc+'|||'+k};}).sort(function(a,b){return b.value-a.value;}).slice(0,8);
    return [distBars('Usage category','Click a bar to filter',R,colOf(v.cols,/Insight|Category/i)),items.length?chartHtml('Recommended size','Where a change is suggested',items,'rf',false):''];}},
 {key:'actions',label:'Actions',title:'Cloud PC actions (last 90 days)',
  hint:'Same layout as Intune > Devices > Monitor > Cloud PC actions: Devices shows single actions (restart, resize, reprovision, restore, snapshot...), Bulk batches shows multi-device actions.',
  views:[['device','Devices'],['bulk','Bulk batches']],
  kpis:function(v,R){var c=colOf(v.cols,/ActionState|State|Status/i),cnt={};R.forEach(function(r){var k=actClass(r[c]);cnt[k]=(cnt[k]||0)+1;});
    return ['Succeeded','Failed','Review required','In progress','Scheduled'].map(function(n){var id=kpId(n,KF(function(r){return actClass(r[c])===n;}));
      return '<button class="kpi'+(kpSel(id)?' sel':'')+'" data-kp="'+esc(id)+'" style="border-left-color:'+ST_COL[n]+'"><div class="l">'+n+'</div><div class="v">'+(cnt[n]||0)+'</div><div class="s">'+pct(cnt[n]||0,R.length)+'</div></button>';}).join('');},
  stack:function(v,R){var c=colOf(v.cols,/ActionState|State|Status/i),cnt={};R.forEach(function(r){var k=actClass(r[c]);cnt[k]=(cnt[k]||0)+1;});
    return stackBar(Object.keys(ST_COL).map(function(n){return {label:n,value:cnt[n]||0,color:ST_COL[n]};}));},
  bars:function(v,R){return [distBars('Actions by type','Click a bar to filter',R,colOf(v.cols,/^Action$|ActionType/i)),distBars('Status','Click a bar to filter',R,colOf(v.cols,/ActionState|State|Status/i))];}},
 {key:'lic',label:'Frontline Licences',title:'Frontline / shared-use licence usage',
  hint:'Licences owned versus claimed per service plan (real-time and the last 7 days). Utilization near 100% means users may be blocked from connecting.',
  views:[['main','Usage']],
  prep:function(v){var l=colOf(v.cols,/^LicenseCount/i),c=colOf(v.cols,/Claimed/i); if(!l||!c||v.cols.indexOf('Utilization %')>-1) return;
    v.rows.forEach(function(r){var a=parseFloat(r[l]),b=parseFloat(r[c]); r['Utilization %']=a?Math.round(b*1000/a)/10:null;}); v.cols.push('Utilization %');},
  latest:function(v){var p=colOf(v.cols,/Service plan|ServicePlanId/i),t=colOf(v.cols,/DateTime/i),m={};v.rows.forEach(function(r){var k=r[p]||r.ServicePlanId;if(!m[k]||(t&&String(r[t])>String(m[k][t]))) m[k]=r;});return m;},
  kpis:function(v,R){var m=this.latest(v),l=colOf(v.cols,/^LicenseCount/i),c=colOf(v.cols,/Claimed/i),ks=Object.keys(m),tot=sum(ks.map(function(k){return parseFloat(m[k][l])||0;})),cl=sum(ks.map(function(k){return parseFloat(m[k][c])||0;}));
    return K('Service plans',ks.length,'with licence data','',ALL)+K('Licences owned',tot,'latest reading','info',l?KS(l,-1):null)+K('Licences claimed',cl,'in use right now','info',c?KS(c,-1):null)+K('Overall utilization',tot?Math.round(cl*100/tot)+'%':'-','claimed / owned (click: highest first)',tot&&cl/tot>=.9?'bad':'',v.cols.indexOf('Utilization %')>-1?KS('Utilization %',-1):null);},
  bars:function(v,R){var m=this.latest(v),l=colOf(v.cols,/^LicenseCount/i),c=colOf(v.cols,/Claimed/i);
    var items=Object.keys(m).map(function(k){var a=parseFloat(m[k][l])||0,b=parseFloat(m[k][c])||0,u=a?Math.round(b*100/a):0;return {label:(m[k]['Service plan']||k)+' ('+b+'/'+a+')',value:u,key:k,cls:u>=90?'bad':u>=70?'warn':'ok'};});
    return [chartHtml('Utilization by plan','Claimed as % of owned (red from 90%)',items,null,true)];}},
 {key:'apps',label:'Cloud Apps',title:'Windows 365 Cloud Apps',
  hint:'Apps published from Cloud PCs so users get an app-only session instead of a full desktop (Frontline shared). Shows publish status, whether users can reach each app, and which provisioning policy it belongs to.',
  views:[['main','Cloud Apps']],
  kpis:function(v,R){var pub=function(r){return /^published$/i.test(String(r.Status||''));}, av=function(r){return r['Available to users']==='Yes';}, np=function(r){return !pub(r);}, na=function(r){return r['Available to users']==='No';};
    var pols=Object.keys(distinct(R,'Provisioning policy')).length;
    return K('Cloud Apps',R.length,'across all policies','',ALL)+K('Published',R.filter(pub).length,'visible in the app list','',KF(pub))+K('Not published',R.filter(np).length,'unpublished or pending','warn',KF(np))
      +K('Available to users',R.filter(av).length,'users can open these','info',KF(av))+K('Not available',R.filter(na).length,'users cannot open','bad',KF(na))+K('Policies with apps',pols,'provisioning policies','info',KS('Provisioning policy',1));},
  bars:function(v,R){return [distBars('Status','Click a bar to filter',R,'Status'),distBars('Apps per provisioning policy','Click a bar to filter',R,'Provisioning policy')];}},
 {key:'dr',label:'Resilience (DR)',title:'Cross-region disaster recovery',
  hint:'Cloud PCs with cross-region disaster recovery: DR health, backup status, latest restore point and any active outage.',
  views:[['main','Disaster recovery']],
  kpis:function(v,R){var h=colOf(v.cols,/DRHealth/i),s=colOf(v.cols,/DisasterRecoveryStatus/i);
    var okf=function(r){return stateGrade(r[h])===1;}, badf=function(r){return stateGrade(r[h])>=2;}, outf=function(r){return /active outage/i.test(String(r[s]));};
    return K('Cloud PCs with DR',R.length,'enabled','',ALL)+K('Healthy',R.filter(okf).length,'DR health','',KF(okf))+K('Needs attention',R.filter(badf).length,'warning / unhealthy','warn',KF(badf))
      +K('Active outage',R.filter(outf).length,'failover in progress','bad',KF(outf));},
  bars:function(v,R){return [distBars('DR health','Click a bar to filter',R,colOf(v.cols,/DRHealth/i)),distBars('DR status','Click a bar to filter',R,colOf(v.cols,/DisasterRecoveryStatus/i)),distBars('Backup Cloud PC status','',R,colOf(v.cols,/BackupCloudPcStatus/i))];}},
 {key:'config',label:'Configuration',title:'Provisioning policies, network connections and images',
  hint:'The building blocks Cloud PCs are created from: provisioning policies, on-premises network connections (with health checks) and device images (with expiry).',
  views:[['policies','Provisioning policies'],['network','Network connections'],['images','Device images']],
  kpis:function(v,R,vn){
    var P=function(f){return {f:f};}, cnt=function(f){return R.filter(f).length;};
    if(vn==='policies'){var d=function(r){return /dedicated/i.test(r['Provisioning type']);},s=function(r){return /shared/i.test(r['Provisioning type']);};
      return K('Provisioning policies',R.length,'','',ALL)+K('Dedicated',cnt(d),'one user each','info',P(d))+K('Shared',cnt(s),'frontline / shared','info',P(s));}
    if(vn==='network'){var p=function(r){return /pass/i.test(r['Health check status']);},f=function(r){return /fail/i.test(r['Health check status']);},u=function(r){return r['In use']===true||r['In use']==='Yes';};
      return K('Network connections',R.length,'','',ALL)+K('Health check passed',cnt(p),'','',P(p))+K('Health check failed',cnt(f),'needs fixing','bad',P(f))+K('In use',cnt(u),'by a policy','info',P(u));}
    var ex=function(r){var t=Date.parse(String(r.Expires||'').replace(' ','T')+'Z');return !isNaN(t)&&t-Date.now()<30*86400000;}, fl=function(r){return /fail/i.test(r.Status);};
    return K('Device images',R.length,'','',ALL)+K('Expired or expiring (30 d)',cnt(ex),'','warn',P(ex))+K('Failed',cnt(fl),'','bad',P(fl));},
  bars:function(v,R,vn){return [distBars(vn==='network'?'Health check status':vn==='images'?'Image status':'Provisioning type','',R,vn==='network'?'Health check status':vn==='images'?'Status':'Provisioning type'),
    distBars(vn==='network'?'Join type':vn==='images'?'OS status':'Region','',R,vn==='network'?'Join type':vn==='images'?'OS status':'Region')];}},
 {key:'audit',label:'Audit Log',title:'Windows 365 audit events (last 30 days)',
  hint:'Who changed what: creating or editing policies, reprovisioning, resizing, ending grace periods and more.',
  views:[['main','Audit events']],
  kpis:function(v,R){var a=distinct(R,'Actor'),ac=distinct(R,'Activity');
    var ff=function(r){return /fail/i.test(r.Result);};
    return K('Events (30 days)',R.length,'','',ALL)+K('Failed',R.filter(ff).length,'result = failure','bad',KF(ff))+K('Distinct admins',Object.keys(a).length,'click: sort by admin','info',KS('Actor',1))+K('Distinct activities',Object.keys(ac).length,'click: sort by activity','info',KS('Activity',1));},
  bars:function(v,R){return [distBars('Top activities','Click a bar to filter',R,'Activity'),distBars('Top admins','Click a bar to filter',R,'Actor')];}}
];

function buildReportTabs(){
  var nav=$('nav'), main=document.querySelector('main');
  var sep=document.createElement('span'); sep.style.cssText='width:1px;background:var(--border);margin:8px 6px'; nav.appendChild(sep);
  REPORT_TABS.forEach(function(t){
    RT[t.key]=t; RPT[t.key]={status:'idle',views:{},view:t.views[0][0],grid:null,waiters:[]};
    var b=document.createElement('button'); b.setAttribute('data-tab',t.key); b.textContent=t.label; nav.appendChild(b);
    var s=document.createElement('section'); s.className='tab'; s.id='tab-'+t.key;
    s.innerHTML='<div class="rv-banner"></div><div class="chips rv-views" style="margin-bottom:12px"></div><div class="kpis rv-kpis"></div><div class="rv-stack"></div><div class="charts rv-charts"></div>'+
      '<div class="panel"><h2>'+esc(t.title)+'</h2><div class="hint">'+esc(t.hint)+' <span class="rv-src dim"></span></div><div id="rg-'+t.key+'"></div></div>';
    main.appendChild(s);
    RPT[t.key].grid=new RGrid('rg-'+t.key,t.key);
    s.querySelector('.rv-views').addEventListener('click',function(e){var c=e.target.closest('[data-view]');if(c){RPT[t.key].view=c.getAttribute('data-view');renderReport(t.key);}});
    s.querySelector('.rv-charts').addEventListener('click',function(e){var c=e.target.closest('[data-chart="rf"]');if(!c) return;
      var p=c.getAttribute('data-key').split('|||'); RPT[t.key].grid.setFilterByCol(p[0],p.slice(1).join('|||'));});
  });
}
function loadReport(key,force,cb){
  var R=RPT[key]; if(cb) R.waiters.push(cb);
  if(R.status==='loading') return; if(R.status==='done'&&!force){flush(R);return;}
  R.status='loading'; if(CUR_RPT===key) renderReport(key);
  (function go(first){
    fetch('/api/report?key='+key+((first&&force)?'&force=1':'')).then(function(r){return r.json();}).then(function(d){
      if(d.status==='loading'){setTimeout(function(){go(false);},900);return;}
      R.status='done'; R.views=d.views||{}; R.error=d.error; R.fetched=true; renderReport(key); flush(R);
    }).catch(function(){setTimeout(function(){go(false);},1500);});
  })(true);
}
function flush(R){var w=R.waiters.splice(0);w.forEach(function(f){try{f();}catch(e){}});}
function renderReport(key){
  var t=RT[key],R=RPT[key],sec=$('tab-'+key); if(!sec) return;
  var ban=sec.querySelector('.rv-banner'),vw=sec.querySelector('.rv-views');
  vw.innerHTML=t.views.length>1?t.views.map(function(v){return '<button class="chip'+(R.view===v[0]?' on':'')+'" data-view="'+v[0]+'">'+esc(v[1])+'</button>';}).join(''):'';
  if(R.status!=='done'){ban.innerHTML='<div class="banner warn">Loading '+esc(t.label)+' from Microsoft Graph... this can take a little while.</div>';return;}
  var v=R.views[R.view]; if(!v){ban.innerHTML='<div class="banner err">'+esc(R.error||'No data returned.')+' <button class="btn" data-retry>Retry</button></div>';sec.querySelector('[data-retry]').onclick=function(){R.status='idle';loadReport(key,true);};R.grid.setData([],[],R.view);return;}
  if(t.prep) t.prep(v);
  var rows=v.rows||[];
  ban.innerHTML=v.error?'<div class="banner warn">&#9888; '+esc(v.error)+' <button class="btn alt" data-retry>Retry</button></div>':'';
  if(v.error) sec.querySelector('[data-retry]').onclick=function(){R.status='idle';loadReport(key,true);};
  sec.querySelector('.rv-src').textContent=v.source?'Source: '+v.source:'';
  KPCTX=key+'|'+R.view;
  sec.querySelector('.rv-kpis').innerHTML=(rows.length||!v.error)?t.kpis(v,rows,R.view):'';
  sec.querySelector('.rv-stack').innerHTML=t.stack&&rows.length?t.stack(v,rows):'';
  sec.querySelector('.rv-charts').innerHTML=rows.length?t.bars(v,rows,R.view).join(''):'';
  R.grid.setData(v.cols||[],rows,R.view);
}
function openReport(key){CUR_RPT=key;var R=RPT[key];if(R.status==='idle') loadReport(key,false); else renderReport(key);}

/* chat support for report tabs */
function chatRpt(key,vn,title,sub,flt,auto,tag){
  var busy=chatAdd('bot','Loading '+esc(title)+'...');
  loadReport(key,false,function(){
    busy.remove(); var v=(RPT[key].views||{})[vn];
    if(!v||v.error||!v.rows){chatAdd('bot','That report is not available here: '+esc(v&&v.error?v.error:(RPT[key].error||'no data'))+'<div class="chat-note">Open the '+esc(RT[key].label)+' tab to retry.</div>');return;}
    if(!v.rows.length){chatAdd('bot','<b>'+esc(title)+'</b><div class="chat-note">0 rows - Microsoft returned no data for this report'+(D.rows.length?'.':', which is expected while this tenant has no Cloud PCs.')+'</div>');return;}
    var rows=v.rows.filter(flt||function(){return true;}), vc=visCols(v.cols), show=vc.slice(0,5);
    var idx=CHAT_RES.length;
    chatResult(title,sub+' - '+rows.length+' row(s)',show.map(pretty),rows.map(function(r){return show.map(function(c){return fmtV(r[c]);});}),'W365-'+tag+'_'+today(),{rg:true},null);
    var t=rptTable(v.cols,rows); CHAT_RES[idx].head=t.head; CHAT_RES[idx].rows=t.data;
    if(auto) exportTable(t.head,t.data,CHAT_RES[idx].fname,auto,{rg:true});
  });
}
function chatReportKind(k,auto){
  if(k==='rconn') return chatRpt('conn','main','Poor connection quality','Round trip over 200 ms or sign-in over 60 s',function(r){var a=parseFloat(r[colOf(Object.keys(r),/RoundTrip/i)]),b=parseFloat(r[colOf(Object.keys(r),/SignIn.*(Sec|Time)|RemoteSignIn/i)]);return a>200||b>60;},auto,'PoorConnection');
  if(k==='rhealth') return chatRpt('health','main','Inaccessible Cloud PCs','Health checks failed or repeated connection failures',null,auto,'Inaccessible');
  if(k==='rusage') return chatRpt('usage','main','Right-sizing candidates','Everything not rightsized',function(r){var c=colOf(Object.keys(r),/Insight|Category/i);return stateGrade(r[c])!==1;},auto,'RightSizing');
  if(k==='ractions') return chatRpt('actions','device','Failed or review-required actions','Last 90 days',function(r){var c=colOf(Object.keys(r),/ActionState|State|Status/i);var a=actClass(r[c]);return a==='Failed'||a==='Review required';},auto,'FailedActions');
  if(k==='rbulk') return chatRpt('actions','bulk','Bulk action batches','Last 90 days',null,auto,'BulkActions');
  if(k==='rlic') return chatRpt('lic','main','Frontline licence usage','Owned vs claimed',null,auto,'FrontlineLicences');
  if(k==='rapps') return chatRpt('apps','main','Cloud Apps','Apps published from Cloud PCs',null,auto,'CloudApps');
  if(k==='rdr') return chatRpt('dr','main','Disaster recovery status','Cross-region DR',null,auto,'DisasterRecovery');
  if(k==='raudit') return chatRpt('audit','main','Recent admin changes','Last 30 days',null,auto,'AuditLog');
}


/* ---------- API check ---------- */
var PROBE=null;
function codePill(c){ if(c==null) return '<span class="dim">-</span>'; var cls=(c===200||c===400)?'ok':c===403?'bad':'grey'; return '<span class="pill '+cls+'">'+(c||'error')+'</span>'; }
function renderProbe(){
  var el=$('probeBody'); if(!PROBE||PROBE.status!=='done'){ el.innerHTML='<span class="dim">Checking... ('+(PROBE?PROBE.status:'starting')+')</span>'; return; }
  var lv={ok:'ok',info:'info',warn:'warn',bad:'bad'};
  el.innerHTML='<table><thead><tr><th>Report / resource</th><th>Old /reports/</th><th>New /report/</th><th>Result</th></tr></thead><tbody>'+PROBE.rows.map(function(r){
    return '<tr><td><b>'+esc(r.name)+'</b><div class="dim" style="font-size:11.5px">'+esc(r.method)+'</div></td><td>'+(r.kind==='report'?codePill(r.old):'<span class="dim">n/a</span>')+'</td><td>'+codePill(r.new)+'</td><td><span class="pill '+lv[r.level]+'">'+esc(r.note)+'</span></td></tr>';}).join('')+
    '</tbody></table><div class="dim" style="margin-top:8px;font-size:12px">Checked '+esc(PROBE.when||'')+'. Share this table if a tab shows "report not available".</div>';
}
function probeBadge(){
  var n=PROBE&&PROBE.rows?PROBE.rows.filter(function(r){return r.level==='warn'||r.level==='bad'||r.level==='info';}).length:0;
  $('probeBadge').textContent=n?String(n):'';
}
function pollProbe(){
  fetch('/api/probe').then(function(r){return r.json();}).then(function(d){PROBE=d;probeBadge();if($('probeModal').style.display!=='none') renderProbe();
    if(d.status!=='done') setTimeout(pollProbe,1500);}).catch(function(){setTimeout(pollProbe,3000);});
}

/* ---------- shell ---------- */
function switchTab(t){
  Array.prototype.forEach.call(document.querySelectorAll('#nav button'),function(b){b.classList.toggle('on',b.getAttribute('data-tab')===t);});
  Array.prototype.forEach.call(document.querySelectorAll('.tab'),function(s){s.classList.toggle('on',s.id==='tab-'+t);});
  if(RT[t]) openReport(t); else CUR_RPT=null;
}
function renderAll(){
  $('graceBadge').textContent=D.rows.filter(function(r){return r.status==='inGracePeriod';}).length;
  ['ov','all','nu','gr'].forEach(function(k){grids[k].syncOptions();});
  renderOverview(); nuChips(); ['ov','all','nu','gr'].forEach(function(k){grids[k].update();});
  var b=''; if(D.warning) b='<div class="banner warn">&#9888; '+esc(D.warning)+'</div>'; $('banner').innerHTML=b;
  $('refreshed').textContent=D.refreshed?'Updated '+D.refreshed:'';
  $('demoPill').innerHTML=D.demo?'<span class="demo-pill">DEMO DATA</span>':'';
}
function poll(){
  fetch('/api/progress').then(function(r){return r.json();}).then(function(p){
    $('lfill').style.width=p.pct+'%'; $('lmsg').textContent=p.msg;
    if(!p.done){setTimeout(poll,700);return;}
    fetch('/api/data').then(function(r){return r.json();}).then(function(d){
      if(d.error){ $('lerr').style.display='block';$('lerr').innerHTML='<div class="banner err">'+esc(d.error)+'</div><button class="btn" id="retry">Retry</button>';
        $('retry').onclick=function(){$('lerr').style.display='none';doRefresh();}; return; }
      D.ready=true;D.rows=d.rows;D.warning=d.warning;D.refreshed=d.refreshed;D.demo=d.demo;
      renderAll(); $('loader').style.display='none'; if(!PROBE||PROBE.status!=='done') setTimeout(pollProbe,1500);
      if(CUR_RPT&&$('tab-'+CUR_RPT).classList.contains('on')) openReport(CUR_RPT);
    });
  }).catch(function(){setTimeout(poll,1500);});
}
function doRefresh(){
  Object.keys(RPT).forEach(function(k){RPT[k].status='idle';RPT[k].views={};});
  $('loader').style.display='block';$('lfill').style.width='2%';$('lmsg').textContent='Refreshing...';
  fetch('/api/refresh',{method:'POST'}).then(function(){setTimeout(poll,500);});
}
(function init(){
  try{var th=localStorage.getItem('w365-theme');if(th)document.documentElement.setAttribute('data-theme',th);}catch(e){}
  buildGrids(); buildReportTabs(); initChat();
  $('nav').addEventListener('click',function(e){var b=e.target.closest('button');if(b)switchTab(b.getAttribute('data-tab'));});
  $('btnRefresh').onclick=doRefresh;
  $('btnProbe').onclick=function(){$('probeModal').style.display='flex';renderProbe();};
  $('probeClose').onclick=function(){$('probeModal').style.display='none';};
  $('probeRun').onclick=function(){PROBE={status:'running',rows:[]};renderProbe();fetch('/api/probe',{method:'POST'}).then(function(){setTimeout(pollProbe,800);});};
  $('probeModal').addEventListener('click',function(e){if(e.target.id==='probeModal') $('probeModal').style.display='none';});
  $('btnTheme').onclick=function(){var d=document.documentElement.getAttribute('data-theme')==='dark'?'light':'dark';document.documentElement.setAttribute('data-theme',d);try{localStorage.setItem('w365-theme',d);}catch(e){}};
  $('kpis').addEventListener('click',function(e){var b=e.target.closest('button[data-kpi]');if(!b)return;grids.ov.setFilter('quick',b.getAttribute('data-kpi'));$('gridOv').scrollIntoView({behavior:'smooth',block:'start'});});
  $('charts').addEventListener('click',function(e){var b=e.target.closest('[data-chart]');if(!b)return;
    var f=b.getAttribute('data-chart'),k=b.getAttribute('data-key');grids.all.reset();grids.all.setFilter(f,k);switchTab('cpcs');});
  $('nuChips').addEventListener('click',function(e){var b=e.target.closest('[data-nu]');if(b)setNU(b.getAttribute('data-nu'));});
  $('nuChips').addEventListener('change',function(e){if(e.target.id==='nuCustom'&&e.target.value)setNU(e.target.value);});
  poll();
})();
</script>
</body>
</html>
'''


if __name__ == "__main__":
    configure_auth()
    print("")
    print("=================================================")
    print(f"  Windows 365 Cloud PC Dashboard v{APP_VERSION}")
    print(f"  Created by {APP_AUTHOR}")
    print("=================================================")
    print(f"  Starting server on http://localhost:{PORT}  (this machine only)")
    print("  Press Ctrl+C to stop.\n")

    _set_progress(2, "Starting...")
    threading.Thread(target=fetch_all_data, daemon=True).start()

    def open_browser():
        got = _AUTH_DONE.wait(timeout=300) if AUTH_METHOD != "3" else True
        time.sleep(1.0 if got else 0)
        webbrowser.open(f"http://localhost:{PORT}")
    threading.Thread(target=open_browser, daemon=True).start()

    server = _DashServer(("127.0.0.1", PORT), Handler)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n  Shutting down. Goodbye.")
        os._exit(0)
