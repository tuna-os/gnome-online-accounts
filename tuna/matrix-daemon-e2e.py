#!/usr/bin/env python3
"""goa-daemon end to end for the Matrix provider, against a real homeserver.

Signs in through the homeserver's OAuth 2.0 API (playing the browser on
Spindle's sign-in form), hands the tokens to a goa-daemon built from this
tree through org.gnome.OnlineAccounts.Manager.AddAccount, then checks what
apps see on D-Bus:

  1. the account carries org.gnome.OnlineAccounts.Matrix with the user id,
     homeserver, device id and account-management URL;
  2. OAuth2Based.GetAccessToken refreshes a token that has expired, the new
     token works (whoami) and is for the same device, and the rotated-out
     refresh token is dead;
  3. Account.EnsureCredentials succeeds;
  4. Account.Remove revokes the device's token on the server.

Run inside a session bus with an unlocked keyring (tuna/run-matrix-daemon-e2e.sh).
Environment: GOA_BUILD (build dir), GOA_MATRIX_TEST_SERVER/_USER/_PASSWORD.
"""
import base64, hashlib, json, os, re, secrets, subprocess, sys, time, urllib.error, urllib.parse, urllib.request

SERVER = os.environ["GOA_MATRIX_TEST_SERVER"].rstrip("/")
USER = os.environ["GOA_MATRIX_TEST_USER"]
PASSWORD = os.environ["GOA_MATRIX_TEST_PASSWORD"]
BUILD = os.environ.get("GOA_BUILD", "/b")
REGISTERED = "http://127.0.0.1/callback"   # the spec: loopback is registered without a port
REDIRECT = "http://127.0.0.1:9/callback"    # any port then works (RFC 8252 §7.3); never connected to


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


opener = urllib.request.build_opener(NoRedirect)


def http(method, url, data=None, headers=None, form=False):
    body = None
    headers = dict(headers or {})
    if data is not None:
        if form:
            body = urllib.parse.urlencode(data).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        else:
            body = json.dumps(data).encode()
            headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        response = opener.open(request)
        return response.status, response.headers, response.read()
    except urllib.error.HTTPError as error:
        return error.code, error.headers, error.read()


def b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def whoami(token):
    status, _, body = http("GET", SERVER + "/_matrix/client/v3/account/whoami",
                           headers={"Authorization": "Bearer " + token})
    return status, (json.loads(body) if body else {})


def sign_in():
    status, _, body = http("GET", SERVER + "/_matrix/client/v1/auth_metadata")
    assert status == 200, status
    meta = json.loads(body)
    status, _, body = http("POST", meta["registration_endpoint"], {
        "client_name": "GNOME Online Accounts", "client_uri": "https://tunaos.org/accounts",
        "application_type": "native", "token_endpoint_auth_method": "none",
        "redirect_uris": [REGISTERED], "response_types": ["code"],
        "grant_types": ["authorization_code", "refresh_token"]})
    assert status in (200, 201), body
    client_id = json.loads(body)["client_id"]
    device = "TUNA" + secrets.token_hex(6).upper()
    verifier = b64url(secrets.token_bytes(32))
    challenge = b64url(hashlib.sha256(verifier.encode()).digest())
    state = b64url(secrets.token_bytes(16))
    params = {"response_type": "code", "response_mode": "query", "client_id": client_id,
              "redirect_uri": REDIRECT, "scope": "urn:matrix:client:api:* urn:matrix:client:device:" + device,
              "state": state, "code_challenge": challenge, "code_challenge_method": "S256"}
    status, _, _ = http("GET", meta["authorization_endpoint"] + "?" + urllib.parse.urlencode(params))
    assert status == 200, status
    status, headers, _ = http("POST", meta["authorization_endpoint"],
                              dict(params, username=USER, password=PASSWORD), form=True)
    assert 300 <= status < 400, status
    query = urllib.parse.parse_qs(urllib.parse.urlparse(headers["Location"]).query)
    assert query["state"] == [state]
    status, _, body = http("POST", meta["token_endpoint"], {
        "grant_type": "authorization_code", "code": query["code"][0], "redirect_uri": REDIRECT,
        "client_id": client_id, "code_verifier": verifier}, form=True)
    assert status == 200, body
    return meta, client_id, device, json.loads(body)


def gdbus(*args):
    out = subprocess.run(["gdbus", "call", "--session", "--dest", "org.gnome.OnlineAccounts", *args],
                         check=True, capture_output=True, text=True).stdout.strip()
    return out


def check(condition, message):
    print(("PASS " if condition else "FAIL ") + message, flush=True)
    if not condition:
        sys.exit(1)


def main():
    env = dict(os.environ, LD_LIBRARY_PATH=f"{BUILD}/src/goabackend:{BUILD}/src/goa", G_MESSAGES_DEBUG="GoaBackend")
    daemon = subprocess.Popen([f"{BUILD}/src/daemon/goa-daemon", "--replace"], env=env,
                              stdout=open("/tmp/goa-daemon.log", "w"), stderr=subprocess.STDOUT)
    try:
        for _ in range(50):
            if subprocess.run(["gdbus", "introspect", "--session", "--dest", "org.gnome.OnlineAccounts",
                               "--object-path", "/org/gnome/OnlineAccounts"], capture_output=True).returncode == 0:
                break
            time.sleep(0.2)

        meta, client_id, device, tokens = sign_in()
        status, me = whoami(tokens["access_token"])
        user_id = me["user_id"]
        check(status == 200 and me["device_id"] == device, f"signed in {user_id} as device {device}")

        # Hand goa-daemon a token that has already expired, so the first
        # GetAccessToken must refresh it.
        expired = int(time.time() * 1_000_000) - 1_000_000
        creds = ("{'access_token': <'%s'>, 'refresh_token': <'%s'>, 'access_token_expires_at': <int64 %d>}"
                 % (tokens["access_token"], tokens["refresh_token"], expired))
        details = "{" + ", ".join("'%s': '%s'" % kv for kv in {
            "HomeserverUrl": SERVER, "Issuer": meta.get("issuer", ""), "TokenEndpoint": meta["token_endpoint"],
            "RevocationEndpoint": meta["revocation_endpoint"],
            "AccountManagementUrl": meta.get("account_management_uri", ""),
            "ClientId": client_id, "DeviceId": device, "ChatEnabled": "true"}.items()) + "}"
        path = gdbus("--object-path", "/org/gnome/OnlineAccounts/Manager", "--method",
                     "org.gnome.OnlineAccounts.Manager.AddAccount", "matrix", user_id, user_id, creds, details)
        path = re.search(r"objectpath '([^']+)'", path).group(1)
        print("account", path)

        props = gdbus("--object-path", path, "--method", "org.freedesktop.DBus.Properties.GetAll",
                      "org.gnome.OnlineAccounts.Matrix")
        check(f"'UserId': <'{user_id}'>" in props and f"'DeviceId': <'{device}'>" in props
              and f"'HomeserverUrl': <'{SERVER}'>" in props
              and "'AccountManagementUrl': <'" + meta.get("account_management_uri", "") + "'>" in props,
              "org.gnome.OnlineAccounts.Matrix: " + props)
        account = gdbus("--object-path", path, "--method", "org.freedesktop.DBus.Properties.Get",
                        "org.gnome.OnlineAccounts.Account", "ProviderType")
        check("'matrix'" in account, "ProviderType is matrix")
        chat = subprocess.run(["gdbus", "introspect", "--session", "--dest", "org.gnome.OnlineAccounts",
                               "--object-path", path], capture_output=True, text=True).stdout
        check("org.gnome.OnlineAccounts.Chat" in chat and "org.gnome.OnlineAccounts.OAuth2Based" in chat,
              "Chat and OAuth2Based interfaces exported")

        out = gdbus("--object-path", path, "--method", "org.gnome.OnlineAccounts.OAuth2Based.GetAccessToken")
        new_token = re.search(r"\('([^']+)', (\d+)\)", out).group(1)
        check(new_token != tokens["access_token"], "GetAccessToken refreshed the expired token")
        status, me = whoami(new_token)
        check(status == 200 and me["device_id"] == device and me["user_id"] == user_id,
              "the refreshed token works and is the same device")
        status, _, body = http("POST", meta["token_endpoint"], {
            "grant_type": "refresh_token", "refresh_token": tokens["refresh_token"], "client_id": client_id}, form=True)
        check(status == 400, "the rotated-out refresh token is dead: " + body.decode()[:120])
        again = gdbus("--object-path", path, "--method", "org.gnome.OnlineAccounts.OAuth2Based.GetAccessToken")
        check(new_token in again, "a second GetAccessToken returns the cached token")

        out = gdbus("--object-path", path, "--method", "org.gnome.OnlineAccounts.Account.EnsureCredentials")
        check(out.startswith("("), "EnsureCredentials: " + out)

        gdbus("--object-path", path, "--method", "org.gnome.OnlineAccounts.Account.Remove")
        for _ in range(50):
            status, _ = whoami(new_token)
            if status == 401:
                break
            time.sleep(0.2)
        check(status == 401, "Remove revoked the device's token on the server")
        print("ALL PASSED")
    finally:
        daemon.terminate()
        daemon.wait()


if __name__ == "__main__":
    main()
