#!/usr/bin/env python3
"""An OAuth mail account in goa-daemon, against a fake authorization server.

Runs goa-daemon from the build tree on a private session bus with a private
home directory and keyring, and adds accounts with Manager.AddAccount as the
dialog does after a sign-in. The sign-in itself has no test here: the
protocol is covered by test-mail-oauth.c, and the dialog needs GTK.

Usage: test-mail-oauth-daemon.py GOA_DAEMON
Exits with 77 (skipped) when dbus-run-session, gdbus or gnome-keyring-daemon
is not installed.
"""

import concurrent.futures
import http.server
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse

TOOLS = ("dbus-run-session", "gdbus", "gnome-keyring-daemon")
BUS_NAME = "org.gnome.OnlineAccounts"
MANAGER = "/org/gnome/OnlineAccounts/Manager"
ADDRESS = "alice@example.org"
CLIENT_ID = "client-1"
NOT_AUTHORIZED = "org.gnome.OnlineAccounts.Error.NotAuthorized"


class FakeServer(http.server.ThreadingHTTPServer):
    """The token and revocation endpoints. Each refresh token works once."""

    daemon_threads = True
    block_on_close = False

    def __init__(self):
        self.lock = threading.Lock()
        self.release = threading.Event()
        self.hang = False
        self.hold = None        # a path whose answers wait for release
        self.delay = 0
        self.expires_in = 3600
        self.before_answer = None
        self.serial = 0
        self.refresh_token = "s3cret-refresh-0"
        self.requests = []      # (path, form), in order
        self.revoked = []
        super().__init__(("127.0.0.1", 0), Handler)

    @property
    def url(self):
        return f"http://127.0.0.1:{self.server_port}"

    def paths(self):
        return [path for path, _ in self.requests]

    def token(self, form):
        if (form.get("grant_type") != "refresh_token" or form.get("client_id") != CLIENT_ID
                or form.get("refresh_token") != self.refresh_token):
            return 400, {"error": "invalid_grant"}
        self.serial += 1
        self.refresh_token = f"s3cret-refresh-{self.serial}"
        return 200, {"access_token": f"s3cret-access-{self.serial}", "token_type": "Bearer",
                     "expires_in": self.expires_in, "refresh_token": self.refresh_token,
                     "scope": "urn:ietf:params:oauth:scope:mail"}

    def revoke(self, form):
        self.revoked.append(form.get("token"))
        if form.get("token") == self.refresh_token:
            self.refresh_token = None
        return 200, {}


class Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        server = self.server
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        form = dict(urllib.parse.parse_qsl(body))
        with server.lock:
            server.requests.append((self.path, form))
            if not server.hang:
                status, answer = {"/token": server.token, "/revoke": server.revoke}[self.path](form)
        if server.hang:
            server.release.wait(60)
            self.close_connection = True
            return
        time.sleep(server.delay)
        if self.path == server.hold:
            server.release.wait(60)
        if server.before_answer:
            server.before_answer()
        payload = json.dumps(answer).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):
        pass


def gdbus(path, method, *args):
    return subprocess.run(
        ["gdbus", "call", "--session", "--timeout", "25", "--dest", BUS_NAME,
         "--object-path", path, "--method", method, *args],
        capture_output=True, text=True)


def call(path, method, *args):
    result = gdbus(path, method, *args)
    if result.returncode != 0:
        raise AssertionError(f"{method} failed: {result.stderr}")
    return result.stdout


def config_path():
    return os.path.join(os.environ["XDG_CONFIG_HOME"], "goa-1.0", "accounts.conf")


def read_config():
    with open(config_path()) as f:
        return f.read()


class MailOAuthDaemonTest(unittest.TestCase):
    def setUp(self):
        self.log = tempfile.TemporaryFile("w+")
        self.addCleanup(self.log.close)
        self.server = FakeServer()
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.stop_server)
        self.start_daemon()
        self.addCleanup(self.stop_daemon)

    def tearDown(self):
        # In every test: tokens are in the keyring and nowhere else.
        self.assertNotIn("s3cret", self.read_log())
        self.assertNotIn("s3cret", read_config())

    def start_daemon(self):
        env = dict(os.environ, G_MESSAGES_DEBUG="all", GIO_USE_PROXY_RESOLVER="dummy")
        self.daemon = subprocess.Popen([DAEMON, "--replace"], env=env,
                                       stdout=self.log, stderr=subprocess.STDOUT)
        subprocess.run(["gdbus", "wait", "--session", "--timeout", "20", BUS_NAME], check=True)

    def stop_daemon(self):
        self.daemon.terminate()
        self.daemon.wait()

    def stop_server(self):
        self.server.release.set()
        self.server.shutdown()
        self.server.server_close()

    def read_log(self):
        self.log.seek(0)
        return self.log.read()

    def add_account(self, expired=True, **details):
        """What the dialog sends after a sign-in; None leaves a detail out."""
        expires_at = int((time.time() + (-60 if expired else 3600)) * 1_000_000)
        credentials = (f"{{'access_token': <'s3cret-access-0'>, 'refresh_token': <'s3cret-refresh-0'>, "
                       f"'access_token_expires_at': <int64 {expires_at}>, "
                       f"'access_token_lifetime': <int64 3600>}}")
        details = {
            "Issuer": self.server.url,
            "TokenEndpoint": f"{self.server.url}/token",
            "RevocationEndpoint": f"{self.server.url}/revoke",
            "Scope": "urn:ietf:params:oauth:scope:mail",
            "ClientId": CLIENT_ID,
            "ImapHost": "imap.example.org",
            "SmtpHost": "smtp.example.org",
            "MailEnabled": "true",
        } | details
        details = {key: value for key, value in details.items() if value is not None}
        out = call(MANAGER, f"{BUS_NAME}.Manager.AddAccount", "mail_oauth", ADDRESS, ADDRESS,
                   credentials, str(details))
        return re.search(r"'(/[^']+)'", out).group(1)

    def get_access_token(self, account):
        out = call(account, f"{BUS_NAME}.OAuth2Based.GetAccessToken")
        token, expires_in = re.fullmatch(r"\('([^']+)', (\d+)\)\n", out).groups()
        return token, int(expires_in)

    def get_access_token_error(self, account):
        result = gdbus(account, f"{BUS_NAME}.OAuth2Based.GetAccessToken")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.stdout, "")
        self.assertNotIn("s3cret", result.stderr)
        return result.stderr

    def properties(self, account, interface):
        out = call(account, "org.freedesktop.DBus.Properties.GetAll", f"{BUS_NAME}.{interface}")
        return dict(re.findall(r"'(\w+)': <'?([^'>]*)'?>", out))

    def has_mail(self, account):
        return self.has_interface(account, "Mail")

    def has_interface(self, account, interface):
        name = {"Mail": "EmailAddress"}.get(interface, "Uri")
        return gdbus(account, "org.freedesktop.DBus.Properties.Get",
                     f"{BUS_NAME}.{interface}", name).returncode == 0

    def set_disabled(self, account, feature, disabled):
        call(account, "org.freedesktop.DBus.Properties.Set", f"{BUS_NAME}.Account",
             f"{feature}Disabled", f"<{str(disabled).lower()}>")
        self.wait_until(lambda: f"{feature}Enabled={str(not disabled).lower()}\n" in read_config())

    def remove_account(self, account):
        call(account, f"{BUS_NAME}.Account.Remove")
        self.assertNotIn(account.rsplit("/", 1)[1], read_config())
        objects = call("/org/gnome/OnlineAccounts",
                       "org.freedesktop.DBus.ObjectManager.GetManagedObjects")
        self.assertNotIn(account, objects)
        return self.read_log()

    def wait_until(self, condition):
        deadline = time.monotonic() + 10
        while not condition() and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertTrue(condition())

    def keyring_items(self, account):
        """What the keyring has for the account, locked or not."""
        key = f"mail_oauth:gen0:{account.rsplit('/', 1)[1]}"
        result = subprocess.run(
            ["gdbus", "call", "--session", "--dest", "org.freedesktop.secrets",
             "--object-path", "/org/freedesktop/secrets",
             "--method", "org.freedesktop.Secret.Service.SearchItems",
             str({"goa-identity": key})],
            capture_output=True, text=True, check=True)
        return re.findall(r"'(/[^']+)'", result.stdout)

    # ------------------------------------------------------------------

    def test_properties(self):
        account = self.add_account(expired=False)
        mail = self.properties(account, "Mail")
        expected = {
            "EmailAddress": ADDRESS, "Name": ADDRESS,
            "ImapSupported": "true", "ImapHost": "imap.example.org", "ImapUserName": ADDRESS,
            "ImapUseSsl": "true", "ImapUseTls": "false", "ImapAcceptSslErrors": "false",
            "SmtpSupported": "true", "SmtpHost": "smtp.example.org", "SmtpUserName": ADDRESS,
            "SmtpUseSsl": "true", "SmtpUseTls": "false", "SmtpAcceptSslErrors": "false",
            "SmtpUseAuth": "true", "SmtpAuthXoauth2": "true",
        }
        self.assertEqual({key: mail.get(key) for key in expected}, expected)

        oauth2 = self.properties(account, "OAuth2Based")
        self.assertEqual((oauth2["ClientId"], oauth2["ClientSecret"]), (CLIENT_ID, ""))
        self.assertEqual(self.properties(account, "Account")["ProviderType"], "mail_oauth")

    def test_mail_switch(self):
        account = self.add_account(expired=False)
        self.assertTrue(self.has_mail(account))
        for disabled in (True, False):
            call(account, "org.freedesktop.DBus.Properties.Set", f"{BUS_NAME}.Account",
                 "MailDisabled", f"<{str(disabled).lower()}>")
            deadline = time.monotonic() + 10
            while self.has_mail(account) == disabled and time.monotonic() < deadline:
                time.sleep(0.1)
            self.assertEqual(self.has_mail(account), not disabled)
            self.assertIn(f"MailEnabled={str(not disabled).lower()}\n", read_config())

    def test_calendar_and_contacts(self):
        uris = {"Calendar": "https://dav.example.org/cal/", "Contacts": "https://dav.example.org:8443/card"}
        account = self.add_account(expired=False, CalDavUri=uris["Calendar"], CardDavUri=uris["Contacts"],
                                   CalendarEnabled="true", ContactsEnabled="true")
        for feature, uri in uris.items():
            with self.subTest(feature=feature):
                self.assertEqual(self.properties(account, feature),
                                 {"Uri": uri, "AcceptSslErrors": "false"})
                self.assertEqual(self.properties(account, "Account")[f"{feature}Disabled"], "false")

    def test_calendar_and_contacts_switches(self):
        account = self.add_account(expired=False, CalDavUri="https://dav.example.org/cal",
                                   CardDavUri="https://dav.example.org/card",
                                   CalendarEnabled="true", ContactsEnabled="true")
        for feature, other in (("Calendar", "Contacts"), ("Contacts", "Calendar")):
            for disabled in (True, False):
                with self.subTest(feature=feature, disabled=disabled):
                    self.set_disabled(account, feature, disabled)
                    self.wait_until(lambda: self.has_interface(account, feature) != disabled)
                    self.assertTrue(self.has_interface(account, other))
                    self.assertTrue(self.has_mail(account))

    def assert_never_exported(self, account, feature):
        self.assertFalse(self.has_interface(account, feature))
        self.assertEqual(self.properties(account, "Account")[f"{feature}Disabled"], "true")
        self.set_disabled(account, feature, False)
        # Mail goes away and comes back, so the daemon has read the file.
        for disabled in (True, False):
            self.set_disabled(account, "Mail", disabled)
            self.wait_until(lambda: self.has_mail(account) != disabled)
        self.assertFalse(self.has_interface(account, feature))

    def test_no_interface_without_an_address(self):
        account = self.add_account(expired=False, CalDavUri="https://dav.example.org/cal",
                                   CalendarEnabled="true", ContactsEnabled="false")
        self.assertTrue(self.has_interface(account, "Calendar"))
        self.assert_never_exported(account, "Contacts")

    def test_no_interface_for_an_unsafe_address(self):
        # The issuer is https, so not even loopback http will do.
        for uri in ("http://dav.example.org/", "http://127.0.0.1:8080/", "https://alice@dav.example.org/",
                    "https://dav.example.org/dav/..%2fx", "file:///etc/passwd", "dav.example.org", ""):
            with self.subTest(uri=uri):
                account = self.add_account(expired=False, Issuer="https://auth.example.org",
                                           TokenEndpoint="https://auth.example.org/token",
                                           RevocationEndpoint="", CalDavUri=uri, CardDavUri=uri,
                                           CalendarEnabled="true", ContactsEnabled="true")
                self.assertTrue(self.has_mail(account))
                self.assert_never_exported(account, "Calendar")
                self.assertFalse(self.has_interface(account, "Contacts"))
                self.remove_account(account)

    def test_fresh_token_is_not_refreshed(self):
        account = self.add_account(expired=False)
        token, expires_in = self.get_access_token(account)
        self.assertEqual(token, "s3cret-access-0")
        self.assertGreater(expires_in, 3000)
        call(account, f"{BUS_NAME}.Account.EnsureCredentials")
        self.assertEqual(self.server.requests, [])

    def test_refresh_uses_the_rotated_token(self):
        self.server.expires_in = 1      # so every call refreshes
        account = self.add_account()
        tokens = [self.get_access_token(account)[0] for _ in range(2)]
        self.stop_daemon()
        self.start_daemon()
        tokens.append(self.get_access_token(account)[0])

        # The daemon may have refreshed on its own too. The server takes a
        # refresh token once, so an old one would have failed.
        self.assertEqual(len(set(tokens)), 3)
        self.assertNotIn("s3cret-access-0", tokens)
        self.assertEqual([form["refresh_token"] for _, form in self.server.requests],
                         [f"s3cret-refresh-{i}" for i in range(len(self.server.requests))])

    def test_one_refresh_at_a_time(self):
        self.server.delay = 1
        account = self.add_account()
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            tokens = list(pool.map(self.get_access_token, [account] * 4))
        self.assertEqual({token for token, _ in tokens}, {"s3cret-access-1"})
        self.assertEqual(self.server.paths(), ["/token"])

    def test_invalid_grant_asks_for_a_new_sign_in(self):
        account = self.add_account()
        self.server.refresh_token = None
        self.assertIn(NOT_AUTHORIZED, self.get_access_token_error(account))
        result = gdbus(account, f"{BUS_NAME}.Account.EnsureCredentials")
        self.assertIn(NOT_AUTHORIZED, result.stderr)
        self.assertEqual(self.properties(account, "Account")["AttentionNeeded"], "true")

    def test_network_error_does_not(self):
        with FakeServer() as closed:
            url = closed.url
        account = self.add_account(Issuer=url, TokenEndpoint=f"{url}/token")
        self.assertNotIn(NOT_AUTHORIZED, self.get_access_token_error(account))
        result = gdbus(account, f"{BUS_NAME}.Account.EnsureCredentials")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.properties(account, "Account")["AttentionNeeded"], "false")

    @unittest.skipIf(os.geteuid() == 0, "root can write to a read-only directory")
    def test_rotated_token_that_cannot_be_stored(self):
        # The caller gets no access token, and the daemon keeps the refresh
        # token: the one in the keyring is dead.
        account = self.fail_to_store()
        self.assertEqual(self.get_access_token(account)[0], "s3cret-access-2")
        self.assertEqual([form["refresh_token"] for _, form in self.server.requests],
                         ["s3cret-refresh-0", "s3cret-refresh-1"])
        self.remove_account(account)
        self.assertEqual(self.server.revoked, ["s3cret-refresh-2"])

    @unittest.skipIf(os.geteuid() == 0, "root can write to a read-only directory")
    def test_remove_revokes_a_token_that_was_not_stored(self):
        self.remove_account(self.fail_to_store())
        self.assertEqual(self.server.revoked, ["s3cret-refresh-1"])
        self.assertIsNone(self.server.refresh_token)

    def fail_to_store(self):
        keyrings = os.path.join(os.environ["XDG_DATA_HOME"], "keyrings")
        account = self.add_account()
        self.server.before_answer = lambda: os.chmod(keyrings, 0o500)
        try:
            error = self.get_access_token_error(account)
        finally:
            self.server.before_answer = None
            os.chmod(keyrings, 0o700)
        self.assertEqual(self.server.paths(), ["/token"])
        self.assertIn("store credentials", error)
        self.assertNotIn(NOT_AUTHORIZED, error)
        return account

    def test_unsafe_endpoints_get_no_token(self):
        # http, even on the loopback interface, needs a loopback http issuer.
        account = self.add_account(Issuer="https://auth.example.org")
        self.assertIn("no secure address", self.get_access_token_error(account))
        log = self.remove_account(account)
        self.assertRegex(log, "WARNING.*no secure address")
        self.assertEqual(self.server.requests, [])

    def test_remove_revokes_the_refresh_token(self):
        account = self.add_account()
        self.get_access_token(account)
        log = self.remove_account(account)
        self.assertEqual(self.server.revoked, ["s3cret-refresh-1"])
        path, form = self.server.requests[-1]
        self.assertEqual((path, form["client_id"], form["token_type_hint"]),
                         ("/revoke", CLIENT_ID, "refresh_token"))
        self.assertNotRegex(log, "WARNING.*Revoking")

    def test_remove_waits_for_a_refresh(self):
        self.server.delay = 2
        account = self.add_account()
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            refresh = pool.submit(gdbus, account, f"{BUS_NAME}.OAuth2Based.GetAccessToken")
            self.wait_until(lambda: self.server.requests)
            self.remove_account(account)
            refresh.result()
        self.assertEqual(self.server.revoked, ["s3cret-refresh-1"])

    def remove_during_a_stuck_refresh(self, let_go):
        """Removes the account while the refresh waits for its answer for
        longer than Remove does, then lets the refresh go on."""
        account = self.add_account()
        self.assertEqual(len(self.keyring_items(account)), 1)
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            refresh = pool.submit(gdbus, account, f"{BUS_NAME}.OAuth2Based.GetAccessToken")
            self.wait_until(lambda: self.server.requests)
            queued = pool.submit(gdbus, account, f"{BUS_NAME}.OAuth2Based.GetAccessToken")
            started = time.monotonic()
            self.remove_account(account)
            self.assertLess(time.monotonic() - started, 20)
            # Not the token in the keyring: the server may have replaced it.
            self.assertEqual(self.server.paths(), ["/token"])
            let_go()
            for result in (refresh.result(), queued.result()):
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("s3cret", result.stdout + result.stderr)
        self.wait_until(lambda: self.server.revoked)
        self.assertEqual(self.server.paths(), ["/token", "/revoke"])
        self.assertEqual(self.keyring_items(account), [])

    def test_remove_does_not_wait_for_a_stuck_refresh(self):
        # The server has replaced the token, and its answer comes late.
        self.server.hold = "/token"
        self.remove_during_a_stuck_refresh(self.server.release.set)
        self.assertEqual(self.server.revoked, ["s3cret-refresh-1"])
        self.assertIsNone(self.server.refresh_token)

    def test_remove_during_a_refresh_that_fails(self):
        def drop_the_request():
            self.server.hang = False
            self.server.release.set()

        self.server.hang = True
        self.remove_during_a_stuck_refresh(drop_the_request)
        self.assertEqual(self.server.revoked, ["s3cret-refresh-0"])
        self.assertIsNone(self.server.refresh_token)

    def test_remove_without_a_revocation_endpoint(self):
        for endpoint in ("", None):
            with self.subTest(endpoint=endpoint):
                log = self.remove_account(self.add_account(expired=False, RevocationEndpoint=endpoint))
                self.assertNotRegex(log, "WARNING.*Revoking")
        self.assertEqual(self.server.requests, [])

    def test_remove_when_the_server_is_down(self):
        with FakeServer() as closed:
            url = closed.url
        log = self.remove_account(self.add_account(expired=False, Issuer=url,
                                                   RevocationEndpoint=f"{url}/revoke"))
        self.assertRegex(log, "WARNING.*Revoking")

    def test_remove_when_the_server_hangs(self):
        # Remove has to return before the caller's D-Bus timeout (25 seconds).
        account = self.add_account(expired=False)
        self.server.hang = True
        started = time.monotonic()
        log = self.remove_account(account)
        self.assertLess(time.monotonic() - started, 20)
        self.assertEqual(self.server.paths(), ["/revoke"])
        self.assertRegex(log, "WARNING.*Revoking")


def run_in_private_session():
    missing = [tool for tool in TOOLS if shutil.which(tool) is None]
    if missing:
        print("SKIP: not installed: " + ", ".join(missing))
        return 77
    with tempfile.TemporaryDirectory(prefix="goa-test-") as home:
        env = dict(os.environ, GOA_TEST_PRIVATE_SESSION="1", HOME=home)
        for name in ("CONFIG", "DATA", "CACHE", "STATE"):
            env[f"XDG_{name}_HOME"] = os.path.join(home, name.lower())
            os.mkdir(env[f"XDG_{name}_HOME"])
        env["XDG_RUNTIME_DIR"] = os.path.join(home, "runtime")
        os.mkdir(env["XDG_RUNTIME_DIR"], 0o700)
        for name in ("DISPLAY", "WAYLAND_DISPLAY"):
            env.pop(name, None)
        return subprocess.run(["dbus-run-session", "--", sys.executable, __file__, DAEMON],
                              env=env).returncode


if __name__ == "__main__":
    DAEMON = os.path.abspath(sys.argv.pop(1))
    if "GOA_TEST_PRIVATE_SESSION" not in os.environ:
        sys.exit(run_in_private_session())
    keyring = subprocess.Popen(
        ["gnome-keyring-daemon", "--foreground", "--unlock", "--components=secrets"],
        stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
    keyring.stdin.write(b"test")
    keyring.stdin.close()
    try:
        subprocess.run(["gdbus", "wait", "--session", "--timeout", "20",
                        "org.freedesktop.secrets"], check=True)
        unittest.main(verbosity=2)
    finally:
        keyring.terminate()
        keyring.wait()
