#!/usr/bin/env python3
"""Removing a Nextcloud account deletes its app password on the server.

Runs goa-daemon from the build tree on a private session bus with a private
home directory and keyring, adds Nextcloud accounts that point at a fake
server on the loopback interface, and removes them through
org.gnome.OnlineAccounts.Account.Remove.

Usage: test-nextcloud-remove.py GOA_DAEMON
Exits with 77 (skipped) when dbus-run-session, gdbus or gnome-keyring-daemon
is not installed. The https cases also need openssl, for a certificate.
"""

import base64
import contextlib
import http.server
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest

TOOLS = ("dbus-run-session", "gdbus", "gnome-keyring-daemon")
BUS_NAME = "org.gnome.OnlineAccounts"
MANAGER = "/org/gnome/OnlineAccounts/Manager"
APP_PASSWORD_PATH = "/ocs/v2.php/core/apppassword"
USER = "alice"
PASSWORD = "s3cret-App-Passw0rd"
BASIC = base64.b64encode(f"{USER}:{PASSWORD}".encode()).decode()


class FakeNextcloud(http.server.ThreadingHTTPServer):
    """Records DELETE requests and answers them with `status`.

    `deletes` has the requests that carried the account's credentials, and
    `anonymous` those that did not. With a `location`, every request is
    redirected there, as a web server in front of Nextcloud does.

    Like Nextcloud's OCS API, a 401 carries no WWW-Authenticate challenge, so
    a client has to send its credentials without being asked.
    """

    daemon_threads = True
    block_on_close = False

    def __init__(self, status=200, location=None, hang=False, tls=False):
        self.status, self.location, self.hang = status, location, hang
        self.scheme = "https" if tls else "http"
        self.deletes = []
        self.anonymous = []
        self.release = threading.Event()
        super().__init__(("127.0.0.1", 0), Handler)
        if tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(certificate())
            self.socket = context.wrap_socket(self.socket, server_side=True)

    @property
    def url(self):
        return f"{self.scheme}://127.0.0.1:{self.server_port}"


class Handler(http.server.BaseHTTPRequestHandler):
    def do_DELETE(self):
        authorization = self.headers.get("Authorization")
        requests = self.server.anonymous if authorization is None else self.server.deletes
        requests.append((self.path, dict(self.headers)))
        if self.server.hang:
            self.server.release.wait(60)
            self.close_connection = True
            return
        if self.server.location or authorization == f"Basic {BASIC}":
            self.send_response(self.server.status)
        else:
            self.send_response(401)
        if self.server.location:
            self.send_header("Location", self.server.location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_OPTIONS(self):
        self.send_response(200)
        self.send_header("DAV", "1, calendar-access, addressbook")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


def certificate():
    """A self-signed certificate and its key, made once per run."""
    path = os.path.join(os.environ["HOME"], "server.pem")
    if not os.path.exists(path):
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
             "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
             "-keyout", path, "-out", path + ".crt"], check=True, capture_output=True)
        with open(path, "a") as pem, open(path + ".crt") as crt:
            pem.write(crt.read())
    return path


@contextlib.contextmanager
def fake_nextcloud(**kwargs):
    server = FakeNextcloud(**kwargs)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server
    finally:
        server.release.set()
        server.shutdown()
        server.server_close()


def gdbus(path, method, *args):
    result = subprocess.run(
        ["gdbus", "call", "--session", "--timeout", "25", "--dest", BUS_NAME,
         "--object-path", path, "--method", f"{BUS_NAME}.{method}", *args],
        capture_output=True, text=True)
    if result.returncode != 0:
        raise AssertionError(f"{method} failed: {result.stderr}")
    return result.stdout


needs_openssl = unittest.skipUnless(shutil.which("openssl"), "openssl is not installed")


class NextcloudRemoveTest(unittest.TestCase):
    def setUp(self):
        self.log = tempfile.TemporaryFile("w+")
        self.addCleanup(self.log.close)
        self.start_daemon()
        self.addCleanup(self.stop_daemon)

    def start_daemon(self):
        env = dict(os.environ, G_MESSAGES_DEBUG="all", GIO_USE_PROXY_RESOLVER="dummy")
        self.daemon = subprocess.Popen([DAEMON, "--replace"], env=env,
                                       stdout=self.log, stderr=subprocess.STDOUT)
        subprocess.run(["gdbus", "wait", "--session", "--timeout", "20", BUS_NAME], check=True)

    def stop_daemon(self):
        self.daemon.terminate()
        self.daemon.wait()

    def add_account(self, base, accept_ssl_errors=False, **extra):
        details = {
            "Uri": f"{base}/remote.php/webdav",
            "FilesEnabled": "true",
            "CalDavUri": f"{base}/remote.php/dav",
            "CalendarEnabled": "true",
            "CardDavUri": f"{base}/remote.php/dav",
            "ContactsEnabled": "true",
            "AcceptSslErrors": "true" if accept_ssl_errors else "false",
        } | extra
        out = gdbus(MANAGER, "Manager.AddAccount", "owncloud", USER, f"{USER}@127.0.0.1",
                    f"{{'password': <'{PASSWORD}'>}}", str(details))
        return re.search(r"'(/[^']+)'", out).group(1)

    def remove_account(self, base, accept_ssl_errors=False):
        """Add an account, remove it, and return what the daemon logged."""
        account = self.add_account(base, accept_ssl_errors)
        account_id = account.rsplit("/", 1)[1]
        conf = os.path.join(os.environ["XDG_CONFIG_HOME"], "goa-1.0", "accounts.conf")
        with open(conf) as f:
            self.assertIn(account_id, f.read())

        gdbus(account, "Account.Remove")

        with open(conf) as f:
            self.assertNotIn(account_id, f.read())
        objects = gdbus_managed_objects()
        self.assertNotIn(account, objects)

        self.log.seek(0)
        log = self.log.read()
        self.assertNotIn(PASSWORD, log)
        self.assertNotIn(BASIC, log)
        return log

    def group_of(self, account):
        result = subprocess.run(
            ["gdbus", "call", "--session", "--dest", BUS_NAME, "--object-path", account,
             "--method", "org.freedesktop.DBus.Properties.Get", f"{BUS_NAME}.Account", "Group"],
            check=True, capture_output=True, text=True)
        return re.fullmatch(r"\(<'(.*)'>,\)\n", result.stdout).group(1)

    def test_group_is_exposed_and_kept_across_a_restart(self):
        with fake_nextcloud() as server:
            member = self.add_account(server.url, Group="alice@example.org")
            other = self.add_account(server.url)
        self.assertEqual(self.group_of(member), "alice@example.org")
        self.assertEqual(self.group_of(other), "")
        self.stop_daemon()
        self.start_daemon()
        self.assertEqual(self.group_of(member), "alice@example.org")
        self.assertEqual(self.group_of(other), "")

    def test_member_whose_revocation_fails_is_removed(self):
        with fake_nextcloud(status=503) as server:
            member = self.add_account(server.url, Group="alice@example.org")
            other = self.add_account(server.url, Group="alice@example.org")
            gdbus(member, "Account.Remove")
        self.assertEqual(len(server.deletes), 1)
        objects = gdbus_managed_objects()
        self.assertNotIn(member, objects)
        self.assertIn(other, objects)
        self.assertEqual(self.group_of(other), "alice@example.org")

    def test_app_password_is_deleted(self):
        with fake_nextcloud() as server:
            log = self.remove_account(server.url)
        self.assertEqual([path for path, _ in server.deletes], [APP_PASSWORD_PATH])
        headers = server.deletes[0][1]
        self.assertEqual(headers.get("Authorization"), f"Basic {BASIC}")
        self.assertEqual(headers.get("OCS-APIRequest"), "true")
        self.assertNotIn("WARNING", log)

    def test_server_in_a_subdirectory(self):
        with fake_nextcloud() as server:
            self.remove_account(f"{server.url}/cloud")
        self.assertEqual([path for path, _ in server.deletes], ["/cloud" + APP_PASSWORD_PATH])

    def test_password_that_is_not_an_app_password(self):
        # Nextcloud answers 403 when the login did not use an app password.
        with fake_nextcloud(status=403) as server:
            log = self.remove_account(server.url)
        self.assertEqual(len(server.deletes), 1)
        self.assertNotIn("WARNING", log)

    def test_server_error(self):
        with fake_nextcloud(status=503) as server:
            log = self.remove_account(server.url)
        self.assertEqual(len(server.deletes), 1)
        self.assertRegex(log, "WARNING.*remove_account.*503")

    def test_server_down(self):
        with fake_nextcloud() as server:
            url = server.url
        log = self.remove_account(url)
        self.assertRegex(log, "WARNING.*remove_account")

    def test_server_that_never_answers(self):
        # Remove has to return before the caller's D-Bus timeout (25 seconds).
        with fake_nextcloud(hang=True) as server:
            started = time.monotonic()
            log = self.remove_account(server.url)
            self.assertLess(time.monotonic() - started, 20)
        self.assertEqual(len(server.anonymous), 1)
        self.assertRegex(log, "WARNING.*remove_account")

    @needs_openssl
    def test_https_server(self):
        with fake_nextcloud(tls=True) as server:
            log = self.remove_account(server.url, accept_ssl_errors=True)
        self.assertEqual([path for path, _ in server.deletes], [APP_PASSWORD_PATH])
        self.assertEqual(server.anonymous, [])
        self.assertNotIn("WARNING", log)

    @needs_openssl
    def test_redirect_to_https_is_followed(self):
        # The password is not sent in the clear to find out about the redirect.
        for status in (301, 302, 307, 308):
            for base in ("", "/cloud"):
                with self.subTest(status=status, base=base):
                    path = base + APP_PASSWORD_PATH
                    with fake_nextcloud(tls=True) as secure, \
                         fake_nextcloud(status=status, location=secure.url + path) as server:
                        log = self.remove_account(server.url + base, accept_ssl_errors=True)
                    self.assertEqual(server.deletes, [])
                    self.assertEqual([path for path, _ in server.anonymous], [path])
                    self.assertEqual([path for path, _ in secure.deletes], [path])
                    headers = secure.deletes[0][1]
                    self.assertEqual(headers.get("Authorization"), f"Basic {BASIC}")
                    self.assertEqual(headers.get("OCS-APIRequest"), "true")
                    self.assertNotIn("WARNING", log)

    @needs_openssl
    def test_redirect_to_https_checks_the_certificate(self):
        with fake_nextcloud(tls=True) as secure, \
             fake_nextcloud(status=301, location=secure.url + APP_PASSWORD_PATH) as server:
            log = self.remove_account(server.url)
        self.assertEqual(server.deletes + secure.deletes + secure.anonymous, [])
        self.assertRegex(log, "WARNING.*remove_account")

    @needs_openssl
    def test_redirect_after_the_upgrade_is_not_followed(self):
        with fake_nextcloud(tls=True) as other, \
             fake_nextcloud(tls=True, status=307, location=other.url + APP_PASSWORD_PATH) as secure, \
             fake_nextcloud(status=301, location=secure.url + APP_PASSWORD_PATH) as server:
            log = self.remove_account(server.url, accept_ssl_errors=True)
        self.assertEqual(len(secure.deletes), 1)
        self.assertEqual(server.deletes + other.deletes + other.anonymous, [])
        self.assertRegex(log, "WARNING.*remove_account")

    @needs_openssl
    def test_redirect_to_another_host_or_path_is_not_followed(self):
        with fake_nextcloud(tls=True) as other:
            for location in (f"https://localhost:{other.server_port}{APP_PASSWORD_PATH}",
                             f"{other.url}/elsewhere{APP_PASSWORD_PATH}",
                             f"{other.url}/login"):
                with self.subTest(location=location):
                    with fake_nextcloud(status=307, location=location) as server:
                        log = self.remove_account(server.url, accept_ssl_errors=True)
                    self.assertEqual(server.deletes, [])
                    self.assertRegex(log, "WARNING.*remove_account")
        self.assertEqual(other.deletes + other.anonymous, [])

    def test_redirect_to_http_is_not_followed(self):
        with fake_nextcloud() as other:
            with fake_nextcloud(status=307, location=other.url + APP_PASSWORD_PATH) as server:
                log = self.remove_account(server.url)
        self.assertEqual(server.deletes + other.deletes + other.anonymous, [])
        self.assertRegex(log, "WARNING.*remove_account")

    @needs_openssl
    def test_redirect_from_https_to_http_is_not_followed(self):
        with fake_nextcloud() as other, \
             fake_nextcloud(tls=True, status=307, location=other.url + APP_PASSWORD_PATH) as server:
            log = self.remove_account(server.url, accept_ssl_errors=True)
        self.assertEqual(len(server.deletes), 1)
        self.assertEqual(other.deletes + other.anonymous, [])
        self.assertRegex(log, "WARNING.*remove_account")


def gdbus_managed_objects():
    return subprocess.run(
        ["gdbus", "call", "--session", "--dest", BUS_NAME,
         "--object-path", "/org/gnome/OnlineAccounts",
         "--method", "org.freedesktop.DBus.ObjectManager.GetManagedObjects"],
        check=True, capture_output=True, text=True).stdout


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
        unittest.main()
    finally:
        keyring.terminate()
        keyring.wait()
