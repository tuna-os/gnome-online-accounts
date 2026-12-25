#!/usr/bin/env python3
"""An iCloud account in goa-daemon, against a fake CalDAV server.

Runs goa-daemon from the build tree on a private session bus with a private
home directory and keyring, and adds accounts with Manager.AddAccount as the
dialog does. The password check goes to the fake server
(GOA_ICLOUD_TEST_CHECK_URI); the dialog needs GTK and has no test here.

Usage: test-icloud-daemon.py GOA_DAEMON
Exits with 77 (skipped) when dbus-run-session, gdbus or gnome-keyring-daemon
is not installed.
"""

import base64
import http.server
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest

TOOLS = ("dbus-run-session", "gdbus", "gnome-keyring-daemon")
BUS_NAME = "org.gnome.OnlineAccounts"
MANAGER = "/org/gnome/OnlineAccounts/Manager"
ADDRESS = "johnappleseed@icloud.com"
PASSWORD = "s3cr-etap-pspe-cifi"
NOT_AUTHORIZED = "org.gnome.OnlineAccounts.Error.NotAuthorized"


class FakeServer(http.server.ThreadingHTTPServer):
    """caldav.icloud.com as far as the password check needs it."""

    daemon_threads = True
    block_on_close = False

    def __init__(self):
        self.password = PASSWORD    # None once Apple has revoked it
        self.requests = []
        super().__init__(("127.0.0.1", 0), Handler)


class Handler(http.server.BaseHTTPRequestHandler):
    def do_PROPFIND(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.server.requests.append(self.path)
        expected = "Basic " + base64.b64encode(f"{ADDRESS}:{self.server.password}".encode()).decode()
        self.send_response(207 if self.headers.get("Authorization") == expected else 401)
        self.send_header("Content-Length", "0")
        self.end_headers()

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


class ICloudDaemonTest(unittest.TestCase):
    def setUp(self):
        self.log = tempfile.TemporaryFile("w+")
        self.addCleanup(self.log.close)
        self.server = FakeServer()
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.start_daemon()
        self.addCleanup(self.stop_daemon)

    def tearDown(self):
        # In every test: the password is in the keyring and nowhere else.
        self.log.seek(0)
        self.assertNotIn("s3cr", self.log.read())
        self.assertNotIn("s3cr", read_config())

    def start_daemon(self):
        env = dict(os.environ, G_MESSAGES_DEBUG="all", GIO_USE_PROXY_RESOLVER="dummy",
                   GOA_ICLOUD_TEST_CHECK_URI=f"http://127.0.0.1:{self.server.server_port}/")
        self.daemon = subprocess.Popen([DAEMON, "--replace"], env=env,
                                       stdout=self.log, stderr=subprocess.STDOUT)
        subprocess.run(["gdbus", "wait", "--session", "--timeout", "20", BUS_NAME], check=True)

    def stop_daemon(self):
        self.daemon.terminate()
        self.daemon.wait()

    def add_account(self, **details):
        """What the dialog sends once the password has been checked."""
        details = {"MailEnabled": "true", "CalendarEnabled": "true", "ContactsEnabled": "true"} | details
        out = call(MANAGER, f"{BUS_NAME}.Manager.AddAccount", "icloud", ADDRESS, ADDRESS,
                   f"{{'password': <'{PASSWORD}'>}}", str(details))
        account = re.search(r"'(/[^']+)'", out).group(1)
        self.addCleanup(gdbus, account, f"{BUS_NAME}.Account.Remove")
        return account

    def properties(self, account, interface):
        out = call(account, "org.freedesktop.DBus.Properties.GetAll", f"{BUS_NAME}.{interface}")
        return dict(re.findall(r"'(\w+)': <'?([^'>]*)'?>", out))

    def has_interface(self, account, interface):
        name = {"Mail": "EmailAddress"}.get(interface, "Uri")
        return gdbus(account, "org.freedesktop.DBus.Properties.Get",
                     f"{BUS_NAME}.{interface}", name).returncode == 0

    def wait_until(self, condition):
        deadline = time.monotonic() + 10
        while not condition() and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertTrue(condition())

    def ensure_credentials(self, account):
        return gdbus(account, f"{BUS_NAME}.Account.EnsureCredentials")

    def attention_needed(self, account):
        return self.properties(account, "Account")["AttentionNeeded"]

    def test_one_sign_in_gives_mail_calendar_and_contacts(self):
        account = self.add_account()
        mail = self.properties(account, "Mail")
        expected = {
            "EmailAddress": ADDRESS, "Name": ADDRESS,
            "ImapSupported": "true", "ImapHost": "imap.mail.me.com", "ImapUserName": "johnappleseed",
            "ImapUseSsl": "true", "ImapUseTls": "false", "ImapAcceptSslErrors": "false",
            "SmtpSupported": "true", "SmtpHost": "smtp.mail.me.com", "SmtpUserName": ADDRESS,
            "SmtpUseSsl": "false", "SmtpUseTls": "true", "SmtpAcceptSslErrors": "false",
            "SmtpUseAuth": "true", "SmtpAuthPlain": "true", "SmtpAuthXoauth2": "false",
        }
        self.assertEqual({key: mail.get(key) for key in expected}, expected)
        self.assertEqual(self.properties(account, "Calendar"),
                         {"Uri": "https://caldav.icloud.com/", "AcceptSslErrors": "false"})
        self.assertEqual(self.properties(account, "Contacts"),
                         {"Uri": "https://contacts.icloud.com/", "AcceptSslErrors": "false"})
        self.assertEqual(self.properties(account, "Account")["ProviderType"], "icloud")

        for password_id in ("imap-password", "smtp-password", ""):
            with self.subTest(password_id=password_id):
                out = call(account, f"{BUS_NAME}.PasswordBased.GetPassword", password_id)
                self.assertEqual(out, f"('{PASSWORD}',)\n")

    def test_switches(self):
        account = self.add_account()
        for feature in ("Mail", "Calendar", "Contacts"):
            for disabled in (True, False):
                with self.subTest(feature=feature, disabled=disabled):
                    call(account, "org.freedesktop.DBus.Properties.Set", f"{BUS_NAME}.Account",
                         f"{feature}Disabled", f"<{str(disabled).lower()}>")
                    self.wait_until(lambda: self.has_interface(account, feature) != disabled)
                    self.assertIn(f"{feature}Enabled={str(not disabled).lower()}\n", read_config())

    def test_a_revoked_password_needs_attention(self):
        account = self.add_account()
        result = self.ensure_credentials(account)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.attention_needed(account), "false")

        self.server.password = None
        self.assertIn(NOT_AUTHORIZED, self.ensure_credentials(account).stderr)
        self.assertEqual(self.attention_needed(account), "true")

    def test_an_unreachable_server_does_not(self):
        account = self.add_account()
        self.server.shutdown()
        self.server.server_close()
        result = self.ensure_credentials(account)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(NOT_AUTHORIZED, result.stderr)
        self.assertEqual(self.attention_needed(account), "false")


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
