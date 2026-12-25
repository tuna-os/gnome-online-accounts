#!/usr/bin/env python3
"""A Tuta account in goa-daemon, against a fake tuta-helper.

Runs goa-daemon from the build tree on a private session bus with a private
home directory and keyring, and adds accounts with Manager.AddAccount as the
dialog does after a sign-in. The build must have the fake helper,
test-tuta-helper.py, as its tuta_helper. The sign-in protocol is covered by
test-tuta-helper.c.

With TEST_DIALOG, the program built from test-tuta-dialog.c, it tests the
provider's dialog instead: that program drives it under xvfb-run, with this
daemon behind it, and the requests of the dialog's helpers are checked here.

The goa.conf cases write GOA_CONF, the path goa-daemon was built to read.
They are skipped unless the build's sysconfdir is a directory of its own.

Usage: test-tuta-daemon.py GOA_DAEMON GOA_CONF [TEST_DIALOG]
Exits with 77 (skipped) when dbus-run-session, gdbus or gnome-keyring-daemon
is not installed, or, for the dialog, xvfb-run.
"""

import ctypes
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

TOOLS = ("dbus-run-session", "gdbus", "gnome-keyring-daemon")
BUS_NAME = "org.gnome.OnlineAccounts"
MANAGER = "/org/gnome/OnlineAccounts/Manager"
NOT_AUTHORIZED = "org.gnome.OnlineAccounts.Error.NotAuthorized"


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
    if not os.path.exists(config_path()):
        return ""
    with open(config_path()) as f:
        return f.read()


def keyring_secret(account):
    """The text the keyring holds for the account, or None."""
    glib = ctypes.CDLL("libglib-2.0.so.0")
    secret = ctypes.CDLL("libsecret-1.so.0")
    glib.g_hash_table_new.restype = ctypes.c_void_p
    glib.g_hash_table_new.argtypes = [ctypes.c_void_p] * 2
    glib.g_hash_table_insert.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
    secret.secret_password_lookupv_sync.restype = ctypes.c_char_p
    secret.secret_password_lookupv_sync.argtypes = [ctypes.c_void_p] * 4
    name = b"goa-identity"
    value = f"tuta:gen0:{account.rsplit('/', 1)[1]}".encode()
    table = glib.g_hash_table_new(ctypes.cast(glib.g_str_hash, ctypes.c_void_p),
                                  ctypes.cast(glib.g_str_equal, ctypes.c_void_p))
    glib.g_hash_table_insert(table, name, value)
    found = secret.secret_password_lookupv_sync(None, table, None, None)
    return None if found is None else found.decode()


class TutaTestCase(unittest.TestCase):
    """goa-daemon on the private bus."""

    def setUp(self):
        self.log = tempfile.TemporaryFile("w+")
        self.addCleanup(self.log.close)
        self.requests_path = os.path.join(os.environ["HOME"], self.id())
        self.start_daemon()
        self.addCleanup(self.stop_daemon)

    def tearDown(self):
        # In every test: the session is in the keyring and nowhere else, and
        # the daemon has no password to give the helper.
        self.log.seek(0)
        self.assertNotIn("token-", self.log.read())
        self.assertNotIn("token-", read_config())
        for _, request in self.requests():
            self.assertNotIn("password", request)
            self.assertNotEqual(request["op"], "login")

    def start_daemon(self):
        # GOA_TUTA_HELPER and friends must not change which helper runs.
        env = dict(os.environ, G_MESSAGES_DEBUG="all", FAKE_TUTA_LOG=self.requests_path,
                   GOA_TUTA_HELPER="/bin/false", TUTA_HELPER="/bin/false")
        self.daemon = subprocess.Popen([DAEMON, "--replace"], env=env,
                                       stdout=self.log, stderr=subprocess.STDOUT)
        subprocess.run(["gdbus", "wait", "--session", "--timeout", "20", BUS_NAME], check=True)

    def stop_daemon(self):
        self.daemon.terminate()
        self.daemon.wait()

    def requests(self):
        """What the fake helpers had, as (pid, request)."""
        if not os.path.exists(self.requests_path):
            return []
        with open(self.requests_path) as f:
            return [(line["pid"], line["request"]) for line in map(json.loads, f)]

    def write_goa_conf(self, text):
        if not os.path.isabs(GOA_CONF) or GOA_CONF.startswith("/etc/"):
            self.skipTest("the build reads the system's goa.conf")
        os.makedirs(os.path.dirname(GOA_CONF), exist_ok=True)
        with open(GOA_CONF, "w") as f:
            f.write(text)
        self.addCleanup(lambda: os.path.exists(GOA_CONF) and os.unlink(GOA_CONF))

    def add_mail_account(self, user):
        """An IMAP account whose server refuses every connection."""
        address = f"{user}@mail.example"
        details = {"EmailAddress": address, "Name": user, "Enabled": "true",
                   "ImapHost": "127.0.0.1:1", "ImapUserName": user,
                   "ImapUseSsl": "false", "ImapUseTls": "false",
                   "SmtpHost": "127.0.0.1:1", "SmtpUseAuth": "false",
                   "SmtpUseSsl": "false", "SmtpUseTls": "false"}
        pairs = ", ".join(f"'{key}': '{value}'" for key, value in details.items())
        out = call(MANAGER, f"{BUS_NAME}.Manager.AddAccount", "imap_smtp", address, address,
                   "{'imap-password': <'secret'>}", f"{{{pairs}}}")
        return re.search(r"'(/[^']+)'", out).group(1)

    def set_fake(self, flag, on=True):
        path = f"{self.requests_path}.{flag}"
        if on:
            open(path, "w").close()
        else:
            os.unlink(path)

    def add_account(self, user, token="token-1"):
        """What the dialog sends once it has signed in."""
        address = f"{user}@tuta.example"
        session = json.dumps({"login": address, "access_token": token})
        out = call(MANAGER, f"{BUS_NAME}.Manager.AddAccount", "tuta", address, address,
                   f"{{'session': <'{session}'>}}", "@a{ss} {}")
        return re.search(r"'(/[^']+)'", out).group(1)

    def account_property(self, account, name):
        out = call(account, "org.freedesktop.DBus.Properties.Get", f"{BUS_NAME}.Account", name)
        return re.fullmatch(r"\(<'?([^'>]*)'?>,\)\n", out).group(1)

    def ensure_credentials(self, account):
        return gdbus(account, f"{BUS_NAME}.Account.EnsureCredentials")

    def assert_session_works(self, account):
        result = self.ensure_credentials(account)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.account_property(account, "AttentionNeeded"), "false")

    def exists(self, account):
        objects = call("/org/gnome/OnlineAccounts",
                       "org.freedesktop.DBus.ObjectManager.GetManagedObjects")
        return f"'{account}'" in objects



class TutaDaemonTest(TutaTestCase):
    def test_the_keyring_has_only_the_session(self):
        account = self.add_account("ada")
        self.assertEqual(self.account_property(account, "ProviderType"), "tuta")
        self.assertEqual(self.account_property(account, "ProviderName"), "Tuta (unofficial)")
        secret = keyring_secret(account)
        self.assertRegex(secret, r"^\{'session': <.*token-1.*>\}$")
        self.assertNotIn("password", secret)
        # There is nothing for an app to ask for.
        for interface in ("PasswordBased.GetPassword", "OAuth2Based.GetAccessToken"):
            self.assertNotEqual(gdbus(account, f"{BUS_NAME}.{interface}").returncode, 0)

    def test_one_helper_and_the_session_after_a_restart(self):
        account = self.add_account("bob")
        self.assert_session_works(account)
        self.assert_session_works(account)
        self.stop_daemon()
        self.start_daemon()
        self.assert_session_works(account)

        requests = self.requests()
        self.assertEqual({request["op"] for _, request in requests}, {"list_labels"})
        self.assertEqual({request["session"]["access_token"] for _, request in requests},
                         {"token-1"})
        # One helper before the restart and one after it.
        self.assertEqual(len({pid for pid, _ in requests}), 2)

    def test_a_session_that_ended_needs_attention(self):
        account = self.add_account("cleo")
        self.assert_session_works(account)
        self.set_fake("ended")
        self.assertIn(NOT_AUTHORIZED, self.ensure_credentials(account).stderr)
        self.assertEqual(self.account_property(account, "AttentionNeeded"), "true")
        # There is nothing left to close, so the account can go.
        call(account, f"{BUS_NAME}.Account.Remove")
        self.assertFalse(self.exists(account))

    def test_remove_closes_the_session(self):
        account = self.add_account("dan")
        call(account, f"{BUS_NAME}.Account.Remove")
        self.assertEqual([(r["op"], r["session"]["access_token"]) for _, r in self.requests()
                          if r["op"] == "revoke"], [("revoke", "token-1")])
        self.assertFalse(self.exists(account))
        self.assertNotIn(account.rsplit("/", 1)[1], read_config())
        self.assertIsNone(keyring_secret(account))

    def test_a_refused_revoke_keeps_the_account(self):
        account = self.add_account("eve")
        self.set_fake("refuse")
        for _ in range(2):
            result = gdbus(account, f"{BUS_NAME}.Account.Remove")
            self.assertNotEqual(result.returncode, 0, result.stdout)
            self.assertIn("revoke_failed", result.stderr)
            self.assertNotIn("token-", result.stderr)
        self.assertTrue(self.exists(account))
        self.assertIn(account.rsplit("/", 1)[1], read_config())
        self.assertIn("token-1", keyring_secret(account))
        self.assert_session_works(account)

        self.set_fake("refuse", False)
        call(account, f"{BUS_NAME}.Account.Remove")
        self.assertFalse(self.exists(account))
        self.assertIsNone(keyring_secret(account))

    def test_an_account_that_goa_conf_turns_off_is_not_checked(self):
        # The check for accounts without switches must not take an account
        # that the administrator turned off for one of them.
        for section in ("imap_smtp", "all"):
            with self.subTest(section=section):
                self.write_goa_conf(f"[{section}]\nmail=false\n")
                account = self.add_mail_account(f"fay-{section}")
                result = self.ensure_credentials(account)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("Account is disabled", result.stderr)
                self.assertEqual(self.account_property(account, "AttentionNeeded"), "false")

    def test_goa_conf_has_no_switch_for_a_tuta_account(self):
        self.write_goa_conf("[all]\nmail=false\ncalendar=false\ncontacts=false\n")
        account = self.add_account("gil")
        self.assert_session_works(account)
        self.assertIn("list_labels", [request["op"] for _, request in self.requests()])


class TutaDialogTest(TutaTestCase):
    def run_dialog(self, scenario):
        """Runs a scenario of test-tuta-dialog.c and returns what its helpers
        were asked, as (op, request)."""
        log = f"{self.requests_path}-dialog"
        env = dict(os.environ, FAKE_TUTA_LOG=log, GDK_BACKEND="x11",
                   GSK_RENDERER="cairo", GTK_A11Y="none", LANGUAGE="C", LC_ALL="C.UTF-8")
        # Debian's xvfb-run makes an 8-bit screen unless told otherwise.
        result = subprocess.run(["xvfb-run", "-a", "-s", "-screen 0 1280x1024x24",
                                 DIALOG, scenario],
                                env=env, capture_output=True, text=True, timeout=60)
        output = result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, output)
        for secret in ("token-", "right password", "wrong password"):
            self.assertNotIn(secret, output)
        if not os.path.exists(log):
            return []
        with open(log) as f:
            return [(r["op"], r) for r in (json.loads(line)["request"] for line in f)]

    def accounts(self):
        """The paths of the accounts there are."""
        objects = call("/org/gnome/OnlineAccounts",
                       "org.freedesktop.DBus.ObjectManager.GetManagedObjects")
        return sorted(set(re.findall(r"'(/org/gnome/OnlineAccounts/Accounts/[^']+)'", objects)))

    def setUp(self):
        super().setUp()
        # The tests share a home, and the dialog looks at all accounts.
        self.addCleanup(lambda: [gdbus(a, f"{BUS_NAME}.Account.Remove") for a in self.accounts()])

    def assert_one_account_with(self, token):
        [account] = self.accounts()
        secret = keyring_secret(account)
        self.assertIn(token, secret)
        self.assertNotIn("password", secret)

    def ops(self, requests):
        return [op for op, _ in requests]

    def test_the_code_is_asked_for_and_the_session_kept(self):
        requests = self.run_dialog("second-factor")
        # The session belongs to the account now: nothing closes it.
        self.assertEqual(self.ops(requests), ["login"] * 3)
        self.assertEqual({r["email"] for _, r in requests}, {"2fa@tuta.example"})
        self.assertEqual([r.get("totp") for _, r in requests], [None, "000000", "123456"])
        self.assert_one_account_with("token-1")

    def test_another_address_drops_the_code_and_its_sign_in(self):
        requests = self.run_dialog("another-address")
        self.assertEqual(sorted(self.ops(requests)), ["cancel_sign_in", "login", "login"])
        for op, request in requests:
            if op == "cancel_sign_in":
                self.assertEqual(request["pending_session"]["login"], "2fa@tuta.example")
            elif request["email"] == "ada@tuta.example":
                self.assertNotIn("totp", request)
                self.assertNotIn("pending_session", request)
        self.assert_one_account_with("token-1")

    def test_closing_at_the_code_cancels_the_sign_in(self):
        requests = self.run_dialog("close-at-the-code")
        self.assertEqual(self.ops(requests), ["login", "cancel_sign_in"])
        self.assertEqual(self.accounts(), [])

    def test_closing_while_signing_in_closes_the_new_session(self):
        requests = self.run_dialog("close-while-signing-in")
        self.assertEqual(self.ops(requests), ["login", "revoke"])
        self.assertEqual(requests[1][1]["session"]["access_token"], "token-1")
        self.assertEqual(self.accounts(), [])

    def test_the_dialog_says_why_a_sign_in_failed(self):
        requests = self.run_dialog("errors")
        self.assertEqual(self.ops(requests), ["login"] * 3)
        self.assertEqual(self.accounts(), [])

    def test_an_account_that_exists_gets_no_password(self):
        account = self.add_account("ada")
        self.assertEqual(self.run_dialog("duplicate"), [])
        self.assertEqual(self.accounts(), [account])

    def test_a_session_that_no_account_takes_is_closed(self):
        directory = os.path.dirname(config_path())
        os.makedirs(directory, exist_ok=True)
        mode = os.stat(directory).st_mode
        os.chmod(directory, 0o500)
        self.addCleanup(os.chmod, directory, mode)
        requests = self.run_dialog("not-added")
        self.assertEqual(self.ops(requests), ["login", "revoke"])
        self.assertEqual(self.accounts(), [])

    def test_signing_in_again_closes_the_old_session(self):
        account = self.add_account("hal", "token-old")
        requests = self.run_dialog("again")
        self.assertEqual(self.ops(requests), ["login", "revoke"])
        self.assertEqual(requests[0][1]["email"], "hal@tuta.example")
        self.assertEqual(requests[1][1]["session"]["access_token"], "token-old")
        self.assertEqual(self.accounts(), [account])
        self.assert_one_account_with("token-1")

    def test_signing_in_again_closed_at_the_code_keeps_the_old_session(self):
        self.add_account("2fa-again", "token-old")
        requests = self.run_dialog("again-close-at-the-code")
        self.assertEqual(self.ops(requests), ["login", "cancel_sign_in"])
        self.assert_one_account_with("token-old")

    def test_signing_in_again_closed_early_closes_only_the_new_session(self):
        self.add_account("slow-again", "token-old")
        requests = self.run_dialog("again-close-while-signing-in")
        self.assertEqual(self.ops(requests), ["login", "revoke"])
        self.assertEqual(requests[1][1]["session"]["access_token"], "token-1")
        self.assert_one_account_with("token-old")


def run_in_private_session():
    tools = TOOLS + (("xvfb-run",) if DIALOG else ())
    missing = [tool for tool in tools if shutil.which(tool) is None]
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
        args = [DAEMON, GOA_CONF] + ([DIALOG] if DIALOG else [])
        return subprocess.run(["dbus-run-session", "--", sys.executable, __file__, *args],
                              env=env).returncode


if __name__ == "__main__":
    DAEMON = os.path.abspath(sys.argv.pop(1))
    GOA_CONF = sys.argv.pop(1)
    DIALOG = os.path.abspath(sys.argv.pop(1)) if len(sys.argv) > 1 else None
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
        unittest.main(defaultTest="TutaDialogTest" if DIALOG else "TutaDaemonTest", verbosity=2)
    finally:
        keyring.terminate()
        keyring.wait()
