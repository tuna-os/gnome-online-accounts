#!/usr/bin/env python3
"""A stand-in for tuta-helper in serve mode, for test-tuta-helper.c.

It speaks the protocol of tuta-unofficial-sdk with made-up accounts and never
connects anywhere. Each request is appended to $FAKE_TUTA_LOG with the pid.
"""
import json
import os
import sys
import time

PASSWORD = "right password"
sign_ins = 0


def answer(request):
    global sign_ins
    op = request.get("op")
    if request.get("version") != 1:
        return {"error": {"code": "unsupported_version"}}
    if op == "login":
        user = request["email"].split("@")[0]
        if request["password"] != PASSWORD:
            return {"error": {"code": "login_failed"}}
        if user == "key":
            return {"error": {"code": "unsupported_webauthn"}}
        if user == "old":
            return {"error": {"code": "client_outdated"}}
        # "2fa..." accounts want a code. "2fa+CODE" answers the code with that
        # error and no waiting session, as when a retry would not help.
        if user.startswith("2fa"):
            waiting = request.get("pending_session")
            pending = {"login": request["email"], "access_token": "pending-token"}
            if waiting is not None and waiting != pending:
                return {"error": {"code": "invalid_request"}}
            if waiting is None or "totp" not in request:
                return {"error": {"code": "second_factor_required",
                                  "pending_session": pending}}
            if user == "2fa+no_session":
                return {"result": {}}
            if "+" in user:
                return {"error": {"code": user.split("+")[1]}}
            if request["totp"] != "123456":
                return {"error": {"code": "second_factor_failed",
                                  "pending_session": pending}}
        # "slow" accounts give a test the time to act while they sign in.
        if user.startswith("slow"):
            time.sleep(3)
        sign_ins += 1
        return {"result": {"session": {"login": request["email"],
                                       "access_token": f"token-{sign_ins}"}}}
    if op == "cancel_sign_in":
        if request["pending_session"]["login"].startswith("2fa-uncancellable"):
            return {"error": {"code": "revoke_failed"}}
        return {"result": {}}
    session = request.get("session", {})
    if not session.get("access_token", "").startswith("token"):
        return {"error": {"code": "session_invalid"}}
    user = session["login"].split("@")[0]
    # A test makes these files to change the answers of a running helper.
    if os.path.exists(os.environ["FAKE_TUTA_LOG"] + ".ended"):
        return {"error": {"code": "session_revoked"}}
    if op == "revoke":
        if user.endswith("stuck") or os.path.exists(os.environ["FAKE_TUTA_LOG"] + ".refuse"):
            return {"error": {"code": "revoke_failed"}}
        if user == "gone":
            return {"error": {"code": "session_revoked"}}
        return {"result": {}}
    folder = request.get("folder")
    if folder == "crash":
        sys.exit(1)
    # "sleep:N" takes N seconds, as a long sync or send does.
    if folder is not None and folder.startswith("sleep:"):
        time.sleep(float(folder.split(":")[1]))
    if folder == "hang":
        time.sleep(60)
    if folder == "garbage":
        return None
    if folder == "revoked":
        return {"error": {"code": "session_revoked"}}
    if folder == "throttled":
        return {"error": {"code": "rate_limited"}}
    # What no app may see, should a reply ever carry it.
    if folder == "leak":
        return {"result": {"labels": [], "session": session, "pending_session": session,
                           "password": PASSWORD}}
    return {"result": {"labels": []}}


def main():
    if json.loads(sys.stdin.readline()) != {"version": 1, "op": "serve"}:
        sys.exit(1)
    print(json.dumps({"version": 1, "result": {"serving": True}}), flush=True)
    for line in sys.stdin:
        request = json.loads(line)
        with open(os.environ["FAKE_TUTA_LOG"], "a", encoding="utf-8") as log:
            log.write(json.dumps({"pid": os.getpid(), "request": request}) + "\n")
        reply = answer(request)
        print("garbage" if reply is None else json.dumps({"version": 1, **reply}),
              flush=True)


if __name__ == "__main__":
    main()
