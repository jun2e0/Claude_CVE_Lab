#!/usr/bin/env python
"""Logic test for the dynamic BAC prober (network layer mocked).

Verifies:
  - _classify_bac: rejection baselines vs. a real handler execution
  - _verify_bac: emits 'confirmed' when the logged-out request executes the
    handler, 'not_confirmed' when every unauth attempt is rejected, and
    'unreached' for the authed-ajax (subscriber+) case.
No live WordPress needed — dynamic._unauth_request is monkeypatched.
"""
import sys
from pathlib import Path

try:
    # cp949 consoles choke on the em-dash / arrows these tests print (see CLAUDE.md).
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

WS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(WS / "scripts"))
from rt import dynamic  # noqa: E402


def test_classify():
    C = dynamic._classify_bac
    ok = []
    ok.append(("-1 rejected", C(200, "-1", "0") == "rejected"))
    ok.append(("0 rejected", C(200, "0", "0") == "rejected"))
    ok.append(("403 rejected", C(403, "nope", "0") == "rejected"))
    ok.append(("forbidden text rejected", C(200, "Forbidden", "0") == "rejected"))
    ok.append(("cheatin rejected", C(200, "Cheatin&#8217; uh?", "0") == "rejected"))
    ok.append(("baseline-match rejected", C(200, "0", "0") == "rejected"))
    ok.append(("real json executed", C(200, '{"success":true,"data":"imported"}', "0") == "executed"))
    ok.append(("html body executed", C(200, "<div>done</div>", "0") == "executed"))
    return ok


class _FakeSession:
    base = "http://localhost:8080"


def run_bac(sink, responses, disc=None):
    """responses(method, data) -> (code, body). Control (absent action) -> 0."""
    calls = {"n": 0}

    def fake(url, method, data):
        calls["n"] += 1
        action = data.get("action", "")
        if action.startswith("__rt_absent_"):
            return 200, "0", {}
        return responses(method, data)

    dynamic._unauth_request = fake  # monkeypatch
    finding = {"sink": sink, "file": "x.php"}
    return dynamic._verify_bac(_FakeSession(), finding, WS, disc or {"rest": []},
                               ["id", "data", "type"]), calls["n"]


def test_verify():
    ok = []

    def exec_resp(method, data):
        return 200, '{"success":true}', {}

    def rej_resp(method, data):
        return 200, "-1", {}

    r, n = run_bac("unauth-ajax:mycred_gi_import_data", exec_resp)
    ok.append(("confirmed on unauth exec", r["verdict"] == "confirmed" and r["confirmed"]))

    r, n = run_bac("unauth-ajax:some_guarded_action", rej_resp)
    ok.append(("not_confirmed when rejected", r["verdict"] == "not_confirmed"))

    r, n = run_bac("authed-ajax:save_prefs", exec_resp)
    ok.append(("authed-ajax -> unreached", r["verdict"] == "unreached" and n == 0))

    r, n = run_bac("unauth-admin-post:do_thing", exec_resp)
    ok.append(("admin-post confirmed", r["verdict"] == "confirmed"))

    return ok


def main():
    fails = 0
    for label, res in test_classify() + test_verify():
        print(f"  [{'PASS' if res else '*** FAIL ***'}] {label}")
        fails += not res
    print(f"\n{'ALL PASS' if not fails else str(fails)+' FAILED'}")
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
