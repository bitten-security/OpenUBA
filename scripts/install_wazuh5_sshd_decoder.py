'''
Copyright 2019-Present The OpenUBA Platform Authors
install the sshd decoder on a Wazuh 5.0 indexer (Content Manager API), step by step

  python scripts/install_wazuh5_sshd_decoder.py            create in draft, promote draft -> test, run logtest
  python scripts/install_wazuh5_sshd_decoder.py --custom   also promote test -> custom (live traffic)
  python scripts/install_wazuh5_sshd_decoder.py --skip-create --custom   resume: decoder already in draft/test

nothing reaches live events until --custom. each step prints what the API answered. the promotion is
refused when the preview holds changes other than the new decoder (pass --allow-other-changes to override).
needs WAZUH_INDEXER_URL / USER / PASSWORD (and WAZUH_VERIFY_TLS=false for a self-signed lab).
the decoder is integrations/wazuh/wazuh5/decoder-sshd.json; it chains under decoder/lab-root/0 like the
openuba-anomaly decoder.
'''

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from core.integrations.wazuh import WazuhConnector  # noqa: E402

CM = "/_plugins/_content_manager"
SAMPLES = [
    ("Failed, invalid user", "2026-12-21T03:17:25+00:00 lab-ssh sshd[4039]: Failed password for invalid user mallory-ssh from 203.0.113.24 port 40039 ssh2"),
    ("Failed, valid user", "2026-12-21T03:17:26+00:00 lab-ssh sshd[4040]: Failed password for root from 203.0.113.25 port 40040 ssh2"),
    ("Accepted", "2026-12-21T03:17:25+00:00 lab-ssh sshd[5000]: Accepted password for alice-lab from 192.168.3.50 port 50022 ssh2"),
    ("Not an auth line", "2026-12-21T03:17:27+00:00 lab-ssh sshd[4041]: Connection closed by 203.0.113.24 port 40041 [preauth]"),
]


def call(w, method, path, body=None):
    resp = w.session.request(method, f"{w.url}{path}", json=body, auth=(w.username, w.password),
                             verify=w.verify_tls, timeout=60)
    try:
        data = resp.json()
    except ValueError:
        data = resp.text
    return resp.status_code, data


def show(title, status, data, limit=1500):
    print(f"-- {title}: HTTP {status}")
    print(json.dumps(data, indent=1)[:limit] if not isinstance(data, str) else data[:limit])


def promote(w, space, allow_other, only_name):
    status, preview = call(w, "GET", f"{CM}/promote?space={space}")
    show(f"promote preview {space}", status, preview)
    if status != 200:
        return False
    changes = preview.get("changes", preview)
    other = [(g, c) for g, items in changes.items() if isinstance(items, list)
             for c in items if g not in ("decoders", "policy", "integrations")]
    n_dec = len(changes.get("decoders", []))
    if (other or n_dec > 1) and not allow_other:
        print(f"preview holds changes besides {only_name}: {other or n_dec} - stopping (use --allow-other-changes)")
        return False
    status, data = call(w, "POST", f"{CM}/promote", {"space": space, "changes": changes})
    show(f"promote {space}", status, data)
    return status == 200


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--custom", action="store_true", help="also promote test -> custom")
    ap.add_argument("--allow-other-changes", action="store_true")
    ap.add_argument("--skip-create", action="store_true",
                    help="the decoder already exists in draft/test (resume at the logtest or at --custom)")
    ap.add_argument("--file", default=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                                   "..", "integrations", "wazuh", "wazuh5", "decoder-sshd.json"))
    args = ap.parse_args()

    w = WazuhConnector(flavor="5x")
    print("indexer:", w.ping())
    with open(args.file, encoding="utf-8") as f:
        body = json.load(f)

    if not args.skip_create:
        status, data = call(w, "POST", f"{CM}/decoders", body)
        show("create decoder in draft", status, data)
        if status not in (200, 201):
            print("create failed (if a previous run created it, rerun with --skip-create)")
            return 1
        if not promote(w, "draft", args.allow_other_changes, body["resource"]["name"]):
            return 1

    ok = True
    for label, line in SAMPLES:
        status, data = call(w, "POST", f"{CM}/logtest/normalization",
                            {"space": "test", "queue": 1, "location": "/var/log/remote/192.168.3.27.log", "event": line})
        msg = (data.get("message") or {}) if isinstance(data, dict) else {}
        # the normalization-only endpoint answers message.output; /logtest nests it under normalization
        out = msg.get("output") or (msg.get("normalization") or {}).get("output")
        print(f"== logtest [{label}]: HTTP {status}")
        if out is None:
            print(json.dumps(data, indent=1)[:1200])
            ok = False
            continue
        keep = {k: out.get(k) for k in ("user", "source", "event", "process") if k in out}
        print(json.dumps(keep, indent=1))
        if label != "Not an auth line" and not (out.get("user") or {}).get("name"):
            ok = False
    print("logtest:", "extracted user.name for the auth lines" if ok else "CHECK THE OUTPUT ABOVE")

    if args.custom:
        if not ok:
            print("not promoting to custom: logtest did not pass")
            return 1
        return 0 if promote(w, "test", args.allow_other_changes, body["resource"]["name"]) else 1
    print("stopped at the test space. rerun with --custom once the logtest output looks right")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
