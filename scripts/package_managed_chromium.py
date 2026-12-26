"""Create an unpacked, single-gateway Chromium package outside the checkout."""

import argparse
import json
import re
from pathlib import Path
import shutil
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parents[1]


HANDOFF = "/rootsentinel/managed-delivery"


def configure_handoff(manifest, origin):
    host = urlsplit(origin).hostname
    manifest["permissions"] = ["declarativeNetRequestWithHostAccess"]
    manifest["host_permissions"].append(f"https://{host}/*")
    manifest["host_permissions"] = sorted(set(manifest["host_permissions"]))
    manifest["web_accessible_resources"] = [{"resources": ["delivery.html"], "matches": [f"https://{host}/*"]}]
    manifest["declarative_net_request"] = {"rule_resources": [{"id": "managed", "enabled": True, "path": "managed.json"}]}
    endpoint = origin + HANDOFF
    return [
        {"id": 1, "priority": 2, "action": {"type": "redirect", "redirect": {"extensionPath": "/delivery.html"}},
         "condition": {"urlFilter": f"|{endpoint}|", "isUrlFilterCaseSensitive": True,
                       "resourceTypes": ["main_frame"], "requestMethods": ["get"]}},
        {"id": 2, "priority": 1, "action": {"type": "block"},
         "condition": {"urlFilter": f"|{endpoint}"}},
        {"id": 3, "priority": 1, "action": {"type": "block"},
         "condition": {"urlFilter": f"|{endpoint}", "resourceTypes": ["main_frame"]}},
    ]


def https_origin(value):
    url = urlsplit(value)
    return (url.scheme == "https" and re.fullmatch(r"[a-z0-9.-]+", url.hostname or "")
            and not (url.username or url.password or url.path or url.query or url.fragment)
            and value == f"https://{url.hostname}" + (f":{url.port}" if url.port else ""))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--origin", required=True)
    parser.add_argument("--managed-origin")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    origin = urlsplit(args.origin)
    if not https_origin(args.origin) or (args.managed_origin and not https_origin(args.managed_origin)):
        parser.error("Specify canonical HTTPS origins")
    target = args.out.resolve()
    if ROOT == target or ROOT in target.parents or target.exists():
        parser.error("Use a new output directory outside the checkout")
    source = ROOT / "connectors" / "chromium"
    target.mkdir()
    manifest = json.loads((source / "manifest.json").read_text(encoding="utf-8"))
    manifest["host_permissions"] = [f"https://{origin.hostname}/*"]
    if args.managed_origin:
        rules = configure_handoff(manifest, args.managed_origin)
        (target / "managed.json").write_text(json.dumps(rules, indent=2) + "\n", encoding="utf-8")
    (target / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    (target / "gateway.js").write_text(f"export const gateway = {json.dumps(args.origin)};\n", encoding="utf-8")
    for name in ("delivery.html", "delivery.js"):
        shutil.copyfile(source / name, target / name)


if __name__ == "__main__":
    main()
