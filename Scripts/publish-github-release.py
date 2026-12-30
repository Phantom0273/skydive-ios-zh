#!/usr/bin/env python3
"""Upload the built unsigned IPA to GitHub Releases from Codemagic."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
IPA_PATH = ROOT / ".build" / "cell-use-demo-unsigned.ipa"
DEFAULT_REPO = "Phantom0273/skydive-ios-zh"


def api_request(method: str, url: str, token: str, data: bytes | None = None, content_type: str = "application/json"):
    headers = {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "skydive-ios-zh-codemagic",
    }
    if data is not None:
        headers["Content-Type"] = content_type
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=180) as resp:
        raw = resp.read()
        return resp.status, (json.loads(raw.decode("utf-8")) if raw else None)


def main() -> int:
    token = (os.environ.get("GH_RELEASE_TOKEN") or os.environ.get("GITHUB_TOKEN") or "").strip()
    if not token:
        print("Skipping GitHub Release upload: GH_RELEASE_TOKEN is not set in Codemagic.")
        return 0
    if not IPA_PATH.is_file():
        print(f"IPA not found at {IPA_PATH}", file=sys.stderr)
        return 1

    repo = (os.environ.get("GH_RELEASE_REPO") or DEFAULT_REPO).strip()
    short_sha = subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, text=True).strip()
    subject = subprocess.check_output(["git", "log", "-1", "--pretty=%s"], cwd=ROOT, text=True).strip()
    tag = f"build-{short_sha}"
    asset_name = f"skydive-ios-zh-{short_sha}.ipa"
    api_base = f"https://api.github.com/repos/{repo}"

    try:
        _, release = api_request("GET", f"{api_base}/releases/tags/{urllib.parse.quote(tag)}", token)
    except urllib.error.HTTPError as err:
        if err.code != 404:
            print(f"Failed to query release {tag}: HTTP {err.code}", file=sys.stderr)
            return 1
        body = json.dumps({
            "tag_name": tag,
            "target_commitish": "main",
            "name": f"Skydive iOS 中文版 ({short_sha})",
            "body": f"自动构建自提交 `{short_sha}`：\n\n- {subject}\n\n（未签名通用 IPA，不含任何个人账号或代理节点配置。）",
            "draft": False,
            "prerelease": False,
            "make_latest": "true",
        }).encode("utf-8")
        _, release = api_request("POST", f"{api_base}/releases", token, data=body)

    for existing in release.get("assets") or []:
        if existing.get("name") == asset_name:
            api_request("DELETE", f"{api_base}/releases/assets/{existing['id']}", token)

    upload_base = release["upload_url"].split("{", 1)[0]
    upload_url = f"{upload_base}?name={urllib.parse.quote(asset_name)}"
    ipa_bytes = IPA_PATH.read_bytes()
    _, asset = api_request("POST", upload_url, token, data=ipa_bytes, content_type="application/octet-stream")
    print(f"Published GitHub Release asset: {asset.get('browser_download_url')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
