"""Download the audited V1 release fixtures for package-level tests."""

import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.error import URLError
from urllib.request import Request, urlopen


CATALOG_REV = "987d3f48754461a6583d637fda2842c17fee18b0"
CATALOG_SHA256 = "4f92a5bbb95d68197bf17a3a5b2bb4a3005dffe97ee3da133b797c3498ed697b"
CATALOG_URL = f"https://raw.githubusercontent.com/komari-monitor/plugin-market/{CATALOG_REV}/v1.json"


def checked_download(url: str, digest: str, limit: int) -> bytes:
    request = Request(url, headers={"User-Agent": "komari-plugin-fixtures/1"})
    try:
        with urlopen(request, timeout=25) as response:
            data = response.read(limit + 1)
    except URLError as error:
        raise RuntimeError(f"Could not download fixture {url}: {error.reason}") from error
    if len(data) > limit or hashlib.sha256(data).hexdigest() != digest:
        raise ValueError(f"Fixture size or checksum mismatch for {url}")
    return data


def main(directory: Path) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    catalog = json.loads(checked_download(CATALOG_URL, CATALOG_SHA256, 128 << 10))
    if catalog["schema"] != 1 or len(catalog["plugins"]) != 30:
        raise ValueError("Unexpected audited catalog format")
    for plugin in catalog["plugins"]:
        short = plugin["short"]
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", short):
            raise ValueError(f"Invalid fixture name: {short}")
        path = directory / f"{short}.zip"
        path.write_bytes(checked_download(plugin["download"], plugin["sha256"], 16 << 20))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
