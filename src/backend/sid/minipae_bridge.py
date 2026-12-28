"""One-SID bridge from the OpenBot profile layer to the minipae namespace adapter.

The seckey stays in the workspace `.sid` directory. Stdout is the public summary
only. Keys must already be minipae slug segments.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

ROOT = os.environ.get("MINIPAE_ROOT", "/opt/helixmain/repos/minipae")
sys.path.insert(0, ROOT)

from sid_namespace_adapter import SidNamespaceAdapter  # noqa: E402


def _key(path: Path) -> bytes:
    raw = path.read_text(encoding="utf-8").strip()
    key = bytes.fromhex(raw)
    if len(key) != 32:
        raise ValueError("seckey must be 32 bytes")
    return key


def _summary(adapter: SidNamespaceAdapter, envelope: dict) -> dict:
    entries = [{"key": key, "value": value} for key, value in sorted(adapter.list().items())]
    return {
        "npub": adapter.npub,
        "namespace_slug": adapter.namespace_slug,
        "namespace_root": adapter.namespace_root,
        "entries": entries,
        "count": envelope.get("count", len(entries)),
        "payload_sha256": envelope.get("payload_sha256"),
        "exported_at": envelope.get("exported_at"),
    }


def _open(directory: Path, owner: str) -> SidNamespaceAdapter:
    directory.mkdir(parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    key_path = directory / "seckey"
    if not key_path.exists():
        key_path.write_text(os.urandom(32).hex() + "\n", encoding="utf-8")
        os.chmod(key_path, 0o600)
    return SidNamespaceAdapter(owner, _key(key_path))


def _load_saved(adapter: SidNamespaceAdapter, directory: Path) -> None:
    envelope_path = directory / "memory.json"
    if envelope_path.exists():
        adapter.restore(json.loads(envelope_path.read_text(encoding="utf-8")))


def _save(adapter: SidNamespaceAdapter, directory: Path) -> dict:
    envelope = adapter.export(allow_plaintext=True)
    target = directory / "memory.json"
    target.write_text(json.dumps(envelope), encoding="utf-8")
    os.chmod(target, 0o600)
    return envelope


def main() -> None:
    request = json.load(sys.stdin)
    op = request.get("op")
    directory = Path(request["directory"])
    owner = request.get("owner") or "openbot"
    if op == "init":
        adapter = _open(directory, owner)
        _load_saved(adapter, directory)
        envelope = _save(adapter, directory)
        json.dump(_summary(adapter, envelope), sys.stdout)
        return
    if op == "put":
        adapter = _open(directory, owner)
        _load_saved(adapter, directory)
        adapter.put(str(request["key"]), str(request["value"]))
        envelope = _save(adapter, directory)
        json.dump(_summary(adapter, envelope), sys.stdout)
        return
    if op == "restore":
        adapter = _open(directory, owner)
        envelope = request["envelope"]
        adapter.restore(envelope)
        saved = _save(adapter, directory)
        json.dump(_summary(adapter, saved), sys.stdout)
        return
    if op == "reject":
        directory.mkdir(parents=True, exist_ok=True)
        os.chmod(directory, 0o700)
        other = directory / "other-seckey"
        if not other.exists():
            other.write_text(os.urandom(32).hex() + "\n", encoding="utf-8")
            os.chmod(other, 0o600)
        stranger = SidNamespaceAdapter(owner, _key(other))
        try:
            stranger.restore(request["envelope"])
        except Exception as exc:  # noqa: BLE001 - the caller needs the rejection text
            json.dump({"rejected": True, "error": str(exc)}, sys.stdout)
            return
        json.dump({"rejected": False}, sys.stdout)
        return
    raise ValueError(f"unknown op {op}")


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:  # noqa: BLE001 - surface the adapter error without the key
        print(str(exc), file=sys.stderr)
        sys.exit(1)
