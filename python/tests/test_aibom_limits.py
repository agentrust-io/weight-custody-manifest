"""Resource limits are refusal boundaries, including ignored metadata."""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import random
import stat
import sys
from types import SimpleNamespace

import pytest

import wcm.aibom as aibom
from wcm.aibom import AibomLimitError, AibomLimits, FilePin, InventoryPin, reconcile_aibom


def fixture(tmp_path):
    artifact = tmp_path / "artifact"
    artifact.mkdir()
    contents = {"config.json": b'{"synthetic":true}', "weights.bin": b"synthetic weights"}
    files = []
    components = []
    for name, raw in contents.items():
        (artifact / name).write_bytes(raw)
        sha = hashlib.sha256(raw).hexdigest()
        files.append(FilePin(path=name, bom_ref="file:" + name, sha256="sha256:" + sha))
        components.append({"type": "file", "name": name, "bom-ref": "file:" + name,
                           "hashes": [{"alg": "SHA-256", "content": sha}]})
    document = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": components}
    bom = tmp_path / "bom.json"
    bom.write_bytes(json.dumps(document).encode())
    return artifact, bom, InventoryPin(scope="test", files=files), document


def load(tmp_path, raw, **limits):
    path = tmp_path / "input.json"
    path.write_bytes(raw)
    return aibom._load_document(path, replace(AibomLimits(), **limits))


@pytest.mark.parametrize("name", list(AibomLimits.__dataclass_fields__))
@pytest.mark.parametrize("bad", [0, -1, True, 1.5, "2"])
def test_limits_require_positive_integers(name, bad):
    with pytest.raises(ValueError, match="positive integer"):
        AibomLimits(**{name: bad})


def test_scanner_depth_configuration_is_bounded():
    with pytest.raises(ValueError, match="128"):
        AibomLimits(nesting_depth=129)


def test_document_byte_exact_limit_and_one_over(tmp_path, monkeypatch):
    artifact, bom, pin, _ = fixture(tmp_path)
    size = bom.stat().st_size
    assert reconcile_aibom(bom, artifact, approved=pin,
                           limits=AibomLimits(document_bytes=size)).status == "matched"
    monkeypatch.setattr(aibom, "loads_strict", lambda _: pytest.fail("decoder called before refusal"))
    with pytest.raises(AibomLimitError) as error:
        reconcile_aibom(bom, artifact, approved=pin, limits=AibomLimits(document_bytes=size - 1))
    assert error.value.code == "aibom-limit-exceeded"
    assert error.value.limit_name == "document_bytes" and error.value.limit == size - 1


def test_never_uses_unbounded_read_bytes(tmp_path, monkeypatch):
    artifact, bom, pin, _ = fixture(tmp_path)
    monkeypatch.setattr(Path, "read_bytes", lambda _: pytest.fail("unbounded Path.read_bytes"))
    assert reconcile_aibom(bom, artifact, approved=pin).status == "matched"


def test_read_request_stays_bounded_when_stat_understates_size(tmp_path, monkeypatch):
    amounts = []
    class Understated:
        st_size = 7
    class Input:
        def __enter__(self): return self
        def __exit__(self, *args): pass
        def fileno(self): return 0
        def read(self, amount):
            amounts.append(amount)
            return b"x" * amount
    monkeypatch.setattr(aibom, "_open_regular", lambda _: Input())
    monkeypatch.setattr(os, "fstat", lambda _: Understated())
    with pytest.raises(AibomLimitError, match="document_bytes"):
        aibom._load_document(tmp_path / "ignored", AibomLimits(document_bytes=7))
    assert amounts == [8]


@pytest.mark.parametrize("raw,name,limit", [
    (b'{"meta":[[0]]}', "nesting_depth", 3),
    (b'{"note":"1234567"}', "string_bytes", 7),
    (b'{"a":1,"b":{"c":2}}', "object_members", 3),
    (b'{"a":[1,2]}', "json_values", 4),
    (b'{"number":12345}', "scalar_bytes", 5),
    (b'{"components":[{},{}]}', "components", 2),
    (b'{"compon\\u0065nts":[{},{}]}', "components", 2),
])
def test_predecode_exact_and_one_over_limits(tmp_path, monkeypatch, raw, name, limit):
    assert isinstance(load(tmp_path, raw, **{name: limit}), dict)
    monkeypatch.setattr(aibom, "loads_strict", lambda _: pytest.fail("full JSON decode before limit"))
    with pytest.raises(AibomLimitError) as error:
        load(tmp_path, raw, **{name: limit - 1})
    assert error.value.limit_name == name


def test_component_limit_applies_to_non_file_metadata(tmp_path, monkeypatch):
    artifact, bom, pin, document = fixture(tmp_path)
    document["components"] = [{"type": "library"}] * 3
    bom.write_bytes(json.dumps(document).encode())
    monkeypatch.setattr(aibom, "loads_strict", lambda _: pytest.fail("full JSON decode before limit"))
    with pytest.raises(AibomLimitError, match="components"):
        reconcile_aibom(bom, artifact, approved=pin, limits=AibomLimits(components=2))


def test_deep_input_refused_without_recursion_failure(tmp_path, monkeypatch):
    raw = b'{"metadata":' + b"[" * 5_000 + b"0" + b"]" * 5_000 + b"}"
    monkeypatch.setattr(aibom, "loads_strict", lambda _: pytest.fail("full JSON decode before limit"))
    with pytest.raises(AibomLimitError, match="nesting_depth"):
        load(tmp_path, raw)


def test_string_budget_counts_utf8_wire_bytes(tmp_path):
    raw = json.dumps({"x": "é" * 4}, ensure_ascii=False).encode()
    assert load(tmp_path, raw, string_bytes=8)["x"] == "é" * 4
    with pytest.raises(AibomLimitError, match="string_bytes"):
        load(tmp_path, raw, string_bytes=7)


def test_escaped_punctuation_does_not_add_structure(tmp_path):
    raw = json.dumps({"x": '\\"{[}],: \\u0061'}).encode()
    assert load(tmp_path, raw, nesting_depth=1) == json.loads(raw)


def test_valid_ignored_metadata_keeps_json_semantics(tmp_path):
    rng = random.Random(47)
    literals = [None, True, False, 0, -42, 1.25, "é", "\\\"[{x}]", ""]
    def value(depth):
        if depth == 0 or rng.randrange(3) == 0:
            return rng.choice(literals)
        if rng.randrange(2):
            return [value(depth - 1) for _ in range(rng.randrange(5))]
        return {f"key-{i}": value(depth - 1) for i in range(rng.randrange(5))}
    for _ in range(100):
        document = {"metadata": value(5)}
        wire = json.dumps(document, ensure_ascii=bool(rng.randrange(2))).encode()
        assert load(tmp_path, wire) == document


@pytest.mark.parametrize("raw", [
    b'{"x":NaN}', b'{"x":Infinity}', b'{"x":-Infinity}', b'{"x":1e999}',
    b'{"x":1,"x":2}', b'{"x":1,"\\u0078":2}',
    b'{"x":[1,]}', b'{"x":1,}', b'{"x":true}garbage',
    b'{"x":', b'{"x":"unterminated}', b'{"x":"bad\nline"}',
    b'{"x":"\\q"}', b'{"x":tru}', b'{"x":1]}', b'{"x":}',
])
def test_strict_malformed_rules_preserved(tmp_path, raw):
    with pytest.raises(ValueError):
        load(tmp_path, raw)


@pytest.mark.parametrize("raw", [b'[]', b'null', b'0', b'"text"'])
def test_root_must_remain_object(tmp_path, raw):
    with pytest.raises(ValueError, match="BOM must be a JSON object"):
        load(tmp_path, raw)


@pytest.mark.parametrize("name", ["artifact_entries", "artifact_files", "artifact_bytes"])
def test_artifact_work_limits_before_hashing(tmp_path, monkeypatch, name):
    artifact, bom, pin, _ = fixture(tmp_path)
    exact = sum(p.stat().st_size for p in artifact.iterdir()) if name == "artifact_bytes" else 2
    assert reconcile_aibom(bom, artifact, approved=pin,
                           limits=replace(AibomLimits(), **{name: exact})).status == "matched"
    monkeypatch.setattr(aibom, "_hash_member", lambda *args: pytest.fail("hashing began before budget check"))
    with pytest.raises(AibomLimitError) as error:
        reconcile_aibom(bom, artifact, approved=pin,
                        limits=replace(AibomLimits(), **{name: exact - 1}))
    assert error.value.limit_name == name


def test_unapproved_extra_files_also_count_toward_budget(tmp_path, monkeypatch):
    artifact, bom, pin, _ = fixture(tmp_path)
    (artifact / "extra").write_bytes(b"x" * 1_000)
    monkeypatch.setattr(aibom, "_hash_member", lambda *args: pytest.fail("hashing before total-byte budget"))
    with pytest.raises(AibomLimitError, match="artifact_bytes"):
        reconcile_aibom(bom, artifact, approved=pin, limits=AibomLimits(artifact_bytes=100))


def test_directory_work_is_bounded_and_exclusions_pruned(tmp_path, monkeypatch):
    artifact, bom, pin, _ = fixture(tmp_path)
    excluded = artifact / ".git"
    excluded.mkdir()
    for i in range(20):
        (excluded / str(i)).write_bytes(b"ignored")
    original = os.scandir
    def guarded_scandir(path):
        assert Path(path) != excluded, "bookkeeping directory was traversed"
        return original(path)
    monkeypatch.setattr(os, "scandir", guarded_scandir)
    assert reconcile_aibom(bom, artifact, approved=pin,
                           limits=AibomLimits(artifact_entries=3)).status == "matched"
    for i in range(4):
        (artifact / f"empty-{i}").mkdir()
    monkeypatch.setattr(aibom, "_hash_member", lambda *args: pytest.fail("hashing before traversal budget"))
    with pytest.raises(AibomLimitError, match="artifact_entries"):
        reconcile_aibom(bom, artifact, approved=pin, limits=AibomLimits(artifact_entries=3))


@pytest.mark.parametrize("change", ["grow", "shrink", "replace"])
def test_change_between_inventory_and_open_refused(tmp_path, monkeypatch, change):
    artifact, bom, pin, _ = fixture(tmp_path)
    original = aibom._hash_member
    def changed(path, info):
        if change == "grow":
            with path.open("ab") as handle:
                handle.write(b"extra")
        elif change == "shrink":
            path.write_bytes(b"")
        else:
            path.unlink()
            path.write_bytes(b"replacement")
        return original(path, info)
    monkeypatch.setattr(aibom, "_hash_member", changed)
    result = reconcile_aibom(bom, artifact, approved=pin)
    assert result.status == "mismatch" and not result.matched_files
    assert "changed" in result.reasons[0]


@pytest.mark.parametrize("change", ["grow", "shrink"])
def test_file_change_during_read_refused(tmp_path, monkeypatch, change):
    artifact, bom, pin, _ = fixture(tmp_path)
    original = aibom._open_regular
    class ChangingFile:
        def __init__(self, path):
            self.path = path
            self.handle = original(path)
            self.changed = False
        def __enter__(self): return self
        def __exit__(self, *args): self.handle.close()
        def fileno(self): return self.handle.fileno()
        def read(self, amount):
            if not self.changed:
                self.changed = True
                if change == "shrink":
                    self.path.write_bytes(b"")
                chunk = self.handle.read(amount)
                if change == "grow":
                    with self.path.open("ab") as writer:
                        writer.write(b"extra")
                return chunk
            return self.handle.read(amount)
    monkeypatch.setattr(aibom, "_open_regular",
                        lambda path: original(path) if path == bom else ChangingFile(path))
    result = reconcile_aibom(bom, artifact, approved=pin)
    assert result.status == "mismatch" and not result.matched_files


def symlink_or_skip(target, link, *, directory=False):
    try:
        link.symlink_to(target, target_is_directory=directory)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"native symlink capability unavailable: {type(exc).__name__}")


def test_bom_symlink_refused(tmp_path):
    artifact, bom, pin, _ = fixture(tmp_path)
    linked = tmp_path / "linked.json"
    symlink_or_skip(bom, linked)
    with pytest.raises(ValueError, match="regular files"):
        reconcile_aibom(linked, artifact, approved=pin)


def test_artifact_symlink_refused(tmp_path):
    artifact, bom, pin, _ = fixture(tmp_path)
    path = artifact / "weights.bin"
    outside = tmp_path / "outside"
    path.replace(outside)
    symlink_or_skip(outside, path)
    assert reconcile_aibom(bom, artifact, approved=pin).status == "mismatch"


def test_artifact_root_symlink_refused(tmp_path):
    artifact, bom, pin, _ = fixture(tmp_path)
    linked = tmp_path / "linked"
    symlink_or_skip(artifact, linked, directory=True)
    assert reconcile_aibom(bom, linked, approved=pin).status == "mismatch"


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX FIFO test requires native POSIX, never WSL")
def test_fifo_bom_refused_without_opening(tmp_path):
    path = tmp_path / "fifo"
    os.mkfifo(path)
    with pytest.raises(ValueError, match="regular files"):
        aibom._load_document(path, AibomLimits())


def test_special_file_substitution_after_lstat_is_refused(tmp_path, monkeypatch):
    path = tmp_path / "regular"
    path.write_bytes(b"test")
    original = os.fstat
    def changed(fd):
        info = list(original(fd))
        info[0] = stat.S_IFIFO | 0o600
        return os.stat_result(info)
    monkeypatch.setattr(os, "fstat", changed)
    with pytest.raises(ValueError, match="nonregular"):
        aibom._open_regular(path)


def test_regular_file_replacement_during_open_refused(tmp_path, monkeypatch):
    path = tmp_path / "original"
    path.write_bytes(b"original")
    saved = tmp_path / "saved"
    original_open = os.open
    def replaced(target, flags):
        path.replace(saved)
        path.write_bytes(b"replacement")
        return original_open(target, flags)
    monkeypatch.setattr(os, "open", replaced)
    with pytest.raises(ValueError, match="changed during open"):
        aibom._open_regular(path)


def test_bom_mutation_during_read_refused(tmp_path, monkeypatch):
    path = tmp_path / "bom.json"
    path.write_bytes(b'{"x":1}')
    original = aibom._open_regular
    class Changed:
        def __init__(self): self.handle = original(path)
        def __enter__(self): return self
        def __exit__(self, *args): self.handle.close()
        def fileno(self): return self.handle.fileno()
        def read(self, amount):
            raw = self.handle.read(amount)
            with path.open("ab") as output: output.write(b" ")
            return raw
    monkeypatch.setattr(aibom, "_open_regular", lambda _: Changed())
    with pytest.raises(ValueError, match="document changed"):
        aibom._load_document(path, AibomLimits())


def as_reparse(info):
    return SimpleNamespace(
        st_mode=info.st_mode, st_dev=info.st_dev, st_ino=info.st_ino,
        st_size=info.st_size, st_mtime_ns=info.st_mtime_ns,
        st_file_attributes=getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400),
    )


def test_bom_reparse_attribute_refused_before_open(tmp_path, monkeypatch):
    path = tmp_path / "bom.json"
    path.write_text("{}")
    original = Path.lstat
    monkeypatch.setattr(Path, "lstat", lambda self: as_reparse(original(self)))
    monkeypatch.setattr(os, "open", lambda *args: pytest.fail("reparse file was opened"))
    with pytest.raises(ValueError, match="reparse"):
        aibom._open_regular(path)


def test_opened_reparse_attribute_refused_and_descriptor_closed(tmp_path, monkeypatch):
    path = tmp_path / "bom.json"
    path.write_text("{}")
    original_stat, original_close = os.fstat, os.close
    closed = []
    monkeypatch.setattr(os, "fstat", lambda fd: as_reparse(original_stat(fd)))
    def close(fd):
        closed.append(fd)
        original_close(fd)
    monkeypatch.setattr(os, "close", close)
    with pytest.raises(ValueError, match="reparse"):
        aibom._open_regular(path)
    assert len(closed) == 1


def test_artifact_root_reparse_attribute_refused_before_traversal(tmp_path, monkeypatch):
    root = tmp_path / "artifact"
    root.mkdir()
    original = Path.lstat
    monkeypatch.setattr(Path, "lstat", lambda self: as_reparse(original(self)))
    monkeypatch.setattr(os, "scandir", lambda *args: pytest.fail("reparse root was traversed"))
    with pytest.raises(ValueError, match="reparse"):
        aibom._bounded_inventory(root, AibomLimits())


@pytest.mark.parametrize("kind", ["file", "directory"])
def test_artifact_member_reparse_attribute_refused(tmp_path, monkeypatch, kind):
    root = tmp_path / "artifact"
    root.mkdir()
    member = root / "member"
    member.mkdir() if kind == "directory" else member.write_bytes(b"test")
    original_stat, original_scandir = os.stat, os.scandir
    def altered(path, *args, **kwargs):
        result = original_stat(path, *args, **kwargs)
        return as_reparse(result) if Path(path) == member else result
    def scandir(path):
        assert Path(path) != member, "reparse member was traversed"
        return original_scandir(path)
    monkeypatch.setattr(os, "stat", altered)
    monkeypatch.setattr(os, "scandir", scandir)
    with pytest.raises(ValueError, match="reparse"):
        aibom._bounded_inventory(root, AibomLimits())


def test_pending_directory_reparse_substitution_refused(tmp_path, monkeypatch):
    root = tmp_path / "artifact"
    member = root / "member"
    member.mkdir(parents=True)
    original_lstat, original_scandir = Path.lstat, os.scandir
    def altered(path):
        result = original_lstat(path)
        return as_reparse(result) if path == member else result
    def scandir(path):
        assert Path(path) != member, "changed pending directory was traversed"
        return original_scandir(path)
    monkeypatch.setattr(Path, "lstat", altered)
    monkeypatch.setattr(os, "scandir", scandir)
    with pytest.raises(ValueError, match="changed.*reparse"):
        aibom._bounded_inventory(root, AibomLimits())


@pytest.mark.skipif(sys.platform != "win32", reason="native Windows junction test")
@pytest.mark.parametrize("position", ["root", "member"])
def test_native_windows_junction_refused_without_traversal(tmp_path, monkeypatch, position):
    import _winapi
    root = tmp_path / "artifact"
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    sentinel = outside / "untouched.bin"
    sentinel.write_bytes(b"outside declared artifact")
    junction = tmp_path / "root-junction" if position == "root" else root / "junction"
    try:
        _winapi.CreateJunction(str(outside), str(junction))
    except (AttributeError, OSError, NotImplementedError) as exc:
        pytest.skip(f"native junction capability unavailable: {type(exc).__name__}")
    original = os.scandir
    def scandir(path):
        assert Path(path) != junction, "junction target was traversed"
        return original(path)
    monkeypatch.setattr(os, "scandir", scandir)
    try:
        with pytest.raises(ValueError, match="reparse"):
            aibom._bounded_inventory(junction if position == "root" else root, AibomLimits())
        assert sentinel.read_bytes() == b"outside declared artifact"
    finally:
        # rmdir removes only the junction itself, never its target contents.
        junction.rmdir()
