"""Ways a ledger file gets damaged in ordinary use."""
import json
import multiprocessing

import pytest

from moth_ledger import Ledger, LedgerError, make_producer
from moth_ledger.cli import main

P = make_producer("tool", "1")
T = "2026-09-23T00:00:00Z"


def _add(ledger, reason="r", **kw):
    return ledger.append_refusal(P, T, reason=reason, **kw)


def _write(path, start):
    ledger = Ledger(path)
    start.wait()  # otherwise the first can finish before the second begins
    for i in range(100):
        _add(ledger, f"{i}")


def test_two_writers_do_not_fork_the_chain(tmp_path):
    path = tmp_path / "c.jsonl"
    ctx = multiprocessing.get_context("spawn")
    start = ctx.Barrier(2)
    procs = [ctx.Process(target=_write, args=(path, start)) for _ in range(2)]
    for p in procs:
        p.start()
    for p in procs:
        p.join()
    ok, errors = Ledger(path).verify_chain()
    assert ok, errors[:1]
    assert len(list(Ledger(path).rows())) == 200


def test_lost_trailing_newline_does_not_glue_rows(tmp_path):
    ledger = Ledger(tmp_path / "l.jsonl")
    _add(ledger)
    ledger.path.write_bytes(ledger.path.read_bytes().rstrip(b"\n"))
    _add(ledger)
    assert ledger.verify_chain() == (True, [])


def test_stored_row_cannot_be_appended_again(tmp_path):
    ledger = Ledger(tmp_path / "l.jsonl")
    row = _add(ledger)
    with pytest.raises(LedgerError):
        ledger.append(row)
    assert ledger.verify_chain()[0]


def test_non_string_keys_verify_after_reload(tmp_path):
    ledger = Ledger(tmp_path / "l.jsonl")
    _add(ledger, extra={2: "a", 10: "b"})
    assert ledger.verify_chain() == (True, [])


@pytest.mark.parametrize("line", ["null", json.dumps({"row_hash": "0" * 16, "chain_hash": "zz"})])
def test_junk_rows_are_reported_not_crashed(tmp_path, line):
    ledger = Ledger(tmp_path / "l.jsonl")
    ledger.path.write_text(line + "\n" + line + "\n")
    ok, errors = ledger.verify_chain()
    assert not ok and errors


def test_verify_and_show_refuse_a_missing_file(tmp_path):
    path = str(tmp_path / "nope.jsonl")
    assert main(["verify", path]) == 2
    assert main(["show", path]) == 2


def test_show_accepts_v2_kinds(tmp_path):
    path = tmp_path / "l.jsonl"
    _add(Ledger(path))
    assert main(["show", str(path), "--kind", "FINDING/v2"]) == 0
