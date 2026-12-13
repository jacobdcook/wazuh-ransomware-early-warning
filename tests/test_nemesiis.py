"""NemesIIS (CVE-2026-142748): IIS worker compile, then command, then MSBuild ransomware stage."""
import copy

import pytest

from tests.rule_engine import evaluate, evaluate_sequence, match


@pytest.fixture
def chain(sample_events_by_tc):
    return copy.deepcopy(sample_events_by_tc["TC-13"])


def _fired(events, rules):
    return 100125 in {r.id for r in evaluate_sequence(events, rules)}


def _rule(rules, rid):
    return next(r for r in rules if r.id == rid)


def test_levels(rules):
    got = {rid: _rule(rules, rid).level for rid in range(100123, 100127)}
    assert got == {100123: 3, 100124: 12, 100125: 14, 100126: 12}


def test_compile_alone_is_recorded_but_does_not_alert(rules, chain):
    assert match(_rule(rules, 100123), chain[0])
    assert evaluate(chain[0], rules) is None
    assert not _fired(chain[:1], rules)


def test_compile_then_command_fires(rules, chain):
    assert _fired(chain[:2], rules)


def test_command_without_compile_stays_at_100124(rules, chain):
    assert evaluate(chain[1], rules).id == 100124
    assert not _fired(chain[1:2], rules)


@pytest.mark.parametrize("ts", ["2026-12-12T03:12:00.000+0000", "2026-12-12T03:09:50.000+0000"])
def test_outside_window_or_reversed_does_not_correlate(rules, chain, ts):
    chain[1]["timestamp"] = ts
    assert not _fired(chain[:2], rules)


def test_different_host_does_not_correlate(rules, chain):
    chain[1]["win"]["system"]["computer"] = "SRV-WEB-02"
    assert not _fired(chain[:2], rules)


def test_shell_from_a_lookalike_worker_path_is_not_iis(rules, chain):
    chain[1]["win"]["eventdata"]["parentImage"] = r"C:\Users\Public\w3wp.exe"
    assert not match(_rule(rules, 100124), chain[1])
