"""Single-package offline mode must not fetch, and missing evidence is not clean."""
import argparse
import subprocess

import pytest
import dependency_analyzer as dayv
import depsdev_client
import osv_offline


def args(**overrides):
    return argparse.Namespace(**dict(
        dict(package="example", ecosystem="pypi", offline=True, version="1.2.3"),
        **overrides,
    ))


@pytest.fixture
def scan(monkeypatch):
    def unexpected(*a, **kw):
        pytest.fail("offline package scan called a network-capable path")
    monkeypatch.setattr(subprocess, "run", unexpected)
    monkeypatch.setattr(depsdev_client, "get_findings", unexpected)
    monkeypatch.setattr(osv_offline, "download_offline_db", unexpected)
    monkeypatch.setattr(osv_offline, "db_meta", lambda _: {"vulns": 0})

    class Analyzer:
        osv_scan_status = {"scanned": True, "skipped": {}}
        ignored_vulnerabilities = []
        closed = False

        def __init__(self, *, offline_db, **kw):
            assert offline_db

        def build_dependency_graph(self, packages, edges):
            assert [p.version for p in packages] == ["1.2.3"]
            assert packages[0].version_resolved

        def assess_security(self):
            return []

        def close(self):
            type(self).closed = True

    monkeypatch.setattr(dayv, "DependencyAnalyzer", Analyzer)
    return Analyzer


def test_offline_exact_never_calls_network(scan, capsys):
    dayv.cmd_security(args())
    assert "未发现已知安全漏洞" in capsys.readouterr().out
    assert scan.closed


@pytest.mark.parametrize("version", [None, "^1.2.3", "1.2.x", "latest"])
def test_offline_requires_exact_version(scan, version):
    with pytest.raises(SystemExit) as err:
        dayv.cmd_security(args(version=version))
    assert err.value.code == dayv.EXIT_INPUT_ERROR


def test_offline_rejects_download(scan):
    with pytest.raises(SystemExit) as err:
        dayv.cmd_security(args(download_offline_db=True))
    assert err.value.code == dayv.EXIT_INPUT_ERROR


@pytest.mark.parametrize("status", [
    {"scanned": False, "reason": "offline error"},
    {"scanned": True, "skipped": {"complex_ranges": ["example@1.2.3"]}},
])
def test_incomplete_not_reported_as_clean(scan, status, capsys):
    scan.osv_scan_status = status
    with pytest.raises(SystemExit) as err:
        dayv.cmd_security(args())
    assert err.value.code == dayv.EXIT_SCAN_INCOMPLETE
    assert "未发现已知安全漏洞" not in capsys.readouterr().out
    assert scan.closed


def test_missing_database_is_incomplete(scan, monkeypatch):
    monkeypatch.setattr(osv_offline, "db_meta", lambda _: None)
    with pytest.raises(SystemExit) as err:
        dayv.cmd_security(args())
    assert err.value.code == dayv.EXIT_SCAN_INCOMPLETE
