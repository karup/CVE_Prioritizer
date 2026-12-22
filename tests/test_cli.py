import json

import pytest
from click.testing import CliRunner

from cve_prioritizer import cve_prioritizer as cli


@pytest.fixture
def no_keys(monkeypatch):
    # Keep the run keyless regardless of what the local .env holds
    monkeypatch.delenv("NIST_API", raising=False)
    monkeypatch.delenv("VULNCHECK_API", raising=False)


def _stub_worker(monkeypatch, captured):
    """Replace the network-touching pieces of a run with recording stubs."""
    monkeypatch.setattr(cli, "epss_batch_prefetch", lambda ids: None)

    def fake_worker(cve_id, *args):
        captured.append(cve_id)
        args[3].release()

    monkeypatch.setattr(cli, "worker", fake_worker)


def test_main_normalizes_dedupes_and_rejects_invalid(monkeypatch, no_keys):
    captured = []
    _stub_worker(monkeypatch, captured)
    monkeypatch.setattr(cli.time, "sleep", lambda s: None)

    result = CliRunner().invoke(cli.main, ["-l", " cve-2021-44228 ,CVE-2021-44228,,not-a-cve,cve-2019-0708"])

    assert result.exit_code == 0, result.output
    assert sorted(captured) == ["CVE-2019-0708", "CVE-2021-44228"]
    assert "Error: CVEs should be provided in the standard format" in result.output


def test_main_throttles_keyless_runs_over_five(monkeypatch, no_keys):
    captured = []
    _stub_worker(monkeypatch, captured)
    sleeps = []
    monkeypatch.setattr(cli.time, "sleep", sleeps.append)

    ids = ",".join(f"CVE-2020-000{i}" for i in range(6))
    result = CliRunner().invoke(cli.main, ["-l", ids])

    assert result.exit_code == 0, result.output
    assert len(captured) == 6
    # NVD allows 5 requests per 30 s without a key: 6 s spacing beyond that
    assert all(s == 6 for s in sleeps)


def test_main_keeps_one_second_spacing_at_five_or_fewer(monkeypatch, no_keys):
    captured = []
    _stub_worker(monkeypatch, captured)
    sleeps = []
    monkeypatch.setattr(cli.time, "sleep", sleeps.append)

    ids = ",".join(f"CVE-2020-000{i}" for i in range(5))
    result = CliRunner().invoke(cli.main, ["-l", ids])

    assert result.exit_code == 0, result.output
    assert all(s == 1 for s in sleeps)


def test_main_json_metadata_and_csv_columns(tmp_path, monkeypatch, no_keys):
    json_path = tmp_path / "out.json"
    csv_path = tmp_path / "out.csv"

    monkeypatch.setattr(cli, "epss_batch_prefetch", lambda ids: None)

    def fake_worker(cve_id, *args):
        results = args[10]
        priority = "P4" if cve_id.endswith("1") else "Unscored"
        results.append({
            "cve_id": cve_id,
            "priority": priority,
            "epss": 0.1,
            "epss_percentile": 0.5,
            "cvss_base_score": 1.0,
            "cvss_version": "CVSS 3.1",
            "cvss_severity": "LOW",
            "kev": "FALSE",
            "kev_source": "CISA",
            "cpe": "",
            "vector": "",
            "status": "ok",
            "reason": "test",
        })
        args[3].release()

    monkeypatch.setattr(cli, "worker", fake_worker)
    monkeypatch.setattr(cli.time, "sleep", lambda s: None)

    result = CliRunner().invoke(cli.main, ["-l", "CVE-2020-0001,CVE-2020-0002,not-a-cve",
                                           "-o", str(csv_path), "-j", str(json_path)])

    assert result.exit_code == 0, result.output

    data = json.loads(json_path.read_text())
    assert data["metadata"]["scored"] == 1
    assert data["metadata"]["unscored"] == 1
    assert data["metadata"]["invalid"] == 1
    assert len(data["cves"]) == 2

    header = csv_path.read_text().splitlines()[0]
    assert header.startswith("cve_id,priority,epss,epss_percentile,cvss,cvss_version,cvss_severity,kev,")
    assert header.endswith(",vector,status,reason")


class _RecordingStream:
    def __init__(self):
        self.calls = []

    def reconfigure(self, **kwargs):
        self.calls.append(kwargs)


def test_reconfigure_streams_sets_error_replace(monkeypatch):
    out, err = _RecordingStream(), _RecordingStream()
    monkeypatch.setattr(cli.sys, "stdout", out)
    monkeypatch.setattr(cli.sys, "stderr", err)

    cli._reconfigure_streams()

    assert out.calls == [{"errors": "replace"}]
    assert err.calls == [{"errors": "replace"}]


def test_reconfigure_streams_tolerates_streams_without_reconfigure(monkeypatch):
    monkeypatch.setattr(cli.sys, "stdout", object())
    monkeypatch.setattr(cli.sys, "stderr", object())

    cli._reconfigure_streams()  # must not raise
