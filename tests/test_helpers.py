import csv
import io
import json
import logging
import time
from datetime import datetime, timedelta, timezone
from threading import Semaphore, Thread

import pytest
import requests

from scripts import helpers
from scripts.constants import CISA_KEV_URL
from scripts.helpers import (
    is_valid_cve,
    nist_check,
    normalize_cve_list,
    parse_cpe,
    parse_report,
    truncate_string,
    vulncheck_check,
    worker,
)


# ---------------------------------------------------------------------------
# parse_cpe
# ---------------------------------------------------------------------------

def test_parse_cpe_extracts_vendor_and_product():
    vendor, product = parse_cpe("cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*")
    assert vendor == "apache"
    assert product == "log4j"


def test_parse_cpe_empty_placeholder():
    vendor, product = parse_cpe("cpe:2.3:::::::::::")
    assert vendor == ""
    assert product == ""


def test_parse_cpe_cut_short_does_not_raise():
    assert parse_cpe("cpe:2.3:a:microsoft") == ("microsoft", None)
    assert parse_cpe("cpe:2.3:a") == (None, None)
    assert parse_cpe("") == (None, None)


# ---------------------------------------------------------------------------
# truncate_string
# ---------------------------------------------------------------------------

def test_truncate_string_short_input_unchanged():
    assert truncate_string("short", 10) == "short"


def test_truncate_string_long_input_ellipsized():
    result = truncate_string("a" * 20, 10)
    assert result == "a" * 7 + "..."
    assert len(result) == 10


# ---------------------------------------------------------------------------
# is_valid_cve
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("cve_id", ["CVE-2021-44228", "CVE-1999-0001", "CVE-2024-123456"])
def test_is_valid_cve_accepts_standard_ids(cve_id):
    assert is_valid_cve(cve_id)


@pytest.mark.parametrize("cve_id", ["CVE-21-44228", "cve-2021-44228", "CVE-2021-1", "not-a-cve", ""])
def test_is_valid_cve_rejects_malformed_ids(cve_id):
    assert not is_valid_cve(cve_id)


# ---------------------------------------------------------------------------
# parse_report
# ---------------------------------------------------------------------------

NESSUS_XML = """<?xml version="1.0"?>
<NessusClientData_v2>
  <Report name="test">
    <ReportHost name="host1">
      <ReportItem port="443" pluginID="1">
        <cve>CVE-2021-44228</cve>
        <cve>CVE-2019-0708</cve>
        <cve>not-a-cve</cve>
      </ReportItem>
      <ReportItem port="80" pluginID="2">
        <cve>CVE-2021-44228</cve>
      </ReportItem>
    </ReportHost>
  </Report>
</NessusClientData_v2>
"""

OPENVAS_XML = """<?xml version="1.0"?>
<report>
  <results>
    <result>
      <nvt oid="1.3.6.1.4.1.25623.1.0.1">
        <refs>
          <ref type="cve" id="CVE-2019-0708"/>
          <ref type="url" id="https://example.com/advisory"/>
        </refs>
      </nvt>
    </result>
    <result>
      <nvt oid="1.3.6.1.4.1.25623.1.0.2">
        <refs>
          <ref type="cve" id="CVE-2021-44228"/>
        </refs>
      </nvt>
    </result>
  </results>
</report>
"""


def test_parse_report_nessus_dedupes_and_filters(tmp_path):
    report = tmp_path / "scan.nessus"
    report.write_text(NESSUS_XML)
    result = parse_report(str(report), "nessus")
    assert sorted(result) == ["CVE-2019-0708", "CVE-2021-44228"]


def test_parse_report_openvas_reads_cve_refs_only(tmp_path):
    report = tmp_path / "scan.xml"
    report.write_text(OPENVAS_XML)
    result = parse_report(str(report), "openvas")
    assert sorted(result) == ["CVE-2019-0708", "CVE-2021-44228"]


def test_parse_report_invalid_xml_returns_empty(tmp_path):
    report = tmp_path / "broken.nessus"
    report.write_text("<not-closed>")
    assert parse_report(str(report), "nessus") == []


# ---------------------------------------------------------------------------
# worker priority logic
# ---------------------------------------------------------------------------

def _nist_result(**overrides):
    result = {
        "status": "ok",
        "cvss_version": "CVSS 3.1",
        "cvss_baseScore": 5.0,
        "cvss_severity": "MEDIUM",
        "cisa_kev": False,
        "exploit_maturity_attacked": False,
        "ransomware": "",
        "cpe": "cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    }
    result.update(overrides)
    return result


def _run_worker(monkeypatch, nist_result, epss_result, save_output=None):
    """Run worker with mocked fetchers, default thresholds (CVSS 6.0 / EPSS 0.2)."""
    monkeypatch.setattr(helpers, "nist_check", lambda *a, **k: nist_result)
    monkeypatch.setattr(helpers, "epss_check", lambda *a, **k: epss_result)
    results = []
    worker(
        "CVE-2000-0001", 6.0, 0.2, False, Semaphore(1), False, 3,
        save_output=save_output, results=results,
    )
    return results


def test_worker_kev_is_priority_1_plus(monkeypatch):
    results = _run_worker(
        monkeypatch,
        _nist_result(cisa_kev="2021-12-10", ransomware="TRUE"),
        {"epss": 0.9, "percentile": 0.99},
    )
    assert results[0]["priority"] == "P1+"
    assert results[0]["kev"] == "TRUE"


def test_worker_exploit_maturity_is_priority_1_plus(monkeypatch):
    results = _run_worker(
        monkeypatch,
        _nist_result(exploit_maturity_attacked=True),
        {"epss": 0.01, "percentile": 0.1},
    )
    assert results[0]["priority"] == "P1+"
    assert results[0]["kev"] == "FALSE"


@pytest.mark.parametrize(
    "cvss,epss,expected",
    [
        (9.8, 0.9, "P1"),   # high CVSS, high EPSS
        (9.8, 0.01, "P2"),  # high CVSS, low EPSS
        (4.0, 0.9, "P3"),   # low CVSS, high EPSS
        (4.0, 0.01, "P4"),  # low CVSS, low EPSS
    ],
)
def test_worker_quadrant_priorities(monkeypatch, cvss, epss, expected):
    results = _run_worker(
        monkeypatch,
        _nist_result(cvss_baseScore=cvss),
        {"epss": epss, "percentile": 0.5},
    )
    assert results[0]["priority"] == expected


def test_worker_fetch_failure_produces_unscored_row(monkeypatch):
    # Old behaviour: fetchers signal failure with empty-string fields and the
    # worker swallowed the comparison TypeError, dropping the CVE silently.
    # Every valid CVE must now still get exactly one row, marked Unscored.
    results = _run_worker(
        monkeypatch,
        _nist_result(status="error", cvss_baseScore="", cvss_severity="", cisa_kev="",
                     exploit_maturity_attacked="", cpe="", vector=""),
        {"epss": None, "percentile": None},
    )
    assert len(results) == 1
    assert results[0]["priority"] == "Unscored"
    assert results[0]["status"] == "error"
    assert results[0]["cvss_base_score"] is None
    assert results[0]["epss"] is None


def test_worker_writes_csv_row(monkeypatch):
    output = io.StringIO()
    _run_worker(
        monkeypatch,
        _nist_result(cvss_baseScore=9.8),
        {"epss": 0.9, "percentile": 0.97},
        save_output=output,
    )
    row = output.getvalue().strip().split(",")
    assert row[0] == "CVE-2000-0001"
    assert row[1] == "Priority 1"
    assert row[2] == "0.9"
    assert row[3] == "0.97"


# ---------------------------------------------------------------------------
# CISA KEV catalog cache
# ---------------------------------------------------------------------------

class _FakeResponse:
    status_code = 200

    def __init__(self, payload):
        self._payload = payload

    def raise_for_status(self):
        pass

    def json(self):
        return self._payload


_KEV_PAYLOAD = {
    "vulnerabilities": [
        {"cveID": "CVE-2021-44228", "knownRansomwareCampaignUse": "Known"},
    ]
}

_NVD_KEV_PAYLOAD = {
    "totalResults": 1,
    "vulnerabilities": [
        {
            "cve": {
                "cisaExploitAdd": "2021-12-10",
                "configurations": [
                    {"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"}]}]}
                ],
                "metrics": {
                    "cvssMetricV31": [
                        {
                            "cvssData": {
                                "baseScore": 10.0,
                                "baseSeverity": "CRITICAL",
                                "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                            }
                        }
                    ]
                },
            }
        }
    ],
}

_VULNCHECK_PAYLOAD = {
    "_meta": {"total_documents": 1},
    "data": [
        {
            "id": "CVE-2020-29127",
            "cisaExploitAdd": None,
            "configurations": [
                {"nodes": [{"cpeMatch": [{"criteria": "cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*"}]}]}
            ],
            "metrics": {
                "cvssMetricV31": [
                    {
                        "cvssData": {
                            "baseScore": 7.5,
                            "baseSeverity": "HIGH",
                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                        }
                    }
                ]
            },
        }
    ],
}


def _stub_requests_get(monkeypatch, source_payload, kev_hits=None):
    """Route requests.get to the CISA KEV feed or the CVE source by URL."""
    def fake_get(url, **kwargs):
        if url == CISA_KEV_URL:
            if kev_hits is not None:
                kev_hits.append(url)
            return _FakeResponse(_KEV_PAYLOAD)
        return _FakeResponse(source_payload)

    monkeypatch.setattr(helpers.requests, "get", fake_get)


def test_nist_check_kev_cve_reads_ransomware_flag_from_catalog(monkeypatch):
    # nist_check reaches the catalog only for KEV-listed CVEs; a missing
    # _get_kev_catalog raises NameError here and the CVE silently vanishes.
    _stub_requests_get(monkeypatch, _NVD_KEV_PAYLOAD)

    result = nist_check("CVE-2021-44228", None, 3)

    assert result.get("cisa_kev") == "2021-12-10"
    assert result.get("ransomware") == "KNOWN"
    assert result.get("cvss_baseScore") == 10.0


def test_vulncheck_check_reaches_catalog_for_every_cve(monkeypatch):
    # The NVD++ path calls the catalog before the CVE loop, KEV-listed or not,
    # so a missing _get_kev_catalog drops every result on that path.
    _stub_requests_get(monkeypatch, _VULNCHECK_PAYLOAD)

    result = vulncheck_check("CVE-2020-29127", "test-key", False, 3)

    assert result.get("cvss_baseScore") == 7.5
    assert not result.get("cisa_kev")
    assert result.get("ransomware") == ""


def test_kev_catalog_downloaded_once_per_run(monkeypatch):
    kev_hits = []
    _stub_requests_get(monkeypatch, _NVD_KEV_PAYLOAD, kev_hits=kev_hits)

    threads = [Thread(target=nist_check, args=("CVE-2021-44228", None, 3)) for _ in range(20)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()

    assert len(kev_hits) == 1


# ---------------------------------------------------------------------------
# nist_check: metric selection, KEV without CVSS, statuses
# ---------------------------------------------------------------------------

_NVD_MULTI_SOURCE_PAYLOAD = {
    "totalResults": 1,
    "vulnerabilities": [
        {
            "cve": {
                "cisaExploitAdd": False,
                "configurations": [],
                "metrics": {
                    "cvssMetricV31": [
                        {"source": "microsoft@security", "type": "Secondary",
                         "cvssData": {"baseScore": 5.5, "baseSeverity": "MEDIUM",
                                      "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L"}},
                        {"source": "nvd@nist.gov", "type": "Secondary",
                         "cvssData": {"baseScore": 10.0, "baseSeverity": "CRITICAL",
                                      "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}},
                    ]
                },
            }
        }
    ],
}


def test_nist_check_prefers_nvd_source_score(monkeypatch):
    # CVE-2020-1472 shape: Microsoft's 5.5 is listed first, NVD's 10.0 second,
    # both "Secondary". Order alone must not decide; the NVD source wins.
    _stub_requests_get(monkeypatch, _NVD_MULTI_SOURCE_PAYLOAD)

    result = nist_check("CVE-2020-1472", None, 3)

    assert result.get("status") == "ok"
    assert result.get("cvss_baseScore") == 10.0
    assert result.get("cvss_version") == "CVSS V31"


def test_nist_check_kev_without_cvss_keeps_flag(monkeypatch):
    # A KEV-listed CVE with no CVSS metric yet must keep its flag so the
    # worker can still mark it Priority 1+; nist_check used to lose it.
    payload = {
        "totalResults": 1,
        "vulnerabilities": [
            {"cve": {"cisaExploitAdd": "2024-01-01", "configurations": [], "vulnStatus": "Analyzed"}},
        ],
    }
    _stub_requests_get(monkeypatch, payload)

    result = nist_check("CVE-2024-00001", None, 3)

    assert result.get("status") == "ok"
    assert result.get("cisa_kev") == "2024-01-01"
    assert result.get("cvss_baseScore") == ""


def test_worker_kev_without_cvss_is_priority_1_plus(monkeypatch):
    # KEV-but-EPSS-missing: neither the comparison nor the formatting may raise
    results = _run_worker(
        monkeypatch,
        _nist_result(cisa_kev="2024-01-01", cvss_baseScore="", cvss_version="", cvss_severity=""),
        {"epss": None, "percentile": None},
    )
    assert len(results) == 1
    assert results[0]["priority"] == "P1+"
    assert results[0]["kev"] == "TRUE"


@pytest.mark.parametrize("vuln_status", ["Received", "Awaiting Analysis", "Undergoing Analysis"])
def test_nist_check_analysis_statuses(monkeypatch, vuln_status):
    payload = {"totalResults": 1, "vulnerabilities": [{"cve": {"vulnStatus": vuln_status}}]}
    _stub_requests_get(monkeypatch, payload)
    assert nist_check("CVE-2025-00001", None, 3).get("status") == "awaiting analysis"


def test_nist_check_no_usable_cvss_is_never_ok(monkeypatch):
    # A record found without any usable CVSS must say so, not report "ok"
    payload = {"totalResults": 1, "vulnerabilities": [{"cve": {"vulnStatus": "Analyzed", "configurations": []}}]}
    _stub_requests_get(monkeypatch, payload)

    result = nist_check("CVE-2025-00002", None, 3)

    assert result.get("status") == "no score"
    assert result.get("cvss_baseScore") == ""


def test_nist_check_not_found_status(monkeypatch):
    _stub_requests_get(monkeypatch, {"totalResults": 0, "vulnerabilities": []})
    assert nist_check("CVE-2025-99999", None, 3).get("status") == "not found"


class _StatusResponse(_FakeResponse):
    def __init__(self, payload, status_code):
        super().__init__(payload)
        self.status_code = status_code

    def raise_for_status(self):
        if self.status_code >= 400:
            raise requests.exceptions.HTTPError(f"{self.status_code} error", response=self)


def test_nist_check_rate_limited_after_retries(monkeypatch, capsys):
    monkeypatch.setattr(helpers.requests, "get", lambda url, **kw: _StatusResponse({}, 429))
    waits = []
    monkeypatch.setattr(helpers, "_sleep", waits.append)

    result = nist_check("CVE-2021-44228", None, 3)

    assert result.get("status") == "rate limited"
    assert waits == [6, 12, 24]
    assert "API key" in capsys.readouterr().out


def test_nist_check_bad_key_message_only_for_auth_codes(monkeypatch, capsys):
    monkeypatch.setattr(helpers.requests, "get", lambda url, **kw: _StatusResponse({}, 401))

    result = nist_check("CVE-2021-44228", "bad-key", 3)

    assert result.get("status") == "error"
    assert "check CVE ID or API Key" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# _http_get retry behaviour
# ---------------------------------------------------------------------------

def _recording_get(monkeypatch, responses):
    """Route requests.get to a scripted list of responses or exceptions."""
    calls = []

    def fake_get(url, **kwargs):
        calls.append((url, kwargs))
        item = responses[min(len(calls) - 1, len(responses) - 1)]
        if isinstance(item, Exception):
            raise item
        return item

    monkeypatch.setattr(helpers.requests, "get", fake_get)
    return calls


def test_http_get_retries_server_error_then_succeeds(monkeypatch):
    waits = []
    monkeypatch.setattr(helpers, "_sleep", waits.append)
    calls = _recording_get(monkeypatch, [_StatusResponse({}, 503), _FakeResponse({"ok": True})])

    response = helpers._http_get("https://example.com/x")

    assert response.status_code == 200
    assert len(calls) == 2
    assert waits == [6]


def test_http_get_retries_connection_error(monkeypatch):
    waits = []
    monkeypatch.setattr(helpers, "_sleep", waits.append)
    calls = _recording_get(monkeypatch, [requests.exceptions.ConnectionError("boom"), _FakeResponse({})])

    helpers._http_get("https://example.com/x")

    assert len(calls) == 2
    assert waits == [6]


def test_http_get_does_not_retry_404(monkeypatch):
    calls = _recording_get(monkeypatch, [_StatusResponse({}, 404)])

    response = helpers._http_get("https://example.com/x")

    assert response.status_code == 404
    assert len(calls) == 1


def test_http_get_honours_excluded_retry_statuses(monkeypatch):
    # VulnCheck: 403 means a bad key, not a busy server, so it is excluded
    calls = _recording_get(monkeypatch, [_StatusResponse({}, 403)])

    response = helpers._http_get("https://example.com/x", retry_statuses=(429, 500, 502, 503, 504))

    assert response.status_code == 403
    assert len(calls) == 1


def test_http_get_uses_retry_after_header(monkeypatch):
    waits = []
    monkeypatch.setattr(helpers, "_sleep", waits.append)

    class _Limited(_StatusResponse):
        headers = {"Retry-After": "3"}

    calls = _recording_get(monkeypatch, [_Limited({}, 429), _FakeResponse({})])
    helpers._http_get("https://example.com/x")

    assert waits == [3]


def test_http_get_default_timeout(monkeypatch):
    calls = _recording_get(monkeypatch, [_FakeResponse({})])
    helpers._http_get("https://example.com/x")
    assert calls[0][1]["timeout"] == 30


def test_http_get_gives_up_after_four_attempts(monkeypatch):
    waits = []
    monkeypatch.setattr(helpers, "_sleep", waits.append)
    calls = _recording_get(monkeypatch, [_StatusResponse({}, 429)])

    response = helpers._http_get("https://example.com/x")

    assert len(calls) == 4
    assert waits == [6, 12, 24]
    assert response.status_code == 429


# ---------------------------------------------------------------------------
# cvelist_check (local mirror)
# ---------------------------------------------------------------------------

def _write_cvelist(tmp_path, cve_id, containers):
    year = cve_id.split("-")[1]
    number = int(cve_id.split("-")[2])
    block = "0xxx" if number < 1000 else f"{str(number)[:-3]}xxx"
    directory = tmp_path / "cves" / year / block
    directory.mkdir(parents=True)
    (directory / f"{cve_id}.json").write_text(json.dumps({"containers": containers}))
    return str(tmp_path)


_CVELIST_LOG4J = {
    "cna": {
        "metrics": [
            {"cvssV3_1": {"version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                          "baseScore": 10.0, "baseSeverity": "CRITICAL"}},
        ],
        "affected": [{"vendor": "apache", "product": "log4j"}],
    },
    "adp": [
        {"metrics": [{"other": {"type": "kev"}}]},
    ],
}


def test_cvelist_check_reads_cna_cvss_and_kev(tmp_path):
    base = _write_cvelist(tmp_path, "CVE-2021-44228", _CVELIST_LOG4J)

    result = helpers.cvelist_check("CVE-2021-44228", base)

    assert result.get("status") == "ok"
    assert result.get("cvss_version") == "CVSS V31"
    assert result.get("cvss_baseScore") == 10.0
    assert result.get("cvss_severity") == "CRITICAL"
    assert result.get("cisa_kev") is True


_CVELIST_NO_OTHER = {
    "cna": {
        "metrics": [{"cvssV3_1": {"baseScore": 7.5, "baseSeverity": "HIGH", "vectorString": "CVSS:3.1/AV:N"}}],
        "affected": [],
    },
    "adp": [{"metrics": [{"product": "standard"}]}, {"metrics": [{"other": {"type": "ssvc"}}]}],
}


def test_cvelist_check_metrics_without_other_do_not_crash(tmp_path):
    # metric.get('other', '').get('type') raised AttributeError on records
    # whose metrics have no "other", which lost most records
    base = _write_cvelist(tmp_path, "CVE-2023-4863", _CVELIST_NO_OTHER)

    result = helpers.cvelist_check("CVE-2023-4863", base)

    assert result.get("status") == "ok"
    assert result.get("cvss_baseScore") == 7.5
    assert result.get("cisa_kev") is False


_CVELIST_ADP_ONLY = {
    "cna": {"affected": [{"vendor": "a", "product": "b"}]},
    "adp": [{"metrics": [{"cvssV3_1": {"baseScore": 8.8, "baseSeverity": "HIGH",
                                       "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"}}]}],
}


def test_cvelist_check_falls_back_to_adp_metrics(tmp_path):
    base = _write_cvelist(tmp_path, "CVE-2019-0708", _CVELIST_ADP_ONLY)

    result = helpers.cvelist_check("CVE-2019-0708", base)

    assert result.get("cvss_baseScore") == 8.8
    assert result.get("cvss_version") == "CVSS V31"


def test_cvelist_check_missing_score_is_empty_not_zero(tmp_path):
    base = _write_cvelist(tmp_path, "CVE-2025-12345", {"cna": {"affected": []}})

    result = helpers.cvelist_check("CVE-2025-12345", base)

    assert result.get("status") == "no score"
    assert result.get("cvss_baseScore") == ""
    assert result.get("cvss_version") == ""


def test_cvelist_check_honours_cvss_version(tmp_path):
    containers = {
        "cna": {"metrics": [
            {"cvssV3_1": {"baseScore": 9.8, "baseSeverity": "CRITICAL", "vectorString": "CVSS:3.1/AV:N"}},
            {"cvssV4_0": {"baseScore": 6.9, "baseSeverity": "MEDIUM", "vectorString": "CVSS:4.0/AV:N/AC:L/E:A"}},
        ]},
        "adp": [],
    }
    base = _write_cvelist(tmp_path, "CVE-2024-3094", containers)

    result = helpers.cvelist_check("CVE-2024-3094", base, 4)
    assert result.get("cvss_version") == "CVSS V40"
    assert result.get("cvss_baseScore") == 6.9
    assert result.get("exploit_maturity_attacked") is True

    result3 = helpers.cvelist_check("CVE-2024-3094", base, 3)
    assert result3.get("cvss_version") == "CVSS V31"
    assert result3.get("exploit_maturity_attacked") is False


def test_cvelist_check_missing_file_status(tmp_path):
    result = helpers.cvelist_check("CVE-2025-99999", str(tmp_path))
    assert result.get("status") == "not found"


def test_worker_cvelist_mode_passes_cvss_version(monkeypatch):
    seen = {}

    def fake_check(cve_id, local_base_path, cvss_version):
        seen["cvss_version"] = cvss_version
        return _nist_result()

    monkeypatch.setattr(helpers, "cvelist_check", fake_check)
    monkeypatch.setattr(helpers, "epss_check", lambda *a, **k: {"epss": 0.9, "percentile": 0.99})
    results = []

    worker("CVE-2021-44228", 6.0, 0.2, False, Semaphore(1), False, 4,
           results=results, use_cvelist=True)

    assert seen["cvss_version"] == 4
    assert results[0]["kev_source"] == "CVE LIST V5"


def test_worker_crash_still_produces_one_error_row(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("fetch exploded")

    monkeypatch.setattr(helpers, "nist_check", boom)
    monkeypatch.setattr(helpers, "epss_check", lambda *a, **k: {"epss": None, "percentile": None})
    results = []
    output = io.StringIO()

    worker("CVE-2000-0001", 6.0, 0.2, False, Semaphore(1), False, 3,
           save_output=output, results=results)

    assert len(results) == 1
    assert results[0]["priority"] == "Unscored"
    assert results[0]["status"] == "error"
    assert "Error:" in results[0]["reason"]


# ---------------------------------------------------------------------------
# print_and_write robustness
# ---------------------------------------------------------------------------

def test_print_and_write_none_values_do_not_raise(capsys):
    # KEV-but-EPSS-missing: None must never reach a format spec
    output = io.StringIO()
    helpers.print_and_write(output, "CVE-2021-44228", "Priority 1+", None, None, None, "", "",
                            "TRUE", "", "FALSE", "CISA", True,
                            "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*", "", False,
                            status="ok", reason="Listed in CISA KEV")

    assert "N/A" in capsys.readouterr().out
    row = next(csv.reader(io.StringIO(output.getvalue())))
    assert row[2] == "" and row[3] == "" and row[4] == ""  # missing numbers stay empty in the CSV


def test_print_and_write_quotes_commas_in_vendor():
    output = io.StringIO()
    helpers.print_and_write(output, "CVE-2020-1472", "Priority 1", 0.9, 0.97, 10.0, "CVSS 3.1", "CRITICAL",
                            "FALSE", "", "FALSE", "CISA", False,
                            "cpe:2.3:a:contoso, inc:product:::*:*:*:*:*:*:*", "", False)

    row = next(csv.reader(io.StringIO(output.getvalue())))
    assert len(row) == 17
    assert row[12] == "contoso, inc"
    assert row[15] == ""  # status, appended column


def test_worker_prints_one_console_line(monkeypatch, capsys):
    _run_worker(monkeypatch, _nist_result(), {"epss": 0.9, "percentile": 0.99})
    lines = [line for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert len(lines) == 1


# ---------------------------------------------------------------------------
# normalize_cve_list
# ---------------------------------------------------------------------------

def test_normalize_cve_list_strips_upcases_dedupes_and_drops_blanks():
    result = normalize_cve_list([" cve-2021-44228 ", "CVE-2021-44228", "", "  ", "cve-2019-0708", "CVE-2021-44228"])
    assert result == ["CVE-2021-44228", "CVE-2019-0708"]


# ---------------------------------------------------------------------------
# _safe_error: no API key in log, console, CSV or JSON
# ---------------------------------------------------------------------------

def _token_http_error(status_code=500):
    """An HTTPError whose raw text carries a VulnCheck URL with the API key."""
    response = requests.Response()
    response.status_code = status_code
    response.url = "https://api.vulncheck.com/v3/index/nist-nvd2?cve=CVE-2020-1472&token=SUPERSECRET"
    return requests.exceptions.HTTPError(
        f"{status_code} Server Error for url: {response.url}", response=response)


def test_safe_error_hides_url_and_token():
    text = helpers._safe_error(_token_http_error(500))
    assert "SUPERSECRET" not in text
    assert "token" not in text
    assert "HTTPError" in text
    assert "500" in text


def test_safe_error_without_response():
    assert helpers._safe_error(ValueError("bad")) == "ValueError"


def test_nist_check_5xx_log_hides_api_key(monkeypatch, caplog):
    def boom(url, **kwargs):
        raise _token_http_error(500)

    monkeypatch.setattr(helpers, "_http_get", boom)

    with caplog.at_level(logging.ERROR):
        result = nist_check("CVE-2020-1472", None, 3)

    assert result.get("status") == "error"
    assert "SUPERSECRET" not in caplog.text


def test_worker_reason_hides_api_key(monkeypatch):
    def boom(*a, **k):
        raise _token_http_error(503)

    monkeypatch.setattr(helpers, "nist_check", boom)
    monkeypatch.setattr(helpers, "epss_check", lambda *a, **k: {"epss": None, "percentile": None})
    results = []

    worker("CVE-2020-1472", 6.0, 0.2, False, Semaphore(1), False, 3, results=results)

    assert results[0]["status"] == "error"
    assert "SUPERSECRET" not in results[0]["reason"]
    assert "HTTPError" in results[0]["reason"]


# ---------------------------------------------------------------------------
# KEV catalog failure loses only the ransomware detail
# ---------------------------------------------------------------------------

def _raising_catalog(*a, **k):
    raise requests.exceptions.ConnectionError("catalog unreachable")


def test_nist_check_kev_flag_survives_catalog_failure(monkeypatch):
    monkeypatch.setattr(helpers, "_get_kev_catalog", _raising_catalog)
    _stub_requests_get(monkeypatch, _NVD_KEV_PAYLOAD)

    result = nist_check("CVE-2021-44228", None, 3)

    assert result.get("status") == "ok"
    assert result.get("cisa_kev") == "2021-12-10"
    assert result.get("cvss_baseScore") == 10.0
    assert result.get("ransomware") == ""


def test_vulncheck_kev_flag_survives_catalog_failure(monkeypatch):
    monkeypatch.setattr(helpers, "_get_kev_catalog", _raising_catalog)
    payload = {
        "_meta": {"total_documents": 1},
        "data": [{
            "id": "CVE-2021-44228",
            "cisaExploitAdd": "2021-12-10",
            "configurations": [],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 10.0, "baseSeverity": "CRITICAL",
                                                        "vectorString": "CVSS:3.1/AV:N"}}]},
        }],
    }
    _stub_requests_get(monkeypatch, payload)

    result = vulncheck_check("CVE-2021-44228", "test-key", False, 3)

    assert result.get("status") == "ok"
    assert result.get("cisa_kev") is True
    assert result.get("cvss_baseScore") == 10.0
    assert result.get("ransomware") == ""


# ---------------------------------------------------------------------------
# Retry-After: HTTP dates and the 0..60 clamp
# ---------------------------------------------------------------------------

def test_retry_after_accepts_http_date(monkeypatch):
    waits = []
    monkeypatch.setattr(helpers, "_sleep", waits.append)

    future = (datetime.now(timezone.utc) + timedelta(seconds=30)).strftime("%a, %d %b %Y %H:%M:%S GMT")

    class _Dated(_StatusResponse):
        headers = {"Retry-After": future}

    calls = _recording_get(monkeypatch, [_Dated({}, 429), _FakeResponse({})])
    helpers._http_get("https://example.com/x")

    assert len(calls) == 2
    assert 25 <= waits[0] <= 31


def test_retry_after_clamped_to_zero_and_sixty(monkeypatch):
    waits = []
    monkeypatch.setattr(helpers, "_sleep", waits.append)

    class _Huge(_StatusResponse):
        headers = {"Retry-After": "999"}

    _recording_get(monkeypatch, [_Huge({}, 429), _FakeResponse({})])
    helpers._http_get("https://example.com/x")

    class _Past(_StatusResponse):
        headers = {"Retry-After": "Wed, 21 Oct 2015 07:28:00 GMT"}

    _recording_get(monkeypatch, [_Past({}, 429), _FakeResponse({})])
    helpers._http_get("https://example.com/x")

    assert waits == [60, 0]


# ---------------------------------------------------------------------------
# "no score" status on the other sources
# ---------------------------------------------------------------------------

def test_vulncheck_no_usable_cvss_is_never_ok(monkeypatch):
    payload = {"_meta": {"total_documents": 1}, "data": [{"id": "CVE-2025-00004", "vulnStatus": "Analyzed"}]}
    _stub_requests_get(monkeypatch, payload)

    result = vulncheck_check("CVE-2025-00004", "test-key", False, 3)

    assert result.get("status") == "no score"


# ---------------------------------------------------------------------------
# CSV write failure and formula injection
# ---------------------------------------------------------------------------

def test_worker_csv_failure_prints_one_line(monkeypatch, capsys):
    class _BrokenFile:
        def write(self, text):
            raise OSError("disk full")

    results = _run_worker(monkeypatch, _nist_result(), {"epss": 0.9, "percentile": 0.99},
                          save_output=_BrokenFile())

    # The console line was already printed; the failed CSV write must not
    # trigger the worker's second, error line
    assert len(results) == 1
    assert results[0]["status"] == "ok"
    lines = [line for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert len(lines) == 1


@pytest.mark.parametrize("prefix", ["=", "+", "-", "@", "\t", "\r"])
def test_csv_formula_prefixes_get_apostrophe(prefix):
    output = io.StringIO()
    helpers.print_and_write(output, "CVE-2020-0001", "Priority 4", 0.1, 0.5, 1.0, "CVSS 3.1", "LOW",
                            "FALSE", "", "FALSE", "CISA", False,
                            f"cpe:2.3:a:{prefix}vendor:product:1:*:*:*:*:*:*:*", "", False)

    row = next(csv.reader(io.StringIO(output.getvalue())))
    assert row[12] == f"'{prefix}vendor"
    assert row[13] == "product"


# ---------------------------------------------------------------------------
# CSV lock: the old StringIO test passed without the lock because write()
# is atomic; this stream splits every row in two and yields between them.
# ---------------------------------------------------------------------------

class _SplittingFile:
    def __init__(self):
        self.pieces = []

    def write(self, text):
        half = len(text) // 2
        for part in (text[:half], text[half:]):
            self.pieces.append(part)
            time.sleep(0.002)  # yield the GIL so another writer can slip in


def test_print_and_write_concurrent_writes_all_land(monkeypatch):
    monkeypatch.setattr(helpers.click, "echo", lambda *a, **k: None)
    output = _SplittingFile()

    threads = [Thread(target=helpers.print_and_write,
                      args=(output, f"CVE-2000-{i:04d}", "Priority 4", 0.1, 0.5, 1.0, "CVSS 3.1", "LOW",
                            "FALSE", "", "FALSE", "CISA", False, "cpe:2.3:a:v:p:1:*:*:*:*:*:*:*", "", False))
               for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    rows = list(csv.reader(io.StringIO("".join(output.pieces))))
    assert len(rows) == 20
    assert all(len(row) == 17 for row in rows)


# ---------------------------------------------------------------------------
# CVSS source selection
# ---------------------------------------------------------------------------

def _metric(source, score, severity, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"):
    return {
        "source": source,
        "type": "Secondary",
        "cvssData": {"baseScore": score, "baseSeverity": severity, "vectorString": vector},
    }


# CVE-2020-1472 (Zerologon) as NVD lists it: the vendor first, both entries "Secondary".
_VENDOR_FIRST = [
    _metric("secure@microsoft.com", 5.5, "MEDIUM"),
    _metric("nvd@nist.gov", 10.0, "CRITICAL"),
]


def _check_with_metrics(monkeypatch, check, metrics, cvss_version=3):
    """Run nist_check or vulncheck_check on one CVE that carries these metrics."""
    cve = {"id": "CVE-2020-1472", "metrics": metrics}
    if check is nist_check:
        _stub_requests_get(monkeypatch, {"totalResults": 1, "vulnerabilities": [{"cve": cve}]})
        return nist_check("CVE-2020-1472", None, cvss_version)
    _stub_requests_get(monkeypatch, {"_meta": {"total_documents": 1}, "data": [cve]})
    return vulncheck_check("CVE-2020-1472", "test-key", False, cvss_version)


@pytest.mark.parametrize("check", [nist_check, vulncheck_check])
@pytest.mark.parametrize("entries", [_VENDOR_FIRST, _VENDOR_FIRST[::-1]])
def test_nvd_score_wins_in_any_order(monkeypatch, check, entries):
    result = _check_with_metrics(monkeypatch, check, {"cvssMetricV31": entries})

    assert result.get("cvss_baseScore") == 10.0
    assert result.get("cvss_severity") == "CRITICAL"


@pytest.mark.parametrize("check", [nist_check, vulncheck_check])
def test_highest_score_wins_without_an_nvd_one(monkeypatch, check):
    entries = [_metric("first@example.org", 7.5, "HIGH"), _metric("second@example.org", 9.8, "CRITICAL")]

    result = _check_with_metrics(monkeypatch, check, {"cvssMetricV31": entries})

    assert result.get("cvss_baseScore") == 9.8


@pytest.mark.parametrize("check", [nist_check, vulncheck_check])
def test_newer_cvss_version_still_comes_before_the_source(monkeypatch, check):
    metrics = {
        "cvssMetricV31": [_metric("vendor@example.org", 7.5, "HIGH")],
        "cvssMetricV30": [_metric("nvd@nist.gov", 9.8, "CRITICAL")],
    }

    result = _check_with_metrics(monkeypatch, check, metrics)

    assert result.get("cvss_version") == "CVSS V31"
    assert result.get("cvss_baseScore") == 7.5


@pytest.mark.parametrize("check", [nist_check, vulncheck_check])
def test_empty_metric_list_falls_through_to_the_next_version(monkeypatch, check):
    metrics = {"cvssMetricV31": [], "cvssMetricV30": [_metric("nvd@nist.gov", 9.8, "CRITICAL")]}

    result = _check_with_metrics(monkeypatch, check, metrics)

    assert result.get("cvss_version") == "CVSS V30"
