from scripts.report_generator import generate_report


SAMPLE_DATA = {
    "metadata": {
        "generator": "CVE Prioritizer",
        "generation_date": "2026-08-19T00:00:00+00:00",
        "total_cves": 2,
        "cvss_threshold": 6.0,
        "epss_threshold": 0.2,
    },
    "cves": [
        {
            "cve_id": "CVE-2021-44228",
            "priority": "P1+",
            "epss": 0.97,
            "epss_percentile": 0.999,
            "cvss_base_score": 10.0,
            "cvss_version": "CVSS 3.1",
            "cvss_severity": "CRITICAL",
            "kev": "TRUE",
            "kev_source": "CISA",
            "cpe": "cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*",
            "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        },
        {
            "cve_id": "CVE-2020-29127",
            "priority": "P4",
            "epss": 0.01,
            "epss_percentile": None,
            "cvss_base_score": 4.0,
            "cvss_version": "CVSS 3.1",
            "cvss_severity": "MEDIUM",
            "kev": "FALSE",
            "kev_source": "CISA",
            "cpe": "cpe:2.3:a:vendor:product:1.0:*:*:*:*:*:*:*",
            "vector": "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:L/I:N/A:N",
        },
    ],
}


def test_generate_report_html(tmp_path):
    output = tmp_path / "report.html"
    generate_report(SAMPLE_DATA, output_path=str(output), format="html")

    assert output.exists()
    html = output.read_text(encoding="utf-8")
    assert "CVE-2021-44228" in html
    assert "CVE-2020-29127" in html
    assert SAMPLE_DATA["metadata"]["generation_date"] in html
    # Scored/Unscored summary cards render even when metadata lacks the keys
    assert "<p>Scored</p>" in html
    assert "<p>Unscored</p>" in html


def test_generate_report_handles_none_percentile(tmp_path):
    # A CVE missing from EPSS carries percentile None; the template must
    # render it as N/A instead of raising.
    output = tmp_path / "report.html"
    generate_report(SAMPLE_DATA, output_path=str(output), format="html")
    assert "N/A" in output.read_text(encoding="utf-8")


def test_generate_report_unscored_row_and_counts(tmp_path):
    # A record with no CVSS and no EPSS: N/A cells, an "Unscored" group head
    # (not "Priority Unscored"), and the scored/unscored counts from metadata.
    data = {
        "metadata": {
            "generator": "CVE Prioritizer",
            "generation_date": "2026-08-19T00:00:00+00:00",
            "total_cves": 2,
            "cvss_threshold": 6.0,
            "epss_threshold": 0.2,
            "scored": 1,
            "unscored": 1,
        },
        "cves": [
            dict(SAMPLE_DATA["cves"][0]),
            {
                "cve_id": "CVE-2025-99999",
                "priority": "Unscored",
                "epss": None,
                "epss_percentile": None,
                "cvss_base_score": None,
                "cvss_version": "",
                "cvss_severity": "",
                "kev": "FALSE",
                "kev_source": "CISA",
                "cpe": "",
                "vector": "",
            },
        ],
    }
    output = tmp_path / "report.html"
    generate_report(data, output_path=str(output), format="html")
    html = output.read_text(encoding="utf-8")

    assert "Priority Unscored" not in html
    assert "Unscored (1 CVEs)" in html
    assert "<td>N/A</td>" in html  # missing CVSS and EPSS render as N/A
    assert "<p>Scored</p>" in html
    # The counts themselves come from metadata: one scored card, one unscored
    assert "<h2>1</h2>\n        <p>Scored</p>" in html
    assert "<h2>1</h2>\n        <p>Unscored</p>" in html
