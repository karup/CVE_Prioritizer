#!/usr/bin/env python3

__author__ = "Mario Rojas"
__license__ = "BSD 3-clause"
__version__ = "1.10.2"
__maintainer__ = "Mario Rojas"
__status__ = "Production"

import csv
import email.utils
import json
import logging
import os
import re
import threading
import time
from datetime import datetime, timezone

import requests
import click
from dotenv import load_dotenv
from termcolor import colored
from scripts.constants import EPSS_URL, NIST_BASE_URL, VULNCHECK_BASE_URL, VULNCHECK_KEV_BASE_URL, CISA_KEV_URL, CVELIST_RAW_BASE
from scripts.scoring import is_attacked, prioritize, select_cvss
import xml.etree.ElementTree as ET

load_dotenv()

# Configure logging to write to a file in the current working directory
logging.basicConfig(
    filename=os.path.join(os.getcwd(), 'cve_prioritizer_logs.txt'),
    filemode='w',  # Overwrite the log file on each run
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    level=logging.INFO
)
logger = logging.getLogger(__name__)

# CISA KEV catalog, downloaded at most once per run and shared by every worker thread
_kev_catalog = None
_kev_catalog_lock = threading.Lock()


def _get_kev_catalog():
    """
    Return CISA's KEV catalog as a {cveID: entry} mapping, fetching it at most once per run.

    Callers previously downloaded the multi-MB feed once per KEV-listed CVE. The double-checked
    lock keeps the concurrent workers from all starting that download at the same time; a failed
    fetch is deliberately not cached, so the exception reaches the caller's existing handler
    exactly as it did before and the next CVE retries.
    """
    global _kev_catalog

    if _kev_catalog is None:
        with _kev_catalog_lock:
            if _kev_catalog is None:
                kev_data = _http_get(CISA_KEV_URL)
                kev_data.raise_for_status()
                _kev_catalog = {entry.get('cveID'): entry
                                for entry in kev_data.json().get('vulnerabilities', [])}

    return _kev_catalog


# FIRST.org returns at most 100 rows per response, and 100 comma-separated IDs keeps the
# query around 1.4 KB - well under the roughly 2 KB point past which the API stops
# returning rows and answers "status": "OK" with "total": 0 instead of erroring.
EPSS_BATCH_SIZE = 100

# One GET helper for every outbound request: a 30 s timeout and bounded retries on
# transient failures. Wait Retry-After when the server gives one, else 6, 12, 24 s.
HTTP_TIMEOUT = 30
RETRY_STATUS_CODES = (403, 429, 500, 502, 503, 504)
RETRY_WAITS = (6, 12, 24)

# Module-level indirection so tests can swap in a no-op sleep
_sleep = time.sleep

# Concurrent workers share one output file; serialize the CSV writes
_csv_lock = threading.Lock()

# Cells that start with one of these make spreadsheets run them as formulas
_CSV_INJECTION_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def _safe_error(exc):
    """
    Describe an exception without leaking secrets.

    The raw text of requests exceptions carries the full URL, and VulnCheck
    URLs hold the API key as ?token=..., so only the exception class and, for
    HTTP errors, the status code ever reach the log, console, CSV or JSON.
    """
    status = getattr(getattr(exc, "response", None), "status_code", None)
    if status is not None:
        return f"{type(exc).__name__} (HTTP {status})"
    return type(exc).__name__


def _csv_safe_cell(value):
    """Prefix spreadsheet-formula triggers with an apostrophe (CSV injection)."""
    text = "" if value is None else str(value)
    if text.startswith(_CSV_INJECTION_PREFIXES):
        return "'" + text
    return text


def _http_get(url, retry_statuses=RETRY_STATUS_CODES, **kwargs):
    """
    GET with a timeout and bounded retries, used by every request in this module.

    Retries up to len(RETRY_WAITS) + 1 attempts on the statuses in retry_statuses
    and on connection errors and timeouts. Callers that must not retry auth
    problems (VulnCheck's 401/403 mean a bad key, not a busy server) pass a
    retry_statuses list without them. The final response is returned even when
    its status is still retryable, so callers decide via raise_for_status().
    """
    kwargs.setdefault("timeout", HTTP_TIMEOUT)
    attempts = len(RETRY_WAITS) + 1

    for attempt in range(1, attempts + 1):
        try:
            response = requests.get(url, **kwargs)
        except (requests.exceptions.ConnectionError, requests.exceptions.Timeout):
            if attempt == attempts:
                raise
            _sleep(RETRY_WAITS[attempt - 1])
            continue

        if response.status_code not in retry_statuses:
            return response
        if attempt == attempts:
            return response

        wait = _retry_after_seconds(response)
        if wait is None:
            wait = RETRY_WAITS[attempt - 1]
        # No wait may exceed a minute, however the server phrases it
        _sleep(min(60, max(0, wait)))

    raise requests.exceptions.RequestException(f"GET {url} exhausted its retries")


def _retry_after_seconds(response):
    """
    Parse a Retry-After header into whole seconds, or None when absent/invalid.

    Accepts both forms: delta seconds ("120") and an HTTP date ("Wed, 21 Oct
    2026 07:28:00 GMT"). The 0..60 clamp happens in _http_get so every wait
    path is covered.
    """
    try:
        value = response.headers.get("Retry-After")
    except AttributeError:
        return None
    if value is None:
        return None
    value = str(value).strip()
    try:
        return int(float(value))
    except (TypeError, ValueError):
        pass
    try:
        parsed = email.utils.parsedate_to_datetime(value)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return int((parsed - datetime.now(timezone.utc)).total_seconds())
    except (TypeError, ValueError, IndexError, OverflowError):
        return None


# Populated by epss_batch_prefetch before any worker thread starts, read-only thereafter
_epss_cache = {}


def epss_batch_prefetch(cve_ids):
    """
    Fetch EPSS scores for a whole run up front, in batches, and cache them for epss_check.

    FIRST.org accepts a comma-separated ?cve= list, so a scan that would otherwise issue one
    request per CVE is served by ceil(N/100) instead. Anything that fails, or that EPSS does
    not know about, is simply left out of the cache: epss_check then falls back to its own
    per-CVE request and the run behaves exactly as it did before.
    """
    ids = sorted({str(cve).upper().strip() for cve in cve_ids if cve})

    for start in range(0, len(ids), EPSS_BATCH_SIZE):
        batch = ids[start:start + EPSS_BATCH_SIZE]
        try:
            epss_response = _http_get(EPSS_URL, params={"cve": ",".join(batch)})
            epss_response.raise_for_status()

            for entry in epss_response.json().get("data", []):
                cve = entry.get("cve")
                if cve:
                    # The API returns these as strings; worker compares them against floats
                    _epss_cache[cve.upper().strip()] = {"epss": float(entry.get("epss")),
                                                        "percentile": float(entry.get("percentile"))}
        except (requests.exceptions.RequestException, ValueError, TypeError) as batch_err:
            logger.warning(f"EPSS batch lookup failed, falling back to per-CVE requests: {_safe_error(batch_err)}")


# Collect EPSS Scores
def epss_check(cve_id):
    """
    Function collects EPSS from FIRST.org
    """
    cached = _epss_cache.get(str(cve_id).upper().strip())
    if cached:
        return cached

    try:
        epss_url = EPSS_URL + f"?cve={cve_id}"
        epss_response = _http_get(epss_url)
        epss_response.raise_for_status()

        response_data = epss_response.json()
        if response_data.get("total") > 0:
            for cve in response_data.get("data"):
                results = {"epss": float(cve.get("epss")),
                           "percentile": float(cve.get("percentile"))}
                return results
        else:
            logger.warning(f"{cve_id} - Not Found in EPSS.")
            click.echo(f"{cve_id:<18}Not Found in EPSS.")
            return {"epss": None, "percentile": None}
    except requests.exceptions.HTTPError as http_err:
        logger.error(f"{cve_id} - HTTP error occurred: {_safe_error(http_err)}")
        click.echo(f"HTTP error occurred: {_safe_error(http_err)}")
    except requests.exceptions.ConnectionError:
        logger.error(f"{cve_id} - Unable to connect to EPSS, check your Internet connection or try again")
        click.echo("Unable to connect to EPSS, check your Internet connection or try again")
    except requests.exceptions.Timeout:
        logger.error(f"{cve_id} - The request to EPSS timed out")
        click.echo("The request to EPSS timed out")
    except requests.exceptions.RequestException as req_err:
        logger.error(f"{cve_id} - An error occurred: {_safe_error(req_err)}")
        click.echo(f"An error occurred: {_safe_error(req_err)}")
    except ValueError as val_err:
        logger.error(f"{cve_id} - Error processing the response: {_safe_error(val_err)}")
        click.echo(f"Error processing the response: {_safe_error(val_err)}")

    return {"epss": None, "percentile": None}


def _extract_cpe(source):
    """
    Pull the first cpeMatch criteria out of an NVD-shaped configurations list.

    NVD records may carry an empty configurations list, so the usual
    [0]-chaining can raise; the placeholder keeps such CVEs on the row
    instead of losing them.
    """
    try:
        return (source.get("configurations", [{}])[0]
                .get("nodes", [{}])[0]
                .get("cpeMatch", [{}])[0]
                .get("criteria", 'cpe:2.3:::::::::::'))
    except (AttributeError, IndexError, TypeError):
        return 'cpe:2.3:::::::::::'


# Check NIST NVD for the CVE
def nist_check(cve_id, api_key, cvss_version):
    """
    Function collects NVD Data
    """
    status = "ok"
    try:
        nvd_key = api_key or os.getenv('NIST_API')
        nvd_url = NIST_BASE_URL + f"?cveId={cve_id}"
        headers = {'apiKey': nvd_key} if nvd_key else {}

        nvd_response = _http_get(nvd_url, headers=headers)
        nvd_response.raise_for_status()

        response_data = nvd_response.json()
        if response_data.get("totalResults", 0) > 0:
            for unique_cve in response_data.get("vulnerabilities", []):
                cve_data = unique_cve.get("cve", {})
                cisa_kev = cve_data.get("cisaExploitAdd", False)
                ransomware = ''
                if cisa_kev:
                    # A catalog failure may only lose the ransomware detail;
                    # the CVE stays KEV-listed (P1+) with whatever CVSS it has
                    try:
                        kev_entry = _get_kev_catalog().get(cve_id)
                        if kev_entry:
                            ransomware = str(kev_entry.get('knownRansomwareCampaignUse')).upper()
                    except Exception as catalog_err:
                        logger.warning(f"{cve_id} - KEV catalog lookup failed: {_safe_error(catalog_err)}")

                cpe = _extract_cpe(cve_data)

                selected = select_cvss(cve_data.get("metrics", {}), cvss_version)
                if selected:
                    return {
                        "status": "ok",
                        "cvss_version": selected["key"].replace("cvssMetric", "CVSS "),
                        "cvss_baseScore": selected["score"],
                        "cvss_severity": selected["severity"],
                        "cisa_kev": cisa_kev,
                        "exploit_maturity_attacked": is_attacked(selected, cvss_version),
                        "ransomware": ransomware,
                        "cpe": cpe,
                        "vector": selected["vector"]
                    }

                # A KEV-listed CVE can appear before NVD scores it; keep the flag
                # so the worker can still mark it Priority 1+.
                if cisa_kev:
                    return {
                        "status": "ok",
                        "cvss_version": "",
                        "cvss_baseScore": "",
                        "cvss_severity": "",
                        "cisa_kev": cisa_kev,
                        "exploit_maturity_attacked": False,
                        "ransomware": ransomware,
                        "cpe": cpe,
                        "vector": ""
                    }

                # A record with no usable CVSS is never "ok": NVD states that
                # it is still working on the record, or has no score at all.
                vuln_status = cve_data.get("vulnStatus")
                if vuln_status in ("Received", "Awaiting Analysis", "Undergoing Analysis"):
                    click.echo(f"{cve_id:<18}Awaiting NVD Analysis")
                    logger.info(f"{cve_id} - Awaiting NVD Analysis")
                    status = "awaiting analysis"
                else:
                    click.echo(f"{cve_id:<18}No CVSS score in NIST NVD.")
                    logger.info(f"{cve_id} - No CVSS score in NIST NVD.")
                    status = "no score"
                return {
                    "status": status,
                    "cvss_version": "",
                    "cvss_baseScore": "",
                    "cvss_severity": "",
                    "cisa_kev": "",
                    "exploit_maturity_attacked": "",
                    "ransomware": "",
                    "cpe": "",
                    "vector": ""
                }
        else:
            click.echo(f"{cve_id:<18}Not Found in NIST NVD.")
            logger.warning(f"{cve_id} - Not Found in NIST NVD.")
            return {
                "status": "not found",
                "cvss_version": "",
                "cvss_baseScore": "",
                "cvss_severity": "",
                "cisa_kev": "",
                "exploit_maturity_attacked": "",
                "ransomware": "",
                "cpe": "",
                "vector": ""
            }
    except requests.exceptions.HTTPError as http_err:
        status_code = getattr(getattr(http_err, "response", None), "status_code", None)
        if status_code in (403, 429):
            click.echo(f"{cve_id:<18}Rate limited by NIST NVD, a free API key may help")
            logger.error(f"{cve_id} - Rate limited by NIST NVD")
            status = "rate limited"
        elif status_code in (401, 404):
            click.echo(f"{cve_id:<18}HTTP error occurred, check CVE ID or API Key")
            logger.error(f"{cve_id} - HTTP error occurred, check CVE ID or API Key")
            status = "not found" if status_code == 404 else "error"
        else:
            click.echo(f"{cve_id:<18}HTTP error occurred")
            logger.error(f"{cve_id} - HTTP error occurred: {_safe_error(http_err)}")
            status = "error"
    except requests.exceptions.ConnectionError:
        click.echo("Unable to connect to NIST NVD, check your Internet connection or try again")
        logger.error(f"{cve_id} - Unable to connect to NIST NVD, check your Internet connection or try again")
        status = "error"
    except requests.exceptions.Timeout:
        click.echo("The request to NIST NVD timed out")
        logger.error(f"{cve_id} - The request to NIST NVD timed out")
        status = "error"
    except requests.exceptions.RequestException as req_err:
        click.echo(f"An error occurred: {_safe_error(req_err)}")
        logger.error(f"{cve_id} - An error occurred: {_safe_error(req_err)}")
        status = "error"
    except ValueError as val_err:
        click.echo(f"Error processing the response: {_safe_error(val_err)}")
        logger.error(f"{cve_id} - Error processing the response: {_safe_error(val_err)}")
        status = "error"

    return {
        "status": status,
        "cvss_version": "",
        "cvss_baseScore": "",
        "cvss_severity": "",
        "cisa_kev": "",
        "exploit_maturity_attacked": "",
        "ransomware": "",
        "cpe": "",
        "vector": ""
    }


# Check Vulncheck NVD++
def vulncheck_check(cve_id, api_key, kev_check, cvss_version):
    """
    Function collects VulnCheck NVD2 Data
    """
    status = "ok"
    try:
        vulncheck_key = api_key or os.getenv('VULNCHECK_API')
        if not vulncheck_key:
            click.echo("VulnCheck requires an API key")
            logger.error("VulnCheck requires an API key")
            return {
                "status": "error",
                "cvss_version": "",
                "cvss_baseScore": "",
                "cvss_severity": "",
                "cisa_kev": "",
                "exploit_maturity_attacked": "",
                "ransomware": "",
                "cpe": "",
                "vector": ""
            }

        vulncheck_url = VULNCHECK_BASE_URL + f"?cve={cve_id}"
        header = {"accept": "application/json"}
        params = {"token": vulncheck_key}

        # 401/403 from VulnCheck means a bad key, not a busy server: do not retry it
        vulncheck_response = _http_get(vulncheck_url, headers=header, params=params,
                                       retry_statuses=(429, 500, 502, 503, 504))
        vulncheck_response.raise_for_status()

        response_data = vulncheck_response.json()
        if response_data.get("_meta", {}).get("total_documents", 0) > 0:
            # A catalog failure may only lose the ransomware detail, not the
            # KEV flag VulnCheck itself reports per document
            try:
                kev_catalog = _get_kev_catalog()
            except Exception as catalog_err:
                logger.warning(f"{cve_id} - KEV catalog lookup failed: {_safe_error(catalog_err)}")
                kev_catalog = {}

            for unique_cve in response_data.get("data", []):
                vc_kev = False
                vc_used_by_ransomware = ''
                if kev_check:
                    vc_kev, vc_used_by_ransomware = vulncheck_kev(unique_cve.get('id'), api_key)
                elif unique_cve.get("cisaExploitAdd"):
                    vc_kev = True
                    kev_entry = kev_catalog.get(cve_id)
                    if kev_entry:
                        vc_used_by_ransomware = str(kev_entry.get('knownRansomwareCampaignUse')).upper()

                cpe = _extract_cpe(unique_cve)

                selected = select_cvss(unique_cve.get("metrics", {}), cvss_version)
                if selected:
                    return {
                        "status": "ok",
                        "cvss_version": selected["key"].replace("cvssMetric", "CVSS "),
                        "cvss_baseScore": selected["score"],
                        "cvss_severity": selected["severity"],
                        "cisa_kev": vc_kev,
                        "exploit_maturity_attacked": is_attacked(selected, cvss_version),
                        "ransomware": vc_used_by_ransomware,
                        "cpe": cpe,
                        "vector": selected["vector"]
                    }

                # Keep the KEV flag even before VulnCheck has a score for the CVE
                if vc_kev:
                    return {
                        "status": "ok",
                        "cvss_version": "",
                        "cvss_baseScore": "",
                        "cvss_severity": "",
                        "cisa_kev": vc_kev,
                        "exploit_maturity_attacked": False,
                        "ransomware": vc_used_by_ransomware,
                        "cpe": cpe,
                        "vector": ""
                    }

                # A record with no usable CVSS is never "ok"
                vuln_status = unique_cve.get("vulnStatus")
                if vuln_status in ("Received", "Awaiting Analysis", "Undergoing Analysis"):
                    click.echo(f"{cve_id:<18}NIST Status: {vuln_status}")
                    logger.info(f"{cve_id} - NIST Status: {vuln_status}")
                    status = "awaiting analysis"
                else:
                    click.echo(f"{cve_id:<18}No CVSS score in VulnCheck.")
                    logger.info(f"{cve_id} - No CVSS score in VulnCheck.")
                    status = "no score"
                return {
                    "status": status,
                    "cvss_version": "",
                    "cvss_baseScore": "",
                    "cvss_severity": "",
                    "cisa_kev": "",
                    "exploit_maturity_attacked": "",
                    "ransomware": "",
                    "cpe": "",
                    "vector": ""
                }
        else:
            click.echo(f"{cve_id:<18}Not Found in VulnCheck.")
            logger.warning(f"{cve_id} - Not Found in VulnCheck.")
            return {
                "status": "not found",
                "cvss_version": "",
                "cvss_baseScore": "",
                "cvss_severity": "",
                "cisa_kev": "",
                "exploit_maturity_attacked": "",
                "ransomware": "",
                "cpe": "",
                "vector": ""
            }
    except requests.exceptions.HTTPError as http_err:
        status_code = getattr(getattr(http_err, "response", None), "status_code", None)
        if status_code == 429:
            click.echo(f"{cve_id:<18}Rate limited by VulnCheck")
            logger.error(f"{cve_id} - Rate limited by VulnCheck")
            status = "rate limited"
        elif status_code in (401, 403):
            click.echo(f"{cve_id:<18}HTTP error occurred, check CVE ID or API Key")
            logger.error(f"{cve_id} - HTTP error occurred, check CVE ID or API Key")
            status = "error"
        elif status_code == 404:
            click.echo(f"{cve_id:<18}HTTP error occurred, check CVE ID or API Key")
            logger.error(f"{cve_id} - HTTP error occurred, check CVE ID or API Key")
            status = "not found"
        else:
            click.echo(f"{cve_id:<18}HTTP error occurred")
            logger.error(f"{cve_id} - HTTP error occurred: {_safe_error(http_err)}")
            status = "error"
    except requests.exceptions.ConnectionError:
        click.echo("Unable to connect to VulnCheck, check your Internet connection or try again")
        logger.error(f"{cve_id} - Unable to connect to VulnCheck, check your Internet connection or try again")
        status = "error"
    except requests.exceptions.Timeout:
        click.echo("The request to VulnCheck timed out")
        logger.error(f"{cve_id} - The request to VulnCheck timed out")
        status = "error"
    except requests.exceptions.RequestException as req_err:
        click.echo(f"An error occurred: {_safe_error(req_err)}")
        logger.error(f"{cve_id} - An error occurred: {_safe_error(req_err)}")
        status = "error"
    except ValueError as val_err:
        click.echo(f"Error processing the response: {_safe_error(val_err)}")
        logger.error(f"{cve_id} - Error processing the response: {_safe_error(val_err)}")
        status = "error"

    return {
        "status": status,
        "cvss_version": "",
        "cvss_baseScore": "",
        "cvss_severity": "",
        "cisa_kev": "",
        "exploit_maturity_attacked": "",
        "ransomware": "",
        "cpe": "",
        "vector": ""
    }


def vulncheck_kev(cve_id, api_key):
    """
    Check Vulncheck's KEV catalog
    """

    vc_exploited = False
    vc_used_by_ransomware = False

    try:
        vulncheck_key = None
        if api_key:
            vulncheck_key = api_key
        elif os.getenv('VULNCHECK_API'):
            vulncheck_key = os.getenv('VULNCHECK_API')

        # local variables
        vulncheck_url = VULNCHECK_KEV_BASE_URL + f"?cve={cve_id}"
        header = {"accept": "application/json"}
        params = {"token": vulncheck_key}

        # Check if API has been provided
        if vulncheck_key:
            vulncheck_response = _http_get(vulncheck_url, headers=header, params=params,
                                           retry_statuses=(429, 500, 502, 503, 504)).json()

            if vulncheck_response.get('data'):
                vc_exploited = True
                vc_used_by_ransomware = str(vulncheck_response.get('data')[0].get('knownRansomwareCampaignUse')).upper()
                return vc_exploited, vc_used_by_ransomware
            else:
                return vc_exploited, vc_used_by_ransomware
        else:
            click.echo("VulnCheck requires an API key")
            logger.error(f"{cve_id} - VulnCheck requires an API key")
            exit()
    except requests.exceptions.ConnectionError:
        click.echo(f"Unable to connect to VulnCheck, Check your Internet connection or try again")
        logger.error(f"{cve_id} - Unable to connect to VulnCheck, Check your Internet connection or try again")
        return None, None


def _cvelist_path_for_cve(cve_id):
    try:
        parts = cve_id.split('-')
        year = parts[1]
        number = parts[2]
        num_int = int(number)
        if num_int < 1000:
            block = '0xxx'
        else:
            block = f"{str(num_int)[:-3]}xxx"
        return year, block
    except Exception:
        return None, None


# cvelistV5 metric keys mapped to their NVD 2.0 metric list names
_CVELIST_CVSS_KEYS = {
    "cvssV4_0": "cvssMetricV40",
    "cvssV3_1": "cvssMetricV31",
    "cvssV3_0": "cvssMetricV30",
    "cvssV2_0": "cvssMetricV2",
}


def _cvelist_metrics_to_nvd(metrics):
    """
    Convert cvelistV5 metric objects to the NVD 2.0 "metrics" shape so the
    shared selection rules in scoring.select_cvss apply to this source too.
    """
    nvd_metrics = {}
    for metric in metrics or []:
        if not isinstance(metric, dict):
            continue
        for cvss_key, metric_key in _CVELIST_CVSS_KEYS.items():
            if isinstance(metric.get(cvss_key), dict):
                nvd_metrics.setdefault(metric_key, []).append({"cvssData": metric[cvss_key]})
                break
    return nvd_metrics


def cvelist_check(cve_id, local_base_path=None, cvss_version=3):
    """
    Fetch minimal fields from CVEProject/cvelistV5 JSON (CVE JSON 5.x).
    Supports online raw fetch or local mirror lookup.
    """
    status = "ok"
    try:
        year, block = _cvelist_path_for_cve(cve_id)
        if not year:
            return {
                "status": "error",
                "cvss_version": "",
                "cvss_baseScore": "",
                "cvss_severity": "",
                "cisa_kev": "",
                "exploit_maturity_attacked": "",
                "ransomware": "",
                "cpe": "",
                "vector": ""
            }

        if local_base_path:
            file_path = os.path.join(local_base_path, 'cves', year, f"{block}", f"CVE-{year}-{cve_id.split('-')[2]}.json")
            if not os.path.exists(file_path):
                click.echo(f"{cve_id:<18}Not Found in CVE List V5.")
                logger.warning(f"{cve_id} - Not Found in CVE List V5.")
                return {
                    "status": "not found",
                    "cvss_version": "",
                    "cvss_baseScore": "",
                    "cvss_severity": "",
                    "cisa_kev": "",
                    "exploit_maturity_attacked": "",
                    "ransomware": "",
                    "cpe": "",
                    "vector": ""
                }
            with open(file_path, 'r') as f:
                data = json.load(f)
        else:
            url = f"{CVELIST_RAW_BASE}/{year}/{block}/CVE-{year}-{cve_id.split('-')[2]}.json"
            resp = _http_get(url)
            if resp.status_code != 200:
                click.echo(f"{cve_id:<18}Not Found in CVE List V5.")
                logger.warning(f"{cve_id} - Not Found in CVE List V5.")
                return {
                    "status": "not found",
                    "cvss_version": "",
                    "cvss_baseScore": "",
                    "cvss_severity": "",
                    "cisa_kev": "",
                    "exploit_maturity_attacked": "",
                    "ransomware": "",
                    "cpe": "",
                    "vector": ""
                }
            data = resp.json()

        # Extract minimal fields from JSON 5.x containers
        containers = data.get('containers', {})

        # CVSS: the CNA container first; when it carries no CVSS at all, fall
        # back to the metrics inside the ADP containers.
        nvd_metrics = _cvelist_metrics_to_nvd(containers.get('cna', {}).get('metrics', []))
        adp = containers.get('adp', [])
        if not nvd_metrics:
            for entry in adp:
                if not isinstance(entry, dict):
                    continue
                for metric_key, entries in _cvelist_metrics_to_nvd(entry.get('metrics', [])).items():
                    nvd_metrics.setdefault(metric_key, []).extend(entries)

        selected = select_cvss(nvd_metrics, cvss_version)
        if selected:
            cvss_display = selected["key"].replace("cvssMetric", "CVSS ")
            cvss_score = selected["score"]
            cvss_severity = selected["severity"]
            vector = selected["vector"]
            attacked = is_attacked(selected, cvss_version)
        else:
            # A missing score stays missing (""), it is not zero
            cvss_display = ""
            cvss_score = ""
            cvss_severity = ""
            vector = ""
            attacked = False

        # CPE-like affected; JSON5 uses affected products; we try to synthesize a CPE-ish string from vendor/product where possible
        affected = containers.get('cna', {}).get('affected', [])
        vendor = ''
        product = ''
        if affected:
            a0 = affected[0]
            vendor = (a0.get('vendor', '') or '').lower()
            product = (a0.get('product', '') or '').lower()
        cpe = f"cpe:2.3::{vendor}:{product}::::::::"  # placeholder consistent with existing code

        # ADP CISA: KEV and possible SSVC; we set cisa_kev when present.
        # "other" may be absent entirely, so never chain .get on a default string.
        cisa_kev = False
        for entry in adp:
            if not isinstance(entry, dict):
                continue
            for metric in entry.get('metrics', []):
                other = metric.get('other') if isinstance(metric, dict) else None
                if isinstance(other, dict) and other.get('type') == 'kev':
                    cisa_kev = True
                    # Some records embed ssvc decision tree; we do not consume it yet
                    break
            if cisa_kev:
                break

        if not selected and not cisa_kev:
            # A record found without any usable CVSS is never "ok"; KEV-listed
            # records keep "ok" because they are Priority 1+ regardless
            status = "no score"
            click.echo(f"{cve_id:<18}No CVSS score in CVE List V5.")
            logger.info(f"{cve_id} - No CVSS score in CVE List V5.")

        return {
            "status": status,
            "cvss_version": cvss_display,
            "cvss_baseScore": cvss_score,
            "cvss_severity": cvss_severity,
            "cisa_kev": cisa_kev,
            "exploit_maturity_attacked": attacked,
            "ransomware": '',
            "cpe": cpe,
            "vector": vector
        }
    except Exception as e:
        logger.error(f"{cve_id} - Error processing cvelistV5: {_safe_error(e)}")
        return {
            "status": "error",
            "cvss_version": "",
            "cvss_baseScore": "",
            "cvss_severity": "",
            "cisa_kev": "",
            "exploit_maturity_attacked": "",
            "ransomware": "",
            "cpe": "",
            "vector": ""
        }


def colored_print(priority):
    """
    Function used to handle colored print
    """
    if priority == 'Priority 1+':
        return colored(priority, 'red')
    elif priority == 'Priority 1':
        return colored(priority, 'red')
    elif priority == 'Priority 2':
        return colored(priority, 'yellow')
    elif priority == 'Priority 3':
        return colored(priority, 'yellow')
    elif priority == 'Priority 4':
        return colored(priority, 'green')
    else:
        return colored(priority, 'white')


# Extract CVE product details
def parse_cpe(cpe_str):
    """
    Parses a CPE URI string and extracts the vendor, product, and version.
    Assumes the CPE string is in the format: cpe:/a:vendor:product:version:update:edition:language
    """
    # Splitting the CPE string into components
    parts = cpe_str.split(':')

    # Extracting vendor, product, and version
    vendor = parts[3] if len(parts) > 3 else None
    product = parts[4] if len(parts) > 4 else None

    return vendor, product


# Truncate for printing
def truncate_string(input_string, max_length):
    """
    Truncates a string to a maximum length, appending an ellipsis if the string is too long.
    """
    if len(input_string) > max_length:
        return input_string[:max_length - 3] + "..."
    else:
        return input_string


# Function manages the outputs
def print_and_write(working_file, cve_id, priority, epss, epss_percentile, cvss_base_score, cvss_version, cvss_severity, kev, ransomware,
                    exploited, source, verbose, cpe, vector, no_color, status="", reason=""):
    color_priority = colored_print(priority)
    vendor, product = parse_cpe(cpe or "")
    vendor = vendor or ""
    product = product or ""

    # Missing values must not raise: None prints as N/A on the console and
    # stays empty in the CSV.
    epss_display = f"{epss}" if epss is not None else "N/A"
    cvss_display = f"{cvss_base_score}" if cvss_base_score is not None else ""

    # Format percentile for display (4 decimal places, handle None)
    percentile_str = f"{epss_percentile:.4f}" if epss_percentile is not None else "N/A"
    percentile_display = percentile_str[:12]  # Limit to 12 chars to match column width

    if verbose:
        if no_color:
            click.echo(
                f"{cve_id:<18}{color_priority:<22}{epss_display:<9}{percentile_display:<12}{cvss_display:<6}{cvss_version:<10}{cvss_severity:<10}"
                f"{kev:<7}{ransomware:<12}{exploited:<11}{truncate_string(vendor, 15):<18}"
                f"{truncate_string(product, 20):<23}{vector}")
        else:
            click.echo(f"{cve_id:<18}{priority:<13}{epss_display:<9}{percentile_display:<12}{cvss_display:<6}{cvss_version:<10}{cvss_severity:<10}"
                       f"{kev:<7}{ransomware:<12}{exploited:<11}{truncate_string(vendor, 15):<18}"
                       f"{truncate_string(product, 20):<23}{vector}")
    else:
        if no_color:
            click.echo(f"{cve_id:<18}{color_priority:<22}")
        else:
            click.echo(f"{cve_id:<18}{priority:<13}")
    if working_file:
        row = [cve_id, priority,
               "" if epss is None else epss,
               "" if epss_percentile is None else epss_percentile,
               "" if cvss_base_score is None else cvss_base_score,
               cvss_version or "", cvss_severity or "", kev, ransomware or "", exploited, source,
               _csv_safe_cell(cpe), _csv_safe_cell(vendor), _csv_safe_cell(product),
               vector or "", status, reason]
        # Vendor names can hold commas, so the csv module does the quoting;
        # worker threads share one output file, hence the lock.
        try:
            with _csv_lock:
                csv.writer(working_file, lineterminator="\n").writerow(row)
        except Exception as csv_err:
            # The console line above is this CVE's only line; a failed CSV
            # write must not raise, or the worker would print a second one.
            logger.error(f"{cve_id} - CSV write failed: {_safe_error(csv_err)}")


# Display names for the priority codes returned by scoring.prioritize
_PRIORITY_DISPLAY = {
    "P1+": "Priority 1+",
    "P1": "Priority 1",
    "P2": "Priority 2",
    "P3": "Priority 3",
    "P4": "Priority 4",
    "Unscored": "Unscored",
}


def _empty_cve_fields():
    """The all-empty field set fetchers use when they have nothing to report."""
    return {
        "status": "error",
        "cvss_version": "",
        "cvss_baseScore": "",
        "cvss_severity": "",
        "cisa_kev": "",
        "exploit_maturity_attacked": "",
        "ransomware": "",
        "cpe": "",
        "vector": "",
    }


# Main function
def worker(cve_id, cvss_score, epss_score, verbose_print, sem, colored_output, cvss_v, save_output=None, api=None,
           nvd_plus=None, vc_kev=None, results=None, use_cvelist=False, cvelist_path=None):
    """
    Main Function

    Every valid CVE gets exactly one console line, one CSV row and one results
    entry, even when the lookup fails: such rows carry priority "Unscored"
    and a status/reason pair instead of being dropped silently.
    """
    status = "error"
    reason = ""
    cve_result = _empty_cve_fields()
    epss_result = {"epss": None, "percentile": None}
    kev_source = 'CISA'
    try:
        if use_cvelist:
            cve_result = cvelist_check(cve_id, cvelist_path, cvss_v)
            kev_source = 'CVE LIST V5'
        elif vc_kev:
            cve_result = vulncheck_check(cve_id, api, vc_kev, cvss_v)
            kev_source = 'VULNCHECK'
        elif nvd_plus:
            cve_result = vulncheck_check(cve_id, api, vc_kev, cvss_v)
        else:
            if 'vulncheck' in str(api).lower():
                click.echo("Wrong API Key provided (VulnCheck)")
                raise ValueError("A VulnCheck API key was passed to the NVD path")
            cve_result = nist_check(cve_id, api, cvss_v)
        epss_result = epss_check(cve_id)

        status = cve_result.get("status") or "ok"
        exploited = bool(cve_result.get("cisa_kev"))
        attacked = bool(cve_result.get("exploit_maturity_attacked"))

        # Fetchers signal "no data" with empty strings; JSON wants null there
        cvss_base = cve_result.get("cvss_baseScore")
        if not isinstance(cvss_base, (int, float)) or isinstance(cvss_base, bool):
            cvss_base = None
        epss = epss_result.get("epss")
        percentile = epss_result.get("percentile")

        priority, reason = prioritize(exploited, attacked, cvss_base, epss, cvss_score, epss_score)

        print_and_write(save_output, cve_id, _PRIORITY_DISPLAY.get(priority, priority), epss, percentile,
                        cvss_base, cve_result.get('cvss_version'), cve_result.get('cvss_severity'),
                        'TRUE' if exploited else 'FALSE', cve_result.get('ransomware'),
                        'TRUE' if attacked else 'FALSE', kev_source, verbose_print,
                        cve_result.get('cpe'), cve_result.get('vector'), colored_output,
                        status=status, reason=reason)

        if results is not None:
            results.append({
                'cve_id': cve_id,
                'priority': priority,
                'epss': epss,
                'epss_percentile': percentile,
                'cvss_base_score': cvss_base,
                'cvss_version': cve_result.get('cvss_version'),
                'cvss_severity': cve_result.get('cvss_severity'),
                'kev': 'TRUE' if exploited else 'FALSE',
                'kev_source': kev_source,
                'cpe': cve_result.get('cpe'),
                'vector': cve_result.get('vector'),
                'status': status,
                'reason': reason,
            })
    except Exception as e:
        # No silent loss: a crashed lookup still produces one row, marked as
        # an error. The reason must not carry raw exception text: requests
        # exception strings hold the URL, and VulnCheck URLs hold the API key.
        logger.error(f"Error in worker thread for CVE {cve_id}: {_safe_error(e)}")
        status = "error"
        reason = f"Error: {_safe_error(e)}"
        try:
            print_and_write(save_output, cve_id, 'Unscored', None, None, None, '', '', 'FALSE', '', 'FALSE',
                            kev_source, verbose_print, '', '', colored_output, status=status, reason=reason)
        except Exception:
            logger.error(f"Failed to write the output row for CVE {cve_id}")
        if results is not None:
            results.append({
                'cve_id': cve_id,
                'priority': 'Unscored',
                'epss': None,
                'epss_percentile': None,
                'cvss_base_score': None,
                'cvss_version': '',
                'cvss_severity': '',
                'kev': 'FALSE',
                'kev_source': kev_source,
                'cpe': '',
                'vector': '',
                'status': 'error',
                'reason': reason,
            })
    finally:
        sem.release()


def update_env_file(file, key, value):
    """Update the .env file with the new key value."""
    env_file_path = file
    env_lines = []
    key_found = False

    # Read the current .env file and update the key if it exists
    if os.path.exists(env_file_path):
        with open(env_file_path, 'r') as file:
            for line in file:
                if line.startswith(key):
                    env_lines.append(f'{key}="{value}"\n')
                    key_found = True
                else:
                    env_lines.append(line)

    # If the key was not found, add it to the end
    if not key_found:
        env_lines.append(f'{key}="{value}"\n')

    # Write the changes back to the .env file
    with open(env_file_path, 'w') as file:
        file.writelines(env_lines)


def is_valid_cve(cve_id):
    return re.match(r'^CVE-\d{4}-\d{4,}$', cve_id) is not None


def normalize_cve_list(items):
    """
    Clean a raw list of CVE inputs: strip whitespace, drop blank items,
    uppercase and dedupe while keeping the original order.
    """
    normalized = []
    seen = set()
    for item in items:
        cve = str(item).strip().upper()
        if not cve:
            continue
        if cve not in seen:
            seen.add(cve)
            normalized.append(cve)
    return normalized


def parse_report(file, report_type):
    cve_ids = set()
    if report_type == 'nessus':
        try:
            tree = ET.parse(file)
            root = tree.getroot()
            cve_ids.update(
                cve.text.strip().upper()
                for report_item in root.findall(".//ReportItem")
                for cve in report_item.findall("cve")
                if is_valid_cve(cve.text.strip().upper())
            )
            return cve_ids
        except ET.ParseError as e:
            click.echo(f"Error parsing XML file: {_safe_error(e)}")
            return []
        except Exception as e:
            click.echo(f"An error occurred: {_safe_error(e)}")
            return []
    elif report_type == 'openvas':
        try:
            tree = ET.parse(file)
            root = tree.getroot()
            for nvt in root.findall(".//nvt"):
                # Look for ref elements that have type="cve"
                for ref in nvt.findall(".//ref[@type='cve']"):
                    cve = ref.get("id")
                    if cve:
                        cve_ids.add(cve.strip())
            return list(cve_ids)
        except ET.ParseError as e:
            print(f"Error parsing XML file: {_safe_error(e)}")
            return []
        except Exception as e:
            print(f"An error occurred: {_safe_error(e)}")
            return []
    return list(cve_ids)
