import asyncio

import httpx
import pytest

from . import providers


@pytest.mark.parametrize("stamp", [
    "2025-01-01 00:00:00.125 UTC", "2025-01-01T05:30:00.125+05:30",
    1735689600.125, 1735689600125, "1735689600125",
])
def test_instant(stamp):
    assert providers.instant(stamp) == 1735689600.125


@pytest.mark.parametrize("stamp", [None, False, "unknown", "2026-02-30", "2025-01-01", float("nan")])
def test_missing_time_does_not_invent_an_observation(stamp):
    assert providers.instant(stamp) is None


def test_domain_dates_and_file_metadata(monkeypatch):
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "unit-test")
    attrs = {
        "last_analysis_stats": {"malicious": 0, "suspicious": 0, "harmless": 5},
        "last_analysis_date": 1735689600.75,
        "creation_date": 1735689600125,
        "expiration_date": 1767225600,
        "last_dns_records_date": 1735689601,
        "last_https_certificate": {"validity": {"not_before": "2025-01-01 05:30:00+05:30"}},
    }

    async def read(kind):
        def handler(request):
            return httpx.Response(200, json={"data": {"attributes": attrs}})
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            return await providers.fetch(client, providers.VT, kind, "example.org")

    domain = asyncio.run(read("domains"))
    assert domain["events"]["Certificate valid from"] == 1735689600
    assert domain["events"]["DNS observed"] == 1735689601
    assert domain["events"]["Domain registered"] == 1735689600.125
    assert domain["events"]["Domain expires"] == 1767225600
    assert domain["originalEpochs"]["Latest analysis"] == "1735689600.75"
    assert domain["originalEpochs"]["Domain registered"] == "1735689600125"
    file = asyncio.run(read("files"))
    assert "Domain registered" not in file["events"]
    assert file["events"]["File creation metadata"] == 1735689600.125
    assert file["details"]["created"] is None
