"""Unit tests for argus.analytics.geoip (mocked readers: CI never needs a .mmdb file)."""

from __future__ import annotations

import json
import logging
import socket
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import geoip2.database
import geoip2.errors
import geoip2.models
import maxminddb
import pytest

from argus.analytics.dedup import DedupResult, dedup_alerts
from argus.analytics.geoip import (
    GeoInfo,
    GeoIPEnricher,
    enrich_alerts,
    enrich_results,
    is_internal,
)
from argus.config import GeoIPConfig
from argus.models.schema import Alert, Event, MitreTechnique

T0 = datetime(2026, 11, 1, 8, 0, tzinfo=UTC)
BRUTE_FORCE = MitreTechnique("TA0006", "Credential Access", "T1110", "Brute Force")

# Public sample IPs with the values the mocked readers return for them.
# (Documentation ranges such as 203.0.113.0/24 are not global, so they count as internal.)
SAMPLES: dict[str, tuple[str, int, str]] = {
    "8.8.8.8": ("US", 15169, "GOOGLE"),
    "1.1.1.1": ("AU", 13335, "CLOUDFLARENET"),
    "2001:4860:4860::8888": ("US", 15169, "GOOGLE"),
}
UNKNOWN_PUBLIC = "45.33.32.156"  # public, but absent from the mocked databases
LAB_IP = "192.168.56.10"  # the lab attacker VM (host-only network)


# --- helpers -----------------------------------------------------------------------
def _not_found(ip: str) -> geoip2.errors.AddressNotFoundError:
    return geoip2.errors.AddressNotFoundError(f"The address {ip} is not in the database.", ip, 0)


def country_reader() -> MagicMock:
    """A mocked Country reader that knows the SAMPLES and nothing else."""

    def country(ip_address: str) -> geoip2.models.Country:
        if ip_address not in SAMPLES:
            raise _not_found(ip_address)
        return geoip2.models.Country(
            ["en"], country={"iso_code": SAMPLES[ip_address][0]}, ip_address=ip_address
        )

    reader = MagicMock(name="country_reader")
    reader.country.side_effect = country
    return reader


def asn_reader() -> MagicMock:
    """A mocked ASN reader that knows the SAMPLES and nothing else."""

    def asn(ip_address: str) -> geoip2.models.ASN:
        if ip_address not in SAMPLES:
            raise _not_found(ip_address)
        _, number, org = SAMPLES[ip_address]
        return geoip2.models.ASN(
            ip_address,
            autonomous_system_number=number,
            autonomous_system_organization=org,
        )

    reader = MagicMock(name="asn_reader")
    reader.asn.side_effect = asn
    return reader


def make_alert(
    ip: str | None = "8.8.8.8",
    minutes: float = 0,
    *,
    country: str | None = None,
    org: str | None = None,
) -> Alert:
    event = Event(
        timestamp=T0 + timedelta(minutes=minutes),
        dataset="system.auth",
        action="ssh_login",
        original=f"raw from {ip}",
        source_ip=ip,
    )
    return Alert(
        rule_id="R-SSH-BRUTE",
        rule_name="SSH brute force",
        rule_description="test",
        ruleset="argus-auth",
        mitre=BRUTE_FORCE,
        score=70,
        events=[event],
        timestamp=event.timestamp,
        source_ip=ip,
        geo_country_iso=country,
        as_org_name=org,
    )


@pytest.fixture
def readers() -> tuple[MagicMock, MagicMock]:
    return country_reader(), asn_reader()


@pytest.fixture
def enricher(readers: tuple[MagicMock, MagicMock]) -> GeoIPEnricher:
    return GeoIPEnricher(*readers)


# --- is_internal ---------------------------------------------------------------------
@pytest.mark.parametrize(
    "ip",
    [
        "10.0.0.1",  # private
        "172.16.5.4",  # private
        LAB_IP,  # private (lab network)
        "127.0.0.1",  # loopback
        "169.254.1.1",  # link-local
        "100.64.0.1",  # shared address space (CGNAT)
        "0.0.0.0",  # unspecified  # noqa: S104
        "224.0.0.1",  # multicast
        "239.255.255.250",  # multicast (SSDP)
        "240.0.0.1",  # reserved
        "255.255.255.255",  # broadcast
        "203.0.113.7",  # documentation (TEST-NET-3)
        "::1",  # IPv6 loopback
        "::",  # IPv6 unspecified
        "fe80::1",  # IPv6 link-local
        "fc00::1",  # IPv6 unique local
        "ff02::1",  # IPv6 multicast
        "2001:db8::1",  # IPv6 documentation
        "::ffff:192.168.1.1",  # IPv4-mapped private
        "not-an-ip",  # garbage is never looked up
        "",
    ],
)
def test_non_global_addresses_are_internal(ip: str) -> None:
    assert is_internal(ip) is True


@pytest.mark.parametrize(
    "ip", ["8.8.8.8", "1.1.1.1", " 8.8.8.8 ", "2001:4860:4860::8888", "::ffff:8.8.8.8"]
)
def test_public_addresses_are_not_internal(ip: str) -> None:
    assert is_internal(ip) is False


# --- lookup ------------------------------------------------------------------------
@pytest.mark.parametrize("ip", sorted(SAMPLES))
def test_public_ip_gets_country_and_asn(enricher: GeoIPEnricher, ip: str) -> None:
    country, number, org = SAMPLES[ip]
    assert enricher.lookup(ip) == GeoInfo(country, number, org, internal=False)


def test_internal_ip_is_never_looked_up(
    enricher: GeoIPEnricher, readers: tuple[MagicMock, MagicMock]
) -> None:
    info = enricher.lookup(LAB_IP)
    assert info == GeoInfo(internal=True)
    readers[0].country.assert_not_called()
    readers[1].asn.assert_not_called()


def test_unknown_public_ip_gives_empty_info(enricher: GeoIPEnricher) -> None:
    assert enricher.lookup(UNKNOWN_PUBLIC) == GeoInfo()


def test_lookup_is_cached_per_address(
    enricher: GeoIPEnricher, readers: tuple[MagicMock, MagicMock]
) -> None:
    for _ in range(3):
        enricher.lookup("8.8.8.8")
    enricher.lookup(" 8.8.8.8")  # same address, other spelling
    assert readers[0].country.call_count == 1
    assert readers[1].asn.call_count == 1


def test_country_found_but_asn_missing() -> None:
    asn = MagicMock()
    asn.asn.side_effect = _not_found("8.8.8.8")
    enricher = GeoIPEnricher(country_reader(), asn)
    assert enricher.lookup("8.8.8.8") == GeoInfo(country_iso="US")


def test_corrupt_record_is_left_empty_with_warning(caplog: pytest.LogCaptureFixture) -> None:
    country = MagicMock()
    country.country.side_effect = maxminddb.InvalidDatabaseError("bad record")
    asn = MagicMock()
    asn.asn.side_effect = maxminddb.InvalidDatabaseError("bad record")
    with caplog.at_level(logging.WARNING, logger="argus.analytics.geoip"):
        info = GeoIPEnricher(country, asn).lookup("8.8.8.8")
    assert info == GeoInfo()
    assert "bad country record" in caplog.text
    assert "bad ASN record" in caplog.text


@pytest.mark.parametrize("code", ["XYZ", "1A", ""])
def test_invalid_country_code_is_left_empty(code: str, caplog: pytest.LogCaptureFixture) -> None:
    country = MagicMock()
    country.country.return_value = geoip2.models.Country(["en"], country={"iso_code": code})
    with caplog.at_level(logging.WARNING, logger="argus.analytics.geoip"):
        alert = GeoIPEnricher(country, None).enrich(make_alert())
    assert alert.geo_country_iso is None
    assert "not 2 letters" in caplog.text


def test_country_without_iso_code_is_left_empty() -> None:
    country = MagicMock()
    country.country.return_value = geoip2.models.Country(["en"])
    assert GeoIPEnricher(country, None).lookup("8.8.8.8") == GeoInfo()


# --- enrich one alert --------------------------------------------------------------------
def test_alert_from_public_ip_is_enriched(enricher: GeoIPEnricher) -> None:
    original = make_alert("8.8.8.8")
    enriched = enricher.enrich(original)
    assert enriched.geo_country_iso == "US"
    assert enriched.as_org_name == "GOOGLE"
    # everything else is unchanged, and the input is not modified
    assert enriched.id == original.id
    assert enriched.events == original.events
    assert original.geo_country_iso is None
    assert original.as_org_name is None


def test_alert_from_lab_ip_is_internal_and_reader_never_called(
    enricher: GeoIPEnricher, readers: tuple[MagicMock, MagicMock]
) -> None:
    alert = enricher.enrich(make_alert(LAB_IP))
    assert alert.geo_country_iso is None
    assert alert.as_org_name is None
    assert is_internal(alert.source_ip or "")
    readers[0].country.assert_not_called()
    readers[1].asn.assert_not_called()


def test_internal_alert_loses_stale_geoip_values(enricher: GeoIPEnricher) -> None:
    alert = enricher.enrich(make_alert(LAB_IP, country="US", org="GOOGLE"))
    assert (alert.geo_country_iso, alert.as_org_name) == (None, None)


def test_unknown_public_ip_leaves_fields_empty(enricher: GeoIPEnricher) -> None:
    alert = enricher.enrich(make_alert(UNKNOWN_PUBLIC))
    assert (alert.geo_country_iso, alert.as_org_name) == (None, None)


def test_alert_without_source_ip_is_unchanged(
    enricher: GeoIPEnricher, readers: tuple[MagicMock, MagicMock]
) -> None:
    original = make_alert(None)
    assert enricher.enrich(original) is original
    readers[0].country.assert_not_called()
    readers[1].asn.assert_not_called()


def test_without_any_database_alerts_pass_through() -> None:
    enricher = GeoIPEnricher(None, None)
    original = make_alert("8.8.8.8", country="DE", org="OLD")
    assert enricher.available is False
    assert enricher.enrich(original) is original


def test_country_only_keeps_existing_org() -> None:
    enricher = GeoIPEnricher(country_reader(), None)
    alert = enricher.enrich(make_alert("1.1.1.1", org="KEPT"))
    assert (alert.geo_country_iso, alert.as_org_name) == ("AU", "KEPT")


def test_asn_only_keeps_existing_country() -> None:
    enricher = GeoIPEnricher(None, asn_reader())
    alert = enricher.enrich(make_alert("1.1.1.1", country="FR"))
    assert (alert.geo_country_iso, alert.as_org_name) == ("FR", "CLOUDFLARENET")


def test_enriched_alert_serialises_to_ecs_paths(enricher: GeoIPEnricher) -> None:
    ecs = enricher.enrich(make_alert("8.8.8.8")).to_ecs()
    assert ecs["source"]["geo"]["country_iso_code"] == "US"
    assert ecs["source"]["as"]["organization"]["name"] == "GOOGLE"
    line = json.loads(enricher.enrich(make_alert("1.1.1.1")).to_json())
    assert line["source"]["geo"]["country_iso_code"] == "AU"
    assert line["source"]["as"]["organization"]["name"] == "CLOUDFLARENET"


def test_internal_alert_has_no_geoip_paths(enricher: GeoIPEnricher) -> None:
    source = enricher.enrich(make_alert(LAB_IP)).to_ecs()["source"]
    assert source == {"ip": LAB_IP}


# --- many alerts and dedup results ---------------------------------------------------------
def test_enrich_alerts_keeps_order(enricher: GeoIPEnricher) -> None:
    ips = ["1.1.1.1", LAB_IP, "8.8.8.8", UNKNOWN_PUBLIC]
    alerts = enrich_alerts((make_alert(ip) for ip in ips), enricher)
    assert [a.source_ip for a in alerts] == ips
    assert [a.geo_country_iso for a in alerts] == ["AU", None, "US", None]
    assert enrich_alerts([], enricher) == []


def test_enrich_results_after_dedup_keeps_counters(enricher: GeoIPEnricher) -> None:
    alerts = [make_alert("8.8.8.8", m) for m in (0, 5, 10)] + [make_alert(LAB_IP, 1)]
    deduped = dedup_alerts(alerts)
    results = enrich_results(deduped, enricher)

    assert [r.duplicate_count for r in results] == [r.duplicate_count for r in deduped]
    assert [(r.first_seen, r.last_seen) for r in results] == [
        (r.first_seen, r.last_seen) for r in deduped
    ]
    by_ip = {r.alert.source_ip: r for r in results}
    assert isinstance(by_ip["8.8.8.8"], DedupResult)
    assert by_ip["8.8.8.8"].duplicate_count == 2
    assert by_ip["8.8.8.8"].alert.geo_country_iso == "US"
    assert by_ip["8.8.8.8"].alert.as_org_name == "GOOGLE"
    assert by_ip[LAB_IP].alert.geo_country_iso is None
    # the deduped input objects are not modified
    assert all(r.alert.geo_country_iso is None for r in deduped)


# --- life cycle ------------------------------------------------------------------------
def test_context_manager_closes_both_readers(readers: tuple[MagicMock, MagicMock]) -> None:
    with GeoIPEnricher(*readers) as enricher:
        assert enricher.available
    readers[0].close.assert_called_once()
    readers[1].close.assert_called_once()
    assert enricher.available is False
    enricher.close()  # second close is harmless
    readers[0].close.assert_called_once()


# --- opening the real files ---------------------------------------------------------------
def test_missing_databases_warn_and_skip(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    config = GeoIPConfig(
        country_db=str(tmp_path / "GeoLite2-Country.mmdb"),
        asn_db=str(tmp_path / "GeoLite2-ASN.mmdb"),
    )
    with caplog.at_level(logging.WARNING, logger="argus.analytics.geoip"):
        enricher = GeoIPEnricher.from_config(config)
    assert enricher.available is False
    assert "country database not found" in caplog.text
    assert "ASN database not found" in caplog.text
    original = make_alert("8.8.8.8")
    assert enrich_alerts([original], enricher) == [original]


def test_unreadable_database_warns_and_skips(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    garbage = tmp_path / "GeoLite2-Country.mmdb"
    garbage.write_bytes(b"this is not a MaxMind database")
    with caplog.at_level(logging.WARNING, logger="argus.analytics.geoip"):
        enricher = GeoIPEnricher.open(garbage, tmp_path / "missing.mmdb")
    assert enricher.available is False
    assert "cannot be read" in caplog.text


def test_directory_instead_of_file_is_skipped(tmp_path: Path) -> None:
    enricher = GeoIPEnricher.open(tmp_path, tmp_path)
    assert enricher.available is False


class FakeReader:
    """Stands in for geoip2.database.Reader when opening a path."""

    opened: list[FakeReader] = []

    def __init__(self, path: str) -> None:
        self.path = path
        self.closed = False
        FakeReader.opened.append(self)

    def metadata(self) -> Any:
        kind = "GeoLite2-ASN" if "ASN" in Path(self.path).name else "GeoLite2-Country"
        return MagicMock(database_type=kind)

    def close(self) -> None:
        self.closed = True


@pytest.fixture
def fake_reader(monkeypatch: pytest.MonkeyPatch) -> type[FakeReader]:
    FakeReader.opened = []
    monkeypatch.setattr(geoip2.database, "Reader", FakeReader)
    return FakeReader


def test_open_uses_both_valid_databases(tmp_path: Path, fake_reader: type[FakeReader]) -> None:
    country = tmp_path / "GeoLite2-Country.mmdb"
    asn = tmp_path / "GeoLite2-ASN.mmdb"
    country.write_bytes(b"x")
    asn.write_bytes(b"x")
    with GeoIPEnricher.open(country, asn) as enricher:
        assert enricher.has_country and enricher.has_asn
    assert [r.path for r in fake_reader.opened] == [str(country), str(asn)]
    assert all(r.closed for r in fake_reader.opened)


def test_swapped_databases_are_rejected(
    tmp_path: Path, fake_reader: type[FakeReader], caplog: pytest.LogCaptureFixture
) -> None:
    country = tmp_path / "GeoLite2-Country.mmdb"
    asn = tmp_path / "GeoLite2-ASN.mmdb"
    country.write_bytes(b"x")
    asn.write_bytes(b"x")
    with caplog.at_level(logging.WARNING, logger="argus.analytics.geoip"):
        enricher = GeoIPEnricher.open(country_db=asn, asn_db=country)
    assert enricher.available is False
    assert all(r.closed for r in fake_reader.opened)
    assert "is a 'GeoLite2-ASN' database" in caplog.text
    assert "is a 'GeoLite2-Country' database" in caplog.text


def test_no_network_is_used(
    enricher: GeoIPEnricher, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def blocked(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("GeoIP must never open a network connection")

    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(socket, "create_connection", blocked)
    GeoIPEnricher.open(tmp_path / "a.mmdb", tmp_path / "b.mmdb").close()
    alerts = enrich_alerts([make_alert(ip) for ip in [*SAMPLES, LAB_IP]], enricher)
    assert len(alerts) == 4
