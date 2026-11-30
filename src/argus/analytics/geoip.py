"""Enrich alerts with the country and the ASN of their source IP (GeoIP, ARG-48).

An analyst reads "an IP from Germany, owned by a hosting company, brute-forced SSH"
faster than a bare IP address. This module adds that context from two local MaxMind
GeoLite2 databases, read with the ``geoip2`` library:

    GeoLite2-Country.mmdb  ->  Alert.geo_country_iso  (source.geo.country_iso_code)
    GeoLite2-ASN.mmdb      ->  Alert.as_org_name      (source.as.organization.name)

    dedup_alerts() results  ->  enrich_results(results, enricher)  ->  report

Rules (FR-GEO-01..06, AT-11):
    * Lookups are local file reads only. Argus never sends an IP over the network
      (NFR-SEC-02, threat T-10).
    * An address that is not globally routable (private 10.x / 172.16.x / 192.168.x,
      loopback, link-local, CGNAT, documentation, multicast, reserved, unspecified) is
      "internal": it is never looked up, and its GeoIP fields are left empty.
      ``Alert`` has no "internal" field yet (open item OI-3), so ``is_internal()`` and
      ``GeoInfo.internal`` carry that marker for the report.
    * A public IP that is not in a database leaves that field empty. No error.
    * A missing or unreadable ``.mmdb`` file logs one warning and that database is
      skipped. The run continues (offline demo, AT-17). With no database at all, the
      alerts pass through unchanged.
    * Bad data never stops the pipeline (agreed rule).

The enricher owns open files, so use it as a context manager (``with ... as enricher``),
or call ``close()``.
"""

from __future__ import annotations

import dataclasses
import ipaddress
import logging
import re
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, Self

import geoip2.database
import geoip2.errors
import geoip2.models
import maxminddb

from argus.analytics.dedup import DedupResult
from argus.config import GeoIPConfig
from argus.models.schema import Alert

logger = logging.getLogger(__name__)

# Substrings of the database_type metadata that each database must contain. They are
# the same checks geoip2 applies inside Reader.country() and Reader.asn().
_COUNTRY_DB_TYPE = "Country"
_ASN_DB_TYPE = "GeoLite2-ASN"

# Alert.geo_country_iso only accepts 2 letters; anything else would stop the run.
_ISO_RE = re.compile(r"[A-Za-z]{2}")


class CountryReader(Protocol):
    """What the enricher needs from a Country database reader."""

    def country(self, ip_address: str) -> geoip2.models.Country: ...

    def close(self) -> None: ...


class AsnReader(Protocol):
    """What the enricher needs from an ASN database reader."""

    def asn(self, ip_address: str) -> geoip2.models.ASN: ...

    def close(self) -> None: ...


@dataclass(slots=True, frozen=True)
class GeoInfo:
    """What GeoIP knows about one IP address. Every field may be empty."""

    country_iso: str | None = None  # "US", "DE", ...
    as_number: int | None = None  # 15169 (kept here, not on Alert yet: OI-3)
    as_org_name: str | None = None  # "GOOGLE"
    internal: bool = False  # True = not globally routable, never looked up


_EMPTY = GeoInfo()
_INTERNAL = GeoInfo(internal=True)


def is_internal(ip: str) -> bool:
    """True when ``ip`` is not a public internet address (or is not an IP at all).

    Uses ``ipaddress``'s ``is_global`` (IANA special-purpose registries), which covers
    is_private, loopback, link-local, multicast, reserved and unspecified addresses.
    An IPv4-mapped IPv6 address (``::ffff:10.0.0.1``) is judged by its IPv4 part.
    """
    try:
        address = ipaddress.ip_address(ip.strip())
    except ValueError:
        return True  # not an address: treat as internal, so it is never looked up
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return not address.is_global or address.is_multicast


def _open_reader(path: str | Path, label: str, db_type: str) -> geoip2.database.Reader | None:
    """Open one .mmdb file, or log a warning and return None when it cannot be used."""
    db_path = Path(path)
    if not db_path.is_file():
        logger.warning(
            "GeoIP %s database not found at %s: %s enrichment skipped", label, db_path, label
        )
        return None
    try:
        reader = geoip2.database.Reader(str(db_path))
    except (OSError, ValueError, maxminddb.InvalidDatabaseError) as exc:
        logger.warning(
            "GeoIP %s database %s cannot be read (%s): %s enrichment skipped",
            label,
            db_path,
            exc,
            label,
        )
        return None
    found = reader.metadata().database_type
    if db_type not in found:
        reader.close()
        logger.warning(
            "GeoIP %s database %s is a %r database: %s enrichment skipped",
            label,
            db_path,
            found,
            label,
        )
        return None
    return reader


class GeoIPEnricher:
    """Looks up country and ASN data for IP addresses, with a per-IP cache.

    Build it with ``GeoIPEnricher.from_config(config.geoip)`` (or ``open(...)``) to read
    the real files, or pass reader objects directly (the tests pass mocks). A reader
    that is ``None`` means "that database is not available".
    """

    def __init__(
        self,
        country_reader: CountryReader | None = None,
        asn_reader: AsnReader | None = None,
    ) -> None:
        self._country_reader = country_reader
        self._asn_reader = asn_reader
        self._cache: dict[str, GeoInfo] = {}

    @classmethod
    def open(cls, country_db: str | Path, asn_db: str | Path) -> Self:
        """Open both databases. A missing or invalid file only disables that database."""
        return cls(
            _open_reader(country_db, "country", _COUNTRY_DB_TYPE),
            _open_reader(asn_db, "ASN", _ASN_DB_TYPE),
        )

    @classmethod
    def from_config(cls, config: GeoIPConfig) -> Self:
        """Open the databases named in ``[geoip] country_db`` and ``asn_db``."""
        return cls.open(config.country_db, config.asn_db)

    @property
    def has_country(self) -> bool:
        return self._country_reader is not None

    @property
    def has_asn(self) -> bool:
        return self._asn_reader is not None

    @property
    def available(self) -> bool:
        """True when at least one database is open."""
        return self.has_country or self.has_asn

    def lookup(self, ip: str) -> GeoInfo:
        """GeoIP data for one address. Never raises for an unknown or internal address."""
        if is_internal(ip):
            return _INTERNAL
        key = str(ipaddress.ip_address(ip.strip()))
        cached = self._cache.get(key)
        if cached is None:
            cached = self._cache[key] = self._lookup_public(key)
        return cached

    def _lookup_public(self, ip: str) -> GeoInfo:
        country_iso: str | None = None
        as_number: int | None = None
        as_org_name: str | None = None

        if self._country_reader is not None:
            try:
                country_iso = self._country_reader.country(ip).country.iso_code
            except geoip2.errors.AddressNotFoundError:
                logger.debug("GeoIP: %s is not in the country database", ip)
            except maxminddb.InvalidDatabaseError as exc:
                logger.warning("GeoIP: bad country record for %s (%s), left empty", ip, exc)

        if self._asn_reader is not None:
            try:
                record = self._asn_reader.asn(ip)
                as_number = record.autonomous_system_number
                as_org_name = record.autonomous_system_organization
            except geoip2.errors.AddressNotFoundError:
                logger.debug("GeoIP: %s is not in the ASN database", ip)
            except maxminddb.InvalidDatabaseError as exc:
                logger.warning("GeoIP: bad ASN record for %s (%s), left empty", ip, exc)

        if country_iso is not None and not _ISO_RE.fullmatch(country_iso):
            logger.warning(
                "GeoIP: country code %r for %s is not 2 letters, left empty", country_iso, ip
            )
            country_iso = None

        if country_iso is None and as_number is None and as_org_name is None:
            return _EMPTY
        return GeoInfo(country_iso, as_number, as_org_name)

    def enrich(self, alert: Alert) -> Alert:
        """A copy of ``alert`` with its GeoIP fields set. The input is never modified.

        Internal source IP: both fields emptied. Public source IP: each open database
        writes its field (empty when the IP is not in it). A database that is not open
        leaves its field as it was. No source IP, or no database: returned unchanged.
        """
        if alert.source_ip is None or not self.available:
            return alert
        info = self.lookup(alert.source_ip)
        if info.internal:
            return dataclasses.replace(alert, geo_country_iso=None, as_org_name=None)
        country = info.country_iso if self.has_country else alert.geo_country_iso
        org = info.as_org_name if self.has_asn else alert.as_org_name
        return dataclasses.replace(alert, geo_country_iso=country, as_org_name=org)

    def close(self) -> None:
        """Close both readers. Safe to call more than once."""
        for reader in (self._country_reader, self._asn_reader):
            if reader is not None:
                reader.close()
        self._country_reader = None
        self._asn_reader = None
        self._cache.clear()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: object, exc_value: object, traceback: object) -> None:
        self.close()


def enrich_alerts(alerts: Iterable[Alert], enricher: GeoIPEnricher) -> list[Alert]:
    """Enrich every alert, keeping the order. Returns new Alert objects."""
    return [enricher.enrich(alert) for alert in alerts]


def enrich_results(results: Iterable[DedupResult], enricher: GeoIPEnricher) -> list[DedupResult]:
    """Enrich the alert inside every DedupResult (the step after dedup in argus analyze).

    ``duplicate_count``, ``first_seen`` and ``last_seen`` are kept as they are.
    """
    return [dataclasses.replace(r, alert=enricher.enrich(r.alert)) for r in results]
