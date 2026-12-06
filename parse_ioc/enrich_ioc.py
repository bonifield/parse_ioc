from __future__ import annotations

import ipaddress
from typing import Any
#
#import maxminddb
#import polars as pl


class EnrichIOC:
	def __init__(self, city_mmdb: str, asn_mmdb: str) -> None:
		"""Initialize the enricher with paths to MaxMind city and ASN databases. Requires polars
		and maxminddb (uv sync --extra enrich), otherwise raises an ImportError.

		Args:
			city_mmdb: filepath to the MaxMind city MMDB database
			asn_mmdb: filepath to the MaxMind ASN MMDB database
		"""
		try:
			import maxminddb
		except ImportError as e:
			raise ImportError("maxminddb is required for EnrichIOC. Install: uv sync --extra enrich") from e
		try:
			import polars as pl
		except ImportError as e:
			raise ImportError("polars is required for EnrichIOC. Install: uv sync --extra enrich") from e
		self.city_mmdb = city_mmdb
		self.asn_mmdb = asn_mmdb
		self._maxminddb = maxminddb
		self._pl = pl

	@staticmethod
	def _parse_ip(indicator: str, indicator_type: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address  | None:
		"""Validate and extract an IPv4 address from an indicator string.

		For CIDR networks (ipv4_network or ipv6_network), returns the network address rather than
		iterating or expanding hosts. Non-IPv4 values and malformed strings return None.

		Args:
			indicator: raw IP address or CIDR network string
			indicator_type: indicator category, such as "ipv4", "ipv6", "ipv4_network" or "ipv6_network"

		Returns:
			parsed IPv4Address if valid and supported, otherwise None
		"""
		try:
			# validate IPv4
			if indicator_type == "ipv4":
				addr = ipaddress.ip_address(indicator)
				return addr if isinstance(addr, ipaddress.IPv4Address) else None
			if indicator_type == "ipv4_network":
				# get CIDR
				net = ipaddress.ip_network(indicator, strict=False)
				# return the network address
				return net.network_address if isinstance(net, ipaddress.IPv4Network) else None
			# validate IPv6
			if indicator_type == "ipv6":
				addr = ipaddress.ip_address(indicator)
				return addr if isinstance(addr, ipaddress.IPv6Address) else None
			if indicator_type == "ipv6_network":
				net = ipaddress.ip_network(indicator, strict=False)
				return net.network_address if isinstance(net, ipaddress.IPv6Network) else None
		except ValueError:
			return None
		return None

	def _lookup_row(self, indicator: str, indicator_type: str, city_reader: maxminddb.Reader, asn_reader: maxminddb.Reader) -> dict[str, Any]:
		"""Look up geolocation and ASN fields for a single indicator.

		Args:
			indicator: raw IPv4 address or IPv4 CIDR string
			indicator_type: Indicator type label used to guide parsing
			city_reader: open MaxMind reader for city lookups
			asn_reader: open MaxMind reader for ASN lookups

		Returns:
			dictionary containing "country_iso", "country_name", "city_name",
			"latitude", "longitude", "asn", "as_org" (None when unmatched or invalid),
			and "network"
		"""
		# return a dict with all None values as to not break expected columns
		empty = {
			"country_iso": None,
			"country_name": None,
			"city_name": None,
			"latitude": None,
			"longitude": None,
			"asn": None,
			"as_org": None,
			"network": None,
		}
		ip_addr = self._parse_ip(indicator, indicator_type)
		if ip_addr is None:
			return empty

		# readers return nested dicts so return an empty dict as to not break country/city/location/asn_num
		city_rec = city_reader.get(ip_addr) or {}
		# asn_reader.get_with_prefix_len() returns (record, prefix_len)
		asn_rec, asn_prefix_len = asn_reader.get_with_prefix_len(ip_addr)
		asn_rec = asn_rec or {}
		# get the nested values or just empty dict
		country = city_rec.get("country") or {}
		city = city_rec.get("city") or {}
		location = city_rec.get("location") or {}
		asn_num = asn_rec.get("autonomous_system_number")
		# combine the IP and netblock from asn_reader.get_with_prefix_len() (which returned (record, asn_prefix_len))
		asn_network = (
			str(ipaddress.ip_network(f"{ip_addr}/{asn_prefix_len}", strict=False))
			if asn_prefix_len is not None
			else None
		)
		# return the populated values
		return {
			"country_iso": country.get("iso_code"),
			"country_name": (country.get("names") or {}).get("en"),
			"city_name": (city.get("names") or {}).get("en"),
			"latitude": location.get("latitude"),
			"longitude": location.get("longitude"),
			"asn": f"AS{asn_num}" if asn_num is not None else None,
			"as_org": asn_rec.get("autonomous_system_organization"),
			"network": asn_network,
		}

	def enrich(self, df: pl.DataFrame, indicator_col: str = "indicator", indicator_type_col: str = "indicator_type") -> pl.DataFrame:
		"""Append geolocation and ASN columns horizontally to a Polars DataFrame.

		Opens each MMDB database once per call and preserves row order. Empty
		DataFrames receive null enrichment columns so downstream schemas don't break.

		Args:
			df: input Polars DataFrame containing indicator values
			indicator_col: name of the column holding IP or CIDR strings
			indicator_type_col: name of the column specifying each row's indicator type

		Returns:
			a new Polars DataFrame with "country_iso", "country_name", "city_name", "latitude",
			"longitude", "asn", and "as_org" appended horizontally
		"""
		pl = self._pl
		maxminddb = self._maxminddb
		# explicit Polars schema
		schema = {
			"country_iso": pl.Utf8,
			"country_name": pl.Utf8,
			"city_name": pl.Utf8,
			"latitude": pl.Float64,
			"longitude": pl.Float64,
			"asn": pl.Utf8,
			"as_org": pl.Utf8,
			"network": pl.Utf8,
		}

		# return None (null) columns if provided nothing, as to not break schema
		# returning the original df might break downstream tooling that assumes geo fields are present
		if df.is_empty():
			return df.with_columns([pl.lit(None, dtype=dt).alias(col) for col, dt in schema.items()])

		# only use one open_database operation
		with maxminddb.open_database(self.city_mmdb) as city_reader, maxminddb.open_database(self.asn_mmdb) as asn_reader:
			records = [
				self._lookup_row(indicator, indicator_type, city_reader, asn_reader)
				for indicator, indicator_type in zip(df[indicator_col].to_list(), df[indicator_type_col].to_list())
			]
			#print(records)

		# make a dataframe from the geo-enriched records list
		geo_df = pl.DataFrame(records, schema=schema)
		return pl.concat([df, geo_df], how="horizontal")
