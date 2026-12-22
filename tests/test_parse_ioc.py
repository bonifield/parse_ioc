import inspect
import json
import os
import sqlite3
import sys
from unittest.mock import MagicMock
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from parse_ioc import ParseIOC
import pytest
from parse_ioc.export_ioc import ExportIOC, _normalize_indicators
from parse_ioc.enrich_ioc import EnrichIOC
from parse_ioc.query_builder import ElasticsearchQueryBuilder


TEST_IOC_FILE = "tests/ioc_examples.txt"
TEST_MAP_FILE = "map_ecs.toml"
PRINT_ENABLED = True


def test_parse_one():
	# Parse a single item using the static method (no class instantiation needed)
	function_name = inspect.currentframe().f_code.co_name
	p = ParseIOC.parse_one("https://user:password@bad.local:8080")

	assert "ioc" in p.to_dict
	assert "ioc_type" in p.to_dict

	if PRINT_ENABLED:
		print(f" {function_name} ".center(80, "="))
		print("dict:", p.to_dict)
		print("json:", p.to_json)
		print("type only:", p.ioc_type)


def test_parse_many_combined():
	# Instantiate the parser once with the file state, then call parse_many
	function_name = inspect.currentframe().f_code.co_name
	parser = ParseIOC(TEST_IOC_FILE)
	p = parser.parse_many(mode="combined")

	assert isinstance(p, dict)
	assert "domain" in p

	if PRINT_ENABLED:
		print(f" {function_name} ".center(80, "="))
		print(json.dumps(p, indent=4))


def test_parse_many_single():
	function_name = inspect.currentframe().f_code.co_name
	parser = ParseIOC(TEST_IOC_FILE)
	p = parser.parse_many(mode="single")

	assert isinstance(p, list)
	assert isinstance(p[0], dict)

	if PRINT_ENABLED:
		print(f" {function_name} ".center(80, "="))
		print(json.dumps(p, indent=4))


def test_map_fields_without_types():
	function_name = inspect.currentframe().f_code.co_name
	parser = ParseIOC(TEST_IOC_FILE)
	list_of_dicts = parser.parse_many(mode="single")

	p = parser.map_fields(list_of_dicts, map_file=TEST_MAP_FILE)
	assert isinstance(p, dict)

	if PRINT_ENABLED:
		print(f" {function_name} ".center(80, "="))
		print(json.dumps(p, indent=4))


def test_map_fields_with_types():
	function_name = inspect.currentframe().f_code.co_name
	parser = ParseIOC(TEST_IOC_FILE)
	list_of_dicts = parser.parse_many(mode="single")

	p = parser.map_fields(list_of_dicts, map_file=TEST_MAP_FILE, keep_types=True)
	assert isinstance(p, dict)

	if PRINT_ENABLED:
		print(f" {function_name} ".center(80, "="))
		print(json.dumps(p, indent=4))


def test_map_fields_list_without_types():
	function_name = inspect.currentframe().f_code.co_name
	parser = ParseIOC(["192.168.20.20", "bob@domain.local"])
	list_of_dicts = parser.parse_many(mode="single")

	p = parser.map_fields(list_of_dicts, map_file=TEST_MAP_FILE)
	assert isinstance(p, dict)

	if PRINT_ENABLED:
		print(f" {function_name} ".center(80, "="))
		print(json.dumps(p, indent=4))


def test_map_fields_list_with_types():
	function_name = inspect.currentframe().f_code.co_name
	parser = ParseIOC(["192.168.20.20", "bob@domain.local"])
	list_of_dicts = parser.parse_many(mode="single")

	p = parser.map_fields(list_of_dicts, map_file=TEST_MAP_FILE, keep_types=True)
	assert isinstance(p, dict)

	if PRINT_ENABLED:
		print(f" {function_name} ".center(80, "="))
		print(json.dumps(p, indent=4))


def test_map_fields_parse_one_without_types():
	function_name = inspect.currentframe().f_code.co_name
	# note - parsing a single string value here instead of the file path string
	p_record = ParseIOC.parse_one("192.168.1.1").to_dict
	p = ParseIOC().map_fields(p_record, map_file=TEST_MAP_FILE)

	if PRINT_ENABLED:
		print(f" {function_name} ".center(80, "="))
		print(json.dumps(p, indent=4))


def test_map_fields_parse_one_with_types():
	function_name = inspect.currentframe().f_code.co_name
	p_record = ParseIOC.parse_one("192.168.1.1").to_dict
	p = ParseIOC().map_fields(p_record, map_file=TEST_MAP_FILE, keep_types=True)

	assert isinstance(p, dict)
	if PRINT_ENABLED:
		print(f" {function_name} ".center(80, "="))
		print(json.dumps(p, indent=4))


def test_map_fields_parse_one_without_types_linebyline():
	function_name = inspect.currentframe().f_code.co_name
	if PRINT_ENABLED:
		print(f" {function_name} ".center(80, "="))

	with open(TEST_IOC_FILE, "r") as f:
		for line in f:
			if line.strip() and not line.startswith(("#", "=")):
				parsed_line = ParseIOC.parse_one(line).to_dict
				mapped_line = ParseIOC().map_fields(parsed_line, map_file=TEST_MAP_FILE)
				assert isinstance(mapped_line, dict)
				if PRINT_ENABLED:
					print(json.dumps(mapped_line, indent=4))


def test_map_fields_parse_one_with_types_linebyline():
	function_name = inspect.currentframe().f_code.co_name
	if PRINT_ENABLED:
		print(f" {function_name} ".center(80, "="))

	with open(TEST_IOC_FILE, "r") as f:
		for line in f:
			if line.strip() and not line.startswith(("#", "=")):
				parsed_line = ParseIOC.parse_one(line).to_dict
				mapped_line = ParseIOC().map_fields(parsed_line, map_file=TEST_MAP_FILE, keep_types=True)
				assert isinstance(mapped_line, dict)
				if PRINT_ENABLED:
					print(json.dumps(mapped_line, indent=4))


def test_normalize_indicators_shapes():
	function_name = inspect.currentframe().f_code.co_name
	single_rec = {"ioc": "8.8.8.8", "ioc_type": "ipv4"}
	grouped_rec = {"ipv4": ["1.1.1.1"], "port": [443, 8443]}
	list_rec = [single_rec, {"domain": ["evil.example"]}]

	norm_single = _normalize_indicators(single_rec)
	norm_grouped = _normalize_indicators(grouped_rec)
	norm_list = _normalize_indicators(list_rec)

	assert norm_single == [{"indicator": "8.8.8.8", "indicator_type": "ipv4", "python_type": "str"}]
	assert len(norm_grouped) == 3
	assert norm_grouped[-1]["python_type"] == "int"
	assert len(norm_list) == 2

	if PRINT_ENABLED:
		print(f" {function_name} ".center(80, "="))
		print("single:", norm_single)
		print("grouped:", norm_grouped)
		print("list:", norm_list)


def test_export_ioc_polars_csv_sqlite(tmp_path):
	pytest.importorskip("polars")
	function_name = inspect.currentframe().f_code.co_name

	parser = ParseIOC(["192.168.20.20", "bob@domain.local"])
	parsed = parser.parse_many(mode="combined")
	exporter = ExportIOC(parsed)

	df = exporter.to_polars()
	assert df.columns == ["indicator", "indicator_type", "python_type"]
	assert df.height == 3

	csv_path = exporter.to_csv(tmp_path / "out" / "indicators.csv")
	assert csv_path.exists()
	assert "192.168.20.20" in csv_path.read_text()

	db_path = exporter.to_sqlite(tmp_path / "db" / "indicators.sqlite")
	assert db_path.exists()
	with sqlite3.connect(db_path) as conn:
		rows = conn.execute("SELECT indicator, indicator_type, python_type FROM indicators").fetchall()
	assert len(rows) == 3

	if PRINT_ENABLED:
		print(f" {function_name} ".center(80, "="))
		print(df)
		print("csv:", csv_path)
		print("sqlite rows:", rows)


def test_export_ioc_empty_and_postgresql_error(monkeypatch):
	pytest.importorskip("polars")
	function_name = inspect.currentframe().f_code.co_name

	empty_exporter = ExportIOC({})
	empty_df = empty_exporter.to_polars()
	assert empty_df.is_empty()
	assert empty_df.columns == ["indicator", "indicator_type", "python_type"]

	fake_sa = MagicMock()
	fake_exc_cls = type("SQLAlchemyError", (Exception,), {})
	fake_sa.create_engine.side_effect = fake_exc_cls("connection refused")
	fake_exc_mod = MagicMock(SQLAlchemyError=fake_exc_cls)

	monkeypatch.setitem(sys.modules, "sqlalchemy", fake_sa)
	monkeypatch.setitem(sys.modules, "sqlalchemy.exc", fake_exc_mod)

	ok = ExportIOC({"ioc": "1.2.3.4", "ioc_type": "ipv4"}).to_postgresql(
		"postgresql+psycopg2://user:pass@localhost:5432/db"
	)
	assert ok is False

	if PRINT_ENABLED:
		print(f" {function_name} ".center(80, "="))
		print("empty df height:", empty_df.height, "pg fallback:", ok)


def test_geo_enricher_parse_ip_and_enrich(monkeypatch):
	pl = pytest.importorskip("polars")
	function_name = inspect.currentframe().f_code.co_name

	assert str(EnrichIOC._parse_ip("8.8.8.8", "ipv4")) == "8.8.8.8"
	assert str(EnrichIOC._parse_ip("10.0.0.5/24", "ipv4_network")) == "10.0.0.0"
	assert EnrichIOC._parse_ip("not-an-ip", "ipv4") is None
	assert EnrichIOC._parse_ip("8.8.8.8", "domain") is None

	class DummyReader:
		def __init__(self, path):
			self.path = path

		def __enter__(self):
			return self

		def __exit__(self, exc_type, exc, tb):
			return False

		def get(self, ip_addr):
			if str(ip_addr) == "8.8.8.8":
				return {
					"country": {"iso_code": "US", "names": {"en": "United States"}},
					"city": {"names": {"en": "Mountain View"}},
					"location": {"latitude": 37.386, "longitude": -122.0838},
				}
			return {}

		def get_with_prefix_len(self, ip_addr):
			if str(ip_addr) == "8.8.8.8":
				return (
					{
						"autonomous_system_number": 15169,
						"autonomous_system_organization": "GOOGLE",
					},
					24,
				)
			return ({}, None)

	fake_mmdb = MagicMock()
	fake_mmdb.open_database.side_effect = lambda p: DummyReader(p)

	enricher = EnrichIOC("GeoLite2-City.mmdb", "GeoLite2-ASN.mmdb")
	monkeypatch.setattr(enricher, "_maxminddb", fake_mmdb)

	df = pl.DataFrame(
		{
			"indicator": ["8.8.8.8", "example.com"],
			"indicator_type": ["ipv4", "domain"],
		}
	)
	enriched = enricher.enrich(df)

	assert enriched.height == 2
	assert enriched["country_iso"].to_list() == ["US", None]
	assert enriched["asn"].to_list() == ["AS15169", None]
	assert enriched["network"].to_list() == ["8.8.8.0/24", None]

	empty_enriched = enricher.enrich(pl.DataFrame(schema={"indicator": pl.Utf8, "indicator_type": pl.Utf8}))
	assert empty_enriched.is_empty()
	assert "asn" in empty_enriched.columns

	if PRINT_ENABLED:
		print(f" {function_name} ".center(80, "="))
		print(enriched)

def _build_test_sweeper():
	parser = ParseIOC(TEST_IOC_FILE)
	p = parser.parse_many(mode="single")
	mapped_fields = parser.map_fields(p, map_file=TEST_MAP_FILE, keep_types=True)
	sweeper = ElasticsearchQueryBuilder(mapped_fields, dataview="logs-*", timeframe="NOW() - 7d", chunk_size=10)
	return mapped_fields, sweeper


def test_elasticsearch_query_builder_field_map():
	function_name = inspect.currentframe().f_code.co_name
	mapped_fields, sweeper = _build_test_sweeper()

	assert isinstance(mapped_fields, dict)
	assert isinstance(sweeper.field_map, dict)
	assert sweeper.field_map == mapped_fields

	if PRINT_ENABLED:
		print(f" {function_name} ".center(80, "="))
		print(json.dumps(mapped_fields, indent=4))
		print(json.dumps(sweeper.field_map, indent=4))


@pytest.mark.parametrize("mode", ["count", "per_indicator_count", "event_breakdown", "raw"])
def test_elasticsearch_query_builder_modes(mode):
	function_name = inspect.currentframe().f_code.co_name
	_, sweeper = _build_test_sweeper()

	queries = sweeper.build_esql_query(mode=mode)

	assert isinstance(queries, list)
	assert len(queries) > 0
	assert all(isinstance(q, str) and q.startswith('SET unmapped_fields = "nullify"; FROM logs-* | WHERE @timestamp >= NOW() - 7d') for q in queries)
	assert all("| LIMIT 1000" in q for q in queries)

	if mode == "count":
		assert all("| STATS hit_count = COUNT(*) | SORT hit_count DESC" in q for q in queries)
	elif mode == "per_indicator_count":
		assert all("STATS hit_count = COUNT(*) BY " in q and "| KEEP hit_count," in q for q in queries)
	elif mode == "event_breakdown":
		assert all("event.dataset, event.action" in q for q in queries)
	elif mode == "raw":
		assert all("| KEEP * | SORT @timestamp DESC" in q for q in queries)

	if PRINT_ENABLED:
		print(f" {function_name} [{mode}] ".center(80, "="))
		print("*" * 50)
		print(mode)
		print("*" * 50)
		print(queries)

