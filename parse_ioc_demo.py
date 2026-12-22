import json
import polars as pl
from parse_ioc.parse_ioc import ParseIOC
from parse_ioc.export_ioc import ExportIOC
from parse_ioc.enrich_ioc import EnrichIOC
from parse_ioc.query_builder import ElasticsearchQueryBuilder


mmdb_path = "/your/path/to/GeoLite2"
city_mmdb = f"{mmdb_path}/GeoLite2-City.mmdb"
asn_mmdb = f"{mmdb_path}/GeoLite2-ASN.mmdb"


if __name__ == "__main__":

	# parse a single item
	single_result = ParseIOC.parse_one("https://user:password@bad.local:8080")
	print(" parse_one ".center(80, "="))
	print(f"{single_result.to_dict=}")
	print(f"{single_result.to_json=}")
	print(f"{single_result.ioc_type}")

	# parse many items from a file using the parser
	file_parser = ParseIOC("tests/ioc_examples.txt")

	print(" parse_many - combined ".center(80, "="))
	print(json.dumps(file_parser.parse_many(mode="combined"), indent=4))

	# parse many items from a file using the parser in single mode
	print(" parse_many - single ".center(80, "="))
	list_of_dicts = file_parser.parse_many(mode="single")
	print(json.dumps(list_of_dicts, indent=4))

	print(" map_fields - without types ".center(80, "="))
	map_without_types = file_parser.map_fields(list_of_dicts, map_file="map_ecs.toml")
	print(json.dumps(map_without_types, indent=4))

	print(" map_fields - with types ".center(80, "="))
	map_with_types = file_parser.map_fields(list_of_dicts, map_file="map_ecs.toml", keep_types=True)
	print(json.dumps(map_with_types, indent=4))

	print(" parse_one map_fields - without types ".center(80, "="))
	single_map_without_types = file_parser.map_fields(single_result.to_dict, map_file="map_ecs.toml")
	print(json.dumps(single_map_without_types, indent=4))

	print(" parse_one map_fields - with types ".center(80, "="))
	single_map_with_types = file_parser.map_fields(single_result.to_dict, map_file="map_ecs.toml", keep_types=True)
	print(json.dumps(single_map_with_types, indent=4))

	print(" read a whole file, then parse_one+map_fields - without types ".center(80, "="))
	with open("tests/ioc_examples.txt", "r") as f:
		for line in f:
			parsed_line = ParseIOC.parse_one(line).to_dict
			mapped_line = file_parser.map_fields(parsed_line, map_file="map_ecs.toml")
			print(json.dumps(mapped_line, indent=4))

	print(" read a whole file, then parse_one+map_fields - with types ".center(80, "="))
	with open("tests/ioc_examples.txt", "r") as f:
		for line in f:
			parsed_line = ParseIOC.parse_one(line).to_dict
			mapped_line = file_parser.map_fields(parsed_line, map_file="map_ecs.toml", keep_types=True)
			print(json.dumps(mapped_line, indent=4))


	print(" export a Polars dataframes - with types ".center(80, "="))
	parser = ParseIOC("tests/ioc_examples.txt")
	p = parser.parse_many(mode="combined")
	i = ExportIOC(p)
	df = i.to_polars()
	if not df.is_empty():
		with pl.Config(tbl_rows=-1, set_fmt_str_lengths=100):
			print(df)
		enricher = EnrichIOC(city_mmdb=city_mmdb, asn_mmdb=asn_mmdb)
		enriched_df = enricher.enrich(df).filter(pl.col("indicator_type").is_in(["ipv4", "ipv4_network", "ipv6", "ipv6_network"]))
		print(enriched_df)

	print(" create Elastic ES|QL queries ".center(80, "="))
	# parse indicators
	from parse_ioc import ParseIOC
	parser = ParseIOC("tests/ioc_examples.txt")
	p = parser.parse_many(mode="single")
	# map fields
	mapped_fields = parser.map_fields(p, map_file="map_ecs.toml", keep_types=True)
	print(json.dumps(mapped_fields, indent=4))
	# build queries
	sweeper = ElasticsearchQueryBuilder(mapped_fields, dataview="logs-*", timeframe="NOW() - 7d", chunk_size=10)
	print(json.dumps(sweeper.field_map, indent=4))
	#print(sweeper.field_map)
	print("*"*50)
	print("count")
	print("*"*50)
	print(sweeper.build_esql_query(mode="count"))
	print("*"*50)
	print("per_indicator_count")
	print("*"*50)
	print(sweeper.build_esql_query(mode="per_indicator_count"))
	print("*"*50)
	print("event_breakdown")
	print("*"*50)
	print(sweeper.build_esql_query(mode="event_breakdown"))
	print("*"*50)
	print("raw")
	print("*"*50)
	print(sweeper.build_esql_query(mode="raw"))