# ParseIOC

Parse a list of indicators into a dictionary or JSON structure for programmatic use. Optionally export to a Polars dataframe, SQLite3 or PostgreSQL databases, or CSV. If exported to a Polars dataframe, optionally add MaxMind geodata to IP addresses and networks. Optionally map the categorized indicators to specified SIEM field names, and then create Elasticsearch `ES|QL` queries (future, also Splunk queries).

Handles:
- emails and their domains
- URL domains, and username+password and ports if present
- ipv4 and ipv6 addresses and networks
- md5, sha1, sha256, and sha512 hashes

...with the goal of **mapping this dictionary to fields in a SIEM** or similar database, and **creating SIEM query strings**.

This enables programmatic use of an IOC file to quickly query specific values in a SIEM, such as `source.ip` or `file.hash.sha256`.

This tool will support more formats (imphash, ssdeep, ja3+) eventually.

**Otherwise-unidentifiable strings are categorized as "file".**

IOCs are categorized as one of these types:
- `domain`
- `email`
- `file_path_linux`
- `file_path_windows`
- `ipv4`
- `ipv4_network`
- `ipv6`
- `ipv6_network`
- `md5`
- `sha1`
- `sha256`
- `sha512`
- extra: `credentials`
- extra: `port`

Once parsed and exported to a Polars dataframe, you may also geo-enrich IPv4 and IPv6 addresses and networks.

## Table of Contents

[ParseIOC Usage](#parseioc-usage)

[ExportIOC Usage](#exportioc-usage)

[EnrichIOC Usage](#enrichioc-usage)

[ElasticsearchQueryBuilder Usage](#elasticsearchquerybuilder-usage)

[Sample Map File](#sample-map-file)

[TODO](#todo)

## Setup

```
uv add parse_ioc
# or
pip install parse_ioc
```

with extras for `ExportIOC` and `EnrichIOC`
```
uv add "parse_ioc[enrich]"
# or
pip install "parse_ioc[enrich]"
```

## `ParseIOC` Usage


### Import

```
from parse_ioc import ParseIOC
```

### Categorize a single indicator using `ParseIOC.parse_one()`

available attributes:
- `ioc_type`: the categorization (string)
- `to_dict`: the categorized IOC as a dictionary (contains `ioc` and `ioc_type`)
- `to_json`: the categorized IOC as a JSON string (contains `ioc` and `ioc_type`)

```
>>> from parse_ioc import ParseIOC
>>> p = ParseIOC.parse_one("https://192.168.20.20/")
>>> p.ioc_type
'ipv4'
>>> p.to_dict
{'ioc': '192.168.20.20', 'ioc_type': 'ipv4'}
>>> p.to_json
'{"ioc": "192.168.20.20", "ioc_type": "ipv4"}'
```

"extra" details are added when appropriate, such as credentials in a URL, ports, or domains in email addresses
```
>>> e = ParseIOC.parse_one("alice@email.local").to_dict
>>> print(json.dumps(e, indent=4))
{
	"ioc": "alice@email.local",
	"ioc_type": "email",
	"extra": [
		{
			"ioc": "email.local",
			"ioc_type": "domain"
		}
	]
}
```


### Categorize a **list** or **file** of indicators using `ParseIOC()` methods

Instantiate the class with your file path once using `ParseIOC(<path>)`, then use class methods.

Using `mode="combined"` produces one dictionary of categorized indicators
```
>>> parser = ParseIOC("tests/ioc_examples.txt")
>>> p = parser.parse_many(mode="combined")
>>> print(json.dumps(p, indent=4))
{
	"email": [
		"bob@email.local",
		"bob@emailsubdomain.bad.local.xn--p1ai",
		"xn--bob--o4d3g5c@xn--c1a3a5a.xn--p1ai",
		...
```

Using `mode="single"` produces a list of dictionaries in the `parse_one()` style
- **this is the required input type for `map_fields()` below**
```
>>> parser = ParseIOC("tests/ioc_examples.txt")
>>> p = parser.parse_many(mode="single")
>>> print(json.dumps(p, indent=4))
[
	{
		"ioc": "bob@email.local",
		"ioc_type": "email"
	},
	{
		"ioc": "email.local",
		"ioc_type": "domain"
	},
	{
		"ioc": 9443,
		"ioc_type": "port"
	},
	{
		"ioc": "username:password",
		"ioc_type": "credentials"
	},
	...
```


### Map a **list** or **file** of indicators to SIEM fields using `map_fields()`

These examples use `map_ecs.toml` as a reference for parsing a file into [Elastic Common Schema (ECS)](https://www.elastic.co/docs/reference/ecs/ecs-field-reference) fields
```
>>> parser = ParseIOC("tests/ioc_examples.txt")
>>> list_of_dicts = parser.parse_many(mode="single")
>>> mapped_fields = parser.map_fields(list_of_dicts, map_file="map_ecs.toml")
>>> print(json.dumps(mapped_fields, indent=4))
{
	"destination.domain": [
		"email.local",
		"emailsubdomain.bad.local",
		"emailsubdomain.bad.local.xn--p1ai",
		...
```

Specify `keep_types=True` in `map_fields()` to nest the SIEM values under the original type categorizations
```
>>> parser = ParseIOC("tests/ioc_examples.txt")
>>> list_of_dicts = parser.parse_many(mode="single")
>>> mapped_fields = parser.map_fields(list_of_dicts, map_file="map_ecs.toml", keep_types=True)
>>> print(json.dumps(mapped_fields, indent=4))
{
	"domain": {
		"destination.domain": [
			"email.local",
			"emailsubdomain.bad.local",
			"emailsubdomain.bad.local.xn--p1ai",
			 ...
```


### `ParseIOC` Gotchas
- Domain names must have a period (`.`) otherwise the string will automatically be considered a file
- This regex in the domain checker, determines if the parsed domain name drops further down to the `file` checker or not:
```
file_extensions = re.compile(r"\.(?:exe|dll|msi|bat|cmd|elf|scr|cpl|ps1|vbs|pdf|docx|xlsx|pptx|doc|xls|ppt|rtf|csv|txt|log|xml|zip|rar|7z|tar|gz|iso|img|dmg|cab|png|jpg|jpeg|gif|ico|bmp|svg|mp3|mp4|wav|avi|mov|js|php|css|html|htm|sql|conf|ini|yaml|yml|json)$", re.IGNORECASE)
```

## ExportIOC Usage

requires `uv add "parse_ioc[enrich]"`

parse using `parse_many()` and `combined mode`, instantiate `ExportIOC`
```
parser = ParseIOC("tests/ioc_examples.txt")
p = parser.parse_many(mode="combined")
i = ExportIOC(p)
```

export to Polars dataframe, CSV, SQLite3, or PostgreSQL
```
df = i.to_polars()
i.to_csv("/path/to/data.csv")
i.to_sqlite("/path/to/data.sqlite")
i.to_postgresql("postgresql+psycopg2://username:password@server:5432/database")
```

## EnrichIOC Usage

requires `uv add "parse_ioc[enrich]"`

create a Polars dataframe first, then geo-enrich
```
city_mmdb = "/path/to/GeoLite2-City.mmdb"
asn_mmdb = "/path/to/GeoLite2-ASN.mmdb"

df = i.to_polars()
if not df.is_empty():
	enricher = EnrichIOC(city_mmdb=city_mmdb, asn_mmdb=asn_mmdb)
	enriched_ip_df = enricher.enrich(df).filter(pl.col("indicator_type").is_in(["ipv4", "ipv4_network", "ipv6", "ipv6_network"]))
	print(enriched_ip_df)
```

sample output
```
shape: (7, 11)
┌────────────────┬────────────────┬─────────────┬─────────────┬───┬───────────┬─────────┬────────────┬────────────────┐
│ indicator      ┆ indicator_type ┆ python_type ┆ country_iso ┆ … ┆ longitude ┆ asn     ┆ as_org     ┆ network        │
│ ---            ┆ ---            ┆ ---         ┆ ---         ┆   ┆ ---       ┆ ---     ┆ ---        ┆ ---            │
│ str            ┆ str            ┆ str         ┆ str         ┆   ┆ f64       ┆ str     ┆ str        ┆ str            │
╞════════════════╪════════════════╪═════════════╪═════════════╪═══╪═══════════╪═════════╪════════════╪════════════════╡
│ 192.168.20.20  ┆ ipv4           ┆ str         ┆ null        ┆ … ┆ null      ┆ null    ┆ null       ┆ 192.168.0.0/16 │
│ 8.8.8.8        ┆ ipv4           ┆ str         ┆ US          ┆ … ┆ -97.822   ┆ AS15169 ┆ Google LLC ┆ 8.8.8.0/24     │
│ 192.168.1.1    ┆ ipv4           ┆ str         ┆ null        ┆ … ┆ null      ┆ null    ┆ null       ┆ 192.168.0.0/16 │
│ 1.2.3.4        ┆ ipv4           ┆ str         ┆ AU          ┆ … ┆ 143.2104  ┆ null    ┆ null       ┆ 1.2.0.0/22     │
│ 192.168.1.0/24 ┆ ipv4_network   ┆ str         ┆ null        ┆ … ┆ null      ┆ null    ┆ null       ┆ 192.168.0.0/16 │
│ 8.8.8.0/24     ┆ ipv4_network   ┆ str         ┆ US          ┆ … ┆ -97.822   ┆ AS15169 ┆ Google LLC ┆ 8.8.8.0/24     │
│ fe80::         ┆ ipv6           ┆ str         ┆ null        ┆ … ┆ null      ┆ null    ┆ null       ┆ fe80::/10      │
└────────────────┴────────────────┴─────────────┴─────────────┴───┴───────────┴─────────┴────────────┴────────────────┘
```

## ElasticsearchQueryBuilder Usage

creates [Elasticsearch ES|QL queries](https://www.elastic.co/docs/reference/query-languages/esql) from mapped indicators; **this is still in development, some queries may not entirely work (but most or all probably will)**

**uses `mode="single"`** - future versions will add `combined` mode

first, parse IOCs using `single` mode, then map them with `map_ecs.toml` and `keep_types=True`

```
# parse IOCs
from parse_ioc import ParseIOC
parser = ParseIOC("tests/ioc_examples.txt")
p = parser.parse_many(mode="single")
# map IOCs
mapped_fields = parser.map_fields(p, map_file="map_ecs.toml", keep_types=True)
```

next, call `ElasticsearchQueryBuilder` and specify the mapped field object, your Elastic data view, an [Elastic relative timeframe string](https://www.elastic.co/docs/reference/query-languages/esql/functions-operators/date-time-functions/now), and chunk size which specifies the maximum IOCs you want in each query
- defaults:
  - `dataview`: `logs-*`
  - `timeframe`: `NOW() - 7d`
  - `chunk`: must be 1 or more

```
eqb = ElasticsearchQueryBuilder(mapped_fields, dataview="logs-*", timeframe="NOW() - 7d", chunk_size=10)
```

then call `build_esql_query()` with a given mode (below) to create your queries (creates a list of `ES|QL` strings)

```
my_queries = eqb.build_esql_query(mode="count")
print(json.dumps(my_queries, indent=4))
```

supported query modes - **these may change, expand, or even be deleted**
- **`count`** (**default mode**): a simple count of matches, `"| STATS hit_count = COUNT(*) | SORT hit_count DESC"`
- **`per_indicator_count`**: a simple count by the given field, `| STATS hit_count = COUNT(*) BY {field_name} | KEEP hit_count, {field_name} | SORT hit_count DESC`
- **`event_breakdown`**: a count of the field, dataset, and action taken, `| STATS hit_count = COUNT(*) BY {field_name}, event.dataset, event.action | KEEP hit_count, {field_name}, event.dataset, event.action | SORT hit_count DESC`
- **`raw`**: event rows called using `KEEP *` as to be useful for dataframes, CSVs, etc, `| KEEP * | SORT @timestamp DESC`

sample output (`mode="event_breakdown"`) - a list of results

```
['SET unmapped_fields = "nullify"; FROM logs-* | WHERE @timestamp >= NOW() - 7d | WHERE destination.domain IN ("website.local", "bad.local") | STATS hit_count = COUNT(*) BY destination.domain, event.dataset, event.action | KEEP hit_count, destination.domain, event.dataset, event.action | SORT hit_count DESC | LIMIT 1000', ...
```

## Sample Map File

note [map_ecs.toml](map_ecs.toml) as a more robust version of this config
```
[field_map]
# https://www.elastic.co/docs/reference/ecs/ecs-field-reference

email = [
	"email.from.address",
	"email.sender.address",
	"email.to.address",
	"email.reply_to.address",
	"email.cc.address",
	"email.bcc.address",
]

domain = [
	"destination.domain",
	"url.domain",
	"tls.client.server_name",
	"dns.question.registered_domain",
]

ipv4 = [
	"source.ip",
	"destination.ip",
	"dns.resolved_ip",
	"network.forwarded_ip",
	"threat.enrichments.indicator.ip",
]

ipv4_network = [
	"source.ip",
	"destination.ip",
	"dns.resolved_ip",
	"network.forwarded_ip",
	"threat.enrichments.indicator.ip",
]

ipv6 = [
	"source.ip",
	"destination.ip",
	"dns.resolved_ip",
	"network.forwarded_ip",
	"threat.enrichments.indicator.ip",
]

ipv6_network = [
	"source.ip",
	"destination.ip",
	"dns.resolved_ip",
	"network.forwarded_ip",
	"threat.enrichments.indicator.ip",
]

file_path_linux = [
	"file.path",
	"file.name",
]

file_path_windows = [
	"file.path",
	"file.name",
]

md5 = [
	"dll.hash.md5",
	"email.attachments.file.hash.md5",
	"file.hash.md5",
	"process.hash.md5",
]

sha256 = [
	"dll.hash.sha256",
	"email.attachments.file.hash.sha256",
	"file.hash.sha256",
	"process.hash.sha256",
]

sha1 = [
	"dll.hash.sha1",
	"email.attachments.file.hash.sha1",
	"file.hash.sha1",
	"process.hash.sha1",
]

sha512 = [
	"dll.hash.sha512",
	"email.attachments.file.hash.sha512",
	"file.hash.sha512",
	"process.hash.sha512",
]

port = [
	"source.port",
	"destination.port",
]

```

## TODO

- docstrings!
- support `mode="combined"` in `ElasticsearchQueryBuilder`
- implement `SplunkQueryBuilder`
- add a helper wrapper for parsing and mapping inside query builders
- provide a wider range of queries, allow users to provide post-where-pipe queries
- use `email-validator`
- CSV input support
- add optional type conversions to match TheHive5 default observable types
	- change the list of categorizations in README to a markdown table, showing the converted types
- need to streamline and optimize code
- remove the filepath regex statements created by AI
