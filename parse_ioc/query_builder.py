from __future__ import annotations


import json
import re
from collections.abc import Sequence
from dataclasses import dataclass, field
#from itertools import batched
from typing import Any


__all__ = ["ElasticsearchQueryBuilder"]


@dataclass
class _QueryBuilder:
	"""Builds chunked Elasticsearch ES|QL sweep queries from an in-memory IOC dictionary."""

	field_map: dict[str, dict[str, list[Any]]] = field(default_factory=dict)
	chunk_size: int = 100
	dataview: str = "logs-*"
	timeframe: str = "NOW() - 7d"
	limit_size: int = 1000
	#
	# init=False --> callers can't override when creating the object
	# repr=False --> attribute doesn't show when printing the instance
	#
	_limit_statement: str = field(default="", init=False, repr=False)
	_timeframe_prefix: str = field(default="| WHERE @timestamp >=", init=False, repr=False)
	_timeframe_prefix_combined: str = field(default="", init=False, repr=False)
	#
	_ip_field_name_pattern: re.Pattern[str] = field(default=re.compile(r"^ipv.*"), init=False, repr=False)
	# _number_pattern: re.Pattern[str] = field(default=re.compile(r"^\d+$"), init=False, repr=False)
	#
	# _out: list[Any] = field(default_factory=list, init=False, repr=False)
	# _is_chunked: bool = field(default=False, init=False, repr=False)
	_chunked: dict[str, dict[str, list[list[Any]]]] = field(default_factory=dict, init=False, repr=False)

	# validate chunk_size is 1 or more, and field_map isn't empty
	def __post_init__(self) -> None:
		if self.chunk_size < 1:
			raise ValueError("chunk_size must be at least 1")
		if len(self.field_map) == 0:
			raise ValueError("field_map is empty")
		self._timeframe_prefix_combined = f"{self._timeframe_prefix} {self.timeframe}"
		self._limit_statement = f"| LIMIT {self.limit_size}"
		# chunk the field_map then work off the new object
		self._chunked = self._chunk(self.field_map, self.chunk_size)
		# prevent further query builders from needing to re-chunk
		# self._is_chunked = True

	# this creates a dictionary-of-dictionaries, having a list-of-lists for values, like:
	# {"file_path_windows": {"file.path": [["file.txt:alt.exe", "c:\\users\\bob\\desktop\\test.txt"], [...]]}}
	# AI suggested these wild type hints
	def _chunk(self, d: dict[str, dict[str, list[Any]]], chunk_size: int) -> dict[str, dict[str, list[list[Any]]]]:

		chunked: dict[str, dict[str, list[list[Any]]]] = {}
		for outer_key, inner_map in d.items():
			if not isinstance(inner_map, dict):
				raise TypeError(f"Expected dict for outer key '{outer_key}', got {type(inner_map).__name__}")
			#
			chunked[outer_key] = {}
			for inner_key, items in inner_map.items():
				if not isinstance(items, list):
					raise TypeError(f"Expected list for '{outer_key}.{inner_key}', got {type(items).__name__}")
				chunked[outer_key][inner_key] = [
					items[i : i + chunk_size] for i in range(0, len(items), chunk_size)
					# or use batched() which requires 3.12
					#list(batch) for batch in batched(items, chunk_size)
				]
		return chunked


class ElasticsearchQueryBuilder(_QueryBuilder):
	"""Builds chunked Elasticsearch ES|QL sweep queries from an in-memory IOC dictionary."""

	# build the "WHERE" conditions
	def _build_where_condition(self, field_name: str, values: Sequence[Any], indicator_type: str) -> str:
		"""Build an ES|QL predicate for a single target field and list of indicator values."""
		# wrap non-ints in double quotes, but cast everything as a string, joined by commas
		# edge case - Python's bool is a subclass of int, so exclude bools from the check (True matches isinstance(v, int))
		vals = ", ".join(str(v) if isinstance(v, int) and not isinstance(v, bool) else f'"{v}"' for v in values)
		if self._ip_field_name_pattern.match(indicator_type):
			return f"CIDR_MATCH({field_name}, {vals})"
		where_statement = f"{field_name} IN ({vals})"
		return where_statement.replace("\\", "\\\\")

	# build the query based on "mode"
	# prefer this order: count, per_indicator_count, event_breakdown, raw (rows of events with "KEEP *")
	def _build_esql_query(self, where_clause: str, field_name: str, mode: str | None = None) -> str:
		"""Wrap the WHERE clause in a complete ES|QL query for the requested mode."""
		# fields that aren't present throw errors, so nullify them instead of exiting
		prefix = f'SET unmapped_fields = "nullify"; FROM {self.dataview}'
		where_statement = f"| WHERE {where_clause}"
		stats_statement = ""
		if mode == "count" or not mode:
			stats_statement = "| STATS hit_count = COUNT(*) | SORT hit_count DESC"
		elif mode == "per_indicator_count":
			stats_statement = f"| STATS hit_count = COUNT(*) BY {field_name} | KEEP hit_count, {field_name} | SORT hit_count DESC"
		elif mode == "event_breakdown":
			stats_statement = f"| STATS hit_count = COUNT(*) BY {field_name}, event.dataset, event.action | KEEP hit_count, {field_name}, event.dataset, event.action | SORT hit_count DESC"
		elif mode == "raw":
			# the KEEP wildcard benefits creating a dataframe using Polars using Arrow, CSV, or JSON formats
			stats_statement = "| KEEP * | SORT @timestamp DESC"
		else:
			raise ValueError(f"Unsupported query mode: {mode!r}")
		query = " ".join([
			prefix,
			self._timeframe_prefix_combined,
			where_statement,
			stats_statement,
			self._limit_statement
		])
		return query

	# this is the method users actually call
	def build_esql_query(self, mode: str | None = None) -> list[str]:
		queries: list[str] = []
		for field_type in self._chunked:
			for field_name, chunked_lists in self._chunked[field_type].items():
				# account for no_mapping (credentials, other items that "fall into" the file category)
				if field_type == "no_mapping":
					# skip all credentials
					if field_name == "credentials":
						continue
					# rename the flat "file" in no_mapping to "file.name"
					if field_name == "file":
						field_name = "file.name"
				#print(f"{field_type} --> {field_name} > {chunked_lists}")
				for indicator_chunk in chunked_lists:
					#print(f"{field_type} --> {field_name} > {indicator_chunk}")
					where_clause = self._build_where_condition(field_name=field_name, values=indicator_chunk, indicator_type=field_type)
					#print(where_clause)
					query = self._build_esql_query(where_clause, field_name, mode=mode)
					#print(query)
					queries.append(query)
		return queries


'''
class SplunkQueryBuilder(_QueryBuilder):
	"""NYI"""
	def __post_init__(self) -> None:
		raise NotImplementedError("SplunkQueryBuilder: not yet implemented")
'''