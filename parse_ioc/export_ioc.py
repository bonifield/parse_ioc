from __future__ import annotations

import sqlite3
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any
#import polars as pl


def _normalize_indicators(source: Mapping[str, Any] | Iterable[Any]) -> list[dict[str, str]]:
	"""Normalize grouped dicts or {'ioc': ..., 'ioc_type': ...} records into uniform rows."""
	rows: list[dict[str, str]] = []

	# TODO - make this an inner function?
	def _add_entry(value: Any, indicator_type: Any) -> None:
		rows.append(
			{
				"indicator": str(value),
				"indicator_type": str(indicator_type),
				"python_type": type(value).__name__,
			}
		)

	if isinstance(source, Mapping):
		# parse_one() / {'ioc': ..., 'ioc_type': ...} dict
		if "ioc" in source and "ioc_type" in source:
			_add_entry(source["ioc"], source["ioc_type"])
			return rows

		# grouped dict / parse_many(): {'ipv4': ['1.2.3.4', ...], 'port': [9443, 8443]}
		for indicator_type, values in source.items():
			if isinstance(values, Iterable) and not isinstance(values, (str, bytes)):
				for value in values:
					_add_entry(value, indicator_type)
			else:
				_add_entry(values, indicator_type)
		return rows

	# list of records / parse_one(): [{'ioc':..., 'ioc_type':...}, ...]
	for item in source:
		if isinstance(item, Mapping) and "ioc" in item and "ioc_type" in item:
			_add_entry(item["ioc"], item["ioc_type"])
		elif isinstance(item, Mapping):
			rows.extend(_normalize_indicators(item))

	return rows


class ExportIOC:
	def __init__(self, indicators: Mapping[str, Any] | Iterable[Any]) -> None:
		self.indicators = indicators
		self._rows = _normalize_indicators(indicators)
		try:
			import polars as pl
		except ImportError as e:
			raise ImportError("polars is required for ExportIOC. Install: uv sync --extra enrich") from e

	# the type hint causes an exception with the try/except import
	#def to_polars(self) -> pl.DataFrame:
	def to_polars(self):
		"""Return a Polars DataFrame with columns ['indicator', 'indicator_type', 'python_type']."""
		try:
			import polars as pl
		except ImportError:
			print("Warning: 'polars' is not installed.")
			return False
		if not self._rows:
			return pl.DataFrame(
				schema={
					"indicator": pl.Utf8,
					"indicator_type": pl.Utf8,
					"python_type": pl.Utf8,
				}
			)
		return pl.DataFrame(self._rows).with_columns(
			pl.col("indicator").cast(pl.Utf8),
			pl.col("indicator_type").cast(pl.Utf8),
			pl.col("python_type").cast(pl.Utf8),
		)

	def to_csv(self, output_path: str | Path) -> Path:
		"""Write indicators to a CSV file with ['indicator', 'indicator_type', 'python_type']."""
		path = Path(output_path)
		path.parent.mkdir(parents=True, exist_ok=True)
		self.to_polars().write_csv(path, quote_style="necessary")
		return path

	def to_sqlite(self, db_path: str | Path, *, replace: bool = True) -> Path:
		"""Write indicators to SQLite table 'indicators' with 'indicator', 'indicator_type', and 'python_type' columns."""
		path = Path(db_path)
		path.parent.mkdir(parents=True, exist_ok=True)
		df = self.to_polars()

		conn = sqlite3.connect(path)
		with conn:
			cursor = conn.cursor()
			if replace:
				cursor.execute("DROP TABLE IF EXISTS indicators")
			cursor.execute(
				"""
				CREATE TABLE IF NOT EXISTS indicators (
					indicator TEXT NOT NULL,
					indicator_type TEXT NOT NULL,
					python_type TEXT NOT NULL
				)
				"""
			)
			cursor.executemany(
				"""
				INSERT INTO indicators (indicator, indicator_type, python_type)
				VALUES (?, ?, ?)
				""",
				df.iter_rows(),
			)
		conn.close()

		return path

	# view rows
	# psql "postgresql://username:password@server:5432/database" -c "SELECT * FROM indicators;"
	def to_postgresql(self, connection_url: str, *, schema: str | None = None, replace: bool = True) -> bool:
		"""Write indicators to PostgreSQL table 'indicators'; return False if unavailable or failed.
		
		Full Example Usage:
			parser = ParseIOC("tests/ioc_examples.txt")
			p = parser.parse_many(mode="combined")
			i = ExportIOC(p)
			i.to_postgresql("postgresql+psycopg2://username:password@server:5432/database")
		"""
		try:
			from sqlalchemy import create_engine, text
			from sqlalchemy.exc import SQLAlchemyError
		except ImportError as e:
			raise ImportError("sqlalchemy and psycopg2-binary are required for to_postgresql(). Install: uv sync --extra enrich") from e

		df = self.to_polars()
		rows = [
			{
				"indicator": row["indicator"],
				"indicator_type": row["indicator_type"],
				"python_type": row["python_type"],
			}
			for row in df.iter_rows(named=True)
		]

		table_ref = f"{schema}.indicators" if schema else "indicators"

		try:
			engine = create_engine(connection_url)
			try:
				with engine.begin() as conn:
					# TODO - SQLi preventions if I do use external schemas
					if schema:
						conn.execute(text(f"CREATE SCHEMA IF NOT EXISTS {schema}"))
					if replace:
						conn.execute(text(f"DROP TABLE IF EXISTS {table_ref}"))
					conn.execute(
						text(
							f"""
							CREATE TABLE IF NOT EXISTS {table_ref} (
								indicator TEXT NOT NULL,
								indicator_type TEXT NOT NULL,
								python_type TEXT NOT NULL
							)
							"""
						)
					)
					if rows:
						conn.execute(
							text(
								f"""
								INSERT INTO {table_ref} (indicator, indicator_type, python_type)
								VALUES (:indicator, :indicator_type, :python_type)
								ON CONFLICT DO NOTHING
								"""
							),
							rows,
						)
			finally:
				engine.dispose()
		except SQLAlchemyError as exc:
			print(f"Warning: PostgreSQL export failed: {exc}")
			return False

		return True
