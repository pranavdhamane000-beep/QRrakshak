"""Authentication log ingestion and UTC normalization for Module C."""

from pathlib import Path
from typing import Any, Iterable, Mapping, Union

import pandas as pd

try:
    from module_c.utils import is_missing, parse_utc_timestamp
except ImportError:
    from utils import is_missing, parse_utc_timestamp

EXPECTED_COLUMNS = (
    "login_id",
    "user_id",
    "timestamp",
    "latitude",
    "longitude",
    "device_id",
    "ip_address",
    "mfa_attempts",
    "status",
)


def load_login_logs(
    source: Union[str, Path, pd.DataFrame, Mapping[str, Any], Iterable[Mapping[str, Any]]],
    assume_utc: bool = False,
) -> pd.DataFrame:
    """Load login logs from a CSV path, DataFrame, or structured dict/list of dicts.

    Normalizes timestamps to UTC (invalid/missing/naive timestamps become NaT unless
    assume_utc=True) and coerces numeric fields safely without crashing.
    """
    if isinstance(source, pd.DataFrame):
        df = source.copy()
    elif isinstance(source, (str, Path)):
        df = pd.read_csv(source)
    elif isinstance(source, Mapping):
        df = pd.DataFrame([dict(source)])
    elif isinstance(source, Iterable):
        records = [dict(row) for row in source if isinstance(row, Mapping)]
        df = pd.DataFrame(records)
    else:
        raise TypeError(f"Unsupported login log source type: {type(source).__name__}")

    for col in EXPECTED_COLUMNS:
        if col not in df.columns:
            df[col] = None

    if df.empty:
        df["timestamp"] = pd.to_datetime(df["timestamp"], utc=True, errors="coerce")
        return df

    # Preserve raw timestamp string/value check for timezone ambiguity tracking
    df["timestamp_ambiguous"] = df["timestamp"].apply(
        lambda val: not is_missing(val) and parse_utc_timestamp(val, assume_utc=False) is None
    )

    parsed_timestamps = df["timestamp"].apply(
        lambda val: parse_utc_timestamp(val, assume_utc=assume_utc)
    )
    df["timestamp"] = pd.to_datetime(parsed_timestamps, utc=True, errors="coerce")

    for numeric_col in ("latitude", "longitude", "mfa_attempts"):
        df[numeric_col] = pd.to_numeric(df[numeric_col], errors="coerce")

    return df


def main() -> None:
    file_path = "sample_data/module_c/normal_logins.csv"
    login_data = load_login_logs(file_path)

    print("Login Records:")
    print(login_data)
    print("\nDataset Information:")
    login_data.info()
    print("\nTotal Login Records:", len(login_data))
    print("\nTimestamp Data Type:")
    print(login_data["timestamp"].dtype)


if __name__ == "__main__":
    main()
