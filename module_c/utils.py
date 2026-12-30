"""Shared UTC timestamp parsing and field validation utilities for Module C."""

from datetime import datetime, timezone
import math
from typing import Any, Optional, Tuple


def is_missing(value: Any) -> bool:
    """Return True if value is None, empty string, or NaN."""
    if value is None:
        return True
    if isinstance(value, float) and math.isnan(value):
        return True
    if isinstance(value, str) and value.strip() == "":
        return True
    return False


def parse_utc_timestamp(value: Any, assume_utc: bool = False) -> Optional[datetime]:
    """Parse an ISO-8601 string or datetime into a UTC-aware datetime.

    Returns None if the value is missing, malformed, or timezone-naive
    (unless assume_utc=True).
    """
    if is_missing(value):
        return None

    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str):
        text = value.strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
        except ValueError:
            return None
    else:
        return None

    if dt.tzinfo is None or dt.utcoffset() is None:
        if assume_utc:
            return dt.replace(tzinfo=timezone.utc)
        return None

    return dt.astimezone(timezone.utc)


def validate_coordinates(lat: Any, lon: Any) -> Optional[Tuple[float, float]]:
    """Validate and return (latitude, longitude) as finite floats within WGS84 bounds.

    Returns None if either coordinate is missing, non-numeric, NaN/inf, or out of range.
    """
    if is_missing(lat) or is_missing(lon):
        return None
    if isinstance(lat, bool) or isinstance(lon, bool):
        return None

    try:
        lat_f = float(lat)
        lon_f = float(lon)
    except (TypeError, ValueError):
        return None

    if not (math.isfinite(lat_f) and math.isfinite(lon_f)):
        return None

    if not (-90.0 <= lat_f <= 90.0 and -180.0 <= lon_f <= 180.0):
        return None

    return (lat_f, lon_f)
