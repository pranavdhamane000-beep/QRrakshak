
import math
from typing import Any, Optional

try:
    from module_c.utils import parse_utc_timestamp, validate_coordinates
except ImportError:
    from utils import parse_utc_timestamp, validate_coordinates


# calculate distance using Haversine formula
def calculate_distance(lat1: Any, lon1: Any, lat2: Any, lon2: Any) -> Optional[float]:
    coords1 = validate_coordinates(lat1, lon1)
    coords2 = validate_coordinates(lat2, lon2)
    if coords1 is None or coords2 is None:
        return None

    lat1_r, lon1_r = math.radians(coords1[0]), math.radians(coords1[1])
    lat2_r, lon2_r = math.radians(coords2[0]), math.radians(coords2[1])

    dlat = lat2_r - lat1_r
    dlon = lon2_r - lon1_r

    a = (
        math.sin(dlat / 2) ** 2
        + math.cos(lat1_r)
        * math.cos(lat2_r)
        * math.sin(dlon / 2) ** 2
    )
    # Clamp to [0.0, 1.0] to prevent math domain errors from floating-point rounding
    a = max(0.0, min(1.0, a))

    c = 2 * math.atan2(math.sqrt(a), math.sqrt(1.0 - a))

    earth_radius = 6371.0

    return earth_radius * c


# calculate signed time difference in hours (time2 - time1)
def calculate_time_difference(time1: Any, time2: Any) -> Optional[float]:
    login1 = parse_utc_timestamp(time1)
    login2 = parse_utc_timestamp(time2)
    if login1 is None or login2 is None:
        return None

    return (login2 - login1).total_seconds() / 3600.0


# calculate required travel speed
def calculate_speed(distance: float, time_difference: float) -> float:
    if time_difference <= 0:
        return 0.0

    return distance / time_difference


# detect impossible travel
def detect_impossible_travel(
    lat1: Any,
    lon1: Any,
    time1: Any,
    lat2: Any,
    lon2: Any,
    time2: Any,
    speed_threshold: float = 900.0,
) -> str:
    distance = calculate_distance(lat1, lon1, lat2, lon2)
    if distance is None:
        return "Invalid coordinates"

    time_gap = calculate_time_difference(time1, time2)
    if time_gap is None:
        return "Invalid timestamp"

    if time_gap <= 0:
        return "Invalid login time sequence"

    speed = calculate_speed(distance, time_gap)

    if speed > speed_threshold:
        return "Impossible travel signal"

    return "No impossible travel signal"


# run tests only when this file is executed directly
if __name__ == "__main__":

    distance = calculate_distance(
        18.5204, 73.8567,
        28.6139, 77.2090
    )

    print("IMPOSSIBLE TRAVEL DETECTION")
    print("Distance between locations:", round(distance, 2), "km")

    time_gap = calculate_time_difference(
        "2026-12-30T09:00:00Z",
        "2026-12-30T10:00:00Z"
    )

    print("Time difference:", time_gap, "hours")

    speed = calculate_speed(distance, time_gap)

    print("Required Travel Speed:", round(speed, 2), "km/h")

    result = detect_impossible_travel(
        18.5204, 73.8567,
        "2026-12-30T09:00:00Z",
        28.6139, 77.2090,
        "2026-12-30T10:00:00Z"
    )

    print("Detection Result:", result)
