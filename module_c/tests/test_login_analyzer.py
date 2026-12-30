from module_c.login_analyzer import analyze_login


# test 1: no suspicious signals
def test_no_suspicious_signals():
    res = analyze_login(False, False, False, False)
    assert res["result"] == "NO LOGIN ALERT"
    assert res["signal_count"] == 0
    assert res["signals"] == []
    assert res["review_flags"] == []


# test 2: only one suspicious signal
def test_one_suspicious_signal():
    res = analyze_login(True, False, False, False)
    assert res["result"] == "NO LOGIN ALERT"
    assert res["signal_count"] == 1
    assert res["signals"] == ["New device"]


# test 3: two suspicious signals
def test_two_suspicious_signals():
    res = analyze_login(True, True, False, False)
    assert res["result"] == "LOGIN ALERT"
    assert res["signal_count"] == 2
    assert res["signals"] == ["New device", "Unusual login hour"]


# test 4: three suspicious signals
def test_three_suspicious_signals():
    res = analyze_login(True, True, True, False)
    assert res["result"] == "LOGIN ALERT"
    assert res["signal_count"] == 3


# test 5: all four suspicious signals
def test_all_four_signals():
    res = analyze_login(True, True, True, True)
    assert res["result"] == "LOGIN ALERT"
    assert res["signal_count"] == 4
    assert res["signals"] == [
        "New device",
        "Unusual login hour",
        "Repeated MFA attempts",
        "Impossible travel",
    ]


# test 6: backward-compatible 3-arg call and review flags
def test_backward_compatible_three_args_and_review_flags():
    res = analyze_login(True, False, True, review_flags=["vpn_location_change_review"])
    assert res["result"] == "LOGIN ALERT"
    assert res["signal_count"] == 2
    assert res["review_flags"] == ["vpn_location_change_review"]
