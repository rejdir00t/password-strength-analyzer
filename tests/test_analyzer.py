from password_analyzer import analyze_password


def test_common_password_scores_low():
    result = analyze_password("password123")
    assert result.score < 25
    assert any("Common password" in finding.title for finding in result.findings)


def test_sequence_detection():
    result = analyze_password("12345678")
    assert any("Sequential" in finding.title for finding in result.findings)


def test_personal_info_detection():
    result = analyze_password("Arejdi2026!", personal_inputs=["arejdi"])
    assert any("Personal information" in finding.title for finding in result.findings)


def test_strong_passphrase_scores_higher():
    weak = analyze_password("Password123!")
    strong = analyze_password("blue-river-camera-forest-91")
    assert strong.score > weak.score
