from soc_sentinel.core import defang, extract_iocs


def test_extracts_and_deduplicates_indicators():
    sample = (
        "Suspicious host 8.8.8.8 and 8.8.8.8; visit hxxps://bad[.]example/path "
        "hash " + "a" * 64
    )
    result = extract_iocs(sample)
    assert result["ipv4"] == ["8.8.8.8"]
    assert "bad.example" in result["domains"]
    assert result["urls"] == ["https://bad.example/path"]
    assert result["sha256"] == ["a" * 64]


def test_rejects_invalid_ipv4():
    result = extract_iocs("999.999.999.999")
    assert result["ipv4"] == []


def test_defang():
    assert defang("hxxp://a[.]b") == "http://a.b"
