import dns.resolver

from app.services.scanner.domain_analyzer import analyze_domain


def test_analyze_domain_returns_dns_records(monkeypatch):

    class FakeAnswer:
        def __init__(self, value):
            self.value = value

        def to_text(self):
            return self.value

    def mock_resolve(hostname, record_type, lifetime):
        records = {
            "A": [FakeAnswer("93.184.216.34")],
            "AAAA": [FakeAnswer("2606:2800:220:1:248:1893:25c8:1946")],
            "MX": [],
            "NS": [FakeAnswer("ns1.example.com.")],
            "TXT": [FakeAnswer('"v=spf1 -all"')],
        }

        if record_type == "MX":
            raise dns.resolver.NoAnswer

        return records[record_type]

    monkeypatch.setattr(
        "app.services.scanner.domain_analyzer.dns.resolver.resolve",
        mock_resolve,
    )

    result = analyze_domain("example.com")

    assert result["hostname"] == "example.com"
    assert result["records"]["A"] == ["93.184.216.34"]
    assert result["records"]["NS"] == ["ns1.example.com."]
    assert result["records"]["MX"] == []
    assert result["errors"] == {}


def test_analyze_domain_handles_dns_failure(monkeypatch):

    def mock_resolve(hostname, record_type, lifetime):
        raise dns.resolver.NXDOMAIN

    monkeypatch.setattr(
        "app.services.scanner.domain_analyzer.dns.resolver.resolve",
        mock_resolve,
    )

    result = analyze_domain("nonexistent.example")

    assert result["records"]["A"] == []
    assert result["errors"]["A"] == "Domain does not exist."