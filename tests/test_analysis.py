import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))
from app import analyze, AnalyzeRequest, url_signal_agent, message_signal_agent, risk_level

def test_message_detects_sensitive_request_and_urgency():
    result = analyze(AnalyzeRequest(kind="message", content="URGENT: account blocked. Send your OTP immediately."))
    labels = {x["label"] for x in result["matches"]}
    assert "Sensitive information request" in labels
    assert "Pressure or urgency" in labels
    assert result["level"] == "High concern"

def test_safeish_message_does_not_claim_verified():
    result = analyze(AnalyzeRequest(kind="message", content="Your class timetable is attached for Monday."))
    assert result["level"] == "Low concern"
    assert "does not prove" in result["summary"]

def test_url_detects_ip_and_non_https():
    findings = url_signal_agent("http://192.0.2.10/login")
    labels = {x["label"] for x in findings}
    assert "No HTTPS connection" in labels
    assert "IP address used as host" in labels

def test_url_normalisation():
    assert url_signal_agent("https://example.com")

def test_risk_bands():
    assert risk_level(10) == "Low concern"
    assert risk_level(40) == "Needs review"
    assert risk_level(80) == "High concern"

def test_health_endpoint_reports_engine_configuration():
    from fastapi.testclient import TestClient
    from app import app
    response = TestClient(app).get('/api/health')
    assert response.status_code == 200
    assert response.json()['ok'] is True


def test_analyze_endpoint_returns_explanation():
    from fastapi.testclient import TestClient
    from app import app
    response = TestClient(app).post('/api/analyze', json={"kind":"message", "content":"Send your OTP immediately to avoid account suspension."})
    assert response.status_code == 200
    payload = response.json()
    assert payload['matches']
    assert payload['actions']
    assert payload['level'] in {"High concern", "Needs review", "Low concern"}


def test_safe_browsing_disabled_without_key(monkeypatch):
    import app
    monkeypatch.setattr(app, "GOOGLE_SAFE_BROWSING_API_KEY", "")
    assert app.safe_browsing_lookup(["https://example.com"]) is None


def test_safe_browsing_does_not_call_when_no_urls(monkeypatch):
    import app
    monkeypatch.setattr(app, "GOOGLE_SAFE_BROWSING_API_KEY", "test-key")
    assert app.safe_browsing_lookup([]) is None


def test_live_reputation_match_is_high_concern(monkeypatch):
    import app
    monkeypatch.setattr(app, "safe_browsing_lookup", lambda urls: {
        "checked": len(urls), "available": True,
        "matches": [{"threatType": "SOCIAL_ENGINEERING"}],
    })
    result = app.analyze(AnalyzeRequest(kind="url", content="https://example.test/login"))
    assert result["level"] == "High concern"
    assert any(x["label"] == "Live threat-intelligence match" for x in result["matches"])
    assert result["reputation_matches"] == 1


def test_gemini_cannot_downgrade_live_threat_match(monkeypatch):
    import app
    monkeypatch.setattr(app, "safe_browsing_lookup", lambda urls: {
        "checked": len(urls), "available": True,
        "matches": [{"threatType": "MALWARE"}],
    })
    monkeypatch.setattr(app, "gemini_verify", lambda *args: {
        "score": 5, "level": "Low concern", "findings": [],
        "summary": "Low concern", "actions": app.ACTIONS,
        "engine": "Mock Gemini", "limitations": "Mock", "source_note": "Mock",
    })
    result = app.analyze(AnalyzeRequest(kind="url", content="https://example.test"))
    assert result["score"] >= 85
    assert result["level"] == "High concern"
    assert any(x["label"] == "Live threat-intelligence match" for x in result["matches"])


def test_voice_endpoints_require_gnani_key(monkeypatch):
    import app
    from fastapi.testclient import TestClient
    monkeypatch.setattr(app, "GNANI_API_KEY", "")
    client = TestClient(app.app)
    stt = client.post("/api/voice/transcribe", files={"audio_file": ("sample.wav", b"fake", "audio/wav")})
    tts = client.post("/api/voice/speak", json={"text": "Hello", "language": "en-IN"})
    assert stt.status_code == 503
    assert tts.status_code == 503


def test_safe_browsing_v5_uses_urls_search_and_maps_threats(monkeypatch):
    import app

    class FakeResponse:
        def raise_for_status(self):
            pass
        def json(self):
            return {"threats": [{"url": "https://bad.example/path", "threatTypes": ["SOCIAL_ENGINEERING"]}]}

    captured = {}
    def fake_get(url, params, timeout):
        captured["url"] = url
        captured["params"] = params
        captured["timeout"] = timeout
        return FakeResponse()

    monkeypatch.setattr(app, "GOOGLE_SAFE_BROWSING_API_KEY", "test-key")
    monkeypatch.setattr(app.requests, "get", fake_get)
    result = app.safe_browsing_lookup(["https://bad.example/path"])
    assert captured["url"].endswith("/v5/urls:search")
    assert ("urls", "https://bad.example/path") in captured["params"]
    assert result["available"] is True
    assert result["matches"][0]["threatType"] == "SOCIAL_ENGINEERING"


def test_safe_browsing_v5_unavailable_is_not_reported_as_clean(monkeypatch):
    import app
    monkeypatch.setattr(app, "GOOGLE_SAFE_BROWSING_API_KEY", "test-key")
    def fail_get(*args, **kwargs):
        import requests
        raise requests.Timeout("timeout")
    monkeypatch.setattr(app.requests, "get", fail_get)
    result = app.safe_browsing_lookup(["https://example.com"])
    assert result["available"] is False
    assert result["matches"] == []
