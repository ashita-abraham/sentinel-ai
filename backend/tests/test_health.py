from fastapi.testclient import TestClient

from sentinel_api import __version__
from sentinel_api.config import Settings
from sentinel_api.main import create_app


def test_health_returns_ok(client: TestClient) -> None:
    response = client.get("/api/health")

    assert response.status_code == 200
    assert response.json() == {
        "status": "ok",
        "service": "sentinel-api",
        "version": __version__,
        "environment": "test",
    }


def test_health_is_only_served_under_api_prefix(client: TestClient) -> None:
    assert client.get("/health").status_code == 404


def test_health_rejects_write_methods(client: TestClient) -> None:
    assert client.post("/api/health").status_code == 405


def test_docs_available_when_enabled(client: TestClient) -> None:
    assert client.get("/api/openapi.json").status_code == 200


def test_docs_can_be_disabled() -> None:
    app = create_app(Settings(environment="test", enable_docs=False, allowed_hosts=["testserver"]))
    with TestClient(app) as client:
        assert client.get("/api/openapi.json").status_code == 404
        assert client.get("/api/docs").status_code == 404


def test_rejects_unexpected_host_header(client: TestClient) -> None:
    """DNS-rebinding guard: a request naming another host is refused."""
    response = client.get("/api/health", headers={"Host": "attacker.example"})
    assert response.status_code == 400


def test_default_settings_accept_loopback_hosts() -> None:
    app = create_app(Settings(environment="test"))
    for host in ("127.0.0.1:8000", "localhost:5173"):
        with TestClient(app, base_url=f"http://{host}") as client:
            assert client.get("/api/health").status_code == 200
