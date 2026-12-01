import pytest
from api.app import create_app, seed


@pytest.fixture
def app(tmp_path):
    app = create_app({"DATABASE": str(tmp_path / "test.db"), "TESTING": False, "PROPAGATE_EXCEPTIONS": False})
    seed(app)
    return app


@pytest.fixture
def client(app):
    return app.test_client()


def login(client, rut, pin):
    r = client.post("/api/auth/login", json={"rut": rut, "pin": pin})
    assert r.status_code == 200, r.get_json()
    return {"Authorization": "Bearer " + r.get_json()["token"]}


@pytest.fixture
def guardia(client):
    return login(client, "11.111.111-1", "1234")


@pytest.fixture
def guardia2(client):
    return login(client, "22.222.222-2", "5678")


@pytest.fixture
def supervisor(client):
    return login(client, "33.333.333-3", "9999")


@pytest.fixture
def supervisor_otra(client):
    return login(client, "44.444.444-4", "8888")


@pytest.fixture
def guardia_otra(client):
    return login(client, "66.666.666-6", "4321")
