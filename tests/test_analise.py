from app.main import analisar

def test_forca_bruta():
    logs = "\n".join([f"Failed password for admin from 10.0.0.9 port 22"]*6)
    r = analisar(logs)
    assert r["alertas"] and r["alertas"][0]["regra"] == "forca_bruta"

def test_log_limpo():
    r = analisar("Accepted password for victor from 192.168.0.10")
    assert r["alertas"] == []
