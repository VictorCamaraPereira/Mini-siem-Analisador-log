import pytest
from app.main import detectar_horario_estranho, analisar

# 48: cada hora do dia, madrugada alerta, resto não
@pytest.mark.parametrize("hora", range(24))
def test_horas_madrugada(hora):
    a = detectar_horario_estranho(f"{hora:02d}:30 Accepted password from 9.9.9.9")
    assert bool(a) == (hora < 6)

@pytest.mark.parametrize("hora", range(24))
def test_horas_falha_nao_alerta_madrugada(hora):
    assert detectar_horario_estranho(f"{hora:02d}:30 Failed password from 9.9.9.9") == []

# 26: combinações força bruta + madrugada
@pytest.mark.parametrize("qtd", range(5, 31))
def test_combo(qtd):
    logs = "\n".join([f"02:00 Failed password from 7.7.7.7"] * qtd + ["02:30 Accepted password from 7.7.7.7"])
    r = analisar(logs)
    assert r["alertas"][0]["regra"] == "forca_bruta"
    assert detectar_horario_estranho(logs)

# 26: logs vazios/variações sem alerta
@pytest.mark.parametrize("i", range(26))
def test_sem_alerta(i):
    logs = "\n".join([f"12:{i:02d} Accepted password from 192.168.1.{i}"] * 3)
    assert analisar(logs)["alertas"] == []
    assert detectar_horario_estranho(logs) == []
