import pytest
from app.main import analisar

# 40 testes: força bruta com quantidades variadas
@pytest.mark.parametrize("qtd", range(5, 45))
def test_forca_bruta_quantidades(qtd):
    logs = "\n".join([f"Failed password for admin from 10.0.0.9 port 22"] * qtd)
    r = analisar(logs)
    assert r["alertas"][0]["regra"] == "forca_bruta"
    assert r["falhas_por_ip"]["10.0.0.9"] == qtd

# 20 testes: abaixo do limiar não alerta alto
@pytest.mark.parametrize("qtd", range(0, 20))
def test_abaixo_limiar(qtd):
    logs = "\n".join([f"Accepted password for victor from 192.168.0.10"] * qtd)
    r = analisar(logs)
    assert r["alertas"] == []

# 20 testes: IPs diferentes
@pytest.mark.parametrize("i", range(20))
def test_ips_diferentes(i):
    ip = f"172.16.0.{i+1}"
    logs = "\n".join([f"authentication failure from {ip}"] * 6)
    r = analisar(logs)
    assert r["alertas"][0]["ip"] == ip

# 10 testes: falhas repetidas nível médio (3-4)
@pytest.mark.parametrize("qtd", [3, 4] * 5)
def test_nivel_medio(qtd):
    logs = "\n".join([f"login failed from 8.8.8.8"] * qtd)
    r = analisar(logs)
    assert r["alertas"][0]["nivel"] == "medio"

# 10 testes: mistura sucesso e falha / linhas vazias / sem IP
@pytest.mark.parametrize("caso", range(10))
def test_misturas(caso):
    logs = "\n".join(["", "Accepted password from 1.1.1.1", "Failed password sem ip"] * (caso + 1))
    r = analisar(logs)
    assert r["total_linhas"] == 2 * (caso + 1)
