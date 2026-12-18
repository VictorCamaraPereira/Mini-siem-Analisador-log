"""Testes das regras novas: usuário inexistente, sucesso após falhas,
upload de arquivo, gráfico SVG e exportação de relatório."""

import pytest
from fastapi.testclient import TestClient

from app import main
from app.main import analisar, gerar_grafico_svg, relatorio_csv, relatorio_html


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "DB", str(tmp_path / "historico_teste.db"))
    return TestClient(main.app)


def _alertas(resultado, regra):
    return [a for a in resultado["alertas"] if a["regra"] == regra]


# --- Usuário inexistente sendo testado --------------------------------------

@pytest.mark.parametrize("qtd,nivel", [(1, "baixo"), (2, "baixo"),
                                       (3, "medio"), (4, "medio"),
                                       (5, "alto"), (9, "alto")])
def test_usuario_inexistente_limiares(qtd, nivel):
    logs = "\n".join(
        [f"Invalid user admin from 203.0.113.7 port 22"] * qtd)
    alertas = _alertas(analisar(logs), "usuario_inexistente")
    assert len(alertas) == 1
    assert alertas[0]["nivel"] == nivel
    assert alertas[0]["ip"] == "203.0.113.7"
    assert "admin" in alertas[0]["detalhe"]


@pytest.mark.parametrize("linha", [
    "Invalid user oracle from 198.51.100.3 port 22",
    "sshd: user unknown deploy from 198.51.100.3",
    "auth: unknown user teste from 198.51.100.3",
    "login: no such user backup from 198.51.100.3",
    "Failed password for invalid user root from 198.51.100.3 port 22",
])
def test_usuario_inexistente_padroes(linha):
    alertas = _alertas(analisar(linha), "usuario_inexistente")
    assert alertas and alertas[0]["ip"] == "198.51.100.3"


def test_usuario_inexistente_lista_testados():
    logs = "\n".join([
        "Invalid user admin from 203.0.113.9 port 22",
        "Invalid user root from 203.0.113.9 port 22",
        "Invalid user oracle from 203.0.113.9 port 22",
    ])
    alerta = _alertas(analisar(logs), "usuario_inexistente")[0]
    for usuario in ("admin", "root", "oracle"):
        assert usuario in alerta["detalhe"]
    assert alerta["nivel"] == "medio"


def test_failed_invalid_user_conta_tambem_forca_bruta():
    logs = "\n".join(
        ["Failed password for invalid user root from 203.0.113.10 port 22"] * 6)
    resultado = analisar(logs)
    assert _alertas(resultado, "forca_bruta")
    assert _alertas(resultado, "usuario_inexistente")[0]["nivel"] == "alto"


def test_usuario_valido_nao_dispara_inexistente():
    logs = "\n".join(
        ["Failed password for victor from 192.168.0.10 port 22"] * 2)
    assert _alertas(analisar(logs), "usuario_inexistente") == []


# --- Sucesso após muitas falhas ---------------------------------------------

@pytest.mark.parametrize("falhas,nivel", [(5, "alto"), (9, "alto"),
                                          (10, "critico"), (25, "critico")])
def test_sucesso_apos_falhas_limiares(falhas, nivel):
    logs = "\n".join(
        ["Failed password for admin from 203.0.113.20 port 22"] * falhas
        + ["Accepted password for admin from 203.0.113.20 port 22"])
    alertas = _alertas(analisar(logs), "sucesso_apos_falhas")
    assert len(alertas) == 1
    assert alertas[0]["nivel"] == nivel
    assert alertas[0]["usuario"] == "admin"
    assert "comprometimento" in alertas[0]["detalhe"]


@pytest.mark.parametrize("falhas", [0, 1, 4])
def test_sucesso_com_poucas_falhas_nao_alerta(falhas):
    logs = "\n".join(
        ["Failed password for admin from 203.0.113.21 port 22"] * falhas
        + ["Accepted password for admin from 203.0.113.21 port 22"])
    assert _alertas(analisar(logs), "sucesso_apos_falhas") == []


def test_sucesso_antes_das_falhas_nao_alerta():
    logs = "\n".join(
        ["Accepted password for admin from 203.0.113.22 port 22"]
        + ["Failed password for admin from 203.0.113.22 port 22"] * 12)
    assert _alertas(analisar(logs), "sucesso_apos_falhas") == []


def test_sucesso_outro_ip_nao_alerta():
    logs = "\n".join(
        ["Failed password for admin from 203.0.113.23 port 22"] * 12
        + ["Accepted password for admin from 192.168.0.10 port 22"])
    assert _alertas(analisar(logs), "sucesso_apos_falhas") == []


def test_critico_vem_primeiro_nos_ordenados():
    logs = "\n".join(
        ["Failed password for admin from 203.0.113.24 port 22"] * 12
        + ["Accepted password for admin from 203.0.113.24 port 22"])
    resultado = analisar(logs)
    assert resultado["alertas"][0]["regra"] == "forca_bruta"
    assert resultado["alertas_ordenados"][0]["regra"] == "sucesso_apos_falhas"
    assert resultado["alertas_ordenados"][0]["nivel"] == "critico"


# --- Gráfico SVG --------------------------------------------------------------

def test_grafico_svg_contem_barras_e_valores():
    svg = gerar_grafico_svg({"forca_bruta": 3, "acesso_madrugada": 1},
                            "Alertas por regra")
    assert svg.startswith("<svg")
    assert "forca_bruta" in svg and ">3<" in svg
    assert svg.count("<rect") == 2


def test_grafico_svg_vazio_e_escape():
    assert "Nenhum alerta" in gerar_grafico_svg({}, "Alertas por nível")
    svg = gerar_grafico_svg({"<script>": 1}, "título <b>")
    assert "<script>" not in svg and "&lt;script&gt;" in svg


def test_analisar_traz_graficos_e_contagens():
    logs = "\n".join(
        ["Failed password for admin from 203.0.113.30 port 22"] * 6
        + ["Invalid user root from 203.0.113.30 port 22"])
    resultado = analisar(logs)
    assert resultado["alertas_por_regra"]["forca_bruta"] == 1
    assert resultado["alertas_por_nivel"]["alto"] >= 1
    assert "<svg" in resultado["graficos"]["por_regra"]
    assert "<svg" in resultado["graficos"]["por_nivel"]


# --- Upload de arquivo --------------------------------------------------------

LOG_ATAQUE = "\n".join(
    ["Failed password for invalid user root from 203.0.113.40 port 22"] * 12
    + ["Accepted password for root from 203.0.113.40 port 22"])


@pytest.mark.parametrize("nome", ["auth.log", "servidor.txt", "AUTH.LOG"])
def test_upload_log_e_txt(client, nome):
    resp = client.post("/api/analisar-arquivo",
                       files={"arquivo": (nome, LOG_ATAQUE, "text/plain")})
    assert resp.status_code == 200
    dados = resp.json()
    assert dados["arquivo"] == nome
    regras = {a["regra"] for a in dados["alertas"]}
    assert {"forca_bruta", "usuario_inexistente",
            "sucesso_apos_falhas"} <= regras


def test_upload_extensao_invalida(client):
    resp = client.post("/api/analisar-arquivo",
                       files={"arquivo": ("malware.exe", LOG_ATAQUE,
                                          "application/octet-stream")})
    assert resp.status_code == 400


def test_upload_vazio(client):
    resp = client.post("/api/analisar-arquivo",
                       files={"arquivo": ("vazio.log", "  \n", "text/plain")})
    assert resp.status_code == 400


def test_upload_painel_html(client):
    resp = client.post("/analisar-arquivo",
                       files={"arquivo": ("auth.log", LOG_ATAQUE,
                                          "text/plain")})
    assert resp.status_code == 200
    assert "sucesso_apos_falhas" in resp.text
    assert "<svg" in resp.text
    assert "Exportar relatório" in resp.text


# --- Exportação de relatório --------------------------------------------------

def test_exportar_csv_json_html_por_id(client):
    resp = client.post("/api/analisar", json={"logs": LOG_ATAQUE})
    assert resp.status_code == 200
    analise_id = resp.json()["analise_id"]

    csv_resp = client.get(f"/exportar/{analise_id}", params={"formato": "csv"})
    assert csv_resp.status_code == 200
    assert "attachment" in csv_resp.headers["content-disposition"]
    assert csv_resp.text.splitlines()[0] == "nivel,regra,ip,usuario,detalhe"
    assert "critico,sucesso_apos_falhas,203.0.113.40" in csv_resp.text

    json_resp = client.get(f"/exportar/{analise_id}",
                           params={"formato": "json"})
    assert json_resp.json()["alertas_por_regra"]["forca_bruta"] == 1

    html_resp = client.get(f"/exportar/{analise_id}",
                           params={"formato": "html"})
    assert "Relatório Mini-SIEM" in html_resp.text
    assert "<svg" in html_resp.text


def test_exportar_formato_invalido_e_id_inexistente(client):
    resp = client.post("/api/analisar", json={"logs": LOG_ATAQUE})
    analise_id = resp.json()["analise_id"]
    assert client.get(f"/exportar/{analise_id}",
                      params={"formato": "pdf"}).status_code == 400
    assert client.get("/exportar/999999").status_code == 404


def test_exportar_direto_sem_historico(client):
    resp = client.post("/api/exportar",
                       json={"logs": LOG_ATAQUE, "formato": "csv"})
    assert resp.status_code == 200
    assert "sucesso_apos_falhas" in resp.text


def test_relatorio_csv_e_html_funcoes():
    resultado = analisar(LOG_ATAQUE)
    assert "usuario_inexistente" in relatorio_csv(resultado)
    assert "CRITICO" in relatorio_html(resultado)


# --- Painel / integração -------------------------------------------------------

def test_painel_home_tem_upload(client):
    resp = client.get("/")
    assert resp.status_code == 200
    assert 'enctype="multipart/form-data"' in resp.text
    assert 'accept=".log,.txt"' in resp.text


def test_analisar2_nao_duplica_madrugada(client):
    logs = "03:12:44 Accepted password for admin from 203.0.113.50"
    resp = client.post("/analisar2", data={"logs": logs})
    assert resp.status_code == 200
    assert resp.text.count("acesso_madrugada") >= 1
    historico = client.get("/historico").json()["analises"]
    assert historico[0]["alertas"] == 1
    assert historico[0]["id"] is not None


def test_sucesso_apos_enumeração_pura_tambem_alerta():
    # Log só com "Invalid user" (sem Failed password) + sucesso depois.
    logs = "\n".join(
        ["Invalid user root from 203.0.113.60 port 22"] * 12
        + ["Accepted password for root from 203.0.113.60 port 22"])
    alertas = _alertas(analisar(logs), "sucesso_apos_falhas")
    assert alertas and alertas[0]["nivel"] == "critico"


def test_par_sshd_nao_dobra_tentativas():
    # sshd manda "Invalid user" + "Failed password for invalid user" por
    # tentativa: 6 tentativas = alto, não crítico.
    par = ["Invalid user root from 203.0.113.61 port 22",
           "Failed password for invalid user root from 203.0.113.61 port 22"]
    logs = "\n".join(par * 6
                     + ["Accepted password for root from 203.0.113.61 port 22"])
    alertas = _alertas(analisar(logs), "sucesso_apos_falhas")
    assert alertas and alertas[0]["nivel"] == "alto"
