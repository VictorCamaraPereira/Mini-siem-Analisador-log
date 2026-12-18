"""Mini-SIEM — analisador de logs (portfólio segurança/SOC).

Cole ou envie (upload .log/.txt) logs de autenticação e o motor de regras
detecta, com severidade:

- ``forca_bruta``           >= 5 falhas de login do mesmo IP        (alto)
- ``falhas_repetidas``      3-4 falhas de login do mesmo IP         (médio)
- ``usuario_inexistente``   IP testando usuário que não existe
                            (invalid user / user unknown / ...):
                            1-2 baixo, 3-4 médio, >= 5 alto
- ``sucesso_apos_falhas``   login com sucesso do mesmo IP depois de
                            muitas falhas (possível comprometimento):
                            >= 5 falhas alto, >= 10 crítico
- ``acesso_madrugada``      login com sucesso entre 00h e 05h59     (médio)

Cada análise fica salva no histórico (SQLite) e pode ser exportada em
HTML, CSV ou JSON. O painel mostra gráficos de alertas por regra e por
nível em SVG gerado no servidor (sem biblioteca de gráfico pesada).
"""

import csv
import html
import io
import json
import os
import re
import sqlite3
from collections import Counter, defaultdict
from datetime import datetime

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel

app = FastAPI(title="Mini-SIEM")
templates = Jinja2Templates(
    directory=os.path.join(os.path.dirname(os.path.abspath(__file__)), "templates")
)

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
HORA_RE = re.compile(r"\b([01]\d|2[0-3]):[0-5]\d(?::[0-5]\d)?\b")
USUARIO_RES = [
    re.compile(r"invalid user\s+(\S+)", re.IGNORECASE),
    re.compile(r"user unknown\s*[:=]?\s*(\S+)", re.IGNORECASE),
    re.compile(r"unknown user\s+(\S+)", re.IGNORECASE),
    re.compile(r"for\s+(?:invalid user\s+)?(\S+)\s+from\b", re.IGNORECASE),
    re.compile(r"\buser[=\s](\S+)", re.IGNORECASE),
]

FALHAS = ["failed password", "authentication failure", "login failed", "401", "403"]
SUCESSOS = ["accepted password", "login success", "200"]
USUARIO_INEXISTENTE = [
    "invalid user", "user unknown", "unknown user", "no such user",
    "user not found", "invalid username", "nonexistent user",
    "non-existent user",
]

LIMIAR_FORCA_BRUTA = 5
LIMIAR_FALHAS_REPETIDAS = 3
LIMIAR_SUCESSO_APOS_FALHAS_ALTO = 5
LIMIAR_SUCESSO_APOS_FALHAS_CRITICO = 10
TAMANHO_MAX_UPLOAD = 5 * 1024 * 1024
EXTENSOES_ACEITAS = {".log", ".txt"}

PESO_NIVEL = {"critico": 4, "alto": 3, "medio": 2, "baixo": 1}
# Cores ANSI de terminal: vermelho/laranja/amarelo/ciano sobre preto.
COR_NIVEL = {"critico": "#ff3131", "alto": "#ff9500", "medio": "#ffe600", "baixo": "#00d5ff"}


def _extrair_usuario(linha: str):
    for regex in USUARIO_RES:
        m = regex.search(linha)
        if m:
            return m.group(1).strip(".,;:'\"")
    return None


def detectar_horario_estranho(texto: str):
    """Login com sucesso de madrugada (00h-05h59) -> alerta médio."""
    alertas = []
    for linha in texto.splitlines():
        m = HORA_RE.search(linha)
        if m and ("accepted" in linha.lower() or "login success" in linha.lower()):
            if int(m.group(1)) < 6:
                ips = IP_RE.findall(linha)
                alertas.append({
                    "nivel": "medio", "regra": "acesso_madrugada",
                    "ip": ips[0] if ips else "-",
                    "usuario": _extrair_usuario(linha),
                    "detalhe": f"Login com sucesso às {m.group(0)}",
                })
    return alertas


def analisar(texto: str):
    """Analisa o log: eventos, alertas (ordem estável, força bruta primeiro)
    e ``alertas_ordenados`` por severidade pra exibição."""
    linhas = [l for l in texto.splitlines() if l.strip()]
    falhas_por_ip = Counter()
    inexistentes_por_ip = Counter()
    inexistentes_somente_por_ip = Counter()  # enumeração sem linha de falha
    usuarios_testados = defaultdict(set)
    falhas_antes_do_sucesso = {}  # ip -> (qtd_falhas, usuario)
    eventos = []

    for linha in linhas:
        baixa = linha.lower()
        ips = IP_RE.findall(linha)
        ip = ips[0] if ips else "-"
        usuario = _extrair_usuario(linha)
        inexistente = any(p in baixa for p in USUARIO_INEXISTENTE)
        if inexistente:
            inexistentes_por_ip[ip] += 1
            if usuario:
                usuarios_testados[ip].add(usuario)
        if any(f in baixa for f in FALHAS):
            falhas_por_ip[ip] += 1
            eventos.append({"tipo": "falha_login", "ip": ip, "usuario": usuario,
                            "usuario_inexistente": inexistente, "linha": linha})
        elif inexistente:
            inexistentes_somente_por_ip[ip] += 1
            eventos.append({"tipo": "usuario_inexistente", "ip": ip,
                            "usuario": usuario, "usuario_inexistente": True,
                            "linha": linha})
        elif any(s in baixa for s in SUCESSOS):
            eventos.append({"tipo": "sucesso", "ip": ip, "usuario": usuario,
                            "usuario_inexistente": False, "linha": linha})
            # Tentativas antes do sucesso: falhas, ou enumeração pura
            # quando o log não traz linha de senha errada. max() evita
            # dobrar quando o sshd manda as duas linhas por tentativa.
            qtd = max(falhas_por_ip[ip], inexistentes_somente_por_ip[ip])
            if qtd >= LIMIAR_SUCESSO_APOS_FALHAS_ALTO:
                anterior = falhas_antes_do_sucesso.get(ip)
                if anterior is None or qtd > anterior[0]:
                    falhas_antes_do_sucesso[ip] = (qtd, usuario)

    alertas = []
    for ip, qtd in falhas_por_ip.items():
        if qtd >= LIMIAR_FORCA_BRUTA:
            alertas.append({"nivel": "alto", "regra": "forca_bruta", "ip": ip,
                            "usuario": None,
                            "detalhe": f"{qtd} falhas de login do mesmo IP"})
        elif qtd >= LIMIAR_FALHAS_REPETIDAS:
            alertas.append({"nivel": "medio", "regra": "falhas_repetidas",
                            "ip": ip, "usuario": None,
                            "detalhe": f"{qtd} falhas de login do mesmo IP"})

    for ip, qtd in inexistentes_por_ip.items():
        nivel = "alto" if qtd >= 5 else "medio" if qtd >= 3 else "baixo"
        testados = sorted(usuarios_testados.get(ip, []))
        detalhe = f"{qtd} tentativa(s) com usuário inexistente do mesmo IP"
        if testados:
            detalhe += f" (usuários testados: {', '.join(testados)})"
        alertas.append({"nivel": nivel, "regra": "usuario_inexistente",
                        "ip": ip,
                        "usuario": testados[0] if len(testados) == 1 else None,
                        "detalhe": detalhe})

    for ip, (qtd, usuario) in falhas_antes_do_sucesso.items():
        nivel = "critico" if qtd >= LIMIAR_SUCESSO_APOS_FALHAS_CRITICO else "alto"
        detalhe = (f"Login com sucesso após {qtd} falhas do mesmo IP — "
                   "possível comprometimento de credencial")
        if usuario:
            detalhe += f" (usuário: {usuario})"
        alertas.append({"nivel": nivel, "regra": "sucesso_apos_falhas",
                        "ip": ip, "usuario": usuario, "detalhe": detalhe})

    alertas.extend(detectar_horario_estranho(texto))

    por_regra = dict(Counter(a["regra"] for a in alertas))
    por_nivel = dict(Counter(a["nivel"] for a in alertas))
    return {
        "total_linhas": len(linhas),
        "eventos": eventos,
        "alertas": alertas,
        "alertas_ordenados": sorted(
            alertas, key=lambda a: PESO_NIVEL.get(a["nivel"], 0), reverse=True),
        "falhas_por_ip": dict(falhas_por_ip),
        "usuarios_inexistentes_por_ip": dict(inexistentes_por_ip),
        "alertas_por_regra": por_regra,
        "alertas_por_nivel": por_nivel,
        "graficos": {
            "por_regra": gerar_grafico_svg(por_regra, "Alertas por regra"),
            "por_nivel": gerar_grafico_svg(por_nivel, "Alertas por nível",
                                           cores=COR_NIVEL),
        },
    }


# Paleta do gráfico por regra (o por nível usa COR_NIVEL): verde fósforo e
# cores ANSI de terminal. Cada barra ganha um gradiente discreto da cor
# base pra um tom mais claro, como fósforo acendendo — sem neon genérico.
GRADIENTES = {
    "#33ff66": ("#1fae4a", "#33ff66"),
    "#ff3131": ("#c40f0f", "#ff3131"),
    "#ffb000": ("#cc7a00", "#ffb000"),
    "#00d5ff": ("#0090b3", "#00d5ff"),
    "#ff9500": ("#cc6600", "#ff9500"),
    "#ffe600": ("#c9b800", "#ffe600"),
}
PALETA_REGRAS = ["#33ff66", "#ff3131", "#ffb000", "#00d5ff", "#ffe600"]


def gerar_grafico_svg(dados: dict, titulo: str, cores: dict | None = None) -> str:
    """Gráfico de barras horizontais em SVG puro, gerado no servidor.

    Rótulo e valor em cima, barra reta (borda quadrada, cara de terminal)
    embaixo com gradiente fósforo, trilho de fundo e animação de
    crescimento (SMIL, sem JS nem biblioteca).
    Uma barra = um ``<rect>``; o trilho é ``<line>`` pra não poluir.
    """
    cores = cores or {}
    largura, altura_barra, passo = 560, 14, 54
    itens = sorted(dados.items(), key=lambda kv: kv[1], reverse=True)
    altura = 58 + max(len(itens), 1) * passo
    # id único por gráfico: os dois (regra/nível) convivem na mesma página
    prefixo = "g-" + re.sub(r"[^a-z0-9]+", "-", titulo.lower()).strip("-")
    partes = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{largura}" '
        f'height="{altura}" viewBox="0 0 {largura} {altura}" '
        f'font-family="ui-monospace,Cascadia Code,JetBrains Mono,Consolas,'
        f'DejaVu Sans Mono,monospace" '
        f'role="img" aria-label="{html.escape(titulo)}">',
        f'<text x="0" y="20" fill="#33ff66" font-size="13.5" '
        f'font-weight="800" letter-spacing="2">'
        f'&gt;_ {html.escape(titulo.upper())}</text>',
        f'<line x1="0" y1="32" x2="{largura}" y2="32" '
        f'stroke="rgba(51,255,102,0.25)" stroke-width="1"/>',
    ]
    if not itens:
        partes.append('<text x="0" y="66" fill="#6fa87c" font-size="14">'
                      'Nenhum alerta</text>')
        partes.append('<text x="0" y="88" fill="#4a7a56" font-size="12.5">'
                      'Nenhuma regra disparou neste log.</text>')
    maximo = max((v for _, v in itens), default=1) or 1
    for i, (rotulo, valor) in enumerate(itens):
        y_rotulo = 58 + i * passo
        y_barra = y_rotulo + 10
        # mínimo visual pra barra de valor pequeno não sumir
        largura_barra = max(int(largura * valor / maximo), 18)
        cor = cores.get(rotulo, PALETA_REGRAS[i % len(PALETA_REGRAS)])
        inicio, fim = GRADIENTES.get(cor, (cor, cor))
        grad_id = f"{prefixo}-{i}"
        partes.append(
            f'<defs><linearGradient id="{grad_id}" x1="0" y1="0" '
            f'x2="1" y2="0"><stop offset="0" stop-color="{inicio}"/>'
            f'<stop offset="1" stop-color="{fim}"/></linearGradient></defs>')
        partes.append(f'<text x="0" y="{y_rotulo}" fill="#9fd8ae" '
                      f'font-size="13" font-weight="600">'
                      f'{html.escape(str(rotulo))}</text>')
        partes.append(f'<text x="{largura}" y="{y_rotulo}" fill="#33ff66" '
                      f'font-size="15" font-weight="800" '
                      f'text-anchor="end">{valor}</text>')
        partes.append(f'<line x1="0" y1="{y_barra + altura_barra // 2}" '
                      f'x2="{largura}" '
                      f'y2="{y_barra + altura_barra // 2}" '
                      f'stroke="rgba(51,255,102,0.10)" '
                      f'stroke-width="{altura_barra}" stroke-linecap="square"/>')
        partes.append(
            f'<rect x="0" y="{y_barra}" width="{largura_barra}" '
            f'height="{altura_barra}" rx="0" '
            f'fill="url(#{grad_id})">'
            f'<animate attributeName="width" from="0" to="{largura_barra}" '
            f'dur="0.65s" begin="{i * 0.08:.2f}s" fill="freeze" '
            f'calcMode="spline" keySplines="0.2 0.8 0.25 1" '
            f'keyTimes="0;1"/></rect>')
    partes.append("</svg>")
    return "".join(partes)


DB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "historico.db")


def _db():
    con = sqlite3.connect(DB)
    con.execute("""CREATE TABLE IF NOT EXISTS analises(
        id INTEGER PRIMARY KEY AUTOINCREMENT, quando TEXT, total_linhas INTEGER,
        eventos INTEGER, alertas INTEGER, detalhe TEXT)""")
    colunas = [r[1] for r in con.execute("PRAGMA table_info(analises)")]
    if "resultado_json" not in colunas:
        con.execute("ALTER TABLE analises ADD COLUMN resultado_json TEXT")
    return con


def salvar_analise(resultado: dict) -> int:
    con = _db()
    cur = con.execute(
        "INSERT INTO analises(quando,total_linhas,eventos,alertas,detalhe,"
        "resultado_json) VALUES(?,?,?,?,?,?)",
        (datetime.now().isoformat(timespec="seconds"), resultado["total_linhas"],
         len(resultado["eventos"]), len(resultado["alertas"]),
         "; ".join(a["regra"] for a in resultado["alertas"]),
         json.dumps(resultado, ensure_ascii=False)))
    con.commit()
    analise_id = cur.lastrowid
    con.close()
    return analise_id


def historico():
    con = _db()
    rows = con.execute(
        "SELECT id,quando,total_linhas,eventos,alertas,detalhe "
        "FROM analises ORDER BY id DESC LIMIT 20").fetchall()
    con.close()
    return [{"id": r[0], "quando": r[1], "linhas": r[2], "eventos": r[3],
             "alertas": r[4], "detalhe": r[5]} for r in rows]


def buscar_analise(analise_id: int):
    con = _db()
    row = con.execute("SELECT resultado_json FROM analises WHERE id=?",
                      (analise_id,)).fetchone()
    con.close()
    if not row or not row[0]:
        return None
    return json.loads(row[0])


def relatorio_csv(resultado: dict) -> str:
    saida = io.StringIO()
    escritor = csv.writer(saida)
    escritor.writerow(["nivel", "regra", "ip", "usuario", "detalhe"])
    for a in resultado.get("alertas_ordenados", resultado["alertas"]):
        escritor.writerow([a["nivel"], a["regra"], a["ip"],
                           a.get("usuario") or "", a["detalhe"]])
    return saida.getvalue()


def relatorio_html(resultado: dict) -> str:
    linhas_alerta = "".join(
        f'<div class="alerta {html.escape(a["nivel"])}">'
        f'<span class="badge">{html.escape(a["nivel"].upper())}</span>'
        f'<div><strong>{html.escape(a["regra"])}</strong> — IP '
        f"<code>{html.escape(a['ip'])}</code>"
        f'<div class="detalhe">{html.escape(a["detalhe"])}</div></div></div>'
        for a in resultado.get("alertas_ordenados", resultado["alertas"])
    ) or ('<div class="limpo"><strong>Nenhum alerta. Log limpo.</strong>'
          "<span>Nenhuma regra disparou neste log.</span></div>")
    graficos = resultado.get("graficos") or {
        "por_regra": gerar_grafico_svg(resultado.get("alertas_por_regra", {}),
                                       "Alertas por regra"),
        "por_nivel": gerar_grafico_svg(resultado.get("alertas_por_nivel", {}),
                                       "Alertas por nível", cores=COR_NIVEL),
    }
    return f"""<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Relatório Mini-SIEM</title>
<style>
*{{box-sizing:border-box;border-radius:0}}
body{{font-family:ui-monospace,"Cascadia Code","JetBrains Mono",Consolas,
"DejaVu Sans Mono",monospace;font-size:14px;color:#b9e8c2;
line-height:1.55;margin:0;padding:36px 22px 52px;min-height:100vh;
background-color:#020402;
background:radial-gradient(1000px 400px at 50% -8%,rgba(51,255,102,.055),transparent 62%),
linear-gradient(180deg,#040804,#020402 320px)}}
body::after{{content:"";position:fixed;inset:0;pointer-events:none;
background:repeating-linear-gradient(0deg,rgba(0,0,0,.20) 0 1px,transparent 1px 3px);
opacity:.38}}
::selection{{background:#33ff66;color:#021207}}
.wrap{{max-width:980px;margin:0 auto}}
.termbar{{display:flex;flex-wrap:wrap;gap:6px 18px;justify-content:space-between;
padding:7px 12px;margin-bottom:22px;border:1px solid #1c4423;background:#0a180b;
font-size:.76rem;letter-spacing:.06em;color:#6fa87c;text-transform:uppercase}}
.termbar b{{color:#33ff66}}
.kicker{{margin:0 0 4px;font-size:.74rem;font-weight:700;letter-spacing:.24em;
text-transform:uppercase;color:#1fae4a}}
h1{{margin:0 0 8px;font-size:2.1rem;letter-spacing:.04em;text-transform:uppercase;
color:#33ff66;text-shadow:0 0 14px rgba(51,255,102,.35)}}
.resumo{{color:#6fa87c;margin:0 0 24px}}
.resumo::before{{content:"// ";color:#1fae4a;font-weight:700}}
.kpis{{display:grid;grid-template-columns:repeat(3,1fr);gap:0;margin-bottom:18px;
border:1px solid #122b16}}
.kpi{{padding:14px 16px;border-left:1px solid #122b16;background:#071007}}
.kpi:first-child{{border-left:0}}
.card{{border:1px solid #1c4423;padding:16px 18px;background:#030603}}
.kpi .rotulo{{font-size:.68rem;font-weight:800;letter-spacing:.18em;
text-transform:uppercase;color:#4a7a56}}
.kpi .valor{{margin-top:5px;font-size:2rem;font-weight:800;line-height:1;
color:#33ff66;text-shadow:0 0 12px rgba(51,255,102,.3)}}
.graficos{{display:grid;grid-template-columns:1fr 1fr;gap:16px;margin-bottom:24px}}
.graficos svg{{width:100%;height:auto;display:block}}
h2{{font-size:.9rem;letter-spacing:.18em;text-transform:uppercase;color:#33ff66;
margin:0 0 12px}}
.alerta{{--cor:#ff9500;display:flex;gap:14px;align-items:flex-start;padding:13px 16px;
margin:0;border:1px solid #122b16;border-top:0;border-left:3px solid var(--cor);
background:#071007}}
.alerta:first-of-type{{border-top:1px solid #122b16}}
.alerta.critico{{--cor:#ff3131;background:rgba(255,49,49,.05)}}
.alerta.medio{{--cor:#ffe600}}
.alerta.baixo{{--cor:#00d5ff}}
.badge{{flex:0 0 auto;padding:3px 9px;font-size:.7rem;font-weight:800;
letter-spacing:.14em;color:var(--cor);border:1px solid var(--cor)}}
.detalhe{{color:#6fa87c;font-size:.88rem}}
.limpo{{border:1px solid #1fae4a;padding:18px;background:rgba(51,255,102,.05)}}
.limpo strong{{display:block;text-transform:uppercase;letter-spacing:.08em;color:#33ff66}}
.limpo span{{color:#6fa87c}}
code{{font-family:inherit;color:#ffd479}}
footer{{margin-top:34px;padding-top:16px;border-top:1px solid #1c4423;
color:#4a7a56;font-size:.78rem}}
@media(max-width:760px){{.graficos,.kpis{{grid-template-columns:1fr}}
.kpi{{border-left:0;border-top:1px solid #122b16}}
.alerta{{flex-direction:column;gap:8px}}}}
</style></head><body><div class="wrap">
<div class="termbar"><span><b>soc@mini-siem</b>:~/relatorio</span><span>engine <b>online</b> · regras <b>05</b></span></div>
<p class="kicker">// Security Operations · Triagem de autenticação</p>
<h1>Relatório Mini-SIEM</h1>
<p class="resumo">{resultado["total_linhas"]} linhas analisadas · {len(resultado["eventos"])}
eventos · {len(resultado["alertas"])} alertas, do mais grave pro mais leve.</p>
<div class="kpis">
<div class="kpi"><div class="rotulo">Linhas analisadas</div>
<div class="valor">{resultado["total_linhas"]}</div></div>
<div class="kpi"><div class="rotulo">Eventos</div>
<div class="valor">{len(resultado["eventos"])}</div></div>
<div class="kpi"><div class="rotulo">Alertas</div>
<div class="valor">{len(resultado["alertas"])}</div></div>
</div>
<div class="graficos">
<div class="card">{graficos["por_regra"]}</div>
<div class="card">{graficos["por_nivel"]}</div>
</div>
<h2>&gt;_ Alertas</h2>
{linhas_alerta}
<footer>// mini-siem · python + fastapi + jinja2 + sqlite · gráfico svg gerado no servidor</footer>
</div></body></html>"""


def _resposta_exportacao(resultado: dict, formato: str) -> Response:
    formato = formato.lower()
    tipos = {"json": ("application/json",
                      json.dumps(resultado, ensure_ascii=False, indent=2)),
             "csv": ("text/csv; charset=utf-8", relatorio_csv(resultado)),
             "html": ("text/html; charset=utf-8", relatorio_html(resultado))}
    if formato not in tipos:
        raise HTTPException(status_code=400,
                            detail="Formato inválido: use html, csv ou json")
    media_type, conteudo = tipos[formato]
    return Response(conteudo, media_type=media_type, headers={
        "Content-Disposition":
            f'attachment; filename="relatorio-mini-siem.{formato}"'})


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    return templates.TemplateResponse(
        request, "index.html", {"resultado": None, "historico": historico()})


@app.post("/analisar", response_class=HTMLResponse)
def analisar_logs(request: Request, logs: str = Form(...)):
    return templates.TemplateResponse(
        request, "index.html", {"resultado": analisar(logs)})


@app.post("/analisar2", response_class=HTMLResponse)
def analisar_com_historico(request: Request, logs: str = Form(...)):
    resultado = analisar(logs)
    analise_id = salvar_analise(resultado)
    return templates.TemplateResponse(
        request, "index.html",
        {"resultado": resultado, "historico": historico(),
         "analise_id": analise_id})


async def _ler_upload(arquivo: UploadFile) -> str:
    extensao = os.path.splitext(arquivo.filename or "")[1].lower()
    if extensao not in EXTENSOES_ACEITAS:
        raise HTTPException(status_code=400,
                            detail="Arquivo inválido: envie um log .log ou .txt")
    conteudo = await arquivo.read()
    if len(conteudo) > TAMANHO_MAX_UPLOAD:
        raise HTTPException(status_code=413,
                            detail="Arquivo muito grande: limite de 5 MB")
    texto = conteudo.decode("utf-8", errors="replace")
    if not texto.strip():
        raise HTTPException(status_code=400, detail="Arquivo vazio")
    return texto


@app.post("/analisar-arquivo", response_class=HTMLResponse)
async def analisar_arquivo(request: Request, arquivo: UploadFile = File(...)):
    texto = await _ler_upload(arquivo)
    resultado = analisar(texto)
    analise_id = salvar_analise(resultado)
    return templates.TemplateResponse(
        request, "index.html",
        {"resultado": resultado, "historico": historico(),
         "analise_id": analise_id, "arquivo_nome": arquivo.filename})


@app.get("/saude")
def saude():
    return {"status": "ok", "servico": "mini-siem"}


@app.get("/historico")
def api_historico():
    return {"analises": historico()}


@app.get("/exportar/{analise_id}")
def exportar_analise(analise_id: int, formato: str = "html"):
    resultado = buscar_analise(analise_id)
    if resultado is None:
        raise HTTPException(status_code=404, detail="Análise não encontrada")
    return _resposta_exportacao(resultado, formato)


class PedidoAnalise(BaseModel):
    logs: str


class PedidoExportacao(BaseModel):
    logs: str
    formato: str = "json"


@app.post("/api/analisar")
def api_analisar(pedido: PedidoAnalise):
    resultado = analisar(pedido.logs)
    resultado["analise_id"] = salvar_analise(resultado)
    return JSONResponse(resultado)


@app.post("/api/analisar-arquivo")
async def api_analisar_arquivo(arquivo: UploadFile = File(...)):
    texto = await _ler_upload(arquivo)
    resultado = analisar(texto)
    resultado["analise_id"] = salvar_analise(resultado)
    resultado["arquivo"] = arquivo.filename
    return JSONResponse(resultado)


@app.post("/api/exportar")
def api_exportar(pedido: PedidoExportacao):
    return _resposta_exportacao(analisar(pedido.logs), pedido.formato)
