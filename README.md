# Analisador de Logs — Mini-SIEM

Projeto de portfólio (segurança da informação / SOC) de João Victor Camara Pereira.

Cole logs de autenticação ou envie um arquivo `.log`/`.txt` e o motor de
regras detecta comportamento suspeito, com alerta por severidade — igual à
triagem diária de um analista SOC N1. Painel web servido pela própria API
(FastAPI + Jinja2), histórico em SQLite e relatório exportável.

## Regras de detecção

| Regra | Dispara quando | Nível |
|---|---|---|
| `forca_bruta` | ≥ 5 falhas de login do mesmo IP | alto |
| `falhas_repetidas` | 3–4 falhas de login do mesmo IP | médio |
| `usuario_inexistente` | IP testando usuário que não existe (`invalid user`, `user unknown`, `no such user`...): 1–2 / 3–4 / ≥ 5 tentativas | baixo / médio / alto |
| `sucesso_apos_falhas` | Login com sucesso do mesmo IP depois de ≥ 5 / ≥ 10 falhas (possível comprometimento de credencial) | alto / crítico |
| `acesso_madrugada` | Login com sucesso entre 00h e 05h59 | médio |

Detalhes que importam na correlação:

- A **ordem do log** conta no `sucesso_apos_falhas`: sucesso *antes* das
  falhas, ou sucesso de outro IP, não dispara.
- `Failed password for invalid user root ...` conta nas duas regras
  (força bruta + enumeração); a linha só de enumeração
  (`Invalid user root from ...`) não dobra a contagem de falhas.
- O alerta de usuário inexistente lista os usuários testados pelo IP.

## Funcionalidades

- Colar log no painel **ou upload de arquivo `.log`/`.txt`** (até 5 MB,
  com arrastar e soltar)
- **Botão de exemplo de ataque em 1 clique**: enumeração + força bruta de
  madrugada com sucesso no fim — dispara o alerta crítico na hora
- Painel escuro estilo SOC: KPIs da análise, badges de severidade e
  alertas ordenados do mais grave pro mais leve
- **Gráfico de alertas por regra e por nível** em SVG gerado no servidor
  (gradiente + animação de crescimento), sem biblioteca de gráfico pesada
- Histórico de análises em SQLite (`historico.db`)
- **Exportar relatório** da análise em HTML (com gráficos), CSV ou JSON

## Rodar
```
pip install -r requirements.txt
uvicorn app.main:app --reload
```
Abrir http://127.0.0.1:8000

## API

| Rota | O que faz |
|---|---|
| `POST /api/analisar` | `{"logs": "..."}` → resultado JSON (salva no histórico) |
| `POST /api/analisar-arquivo` | upload multipart `.log`/`.txt` → resultado JSON |
| `POST /api/exportar` | `{"logs": "...", "formato": "html\|csv\|json"}` → arquivo pra baixar |
| `GET /exportar/{id}?formato=html\|csv\|json` | relatório de uma análise do histórico |
| `GET /historico` | últimas análises |
| `GET /saude` | health check |

Documentação interativa automática em http://127.0.0.1:8000/docs

## Testes
```
pytest
```
246 testes: limiares de cada regra, ordem/correlação dos eventos, upload
(válido, extensão inválida, vazio), gráfico SVG e exportação nos 3 formatos.

## Stack
Python + FastAPI (API, parser e motor de regras), Jinja2 no painel,
SQLite no histórico. Sem framework de front pesado de propósito: o foco do
projeto é detecção e correlação, que é o trabalho do SOC.
