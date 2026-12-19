# Analisador de Logs — Mini-SIEM

Projeto de portfólio meu, João Victor Camara Pereira, na frente de segurança da
informação / SOC.

A ideia é simples: você cola logs de autenticação ou envia um arquivo
`.log`/`.txt`, e o motor de regras aponta o comportamento suspeito, com alerta
por severidade — bem parecido com a triagem do dia a dia de um analista SOC N1.
O painel web é servido pela própria API (FastAPI + Jinja2), tem **conta própria
com login**, histórico **isolado por usuário** e relatório exportável. Roda local
(SQLite) e na **Vercel** (FastAPI serverless + Vercel Blob privado), sem perder
funcionalidade — ver *Deploy na Vercel* abaixo.

## Regras de detecção

| Regra | Dispara quando | Nível |
|---|---|---|
| `forca_bruta` | ≥ 5 falhas de login do mesmo IP | alto |
| `falhas_repetidas` | 3–4 falhas de login do mesmo IP | médio |
| `usuario_inexistente` | IP testando usuário que não existe (`invalid user`, `user unknown`, `no such user`...): 1–2 / 3–4 / ≥ 5 tentativas | baixo / médio / alto |
| `sucesso_apos_falhas` | Login com sucesso do mesmo IP depois de ≥ 5 / ≥ 10 falhas (possível comprometimento de credencial) | alto / crítico |
| `acesso_madrugada` | Login com sucesso entre 00h e 05h59 | médio |

Detalhes que importam na correlação:

- A **ordem do log** conta no `sucesso_apos_falhas`: sucesso *antes* das falhas,
  ou sucesso de outro IP, não dispara.
- `Failed password for invalid user root ...` conta nas duas regras (força bruta
  + enumeração). Já a linha só de enumeração (`Invalid user root from ...`) não
  dobra a contagem de falhas.
- O alerta de usuário inexistente lista os usuários testados pelo IP.

## Funcionalidades

- Colar log no painel **ou enviar arquivo `.log`/`.txt`** (até 5 MB, com arrastar
  e soltar).
- **Botão de exemplo de ataque em 1 clique**: enumeração + força bruta de
  madrugada com sucesso no fim. Dispara o alerta crítico na hora.
- Painel escuro estilo SOC: KPIs da análise, badges de severidade e alertas
  ordenados do mais grave pro mais leve.
- **Gráfico de alertas por regra e por nível** em SVG gerado no servidor
  (gradiente + animação de crescimento), sem biblioteca de gráfico pesada.
- **Criar conta + login** (tela no mesmo terminal fósforo do painel): senha
  guardada só como hash **PBKDF2-HMAC-SHA256 com salt** (600 mil iterações, nunca
  texto puro), sessão por token opaco guardado só como hash no banco + cookie
  `httpOnly`/`SameSite=Lax` (7 dias), trava após 10 falhas de login em 15 min e
  erro genérico, que não entrega se o e-mail existe.
- Histórico de análises **por conta**: cada análise nasce com dono e só ele
  lista/exporta. Análise de outro usuário responde 404, igual a inexistente.
  Análise antiga, de antes das contas (sem dono), não aparece pra ninguém.
- **Exportar relatório** da análise em HTML (com gráficos), CSV ou JSON.

## Rodar

```
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Abre http://127.0.0.1:8000 — cai na tela de login. Cria a conta em **Criar conta**
e já entra no painel.

## API

| Rota | O que faz |
|---|---|
| `GET/POST /cadastro`, `GET/POST /login`, `POST /sair` | conta e sessão do painel (cookie httpOnly) |
| `POST /api/cadastro`, `POST /api/login` | idem via API; devolve `{usuario, token}` (token vale como `Authorization: Bearer`) |
| `POST /api/sair`, `GET /api/eu` | encerra a sessão / quem está logado |
| `POST /api/analisar` | `{"logs": "..."}` → resultado JSON (salva no histórico do usuário) |
| `POST /api/analisar-arquivo` | upload multipart `.log`/`.txt` → resultado JSON |
| `POST /api/exportar` | `{"logs": "...", "formato": "html\|csv\|json"}` → arquivo pra baixar |
| `GET /exportar/{id}?formato=html\|csv\|json` | relatório de uma análise do histórico |
| `GET /historico` | últimas análises **do usuário logado** |
| `GET /saude` | health check |

Documentação interativa automática em http://127.0.0.1:8000/docs

## Testes

```
pytest
```

263 testes: limiares de cada regra, ordem/correlação dos eventos, upload (válido,
extensão inválida, vazio), gráfico SVG, exportação nos 3 formatos, contas e
isolamento (cadastro, login errado, trava anti-força-bruta, senha só como hash
com salt, sessão revogada no sair e histórico de uma conta invisível pra outra,
inclusive exportando pelo ID) e persistência no Blob (fluxo completo, cold start,
conflito de escrita simultânea com retry por ETag, poda do histórico e nada de
senha/token em claro no documento gravado).

## Stack

Python + FastAPI (API, parser e motor de regras), Jinja2 no painel, SQLite local
/ Vercel Blob privado no deploy. Sem framework de front pesado, de propósito: o
foco aqui é detecção e correlação, que é o trabalho do SOC, tá ligado?

## Deploy na Vercel

O filesystem serverless é somente-leitura/efêmero, então SQLite lá dentro perderia
contas e histórico a cada cold start. Pra resolver, fiz assim:

- `vercel.json` declara o preset FastAPI (entrypoint `app/main.py`, região
  `gru1`/São Paulo, `maxDuration` 60s).
- Com um store **Blob privado** conectado ao projeto, a Vercel injeta
  `BLOB_READ_WRITE_TOKEN` e o app troca o SQLite por um documento JSON privado no
  Blob, com as mesmas tabelas (usuários/sessões/análises; senha só como hash
  PBKDF2, sessão só como hash do token — igual ao local). Nenhuma credencial é
  pedida na mão, e o plano Hobby do Blob cobre esse volume sem custo.
- Escrita concorrente não perde dado em silêncio: a gravação é put condicional
  (`x-if-match=<etag>` direto na API do Blob, porque o SDK Python ainda não expõe
  isso no `put_blob` e o `if_match` do copy condiciona a origem, não o destino).
  Se der conflito (412), relê o estado e reaplica a operação. A leitura fura a CDN
  (`head_blob` + download com `?cache=0`, bypass oficial pra blob privado): sem
  isso, o get pelo pathname servia estado velho por ~60s e quebrava
  cadastro/análise logo depois de gravar — bug real que peguei na validação do
  primeiro deploy e que hoje é coberto por teste.
- `GET /saude` mostra o modo real (`armazenamento` + `persistente`), sem expor
  segredo. Dá pra conferir de fora se o deploy está no Blob.
- **Fallback honesto:** sem o token na Vercel, o app usa SQLite em `/tmp` e
  `/saude` responde `persistente: false`. Funciona na hora, mas contas e
  histórico somem no cold start. Não é persistência de verdade, e eu não finjo
  que é.
- Limites do documento único: toda escrita regrava o estado inteiro (ok pra
  volume de portfólio, não pra produção pesada) e o histórico no Blob guarda as
  últimas **100 análises por conta** (o painel mostra 20; no SQLite local não há
  poda).

## Limitações honestas (contas)

- Sem recuperação de senha por e-mail (não há serviço de e-mail local): esqueceu,
  cria outra conta — o histórico da antiga fica inacessível.
- A trava anti-força-bruta é em memória: reiniciar o servidor zera. Na Vercel,
  cada instância tem a sua, então a trava é mais fraca que no local.
- Cookie `Secure` só liga atrás de HTTPS. Em `http://127.0.0.1` local o tráfego
  nem sai da máquina, mas não exponha o painel em HTTP na rede.
- CSRF: mitigado pelo `SameSite=Lax` do cookie. Token CSRF por formulário fica
  como evolução, se um dia sair do localhost.
