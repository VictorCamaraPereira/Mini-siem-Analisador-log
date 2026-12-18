# Analisador de Logs estilo Mini-SIEM

**Status:** especificação pronta, aguardando OK do Victor pra criar pasta no PC
**Responsável:** Muse + Victor
**Frente:** portfólio segurança — foco SOC N1

## Objetivo
Receber logs de servidor/sistema, analisar e detectar comportamento suspeito: força bruta de login, tentativas de invasão, acesso em horário estranho, IP de origem incomum. Mostrar tudo num painel de alertas com severidade, igual o trabalho diário de um analista SOC N1.

## Funcionalidades
- Ingestão de log: upload de arquivo e/ou endpoint FastAPI pra receber eventos (JSON validado com Pydantic)
- Parser em Python de formatos comuns (auth log Linux, log de aplicação web): regex + `datetime` pra extrair timestamp, usuário, IP, resultado (sucesso/falha) e normalizar tudo num evento padrão
- Regras de detecção em Python: N falhas de login em X minutos (força bruta), login com sucesso após muitas falhas, acesso fora de horário, IP novo pra usuário conhecido, varredura de portas — janela de tempo e correlação de eventos feitas no motor de regras, sem depender de ferramenta externa
- Alertas com severidade (baixa/média/alta/crítica), status (novo, em análise, resolvido)
- Linha do tempo do incidente: eventos relacionados agrupados
- Dashboard: alertas por severidade, por regra, por dia
- Dados de demonstração com ataque simulado pra apresentar

## Stack (atualizada: Python + FastAPI)
- Backend: **Python + FastAPI** — API, parser de logs e motor de regras de detecção, tudo na mesma linguagem
- Banco: Supabase/Postgres (ele já conhece do scanner de rede dele)
- Frontend: simples e leve, servido pela própria API (templates Jinja2 + HTML/CSS/JS enxuto, ou HTMX) — sem framework pesado de outra linguagem; o foco do projeto é detecção, não front
- Regras em arquivo de configuração editável (ex.: YAML/JSON com limiar e janela de tempo), não hardcoded espalhado

### Por que Python + FastAPI, mano?
- **É a língua da automação de segurança, tá ligado?** Script de parsing, regra de detecção, coleta e correlação de log — no mundo SOC/segurança isso é Python na veia. Recrutador de SOC vê Python no portfólio e já entende: esse cara automatiza triagem, não fica só clicando em painel.
- **Ele já domina a base:** o scanner de rede dele já é Python + FastAPI, então não perde tempo aprendendo linguagem nova — o tempo vai pra regra de detecção bem feita, que é o que importa aqui.
- **FastAPI encaixa perfeito:** endpoint pra receber evento com validação via Pydantic, documentação automática (Swagger/OpenAPI) pra mostrar na entrevista, e performance de sobra pra ingerir log.
- **Front leve de propósito:** servir o painel pela própria API mantém o projeto enxuto, rápido de terminar e fácil de demonstrar — ninguém contrata SOC N1 pelo framework de front, contrata pela cabeça de detecção.

## Telas
1. Dashboard SOC: alertas abertos, severidades, gráfico por dia
2. Lista de alertas com filtro por severidade/status/regra
3. Detalhe do alerta: eventos que dispararam, linha do tempo, ação de tratar
4. Eventos brutos com busca
5. Regras de detecção: ligar/desligar, ajustar limite

## O que demonstra pra recrutador
- Segurança: é literalmente a rotina de SOC — triagem de alerta, severidade, investigação, tratativa
- Dev: parser, motor de regras, pipeline de eventos, painel
- Vocabulário certo pra entrevista: falso positivo, limiar, correlação de eventos
- **Python pra SOC/segurança:** mostra que ele sabe automatizar o trabalho chato do N1 — parsear log bruto, correlacionar evento, disparar alerta com severidade — em vez de depender só de ferramenta pronta. Pra vaga de SOC N1 isso é diferencial real, mano: analista que scripta em Python resolve em minutos o que outro leva horas no clique. E pra vaga dev júnior, FastAPI + Pydantic + API documentada prova backend moderno de verdade.

## Próximos passos
1. Victor aprova esta especificação
2. Criar pasta no PC e repositório
3. MVP: API FastAPI com parser de auth log em Python + regra de força bruta + painel de alertas leve servido pela própria API
4. Mais regras + dashboard + dados de demo com ataque simulado
5. Vídeo demonstrando detecção pra portfólio/LinkedIn
