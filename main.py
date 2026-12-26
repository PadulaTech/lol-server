import asyncio
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from typing import Dict, Set

import requests
from fastapi import Body, FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

# ==============================
# CONFIGURAÇÕES E LIMITES
# ==============================
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "usuarios.db")
DEFAULT_PRESETS_PATH = os.path.join(BASE_DIR, "presets_slots.json")
DEFAULT_RUNAS_PATH = os.path.join(BASE_DIR, "runas_slots.json")

MAX_USUARIOS_CADASTRADOS = 1000
MAX_USUARIOS_SIMULTANEOS = 100
SESSAO_TTL_SEG = 12 * 3600  # 12 horas
DDRAGON_VER = "15.24.1"

app = FastAPI(title="LOL Remote Server - PadulaTech")


def _carregar_template_json(path: str) -> dict:
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


DEFAULT_PRESETS_DATA = _carregar_template_json(DEFAULT_PRESETS_PATH)
DEFAULT_RUNAS_DATA = _carregar_template_json(DEFAULT_RUNAS_PATH)


# ==============================
# BANCO DE DADOS (SQLite)
# ==============================
def init_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS usuarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            pin_hash TEXT NOT NULL,
            salt TEXT NOT NULL,
            criado_em REAL NOT NULL,
            ultimo_login REAL
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS user_presets (
            user_id INTEGER PRIMARY KEY,
            data TEXT NOT NULL DEFAULT '{}',
            updated_at REAL NOT NULL,
            FOREIGN KEY (user_id) REFERENCES usuarios (id)
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS user_runas (
            user_id INTEGER PRIMARY KEY,
            data TEXT NOT NULL DEFAULT '{}',
            updated_at REAL NOT NULL,
            FOREIGN KEY (user_id) REFERENCES usuarios (id)
        )
        """
    )
    conn.commit()
    conn.close()


def hash_pin(pin: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", pin.encode("utf-8"), salt.encode("utf-8"), 100_000
    ).hex()


def db_contar_usuarios() -> int:
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM usuarios")
    total = cur.fetchone()[0]
    conn.close()
    return total


def db_buscar_usuario(username: str):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        "SELECT id, username, pin_hash, salt FROM usuarios WHERE username = ?",
        (username.lower().strip(),),
    )
    row = cur.fetchone()
    conn.close()
    return row


def db_criar_usuario(username: str, pin: str):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM usuarios")
    if cur.fetchone()[0] >= MAX_USUARIOS_CADASTRADOS:
        conn.close()
        return None, "Limite máximo de 1.000 usuários cadastrados atingido."

    salt = secrets.token_hex(16)
    p_hash = hash_pin(pin, salt)
    agora = time.time()
    try:
        cur.execute(
            "INSERT INTO usuarios (username, pin_hash, salt, criado_em, ultimo_login) VALUES (?, ?, ?, ?, ?)",
            (username.lower().strip(), p_hash, salt, agora, agora),
        )
        uid = cur.lastrowid

        cur.execute(
            "INSERT INTO user_presets (user_id, data, updated_at) VALUES (?, ?, ?)",
            (uid, json.dumps(DEFAULT_PRESETS_DATA, ensure_ascii=False), agora),
        )
        cur.execute(
            "INSERT INTO user_runas (user_id, data, updated_at) VALUES (?, ?, ?)",
            (uid, json.dumps(DEFAULT_RUNAS_DATA, ensure_ascii=False), agora),
        )

        conn.commit()
    except sqlite3.IntegrityError:
        conn.close()
        return None, "Esse nome de usuário já existe."
    conn.close()
    return uid, None


def db_atualizar_login(user_id: int):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("UPDATE usuarios SET ultimo_login = ? WHERE id = ?", (time.time(), user_id))
    conn.commit()
    conn.close()


def db_get_user_json(table: str, user_id: int) -> dict:
    if table not in ("user_presets", "user_runas"):
        return {}
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(f"SELECT data FROM {table} WHERE user_id = ?", (user_id,))
    row = cur.fetchone()
    conn.close()
    if not row:
        return {}
    try:
        return json.loads(row[0])
    except json.JSONDecodeError:
        return {}


def db_save_user_json(table: str, user_id: int, payload: dict) -> None:
    if table not in ("user_presets", "user_runas"):
        return
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        f"""
        INSERT INTO {table} (user_id, data, updated_at)
        VALUES (?, ?, ?)
        ON CONFLICT(user_id) DO UPDATE SET
            data = excluded.data,
            updated_at = excluded.updated_at
        """,
        (user_id, json.dumps(payload, ensure_ascii=False), time.time()),
    )
    conn.commit()
    conn.close()


init_db()


# ==============================
# ESTADO EM MEMÓRIA
# ==============================
sessoes_ativas: Dict[str, dict] = {}
ws_browsers: Dict[int, Set[WebSocket]] = {}
ws_agentes: Dict[int, WebSocket] = {}
estados_usuarios: Dict[int, dict] = {}


def limpar_sessoes_expiradas():
    agora = time.time()
    expirados = [t for t, info in sessoes_ativas.items() if info["expira_em"] <= agora]
    for t in expirados:
        sessoes_ativas.pop(t, None)


def contar_usuarios_online_unicos() -> int:
    limpar_sessoes_expiradas()
    return len({info["user_id"] for info in sessoes_ativas.values()})


def criar_sessao(user_id: int, username: str) -> str:
    limpar_sessoes_expiradas()
    usuarios_online = {info["user_id"] for info in sessoes_ativas.values()}
    if user_id not in usuarios_online and len(usuarios_online) >= MAX_USUARIOS_SIMULTANEOS:
        raise HTTPException(
            status_code=429,
            detail="Servidor lotado: limite de 100 usuários simultâneos atingido.",
        )

    token = secrets.token_urlsafe(32)
    sessoes_ativas[token] = {
        "user_id": user_id,
        "username": username,
        "expira_em": time.time() + SESSAO_TTL_SEG,
    }
    return token


def validar_token(token: str):
    if not token:
        return None
    limpar_sessoes_expiradas()
    return sessoes_ativas.get(token)


def extrair_sessao_request(request: Request):
    auth = request.headers.get("Authorization", "")
    token = ""
    if auth.lower().startswith("bearer "):
        token = auth[7:].strip()
    if not token:
        token = request.headers.get("X-Auth-Token", "").strip()
    if not token:
        token = request.query_params.get("token", "").strip()

    sessao = validar_token(token)
    if not sessao:
        raise HTTPException(status_code=401, detail="Sessão inválida ou expirada.")
    return sessao


async def broadcast_para_browsers(user_id: int, payload: dict):
    conns = ws_browsers.get(user_id)
    if not conns:
        return
    texto = json.dumps(payload, ensure_ascii=False)
    mortos = []
    for ws in list(conns):
        try:
            await ws.send_text(texto)
        except Exception:
            mortos.append(ws)
    for ws in mortos:
        conns.discard(ws)


# ==============================
# MODELOS E ROTAS HTTP
# ==============================
class AuthPayload(BaseModel):
    username: str
    pin: str


@app.post("/api/auth/register")
def api_register(body: AuthPayload):
    username = body.username.strip().lower()
    pin = body.pin.strip()

    if len(username) < 3 or len(username) > 24 or not username.replace("_", "").isalnum():
        raise HTTPException(status_code=400, detail="Usuário deve ter 3-24 letras/números.")
    if len(pin) < 4 or len(pin) > 32:
        raise HTTPException(status_code=400, detail="PIN/senha deve ter entre 4 e 32 caracteres.")

    uid, erro = db_criar_usuario(username, pin)
    if erro:
        raise HTTPException(status_code=400, detail=erro)

    token = criar_sessao(uid, username)
    return {"ok": True, "token": token, "username": username, "user_id": uid}


@app.post("/api/auth/login")
def api_login(body: AuthPayload):
    username = body.username.strip().lower()
    pin = body.pin.strip()

    row = db_buscar_usuario(username)
    if not row:
        raise HTTPException(status_code=401, detail="Usuário ou PIN inválidos.")

    uid, uname, pin_hash_salvo, salt = row
    if not hmac.compare_digest(hash_pin(pin, salt), pin_hash_salvo):
        raise HTTPException(status_code=401, detail="Usuário ou PIN inválidos.")

    db_atualizar_login(uid)
    token = criar_sessao(uid, uname)
    return {"ok": True, "token": token, "username": uname, "user_id": uid}


@app.get("/api/health")
def api_health():
    return {
        "ok": True,
        "cadastrados": db_contar_usuarios(),
        "max_cadastrados": MAX_USUARIOS_CADASTRADOS,
        "simultaneos": contar_usuarios_online_unicos(),
        "max_simultaneos": MAX_USUARIOS_SIMULTANEOS,
        "agentes_conectados": len(ws_agentes),
    }


@app.get("/api/presets")
def api_get_presets(request: Request):
    sessao = extrair_sessao_request(request)
    return {"ok": True, "data": db_get_user_json("user_presets", sessao["user_id"])}


@app.post("/api/presets")
def api_save_presets(request: Request, payload: dict = Body(...)):
    sessao = extrair_sessao_request(request)
    db_save_user_json("user_presets", sessao["user_id"], payload)
    return {"ok": True}


@app.get("/api/runas")
def api_get_runas(request: Request):
    sessao = extrair_sessao_request(request)
    return {"ok": True, "data": db_get_user_json("user_runas", sessao["user_id"])}


@app.post("/api/runas")
def api_save_runas(request: Request, payload: dict = Body(...)):
    sessao = extrair_sessao_request(request)
    db_save_user_json("user_runas", sessao["user_id"], payload)
    return {"ok": True}


# ==============================
# WEBSOCKETS
# ==============================
@app.websocket("/ws/agente")
async def websocket_agente(ws: WebSocket):
    await ws.accept()
    token = ws.query_params.get("token", "").strip()
    sessao = validar_token(token)
    if not sessao:
        await ws.send_text(json.dumps({"type": "error", "msg": "Token inválido ou expirado."}))
        await ws.close(code=1008)
        return

    user_id = sessao["user_id"]
    ws_agentes[user_id] = ws
    await broadcast_para_browsers(user_id, {"type": "agent_status", "online": True})

    try:
        while True:
            raw = await ws.receive_text()
            data = json.loads(raw)
            msg_type = data.get("type")

            if msg_type == "state":
                estado = data.get("payload", {})
                estado["agente_online"] = True
                estados_usuarios[user_id] = estado
                await broadcast_para_browsers(user_id, {"type": "state", "payload": estado})
            elif msg_type == "ack":
                await broadcast_para_browsers(user_id, {"type": "banner", "msg": data.get("msg", "Comando executado.")})
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        if ws_agentes.get(user_id) is ws:
            ws_agentes.pop(user_id, None)
        await broadcast_para_browsers(user_id, {"type": "agent_status", "online": False})


@app.websocket("/ws/browser")
async def websocket_browser(ws: WebSocket):
    await ws.accept()
    token = ws.query_params.get("token", "").strip()
    sessao = validar_token(token)
    if not sessao:
        await ws.send_text(json.dumps({"type": "error", "msg": "Sessão inválida."}))
        await ws.close(code=1008)
        return

    user_id = sessao["user_id"]
    ws_browsers.setdefault(user_id, set()).add(ws)

    agente_online = user_id in ws_agentes
    await ws.send_text(json.dumps({"type": "agent_status", "online": agente_online}))
    if user_id in estados_usuarios:
        await ws.send_text(json.dumps({"type": "state", "payload": estados_usuarios[user_id]}))

    try:
        while True:
            raw = await ws.receive_text()
            cmd = json.loads(raw)
            cmd_type = cmd.get("type")

            if cmd_type == "get_presets":
                await ws.send_text(json.dumps({"type": "presets_data", "data": db_get_user_json("user_presets", user_id)}))
                continue
            if cmd_type == "save_presets":
                db_save_user_json("user_presets", user_id, cmd.get("data", {}))
                await ws.send_text(json.dumps({"type": "banner", "msg": "Presets salvos na sua conta."}))
                continue
            if cmd_type == "get_runas":
                await ws.send_text(json.dumps({"type": "runas_data", "data": db_get_user_json("user_runas", user_id)}))
                continue
            if cmd_type == "save_runas":
                db_save_user_json("user_runas", user_id, cmd.get("data", {}))
                await ws.send_text(json.dumps({"type": "banner", "msg": "Runas salvas na sua conta."}))
                continue

            agente = ws_agentes.get(user_id)
            if not agente:
                await ws.send_text(json.dumps({
                    "type": "banner",
                    "msg": "Agente do PC desconectado. Rode o agente_lol.py na sua máquina.",
                }))
                continue

            await agente.send_text(json.dumps(cmd))
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        if user_id in ws_browsers:
            ws_browsers[user_id].discard(ws)


# ==============================
# FRONTEND COMPLETO (SPLASH + MODAIS)
# ==============================
HTML_PAGE = """<!doctype html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1" />
  <title>LoL Remote · PadulaTech</title>
  <style>
    :root {
      --bg: #090d12;
      --panel: #121821;
      --panel-2: #192230;
      --border: #2c3a4e;
      --gold: #c89b3c;
      --gold-bright: #f0e6d2;
      --blue: #0ac8b9;
      --danger: #d9534f;
      --success: #22c55e;
      --text: #eef2f7;
      --muted: #93a4b8;
    }
    * { box-sizing: border-box; font-family: system-ui, -apple-system, sans-serif; }
    body {
      margin: 0 auto; padding: 12px; max-width: 100%;
      background: radial-gradient(circle at top, #15202e 0%, var(--bg) 65%);
      color: var(--text); min-height: 100vh;
    }
    .topbar {
      display: flex; justify-content: space-between; align-items: center; gap: 10px;
      background: var(--panel); border: 1px solid var(--border);
      border-radius: 12px; padding: 10px 14px; margin-bottom: 12px;
    }
    .brand { font-weight: 800; color: var(--gold-bright); letter-spacing: 0.4px; }
    .pill {
      font-size: 0.78rem; font-weight: 700; padding: 5px 10px;
      border-radius: 999px; background: var(--panel-2); border: 1px solid var(--border);
      display: inline-flex; align-items: center; gap: 6px;
    }
    .dot { width: 8px; height: 8px; border-radius: 50%; background: var(--danger); }
    .dot.on { background: var(--success); box-shadow: 0 0 8px var(--success); }
    #banner {
      background: rgba(10, 200, 185, 0.12); border: 1px solid rgba(10, 200, 185, 0.45);
      color: #a7f3d0; border-radius: 10px; padding: 9px 12px;
      font-size: 0.86rem; font-weight: 600; margin-bottom: 12px;
    }
    .card {
      background: linear-gradient(180deg, rgba(24,34,48,0.92) 0%, rgba(12,17,24,0.96) 100%);
      border: 1px solid var(--gold); border-radius: 16px; padding: 14px;
      box-shadow: 0 12px 28px rgba(0,0,0,0.5); margin-bottom: 14px;
    }
    .slots-wrap { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; }
    .slot-card {
      background: #0d1219; border: 1px solid #39485e; border-radius: 12px;
      overflow: hidden; display: flex; flex-direction: column;
    }
    .champ-banner {
      position: relative; height: 145px; background: #141c27; cursor: pointer; overflow: hidden;
    }
    .champ-banner img {
      width: 100%; height: 100%; object-fit: cover; object-position: top center;
      transition: transform 0.2s;
    }
    .champ-banner:hover img { transform: scale(1.04); }
    .champ-grad {
      position: absolute; inset: 0;
      background: linear-gradient(to top, rgba(9,13,18,0.95) 0%, rgba(9,13,18,0.15) 60%, transparent 100%);
    }
    .champ-name {
      position: absolute; left: 10px; bottom: 8px; right: 10px;
      font-weight: 800; font-size: 0.95rem; letter-spacing: 0.6px;
      color: var(--gold-bright); text-transform: uppercase;
      text-shadow: 0 2px 6px rgba(0,0,0,0.9);
    }
    .slot-body { padding: 10px; display: flex; flex-direction: column; gap: 8px; }
    .rota-btn {
      width: 100%; padding: 8px; border-radius: 8px; font-weight: 800; font-size: 0.82rem;
      background: #131b26; border: 1px solid #2e3f57; color: var(--gold-bright);
      cursor: pointer; text-align: center;
    }
    .spells-row { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }
    .spell-btn {
      background: #131b26; border: 1px solid #2e3f57; border-radius: 10px;
      padding: 8px 6px; display: flex; flex-direction: column; align-items: center; gap: 4px;
      cursor: pointer; color: var(--text); font-size: 0.76rem; font-weight: 700;
    }
    .spell-btn img { width: 32px; height: 32px; border-radius: 6px; border: 1px solid var(--gold); }
    .rune-btn {
      background: #131b26; border: 1px solid #2e3f57; border-radius: 10px;
      padding: 8px 10px; display: flex; align-items: center; gap: 10px;
      cursor: pointer; color: var(--text); text-align: left;
    }
    .rune-icons { display: flex; align-items: center; }
    .rune-icons img { width: 26px; height: 26px; }
    .rune-icons img:last-child { width: 20px; height: 20px; margin-left: -6px; margin-top: 10px; }
    .rune-text { font-size: 0.78rem; line-height: 1.25; }
    .rune-text strong { display: block; color: var(--gold-bright); }
    .rune-text span { color: var(--muted); }
    .btn-row { display: flex; gap: 10px; margin-top: 12px; flex-wrap: wrap; }
    button {
      border-radius: 10px; padding: 12px 14px; font-weight: 800; cursor: pointer;
      border: 1px solid var(--border); background: var(--panel-2); color: var(--text);
      font-size: 0.88rem;
    }
    .btn-primary {
      flex: 1; background: linear-gradient(180deg, #1a7f9c 0%, #0d4b61 100%);
      border: 2px solid var(--blue); color: #fff; text-transform: uppercase;
    }
    .btn-circle { width: 46px; padding: 0; border-radius: 50%; font-size: 1.1rem; }
    .btn-accept { background: #15803d; border: none; color: #fff; flex: 1; }
    .btn-decline { background: #b83232; border: none; color: #fff; flex: 1; }
    input {
      width: 100%; padding: 11px 12px; border-radius: 10px;
      border: 1px solid var(--border); background: #0c1017;
      color: #fff; margin-bottom: 10px; font-size: 0.95rem;
    }
    .auth-box { max-width: 420px; margin: 48px auto; }
    .auth-tabs { display: flex; gap: 8px; margin-bottom: 14px; }
    .auth-tab {
      flex: 1; padding: 10px; border-radius: 10px; font-weight: 800;
      border: 1px solid var(--border); background: #0c1017; color: var(--muted);
      cursor: pointer; font-size: 0.88rem;
    }
    .auth-tab.active { border-color: var(--gold); color: var(--gold-bright); background: var(--panel-2); }
    .pass-wrap { position: relative; margin-bottom: 10px; }
    .pass-wrap input { margin-bottom: 0; padding-right: 44px; }
    .btn-eye {
      position: absolute; right: 6px; top: 50%; transform: translateY(-50%);
      padding: 6px 8px; border: none; background: transparent;
      color: var(--muted); font-size: 1rem; cursor: pointer;
    }
    .hidden { display: none !important; }

    /* Modal */
    .modal-bg {
      position: fixed; inset: 0; background: rgba(0,0,0,0.78);
      display: flex; align-items: center; justify-content: center;
      z-index: 999; padding: 14px;
    }
    .modal-box {
      background: var(--panel); border: 1px solid var(--gold);
      border-radius: 14px; width: 100%; max-width: 500px; max-height: 82vh;
      display: flex; flex-direction: column; overflow: hidden;
    }
    .modal-head {
      padding: 12px 14px; border-bottom: 1px solid var(--border);
      display: flex; justify-content: space-between; align-items: center;
      font-weight: 800; color: var(--gold-bright);
    }
    .modal-body { padding: 12px; overflow-y: auto; }
    .champ-grid {
      display: grid; grid-template-columns: repeat(4, 1fr); gap: 8px;
    }
    .champ-item {
      background: #0d1219; border: 1px solid #2e3f57; border-radius: 8px;
      padding: 6px 4px; text-align: center; cursor: pointer; font-size: 0.72rem;
    }
    .champ-item img { width: 48px; height: 48px; border-radius: 8px; display: block; margin: 0 auto 4px; }
    .list-grid { display: grid; grid-template-columns: repeat(2, 1fr); gap: 8px; }
    .list-item {
      background: #0d1219; border: 1px solid #2e3f57; border-radius: 10px;
      padding: 10px; display: flex; align-items: center; gap: 10px; cursor: pointer;
      font-weight: 700; font-size: 0.85rem;
    }
    .list-item img { width: 32px; height: 32px; border-radius: 6px; }

    @media (min-width: 768px) {
      body { max-width: 900px; padding: 26px 24px 48px; }
      .champ-banner { height: 210px; }
      .champ-grid { grid-template-columns: repeat(5, 1fr); }
    }
  </style>
</head>
<body>
  <div id="view-auth" class="card auth-box">
    <h2 style="margin-top:0;color:var(--gold-bright);">LoL Remote · PadulaTech</h2>
    <p style="color:var(--muted);font-size:0.9rem;margin-top:0;">
      Entre com sua conta ou crie uma nova (limite: 1.000 contas / 100 online).
    </p>
    <div class="auth-tabs">
      <button id="tab-login" type="button" class="auth-tab active" onclick="mudarModoAuth('login')">Entrar</button>
      <button id="tab-register" type="button" class="auth-tab" onclick="mudarModoAuth('register')">Criar Conta</button>
    </div>
    <input id="auth-user" type="text" placeholder="Usuário (ex: padula)" maxlength="24" />
    <div class="pass-wrap">
      <input id="auth-pin" type="password" placeholder="PIN / Senha" maxlength="32" />
      <button type="button" class="btn-eye" onclick="toggleVisibilidade('auth-pin', this)">👁️</button>
    </div>
    <div id="wrap-pin-confirm" class="pass-wrap hidden">
      <input id="auth-pin-confirm" type="password" placeholder="Confirmar PIN / Senha" maxlength="32" />
      <button type="button" class="btn-eye" onclick="toggleVisibilidade('auth-pin-confirm', this)">👁️</button>
    </div>
    <div id="auth-err" style="color:#fca5a5;font-size:0.84rem;margin-bottom:8px;"></div>
    <div class="btn-row">
      <button id="btn-auth-submit" class="btn-primary" onclick="autenticar()">Entrar</button>
    </div>
  </div>

  <div id="view-app" class="hidden">
    <div class="topbar">
      <span class="brand">LOL REMOTE · <span id="lbl-user"></span></span>
      <div style="display:flex;align-items:center;gap:8px;">
        <span class="pill">
          <i id="dot-agent" class="dot"></i>
          <span id="lbl-agent">Agente Offline</span>
        </span>
        <button style="padding:6px 10px;font-size:0.78rem;" onclick="sair()">Sair</button>
      </div>
    </div>

    <div id="banner">Conectando ao servidor...</div>

    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;">
        <strong style="color:var(--gold-bright);">Controle do Lobby</strong>
        <span id="lbl-lobby" class="pill">Sem Lobby</span>
      </div>

      <div id="slots-wrap" class="slots-wrap"></div>

      <div class="btn-row" style="align-items:center;">
        <button class="btn-circle" onclick="enviarCmd({type:'fila_sair'})" title="Cancelar fila">✕</button>
        <button id="btn-main" class="btn-primary" onclick="enviarCmd({type:'fila_entrar'})">
          Encontrar Partida
        </button>
      </div>

      <div class="btn-row">
        <button id="btn-auto" style="flex:1;" onclick="alternarAutoAccept()">Auto-Aceitar: OFF</button>
        <button style="flex:1;" onclick="enviarCmd({type:'jogar_novamente'})">Jogar Novamente</button>
      </div>
    </div>
  </div>

  <!-- MODAL GENÉRICO -->
  <div id="modal-bg" class="modal-bg hidden" onclick="fecharModal(event)">
    <div class="modal-box" onclick="event.stopPropagation()">
      <div class="modal-head">
        <span id="modal-title">Selecionar</span>
        <button style="padding:4px 10px;font-size:0.8rem;" onclick="fecharModal()">✕</button>
      </div>
      <div id="modal-search-wrap" style="padding:10px 12px 0;" class="hidden">
        <input id="modal-search" type="text" placeholder="Buscar campeão..." oninput="filtrarChamps()" style="margin-bottom:0;" />
      </div>
      <div id="modal-body" class="modal-body"></div>
    </div>
  </div>

  <script>
    const DDRAGON = "https://ddragon.leagueoflegends.com/cdn/15.24.1";
    const POSICOES = ["TOP", "JUNGLE", "MIDDLE", "BOTTOM", "UTILITY"];
    const SPELLS = [
      {id: 4,  name: "Flash",       img: `${DDRAGON}/img/spell/SummonerFlash.png`},
      {id: 14, name: "Incendiar",   img: `${DDRAGON}/img/spell/SummonerDot.png`},
      {id: 12, name: "Teleporte",   img: `${DDRAGON}/img/spell/SummonerTeleport.png`},
      {id: 11, name: "Golpear",     img: `${DDRAGON}/img/spell/SummonerSmite.png`},
      {id: 7,  name: "Curar",       img: `${DDRAGON}/img/spell/SummonerHeal.png`},
      {id: 6,  name: "Fantasma",    img: `${DDRAGON}/img/spell/SummonerHaste.png`},
      {id: 3,  name: "Exaustão",    img: `${DDRAGON}/img/spell/SummonerExhaust.png`},
      {id: 21, name: "Barreira",    img: `${DDRAGON}/img/spell/SummonerBarrier.png`},
      {id: 1,  name: "Purificar",   img: `${DDRAGON}/img/spell/SummonerBoost.png`},
    ];
    const STYLE_INFO = {
      8000: {name: "Precisão",     icon: "https://ddragon.leagueoflegends.com/cdn/img/perk-images/Styles/7201_Precision.png"},
      8100: {name: "Dominação",    icon: "https://ddragon.leagueoflegends.com/cdn/img/perk-images/Styles/7200_Domination.png"},
      8200: {name: "Feitiçaria",   icon: "https://ddragon.leagueoflegends.com/cdn/img/perk-images/Styles/7202_Sorcery.png"},
      8300: {name: "Inspiração",   icon: "https://ddragon.leagueoflegends.com/cdn/img/perk-images/Styles/7203_Whimsy.png"},
      8400: {name: "Determinação", icon: "https://ddragon.leagueoflegends.com/cdn/img/perk-images/Styles/7204_Resolve.png"},
    };

    let champById = {};
    let champList = [];
    let userRunas = {};
    let token = localStorage.getItem("lol_remote_token") || "";
    let username = localStorage.getItem("lol_remote_user") || "";
    let ws = null;
    let autoAccept = false;
    let modoAuth = "login";
    let ultimoState = null;
    let champModalSlot = 0;

    async function carregarDDragon() {
      try {
        const res = await fetch(`${DDRAGON}/data/pt_BR/champion.json`);
        const json = await res.json();
        champList = Object.values(json.data).sort((a,b) => a.name.localeCompare(b.name));
        champList.forEach(c => { champById[Number(c.key)] = c; });
        if (ultimoState) renderEstado(ultimoState);
      } catch (e) {}
    }
    carregarDDragon();

    function spellInfo(id) {
      return SPELLS.find(s => s.id === Number(id)) || {id, name: String(id || "-"), img: ""};
    }

    function parsePerks(perksStr) {
      try {
        const p = typeof perksStr === "string" ? JSON.parse(perksStr || "{}") : (perksStr || {});
        return {primary: p.primaryStyle || p.selectedPerkIds?.[0] || 0, sub: p.subStyle || 0};
      } catch (e) { return {primary: 0, sub: 0}; }
    }

    function mudarModoAuth(modo) {
      modoAuth = modo;
      document.getElementById("tab-login").classList.toggle("active", modo === "login");
      document.getElementById("tab-register").classList.toggle("active", modo === "register");
      document.getElementById("wrap-pin-confirm").classList.toggle("hidden", modo === "login");
      document.getElementById("btn-auth-submit").textContent = modo === "login" ? "Entrar" : "Criar Conta";
      document.getElementById("auth-err").textContent = "";
    }

    function toggleVisibilidade(inputId, btn) {
      const inp = document.getElementById(inputId);
      inp.type = inp.type === "password" ? "text" : "password";
      btn.textContent = inp.type === "password" ? "👁️" : "🙈";
    }

    function mostrarApp() {
      document.getElementById("view-auth").classList.add("hidden");
      document.getElementById("view-app").classList.remove("hidden");
      document.getElementById("lbl-user").textContent = username;
      conectarWS();
    }

    function sair() {
      localStorage.removeItem("lol_remote_token");
      localStorage.removeItem("lol_remote_user");
      if (ws) ws.close();
      token = "";
      document.getElementById("view-app").classList.add("hidden");
      document.getElementById("view-auth").classList.remove("hidden");
    }

    async function autenticar() {
      const u = document.getElementById("auth-user").value.trim();
      const p = document.getElementById("auth-pin").value.trim();
      const p2 = document.getElementById("auth-pin-confirm").value.trim();
      const err = document.getElementById("auth-err");
      err.textContent = "";
      if (modoAuth === "register" && p !== p2) {
        err.textContent = "As senhas não coincidem.";
        return;
      }
      try {
        const res = await fetch(`/api/auth/${modoAuth}`, {
          method: "POST",
          headers: {"Content-Type": "application/json"},
          body: JSON.stringify({username: u, pin: p})
        });
        const data = await res.json();
        if (!res.ok) { err.textContent = data.detail || "Falha na autenticação."; return; }
        token = data.token; username = data.username;
        localStorage.setItem("lol_remote_token", token);
        localStorage.setItem("lol_remote_user", username);
        mostrarApp();
      } catch (e) { err.textContent = "Erro de conexão com o servidor."; }
    }

    function conectarWS() {
      const proto = location.protocol === "https:" ? "wss" : "ws";
      ws = new WebSocket(`${proto}://${location.host}/ws/browser?token=${encodeURIComponent(token)}`);
      ws.onopen = () => {
        document.getElementById("banner").textContent = "Conectado à VM. Aguardando agente do PC...";
        ws.send(JSON.stringify({type: "get_runas"}));
      };
      ws.onmessage = (ev) => {
        const msg = JSON.parse(ev.data);
        if (msg.type === "error") { sair(); return; }
        if (msg.type === "agent_status") setAgenteStatus(msg.online);
        if (msg.type === "banner") document.getElementById("banner").textContent = msg.msg;
        if (msg.type === "runas_data") userRunas = msg.data || {};
        if (msg.type === "state") { ultimoState = msg.payload; renderEstado(msg.payload); }
      };
      ws.onclose = () => {
        setAgenteStatus(false);
        if (token) setTimeout(conectarWS, 2500);
      };
    }

    function setAgenteStatus(online) {
      document.getElementById("dot-agent").classList.toggle("on", online);
      document.getElementById("lbl-agent").textContent = online ? "Agente Online" : "Agente Offline";
    }

    function enviarCmd(obj) {
      if (!ws || ws.readyState !== WebSocket.OPEN) return;
      ws.send(JSON.stringify(obj));
    }

    function alternarAutoAccept() {
      autoAccept = !autoAccept;
      document.getElementById("btn-auto").textContent = "Auto-Aceitar: " + (autoAccept ? "ON" : "OFF");
      enviarCmd({type: "auto_accept", enabled: autoAccept});
    }

    function renderEstado(st) {
      setAgenteStatus(Boolean(st.agente_online));
      document.getElementById("lbl-lobby").textContent = st.lobby_ativo
        ? (st.is_leader ? "Líder do Grupo" : "Membro")
        : "Sem Lobby";
      autoAccept = Boolean(st.auto_accept_enabled);
      document.getElementById("btn-auto").textContent = "Auto-Aceitar: " + (autoAccept ? "ON" : "OFF");

      const wrap = document.getElementById("slots-wrap");
      wrap.innerHTML = "";
      const slots = (st.slots && st.slots.length) ? st.slots : [{}, {}];
      slots.slice(0, 2).forEach((sl, idx) => {
        const ch = champById[Number(sl.championId)] || null;
        const champName = ch ? ch.name : (sl.championId ? `Champ #${sl.championId}` : "Escolher");
        const splash = ch
          ? `https://ddragon.leagueoflegends.com/cdn/img/champion/splash/${ch.id}_0.jpg`
          : "";
        const rota = (sl.positionPreference || "UNSELECTED").toUpperCase();
        const s1 = spellInfo(sl.spell1);
        const s2 = spellInfo(sl.spell2);
        const pk = parsePerks(sl.perks);
        const st1 = STYLE_INFO[pk.primary] || {name: "Runas", icon: ""};
        const st2 = STYLE_INFO[pk.sub] || {name: "Clique p/ trocar", icon: ""};

        const card = document.createElement("div");
        card.className = "slot-card";
        card.innerHTML = `
          <div class="champ-banner" onclick="abrirModalChamp(${idx})">
            ${splash ? `<img src="${splash}" alt="${champName}" />` : ""}
            <div class="champ-grad"></div>
            <div class="champ-name">${champName}</div>
          </div>
          <div class="slot-body">
            <button class="rota-btn" onclick="abrirModalRota(${idx})">${rota}</button>
            <div class="spells-row">
              <button class="spell-btn" onclick="abrirModalSpell(${idx}, 1)">
                ${s1.img ? `<img src="${s1.img}" />` : ""}
                <span>${s1.name}</span>
              </button>
              <button class="spell-btn" onclick="abrirModalSpell(${idx}, 2)">
                ${s2.img ? `<img src="${s2.img}" />` : ""}
                <span>${s2.name}</span>
              </button>
            </div>
            <button class="rune-btn" onclick="abrirModalRuna(${idx})">
              <div class="rune-icons">
                ${st1.icon ? `<img src="${st1.icon}" />` : ""}
                ${st2.icon ? `<img src="${st2.icon}" />` : ""}
              </div>
              <div class="rune-text">
                <strong>${st1.name}</strong>
                <span>${st2.name}</span>
              </div>
            </button>
          </div>
        `;
        wrap.appendChild(card);
      });
    }

    function fecharModal(ev) {
      if (ev && ev.target.id !== "modal-bg") return;
      document.getElementById("modal-bg").classList.add("hidden");
    }

    function abrirModalChamp(slotIdx) {
      champModalSlot = slotIdx;
      document.getElementById("modal-title").textContent = `Slot ${slotIdx} · Escolher Campeão`;
      document.getElementById("modal-search-wrap").classList.remove("hidden");
      document.getElementById("modal-search").value = "";
      filtrarChamps();
      document.getElementById("modal-bg").classList.remove("hidden");
    }

    function filtrarChamps() {
      const q = document.getElementById("modal-search").value.toLowerCase().trim();
      const body = document.getElementById("modal-body");
      const lista = champList.filter(c => c.name.toLowerCase().includes(q));
      body.innerHTML = `<div class="champ-grid">${lista.map(c => `
        <div class="champ-item" onclick="enviarCmd({type:'trocar_campeao', slot:${champModalSlot}, championId:${c.key}}); fecharModal();">
          <img src="${DDRAGON}/img/champion/${c.image.full}" />
          <div>${c.name}</div>
        </div>
      `).join("")}</div>`;
    }

    function abrirModalRota(slotIdx) {
      document.getElementById("modal-title").textContent = `Slot ${slotIdx} · Escolher Rota`;
      document.getElementById("modal-search-wrap").classList.add("hidden");
      document.getElementById("modal-body").innerHTML = `<div class="list-grid">${POSICOES.map(r => `
        <div class="list-item" onclick="enviarCmd({type:'trocar_rota', slot:${slotIdx}, rota:'${r}'}); fecharModal();">${r}</div>
      `).join("")}</div>`;
      document.getElementById("modal-bg").classList.remove("hidden");
    }

    function abrirModalSpell(slotIdx, which) {
      document.getElementById("modal-title").textContent = `Slot ${slotIdx} · Feitiço ${which}`;
      document.getElementById("modal-search-wrap").classList.add("hidden");
      document.getElementById("modal-body").innerHTML = `<div class="list-grid">${SPELLS.map(s => `
        <div class="list-item" onclick="enviarCmd({type:'trocar_spell', slot:${slotIdx}, spell_slot:${which}, spellId:${s.id}}); fecharModal();">
          <img src="${s.img}" /><span>${s.name}</span>
        </div>
      `).join("")}</div>`;
      document.getElementById("modal-bg").classList.remove("hidden");
    }

    function abrirModalRuna(slotIdx) {
      document.getElementById("modal-title").textContent = `Slot ${slotIdx} · Runas Salvas`;
      document.getElementById("modal-search-wrap").classList.add("hidden");
      const chaves = Object.keys(userRunas || {});
      if (!chaves.length) {
        document.getElementById("modal-body").innerHTML = `<p style="color:var(--muted);">Nenhuma runa salva em runas_slots.json.</p>`;
      } else {
        document.getElementById("modal-body").innerHTML = `<div class="list-grid">${chaves.map(k => {
          const item = userRunas[k];
          const label = item.name || `Runa ${k}`;
          return `<div class="list-item" onclick='enviarCmd({type:"trocar_runa", slot:${slotIdx}, perks:${JSON.stringify(JSON.stringify(item))}}); fecharModal();'>${label}</div>`;
        }).join("")}</div>`;
      }
      document.getElementById("modal-bg").classList.remove("hidden");
    }

    if (token) mostrarApp();
  </script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def index():
    return HTML_PAGE
