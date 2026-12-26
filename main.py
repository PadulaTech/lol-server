import asyncio
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from typing import Dict, Set
from fastapi.middleware.cors import CORSMiddleware

import requests
from fastapi import Body, FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import HTMLResponse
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

ESTILOS_FALLBACK = {
    8000: "Precisão",
    8100: "Dominação",
    8200: "Feitiçaria",
    8300: "Inspiração",
    8400: "Determinação",
}

FILEIRAS_FRAGMENTOS_FALLBACK = [
    [
        {"id": 5008, "name": "Força Adaptativa", "icon": ""},
        {"id": 5005, "name": "Velocidade de Ataque", "icon": ""},
        {"id": 5007, "name": "Acúmulo de Habilidade", "icon": ""},
    ],
    [
        {"id": 5008, "name": "Força Adaptativa", "icon": ""},
        {"id": 5010, "name": "Velocidade de Movimento", "icon": ""},
        {"id": 5001, "name": "Escalamento de Vida", "icon": ""},
    ],
    [
        {"id": 5011, "name": "Vida", "icon": ""},
        {"id": 5013, "name": "Tenacidade e Resistência a Lentidão", "icon": ""},
        {"id": 5001, "name": "Escalamento de Vida", "icon": ""},
    ],
]

app = FastAPI(title="LOL Remote Server - PadulaTech")
_catalogo_cache = None


def _carregar_template_json(path: str) -> dict:
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "https://padulatech.com.br",
        "https://www.padulatech.com.br",
        "https://lol.padulatech.com.br",
    ],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

DEFAULT_PRESETS_DATA = _carregar_template_json(DEFAULT_PRESETS_PATH)
DEFAULT_RUNAS_DATA = _carregar_template_json(DEFAULT_RUNAS_PATH)


def obter_catalogo_runas():
    global _catalogo_cache
    if _catalogo_cache is not None:
        return _catalogo_cache

    styles = []
    perk_info = {}

    for row in FILEIRAS_FRAGMENTOS_FALLBACK:
        for item in row:
            perk_info[item["id"]] = {
                "id": item["id"],
                "name": item["name"],
                "icon": item.get("icon", ""),
            }

    try:
        r = requests.get(
            f"https://ddragon.leagueoflegends.com/cdn/{DDRAGON_VER}/data/pt_BR/runesReforged.json",
            timeout=6,
        )
        if r.status_code == 200 and isinstance(r.json(), list):
            for st in r.json():
                if not isinstance(st, dict):
                    continue
                sid = int(st.get("id") or 0)
                sname = str(st.get("name") or ESTILOS_FALLBACK.get(sid, sid))
                s_icon_raw = str(st.get("icon") or "")
                s_icon = (
                    f"https://ddragon.leagueoflegends.com/cdn/img/{s_icon_raw.lstrip('/')}"
                    if s_icon_raw
                    else ""
                )
                slots_limpos = []
                for f_idx, sl in enumerate(st.get("slots") or []):
                    runas_sl = []
                    for rk in sl.get("runes") or []:
                        rid = int(rk.get("id") or 0)
                        rname = str(rk.get("name") or rid)
                        ricon_raw = str(rk.get("icon") or "")
                        ricon = (
                            f"https://ddragon.leagueoflegends.com/cdn/img/{ricon_raw.lstrip('/')}"
                            if ricon_raw
                            else ""
                        )
                        if rid > 0:
                            info = {
                                "id": rid,
                                "name": rname,
                                "icon": ricon,
                                "fileira": f_idx,
                            }
                            perk_info[rid] = info
                            runas_sl.append(info)
                    slots_limpos.append({"runes": runas_sl})

                styles.append(
                    {
                        "id": sid,
                        "name": sname,
                        "icon": s_icon,
                        "slots": slots_limpos,
                    }
                )
    except Exception:
        pass

    if not styles:
        for sid, sname in ESTILOS_FALLBACK.items():
            styles.append({"id": sid, "name": sname, "icon": "", "slots": []})

    _catalogo_cache = {
        "styles": styles,
        "perkInfo": perk_info,
        "fragmentRows": FILEIRAS_FRAGMENTOS_FALLBACK,
    }
    return _catalogo_cache


# ==============================
# BANCO DE DADOS (SQLite WAL)
# ==============================
def get_conn():
    return sqlite3.connect(DB_PATH, timeout=15)


def init_db():
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("PRAGMA journal_mode=WAL;")
    cur.execute("PRAGMA synchronous=NORMAL;")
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
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM usuarios")
    total = cur.fetchone()[0]
    conn.close()
    return total


def db_buscar_usuario(username: str):
    conn = get_conn()
    cur = conn.cursor()
    cur.execute(
        "SELECT id, username, pin_hash, salt FROM usuarios WHERE username = ?",
        (username.lower().strip(),),
    )
    row = cur.fetchone()
    conn.close()
    return row


def db_criar_usuario(username: str, pin: str):
    conn = get_conn()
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
    conn = get_conn()
    cur = conn.cursor()
    cur.execute("UPDATE usuarios SET ultimo_login = ? WHERE id = ?", (time.time(), user_id))
    conn.commit()
    conn.close()


def db_get_user_json(table: str, user_id: int) -> dict:
    if table not in ("user_presets", "user_runas"):
        return {}
    conn = get_conn()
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
    conn = get_conn()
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


@app.get("/api/public-status")
def api_public_status():
    return {
        "ok": True,
        "service": "LoL Remote Control",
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


@app.get("/api/runas/catalogo")
def api_get_runas_catalogo():
    return {"ok": True, "catalogo": obter_catalogo_runas()}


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

    await ws.send_text(json.dumps({
        "type": "sync_data",
        "presets": db_get_user_json("user_presets", user_id),
        "runas_config": db_get_user_json("user_runas", user_id),
    }))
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
            elif msg_type == "chat_history":
                await broadcast_para_browsers(user_id, {
                    "type": "chat_history",
                    "conv_id": data.get("conv_id", ""),
                    "puuid": data.get("puuid", ""),
                    "mensagens": data.get("mensagens", []),
                })
            elif msg_type == "save_presets_from_agent":
                presets = data.get("data") or {}
                if isinstance(presets, dict):
                    db_save_user_json("user_presets", user_id, presets)
                    await broadcast_para_browsers(user_id, {"type": "presets_data", "data": presets})
            elif msg_type == "save_runas_from_agent":
                runas = data.get("data") or {}
                if isinstance(runas, dict):
                    db_save_user_json("user_runas", user_id, runas)
                    await broadcast_para_browsers(user_id, {"type": "runas_data", "data": runas})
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

    await ws.send_text(json.dumps({"type": "agent_status", "online": user_id in ws_agentes}))
    await ws.send_text(json.dumps({"type": "presets_data", "data": db_get_user_json("user_presets", user_id)}))
    await ws.send_text(json.dumps({"type": "runas_data", "data": db_get_user_json("user_runas", user_id)}))
    await ws.send_text(json.dumps({"type": "runas_catalogo", "data": obter_catalogo_runas()}))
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
                data_p = cmd.get("data", {})
                db_save_user_json("user_presets", user_id, data_p)
                if user_id in ws_agentes:
                    await ws_agentes[user_id].send_text(json.dumps({
                        "type": "sync_data",
                        "presets": data_p,
                        "runas_config": db_get_user_json("user_runas", user_id),
                    }))
                await ws.send_text(json.dumps({"type": "banner", "msg": "Presets salvos na sua conta."}))
                continue
            if cmd_type == "get_runas":
                await ws.send_text(json.dumps({"type": "runas_data", "data": db_get_user_json("user_runas", user_id)}))
                continue
            if cmd_type == "save_runas":
                data_r = cmd.get("data", {})
                db_save_user_json("user_runas", user_id, data_r)
                if user_id in ws_agentes:
                    await ws_agentes[user_id].send_text(json.dumps({
                        "type": "sync_data",
                        "presets": db_get_user_json("user_presets", user_id),
                        "runas_config": data_r,
                    }))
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
# FRONTEND COMPLETO
# ==============================
HTML_PAGE = r"""<!doctype html>
<html lang="pt-BR">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1, maximum-scale=1" />
  <title>LOL_Mobile</title>
  <style>
    :root {
      --bg: #090d12; --panel: #121821; --panel-2: #192230; --border: #2c3a4e;
      --gold: #c89b3c; --gold-bright: #f0e6d2; --blue: #0ac8b9;
      --danger: #b83232; --success: #22c55e; --text: #eef2f7; --muted: #93a4b8;
    }
    * { box-sizing: border-box; font-family: system-ui, -apple-system, sans-serif; user-select: none; }
    body {
      margin: 0 auto; padding: 12px; max-width: 540px;
      background: radial-gradient(circle at top, #15202e 0%, var(--bg) 65%);
      color: var(--text); min-height: 100vh;
    }
    .auth-card {
      margin: 60px auto 0; max-width: 380px; background: var(--panel);
      border: 1px solid var(--gold); border-radius: 16px; padding: 20px;
      box-shadow: 0 16px 40px rgba(0,0,0,0.65);
    }
    .auth-title { text-align: center; font-size: 1.25rem; font-weight: 900; color: var(--gold-bright); margin-bottom: 14px; }
    .auth-tabs { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; margin-bottom: 14px; }
    .auth-tab {
      padding: 9px; border-radius: 8px; border: 1px solid var(--border);
      background: var(--panel-2); color: var(--muted); font-weight: 700; cursor: pointer;
    }
    .auth-tab.active { border-color: var(--gold); color: var(--gold-bright); background: #222e40; }
    .field { margin-bottom: 10px; }
    .field label { display: block; font-size: 0.78rem; color: var(--muted); margin-bottom: 4px; font-weight: 700; }
    .pw-wrap { position: relative; display: flex; align-items: center; }
    .pw-wrap input { padding-right: 40px; }
    .pw-eye {
      position: absolute; right: 8px; background: none; border: none; color: var(--muted);
      cursor: pointer; font-size: 1rem; padding: 4px;
    }
    input[type="text"], input[type="password"] {
      width: 100%; padding: 10px 12px; border-radius: 9px;
      border: 1px solid var(--border); background: #0b1017; color: var(--text);
      font-size: 0.92rem; user-select: text;
    }
    .btn-primary {
      width: 100%; height: 44px; border-radius: 10px; border: 1px solid var(--gold-bright);
      background: linear-gradient(180deg, #1f6b75 0%, #0e3d44 100%);
      color: var(--gold-bright); font-weight: 800; font-size: 0.92rem; cursor: pointer;
      margin-top: 6px;
    }
    #auth-err { color: #fca5a5; font-size: 0.82rem; margin-top: 8px; text-align: center; min-height: 18px; }

    .topbar {
      position: relative; display: flex; justify-content: space-between; align-items: center;
      background: var(--panel); border: 1px solid var(--border);
      border-radius: 12px; padding: 10px 12px; margin-bottom: 10px;
    }
    .top-left, .top-right { display: flex; align-items: center; gap: 8px; }
    .btn-menu {
      width: 36px; height: 36px; border-radius: 9px;
      background: var(--panel-2); border: 1px solid var(--border);
      color: var(--gold-bright); font-size: 1.1rem; font-weight: 800; cursor: pointer;
    }
    .nav-drawer {
      display: none; position: absolute; top: 52px; left: 0; z-index: 40;
      min-width: 190px; background: var(--panel); border: 1px solid var(--gold);
      border-radius: 12px; padding: 6px; box-shadow: 0 12px 24px rgba(0,0,0,0.65);
    }
    .nav-drawer.open { display: flex; flex-direction: column; gap: 4px; }
    .nav-item {
      padding: 10px 12px; border-radius: 8px; border: none; background: transparent;
      color: var(--text); text-align: left; font-weight: 700; font-size: 0.88rem; cursor: pointer;
    }
    .nav-item.active { background: var(--panel-2); color: var(--gold-bright); border-left: 3px solid var(--gold); }
    .badge {
      font-size: 0.74rem; font-weight: 700; padding: 5px 9px; border-radius: 999px;
      background: var(--panel-2); border: 1px solid var(--gold); color: var(--gold-bright);
      cursor: pointer; display: inline-flex; align-items: center; gap: 6px;
    }
    .dot { width: 8px; height: 8px; border-radius: 50%; background: var(--danger); }
    .dot.on { background: var(--success); box-shadow: 0 0 8px var(--success); }
    #banner {
      background: rgba(10, 200, 185, 0.12); border: 1px solid rgba(10, 200, 185, 0.45);
      color: #a7f3d0; border-radius: 10px; padding: 9px 12px;
      font-size: 0.84rem; font-weight: 600; margin-bottom: 10px;
    }
    #match-status-banner {
      display: none; background: rgba(34, 197, 94, 0.14); border: 1px solid var(--success);
      color: #bbf7d0; border-radius: 10px; padding: 9px 12px;
      font-size: 0.84rem; font-weight: 700; margin-bottom: 10px;
    }
    #block-reason {
      display: none; background: rgba(184, 50, 50, 0.18); border: 1px solid #d9534f;
      color: #fecaca; border-radius: 10px; padding: 8px 12px;
      font-size: 0.82rem; font-weight: 600; margin-bottom: 10px;
    }
    .lobby-stage {
      background: linear-gradient(180deg, rgba(24,34,48,0.92) 0%, rgba(12,17,24,0.96) 100%);
      border: 1px solid var(--gold); border-radius: 16px; padding: 14px;
      box-shadow: 0 12px 28px rgba(0,0,0,0.55); margin-bottom: 12px;
    }
    .mode-header-row { display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; gap: 8px; }
    .mode-pill {
      font-size: 0.78rem; font-weight: 800; color: var(--gold-bright);
      background: #141d29; border: 1px solid #354761; border-radius: 8px; padding: 5px 10px; cursor: pointer;
    }
    .slots-wrap { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
    .slot-card { background: #0d1219; border: 1px solid #39485e; border-radius: 12px; overflow: hidden; display: flex; flex-direction: column; }
    .champ-box { position: relative; height: 120px; background: #16202c; cursor: pointer; border-bottom: 2px solid var(--gold); }
    .champ-box img { width: 100%; height: 100%; object-fit: cover; display: block; }
    .champ-label {
      position: absolute; left: 0; right: 0; bottom: 0; padding: 6px 8px;
      background: linear-gradient(transparent, rgba(0,0,0,0.9));
      font-weight: 800; font-size: 0.85rem; text-transform: uppercase; color: var(--gold-bright);
    }
    .role-btn {
      padding: 9px 8px; background: #131b26; border: none; border-bottom: 1px solid #253244;
      color: var(--text); font-weight: 700; font-size: 0.82rem; cursor: pointer;
      display: flex; align-items: center; justify-content: center; gap: 6px;
    }
    .role-prio { width: 8px; height: 8px; transform: rotate(45deg); background: var(--blue); box-shadow: 0 0 8px var(--blue); }
    .spells-row { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; padding: 8px 8px 6px; background: #0b0f15; }
    .spell-btn {
      background: #182231; border: 1px solid #35465e; border-radius: 8px; padding: 5px;
      display: flex; flex-direction: column; align-items: center; gap: 4px; cursor: pointer;
      color: var(--text); font-size: 0.68rem; font-weight: 600;
    }
    .spell-btn img { width: 28px; height: 28px; border-radius: 6px; border: 1px solid var(--gold); }
    .runes-strip {
      margin: 0 8px 8px; padding: 7px 8px; border-radius: 9px;
      background: #121b28; border: 1px solid #32435c;
      display: flex; align-items: center; gap: 8px; cursor: pointer;
    }
    .rune-emblem { position: relative; width: 32px; height: 32px; flex-shrink: 0; }
    .rune-emblem-main { width: 32px; height: 32px; border-radius: 50%; border: 1px solid var(--gold); object-fit: cover; }
    .rune-emblem-sub { position: absolute; right: -2px; bottom: -2px; width: 16px; height: 16px; border-radius: 50%; border: 1px solid var(--gold-bright); }
    .rune-strip-info { min-width: 0; flex: 1; }
    .rune-strip-title { font-size: 0.72rem; font-weight: 800; color: var(--gold-bright); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .rune-strip-sub { font-size: 0.65rem; color: var(--muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .draft-roster-box { background: #0d1219; border: 1px solid #26354a; border-radius: 12px; padding: 10px; display: flex; flex-direction: column; gap: 8px; }
    .draft-member-row { display: flex; align-items: center; justify-content: space-between; gap: 8px; background: #131b26; border: 1px solid #243347; border-radius: 9px; padding: 8px 10px; }
    .lane-chip {
      font-size: 0.68rem; font-weight: 800; padding: 4px 8px; border-radius: 6px;
      background: #1b2838; border: 1px solid var(--gold); color: var(--gold-bright);
    }
    .lane-chip.btn-lane { cursor: pointer; }
    .lane-chip.btn-lane:hover { background: #24364d; border-color: var(--gold-bright); }
    .queue-bar { margin-top: 14px; display: flex; align-items: center; gap: 10px; }
    .btn-x { width: 48px; height: 48px; border-radius: 50%; border: 2px solid var(--border); background: var(--panel-2); color: var(--text); font-weight: 900; font-size: 1.1rem; cursor: pointer; }
    .btn-main-queue {
      flex: 1; height: 48px; border-radius: 12px; border: 2px solid var(--gold-bright);
      background: linear-gradient(180deg, #1f6b75 0%, #0e3d44 100%);
      color: var(--gold-bright); font-weight: 900; font-size: 0.96rem; letter-spacing: 0.5px; cursor: pointer;
    }
    .btn-main-queue:disabled { opacity: 0.45; cursor: not-allowed; }
    .panel-box { background: var(--panel); border: 1px solid var(--border); border-radius: 14px; padding: 12px; margin-bottom: 12px; }
    .panel-title { font-size: 0.88rem; font-weight: 800; color: var(--gold-bright); margin-bottom: 8px; }
    .friend-row { display: flex; justify-content: space-between; align-items: center; padding: 8px; border-radius: 9px; background: #0e141c; border: 1px solid #222e40; margin-bottom: 6px; }
    .friend-actions { display: flex; gap: 6px; }
    .btn-sm { padding: 6px 10px; border-radius: 7px; border: 1px solid var(--gold); background: var(--panel-2); color: var(--gold-bright); font-size: 0.72rem; font-weight: 700; cursor: pointer; }
    .modal-bg {
      display: none; position: fixed; inset: 0; background: rgba(0,0,0,0.75);
      z-index: 100; align-items: center; justify-content: center; padding: 14px;
    }
    .modal-bg.open { display: flex; }
    .modal-card {
      width: 100%; max-width: 400px; max-height: 85vh; overflow-y: auto;
      background: var(--panel); border: 1px solid var(--gold); border-radius: 14px; padding: 14px;
    }
    .modal-grid { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; margin-top: 10px; }
    .opt-card { background: var(--panel-2); border: 1px solid var(--border); border-radius: 9px; padding: 8px; text-align: center; cursor: pointer; font-size: 0.76rem; font-weight: 700; color: var(--text); }
    .opt-card:hover { border-color: var(--gold); }
    .opt-card img { width: 42px; height: 42px; border-radius: 8px; display: block; margin: 0 auto 4px; object-fit: cover; }
    .chat-box { height: 220px; overflow-y: auto; background: #090d12; border: 1px solid var(--border); border-radius: 9px; padding: 8px; margin: 8px 0; display: flex; flex-direction: column; gap: 6px; }
    .msg-item { max-width: 82%; padding: 6px 9px; border-radius: 8px; font-size: 0.82rem; background: #1d283a; align-self: flex-start; }
    .msg-item.me { background: #164e63; align-self: flex-end; }
    .rune-row { display: flex; gap: 6px; flex-wrap: wrap; margin: 6px 0; }
    .rune-chip { width: 38px; height: 38px; border-radius: 50%; border: 2px solid #2b3b52; background: #0b0f15; padding: 2px; cursor: pointer; }
    .rune-chip.sel { border-color: var(--gold-bright); box-shadow: 0 0 8px var(--gold); }
    .rune-chip img { width: 100%; height: 100%; border-radius: 50%; }

    /* CHAMP SELECT */
    .cs-teams-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-bottom: 10px; }
    .cs-team-col { background: #0e141c; border: 1px solid #222e40; border-radius: 10px; padding: 8px; display: flex; flex-direction: column; gap: 6px; }
    .cs-team-header { font-size: 0.72rem; font-weight: 800; color: var(--muted); text-transform: uppercase; margin-bottom: 2px; }
    .cs-player-slot {
      display: flex; align-items: center; gap: 7px; padding: 5px 6px;
      border-radius: 8px; background: #131b26; border: 1px solid #243347;
    }
    .cs-player-slot.me { border-color: var(--gold); background: #192434; }
    .cs-player-slot.picking { border-color: var(--blue); box-shadow: 0 0 8px rgba(10, 200, 185, 0.35); }
    .cs-avatar {
      width: 32px; height: 32px; border-radius: 7px; border: 1px solid var(--border);
      background: #0b1017; object-fit: cover; flex-shrink: 0;
      display: flex; align-items: center; justify-content: center;
      font-size: 0.68rem; font-weight: 800; color: var(--gold-bright);
    }
    .cs-player-meta { min-width: 0; flex: 1; }
    .cs-champ-name { font-size: 0.76rem; font-weight: 800; color: var(--text); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .cs-sub { font-size: 0.65rem; color: var(--muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .cs-bans-wrap { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; margin-bottom: 10px; }
    .cs-ban-box { background: #0e141c; border: 1px solid #222e40; border-radius: 9px; padding: 7px 8px; }
    .cs-ban-list { display: flex; gap: 4px; flex-wrap: wrap; margin-top: 5px; }
    .cs-ban-chip {
      width: 28px; height: 28px; border-radius: 6px; border: 1px solid #475569;
      background: #141c28; overflow: hidden; display: flex; align-items: center; justify-content: center;
      font-size: 0.62rem; font-weight: 800; color: var(--muted);
    }
    .cs-ban-chip.done { border-color: var(--danger); }
    .cs-ban-chip img { width: 100%; height: 100%; object-fit: cover; }
    .cs-action-bar { border-top: 1px solid var(--border); padding-top: 10px; margin-top: 10px; }
  </style>
</head>
<body>

  <!-- TELA DE LOGIN / CADASTRO -->
  <div id="auth-screen" class="auth-card">
    <div class="auth-title">LOL Remote · PadulaTech</div>
    <div class="auth-tabs">
      <button id="tab-login" class="auth-tab active" onclick="setAuthMode('login')">Entrar</button>
      <button id="tab-register" class="auth-tab" onclick="setAuthMode('register')">Criar Conta</button>
    </div>
    <div class="field">
      <label>Usuário</label>
      <input id="auth-user" type="text" placeholder="" autocomplete="username" />
    </div>
    <div class="field">
      <label>PIN / Senha</label>
      <div class="pw-wrap">
        <input id="auth-pin" type="password" placeholder="4 a 32 caracteres" autocomplete="current-password" />
        <button type="button" class="pw-eye" onclick="togglePw('auth-pin')">👁️</button>
      </div>
    </div>
    <div id="field-confirm" class="field" style="display:none;">
      <label>Confirmar Senha</label>
      <div class="pw-wrap">
        <input id="auth-pin2" type="password" placeholder="Repita a senha" autocomplete="new-password" />
        <button type="button" class="pw-eye" onclick="togglePw('auth-pin2')">👁️</button>
      </div>
    </div>
    <button id="auth-submit" class="btn-primary" onclick="enviarAuth()">Entrar</button>
    <div id="auth-err"></div>
  </div>

  <!-- APP PRINCIPAL -->
  <div id="app-screen" style="display:none;">
    <div class="topbar">
      <div class="top-left">
        <button class="btn-menu" onclick="toggleMenu()">☰</button>
        <strong style="color:var(--gold-bright);">LOL_Mobile</strong>
      </div>
      <div class="top-right">
        <div class="badge" onclick="logout()" title="Clique para sair">
          <span id="agent-dot" class="dot"></span>
          <span id="agent-text">Agente Off</span>
        </div>
      </div>
      <div id="nav-drawer" class="nav-drawer">
        <button class="nav-item active" onclick="switchView('lobby', this)">Lobby</button>
        <button class="nav-item" onclick="switchView('social', this)">Social</button>
        <button class="nav-item" onclick="switchView('config', this)">Configurações</button>
        <button class="nav-item" style="color:#fca5a5;" onclick="logout()">Sair da conta</button>
      </div>
    </div>

    <div id="banner">Conectado ao servidor. Aguardando agente do PC...</div>
    <div id="match-status-banner"></div>
    <div id="block-reason"></div>

    <!-- PAINEL CHAMP SELECT (BAN & PICK) -->
    <div id="champ-select-box" class="panel-box" style="display:none; border-color:var(--gold);">
      <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
        <div id="cs-title" class="panel-title" style="margin:0;">Seleção de Campeões</div>
        <span id="cs-timer" style="font-size:0.78rem; font-weight:800; color:var(--blue);"></span>
      </div>

      <div id="cs-bans" class="cs-bans-wrap"></div>
      <div id="cs-teams" class="cs-teams-grid"></div>

      <div id="cs-action-bar" class="cs-action-bar" style="display:none;">
        <div id="cs-action-label" style="font-size:0.8rem; font-weight:800; color:var(--gold-bright); margin-bottom:6px;"></div>
        <div style="display:flex; gap:6px; align-items:center;">
          <input id="cs-champ-input" type="text" placeholder="Preset ou ID (ex: lux ou 99)" style="flex:1;" />
          <button type="button" class="btn-sm" style="padding:10px;" onclick="openChampSelectPicker()">Lista</button>
          <button id="cs-btn-confirm" type="button" class="btn-sm" style="padding:10px 12px; border-color:var(--success);" onclick="confirmarAcaoChampSelect()">Confirmar</button>
        </div>
      </div>

      <div id="cs-loadout-bar" class="cs-action-bar" style="display:none;"></div>
    </div>

    <!-- CONVITES RECEBIDOS -->
    <div id="invites-box" class="panel-box" style="display:none; border-color:var(--blue);">
      <div class="panel-title">Convites Recebidos</div>
      <div id="invites-list"></div>
    </div>

    <!-- VIEW LOBBY -->
    <div id="view-lobby">
      <div class="lobby-stage">
        <div class="mode-header-row">
          <span style="font-size:0.78rem; color:var(--muted); font-weight:700;">MODO DE JOGO</span>
          <button id="mode-pill" class="mode-pill" onclick="openModeModal()">Jogo Dinâmico ▾</button>
        </div>

        <div id="slots-container" class="slots-wrap"></div>
        <div id="draft-container" class="draft-roster-box" style="display:none;"></div>
        <div id="draft-controls-box" style="display:none; margin-top:10px;"></div>

        <div class="queue-bar">
          <button id="btn-cancel-queue" class="btn-x" title="Cancelar fila" onclick="sendCmd({type:'fila_sair'})">✕</button>
          <button id="btn-main-queue" class="btn-main-queue" onclick="cliqueBotaoFila()">ENCONTRAR PARTIDA</button>
        </div>
      </div>

      <div id="colegas-box" class="panel-box" style="display:none;">
        <div class="panel-title">Colegas no grupo</div>
        <div id="colegas-list"></div>
      </div>
    </div>

    <!-- VIEW SOCIAL -->
    <div id="view-social" style="display:none;">
      <div class="panel-box">
        <div class="panel-title">Amigos Online</div>
        <div id="friends-list"><div style="color:var(--muted); font-size:0.84rem;">Nenhum amigo online ou cliente fechado.</div></div>
      </div>
    </div>

    <!-- VIEW CONFIG -->
    <div id="view-config" style="display:none;">
      <div class="panel-box">
        <div class="panel-title">Configurar Campeão (Slot 0)</div>
        <p style="font-size:0.82rem; color:var(--muted); margin:0 0 10px;">
          Salva automaticamente o championId, skinId e spells do Slot 0 atual direto na sua conta.
        </p>
        <button class="btn-primary" onclick="sendCmd({type:'config_campeao_slot0'})">Salvar Slot 0 na minha conta</button>
      </div>
      <div class="panel-box">
        <div class="panel-title">Aceite de Partida</div>
        <button class="btn-sm" onclick="sendCmd({type:'auto_accept', enabled:true})">Automático</button>
        <button class="btn-sm" style="margin-left:6px;" onclick="sendCmd({type:'auto_accept', enabled:false})">Manual</button>
      </div>
    </div>
  </div>

  <!-- MODAIS -->
  <div id="modal-picker" class="modal-bg" onclick="if(event.target===this) closeModal('modal-picker')">
    <div class="modal-card">
      <div id="picker-title" class="panel-title">Selecionar</div>
      <input id="picker-search" type="text" placeholder="🔍 Procurar campeão..." oninput="filtrarChamps(this.value)" style="display:none; margin-bottom:8px;" />
      <div id="picker-grid" class="modal-grid"></div>
    </div>
  </div>

  <div id="modal-queue-mode" class="modal-bg" onclick="if(event.target===this) closeModal('modal-queue-mode')">
    <div class="modal-card">
      <div class="panel-title">Como aceitar a partida?</div>
      <button class="btn-primary" onclick="iniciarFilaComModo(true)">Aceitar Automático</button>
      <button class="btn-primary" style="background:var(--panel-2); margin-top:8px;" onclick="iniciarFilaComModo(false)">Aceitar Manual</button>
    </div>
  </div>

  <div id="modal-ready" class="modal-bg">
    <div class="modal-card" style="text-align:center;">
      <div class="panel-title" style="font-size:1.1rem;">PARTIDA ENCONTRADA!</div>
      <button class="btn-primary" onclick="sendCmd({type:'ready_check', action:'accept'}); closeModal('modal-ready')">ACEITAR</button>
      <button class="btn-primary" style="background:var(--danger); margin-top:8px;" onclick="sendCmd({type:'ready_check', action:'decline'}); closeModal('modal-ready')">RECUSAR</button>
    </div>
  </div>

  <div id="modal-chat" class="modal-bg" onclick="if(event.target===this) fecharChat()">
    <div class="modal-card">
      <div id="chat-title" class="panel-title">Chat</div>
      <div id="chat-box" class="chat-box"></div>
      <div style="display:flex; gap:6px;">
        <input id="chat-input" type="text" placeholder="Digite sua mensagem..." />
        <button class="btn-sm" onclick="enviarMsgChat()">Enviar</button>
      </div>
    </div>
  </div>

  <div id="modal-runas" class="modal-bg" onclick="if(event.target===this) closeModal('modal-runas')">
    <div class="modal-card">
      <div id="runas-title" class="panel-title">Configurar Runas</div>
      <div id="runas-body"></div>
      <button class="btn-primary" onclick="salvarRunasModal()">Salvar e Aplicar no LoL</button>
    </div>
  </div>

  <script>
    const DDRAGON = "https://ddragon.leagueoflegends.com/cdn/15.24.1";
    const SPELLS = {
      4:  { name: "Flash", img: "SummonerFlash" },
      12: { name: "TP", img: "SummonerTeleport" },
      3:  { name: "Exaustão", img: "SummonerExhaust" },
      14: { name: "Incendiar", img: "SummonerDot" },
      11: { name: "Golpear", img: "SummonerSmite" },
      7:  { name: "Cura", img: "SummonerHeal" },
      21: { name: "Barreira", img: "SummonerBarrier" },
      6:  { name: "Fantasma", img: "SummonerHaste" },
      1:  { name: "Purificar", img: "SummonerBoost" },
    };
    const POSICOES = ["TOP", "JUNGLE", "MIDDLE", "BOTTOM", "UTILITY"];

    let authMode = "login";
    let token = localStorage.getItem("lol_token") || "";
    let ws = null;
    let state = {
      lobby_ativo: false, is_leader: true, modo_jogo: "dinamico",
      modos_disponiveis: [], slots: [], priority_positions: [],
      colegas: [], amigos_online: [], conflitos: [], elenco_time: [],
      convites_recebidos: [], em_partida: false, gameflow_phase: "None",
      mostrar_btn_pronto: true, champ_select: null
    };
    let presets = {};
    let runasConfig = {};
    let runasCatalogo = { styles: [], perkInfo: {}, fragmentRows: [] };
    let chatAtivo = null;
    let chatTimer = null;
    let runaEditando = null;
    let slotPickerAtual = 0;
    let pickerModo = "slot";
    let draftLaneIndiceEditando = 0;
    let csLoadoutModo = false;
    let csRotaAtual = "";

    function togglePw(id) {
      const el = document.getElementById(id);
      el.type = el.type === "password" ? "text" : "password";
    }

    function setAuthMode(mode) {
      authMode = mode;
      document.getElementById("tab-login").classList.toggle("active", mode === "login");
      document.getElementById("tab-register").classList.toggle("active", mode === "register");
      document.getElementById("field-confirm").style.display = mode === "register" ? "block" : "none";
      document.getElementById("auth-submit").textContent = mode === "register" ? "Criar Conta" : "Entrar";
      document.getElementById("auth-err").textContent = "";
    }

    async function enviarAuth() {
      const username = document.getElementById("auth-user").value.trim();
      const pin = document.getElementById("auth-pin").value.trim();
      const pin2 = document.getElementById("auth-pin2").value.trim();
      const err = document.getElementById("auth-err");
      err.textContent = "";
      if (authMode === "register" && pin !== pin2) {
        err.textContent = "As senhas não coincidem.";
        return;
      }
      const ep = authMode === "register" ? "/api/auth/register" : "/api/auth/login";
      const r = await fetch(ep, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ username, pin }) });
      const data = await r.json();
      if (!r.ok) { err.textContent = data.detail || "Erro ao autenticar."; return; }
      token = data.token;
      localStorage.setItem("lol_token", token);
      iniciarApp();
    }

    function logout() {
      localStorage.removeItem("lol_token");
      token = "";
      if (ws) ws.close();
      document.getElementById("app-screen").style.display = "none";
      document.getElementById("auth-screen").style.display = "block";
    }

    function iniciarApp() {
      document.getElementById("auth-screen").style.display = "none";
      document.getElementById("app-screen").style.display = "block";
      conectarWS();
    }

    function conectarWS() {
      const proto = location.protocol === "https:" ? "wss:" : "ws:";
      ws = new WebSocket(`${proto}//${location.host}/ws/browser?token=${encodeURIComponent(token)}`);
      ws.onmessage = (ev) => {
        const msg = JSON.parse(ev.data);
        if (msg.type === "agent_status") {
          document.getElementById("agent-dot").classList.toggle("on", !!msg.online);
          document.getElementById("agent-text").textContent = msg.online ? "Agente On" : "Agente Off";
        } else if (msg.type === "banner") {
          document.getElementById("banner").textContent = msg.msg;
        } else if (msg.type === "presets_data") {
          presets = msg.data || {};
          renderLobby();
        } else if (msg.type === "runas_data") {
          runasConfig = msg.data || {};
          renderLobby();
        } else if (msg.type === "runas_catalogo") {
          runasCatalogo = msg.data || runasCatalogo;
          renderLobby();
        } else if (msg.type === "state") {
          state = msg.payload || state;
          renderLobby();
          renderSocial();
          if (state.ready_popup_active) document.getElementById("modal-ready").classList.add("open");
          else closeModal("modal-ready");
        } else if (msg.type === "chat_history" && chatAtivo) {
          const box = document.getElementById("chat-box");
          box.innerHTML = (msg.mensagens || []).map(m => `<div class="msg-item ${m.de_mim ? 'me' : ''}">${m.body}</div>`).join("");
          box.scrollTop = box.scrollHeight;
        }
      };
      ws.onclose = () => {
        if (token) setTimeout(conectarWS, 3000);
      };
    }

    function sendCmd(obj) {
      if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(obj));
    }

    function toggleMenu() { document.getElementById("nav-drawer").classList.toggle("open"); }
    function switchView(v, btn) {
      document.getElementById("nav-drawer").classList.remove("open");
      document.querySelectorAll(".nav-item").forEach(b => b.classList.remove("active"));
      if (btn) btn.classList.add("active");
      document.getElementById("view-lobby").style.display = v === "lobby" ? "block" : "none";
      document.getElementById("view-social").style.display = v === "social" ? "block" : "none";
      document.getElementById("view-config").style.display = v === "config" ? "block" : "none";
    }
    function closeModal(id) { document.getElementById(id).classList.remove("open"); }

    function nomeChampPorId(cid) {
      const k = Object.keys(presets).find(n => (presets[n] || {}).championId === cid);
      return k ? k.toUpperCase() : (cid > 0 ? `ID ${cid}` : "VAZIO");
    }

    function formatarNomeDDragon(nome) {
      if (!nome || nome.startsWith("ID ") || nome === "VAZIO") return "";
      const key = nome.toLowerCase().replace(/[^a-z0-9]/g, "");
      if (key === "locke") return "";
      const mapa = {
        aurelionsol: "AurelionSol",
        belveth: "Belveth",
        bardo: "Bard",
        chogath: "Chogath",
        drmundo: "DrMundo",
        jarvaniv: "JarvanIV",
        kaisa: "Kaisa",
        khazix: "Khazix",
        kogmaw: "KogMaw",
        ksante: "KSante",
        leesin: "LeeSin",
        masteryi: "MasterYi",
        missfortune: "MissFortune",
        nunu: "Nunu",
        nunuwillump: "Nunu",
        reksai: "RekSai",
        renataglasc: "Renata",
        tahmkench: "TahmKench",
        twistedfate: "TwistedFate",
        velkoz: "Velkoz",
        wukong: "MonkeyKing",
        xinzhao: "XinZhao",
      };
      if (mapa[key]) return mapa[key];
      return key.charAt(0).toUpperCase() + key.slice(1);
    }

    function avatarChampHtml(cid, tamanhoPx = 32) {
      const cname = nomeChampPorId(cid || 0);
      const imgName = formatarNomeDDragon(cname);
      const iniciais = cname === "VAZIO"
        ? "·"
        : (cname.replace(/[^A-Z0-9]/gi, "").slice(0, 2).toUpperCase() || "?");
      if (imgName) {
        return `<img class="cs-avatar" style="width:${tamanhoPx}px;height:${tamanhoPx}px;" src="${DDRAGON}/img/champion/${imgName}.png" onerror="this.outerHTML='<div class=\\'cs-avatar\\' style=\\'width:${tamanhoPx}px;height:${tamanhoPx}px;\\'>${iniciais}</div>';" />`;
      }
      return `<div class="cs-avatar" style="width:${tamanhoPx}px;height:${tamanhoPx}px;">${iniciais}</div>`;
    }

    function resolverChampionIdInput(valor) {
      const limpo = (valor || "").trim().toLowerCase();
      if (!limpo) return 0;
      if (/^\d+$/.test(limpo)) return Number(limpo);
      if (presets[limpo] && Number(presets[limpo].championId) > 0) {
        return Number(presets[limpo].championId);
      }
      const matchKey = Object.keys(presets).find(k => k.toLowerCase() === limpo);
      return matchKey ? Number((presets[matchKey] || {}).championId || 0) : 0;
    }

    function confirmarAcaoChampSelect() {
      const cs = state.champ_select;
      if (!cs || !cs.acaoAtual) return;
      const inp = document.getElementById("cs-champ-input");
      const cid = resolverChampionIdInput(inp ? inp.value : "");
      sendCmd({
        type: "champ_select_acao",
        action_id: cs.acaoAtual.id,
        champion_id: cid,
        complete: true,
      });
    }

    function renderChampSelect() {
      const box = document.getElementById("champ-select-box");
      const cs = state.champ_select;
      if (!box) return;

      if (!state.em_partida || !cs || state.gameflow_phase !== "ChampSelect") {
        box.style.display = "none";
        return;
      }

      box.style.display = "block";
      document.getElementById("cs-title").textContent = `Seleção · ${cs.phase || "ChampSelect"}`;
      document.getElementById("cs-timer").textContent = `${cs.timeLeftSec ?? 0}s`;

      const renderBanBox = (titulo, listaBans) => {
        const slots = [0, 1, 2, 3, 4].map(i => {
          const b = (listaBans || [])[i];
          if (!b || !b.championId) {
            return `<div class="cs-ban-chip">—</div>`;
          }
          const cname = nomeChampPorId(b.championId);
          const imgName = formatarNomeDDragon(cname);
          const cls = b.completed ? "cs-ban-chip done" : "cs-ban-chip";
          if (imgName) {
            return `<div class="${cls}" title="${cname}"><img src="${DDRAGON}/img/champion/${imgName}.png" onerror="this.style.display='none'" /></div>`;
          }
          return `<div class="${cls}" title="${cname}">${cname.slice(0, 3)}</div>`;
        }).join("");
        return `<div class="cs-ban-box">
          <div class="cs-team-header">${titulo}</div>
          <div class="cs-ban-list">${slots}</div>
        </div>`;
      };

      document.getElementById("cs-bans").innerHTML =
        renderBanBox("Bans Aliados", cs.bansAliados) +
        renderBanBox("Bans Inimigos", cs.bansInimigos);

      const renderTime = (titulo, lista) => `
        <div class="cs-team-col">
          <div class="cs-team-header">${titulo}</div>
          ${(lista || []).map(m => {
            const cname = nomeChampPorId(m.championId || 0);
            const statusTxt = m.lockedIn
              ? "Travado"
              : (m.isPicking ? "Escolhendo..." : (m.championId > 0 ? "Destaque" : "Aguardando"));
            const rotaTxt = m.assignedPosition ? `${m.assignedPosition} · ` : "";
            const classes = ["cs-player-slot"];
            if (m.eh_voce) classes.push("me");
            if (m.isPicking) classes.push("picking");
            return `
              <div class="${classes.join(" ")}">
                ${avatarChampHtml(m.championId || 0, 32)}
                <div class="cs-player-meta">
                  <div class="cs-champ-name">${m.eh_voce ? '★ ' : ''}${cname}</div>
                  <div class="cs-sub">${rotaTxt}${statusTxt}</div>
                </div>
              </div>`;
          }).join("")}
        </div>`;

      document.getElementById("cs-teams").innerHTML =
        renderTime("Seu Time", cs.myTeam) +
        renderTime("Time Inimigo", cs.theirTeam);

      const actionBar = document.getElementById("cs-action-bar");
      if (cs.acaoAtual) {
        actionBar.style.display = "block";
        const ehBan = cs.acaoAtual.type === "ban";
        document.getElementById("cs-action-label").textContent =
          ehBan ? "SUA VEZ DE BANIR CAMPEÃO" : "SUA VEZ DE ESCOLHER CAMPEÃO";
        const btnConf = document.getElementById("cs-btn-confirm");
        if (btnConf) btnConf.textContent = ehBan ? "Banir" : "Escolher";
        const inp = document.getElementById("cs-champ-input");
        if (inp && !inp.value && cs.acaoAtual.championId > 0) {
          inp.value = nomeChampPorId(cs.acaoAtual.championId).toLowerCase();
        }
      } else {
        actionBar.style.display = "none";
      }

      const loadoutBar = document.getElementById("cs-loadout-bar");
      const permiteLoadoutDraft =
        state.modo_jogo !== "dinamico" && state.modo_jogo !== "aram_desordem";

      if (loadoutBar) {
        if (!permiteLoadoutDraft) {
          loadoutBar.style.display = "none";
          loadoutBar.innerHTML = "";
        } else {
          const eu = (cs.myTeam || []).find(m => m && m.eh_voce) || {};
          csRotaAtual = (eu.assignedPosition || "").toUpperCase();
          const spIds = Array.isArray(cs.mySpells) && cs.mySpells.length >= 2
            ? cs.mySpells
            : [((state.slots && state.slots[0]) || {}).spell1 || 4, ((state.slots && state.slots[0]) || {}).spell2 || 12];
          const sp1 = SPELLS[spIds[0]] || SPELLS[4];
          const sp2 = SPELLS[spIds[1]] || SPELLS[12];
          const rCfg = runasConfig["slot_0"] || {};
          const pInfo = (runasCatalogo.perkInfo || {})[(rCfg.selectedPerkIds || [])[0]] || {};
          const sStyle = (runasCatalogo.styles || []).find(st => st.id === rCfg.subStyleId) || {};

          loadoutBar.style.display = "block";
          loadoutBar.innerHTML = `
            <div style="font-size:0.74rem;font-weight:800;color:var(--muted);margin-bottom:6px;">
              FEITIÇOS E RUNAS (PICK)${csRotaAtual ? ` · ${csRotaAtual}` : ""}
            </div>
            <div class="spells-row" style="padding:0;background:transparent;">
              <button type="button" class="spell-btn" onclick="openSpellPicker(0, 1, '${csRotaAtual}', true)">
                <img src="${DDRAGON}/img/spell/${sp1.img}.png" />${sp1.name}
              </button>
              <button type="button" class="spell-btn" onclick="openSpellPicker(0, 2, '${csRotaAtual}', true)">
                <img src="${DDRAGON}/img/spell/${sp2.img}.png" />${sp2.name}
              </button>
            </div>
            <div class="runes-strip" style="margin:8px 0 0;" onclick="openRunasModal(0, true)">
              <div class="rune-emblem">
                <img class="rune-emblem-main" src="${pInfo.icon || ''}" onerror="this.style.opacity=0" />
                <img class="rune-emblem-sub" src="${sStyle.icon || ''}" onerror="this.style.opacity=0" />
              </div>
              <div class="rune-strip-info">
                <div class="rune-strip-title">${rCfg.nome || 'Runa Slot 1'}</div>
                <div class="rune-strip-sub">${pInfo.name || 'Configurar no Pick'}</div>
              </div>
            </div>`;
        }
      }
    }

    function obterLanesAtuaisDraft() {
      const eu = (state.elenco_time || []).find(m => m && m.eh_voce) || {};
      const lanes = Array.isArray(eu.lanes) ? eu.lanes.filter(l => POSICOES.includes(l)) : [];
      const prim = lanes[0] || "BOTTOM";
      const sec = (lanes[1] && lanes[1] !== prim)
        ? lanes[1]
        : (prim !== "UTILITY" ? "UTILITY" : "BOTTOM");
      return [prim, sec];
    }

    function openDraftLanePicker(laneIdx) {
      draftLaneIndiceEditando = laneIdx === 1 ? 1 : 0;
      const [primAtual, secAtual] = obterLanesAtuaisDraft();
      const prios = state.priority_positions || [];
      document.getElementById("picker-search").style.display = "none";
      document.getElementById("picker-title").textContent =
        draftLaneIndiceEditando === 0 ? "Rota Primária" : "Rota Secundária";

      document.getElementById("picker-grid").innerHTML = POSICOES.map(r => {
        const ehPrio = prios.includes(r);
        let novaPrim = primAtual;
        let novaSec = secAtual;
        if (draftLaneIndiceEditando === 0) {
          novaPrim = r;
          if (novaSec === novaPrim) {
            novaSec = primAtual && primAtual !== novaPrim
              ? primAtual
              : (POSICOES.find(x => x !== novaPrim) || "UTILITY");
          }
        } else {
          novaSec = r;
          if (novaSec === novaPrim) {
            novaPrim = secAtual && secAtual !== novaSec
              ? secAtual
              : (POSICOES.find(x => x !== novaSec) || "BOTTOM");
          }
        }
        return `<div class="opt-card" style="display:flex;align-items:center;justify-content:center;gap:6px;${ehPrio ? 'border-color:var(--blue);' : ''}" onclick="sendCmd({type:'trocar_rota_draft', primary:'${novaPrim}', secondary:'${novaSec}'}); closeModal('modal-picker')">
          ${ehPrio ? '<span class="role-prio" style="flex-shrink:0;"></span>' : ''}${r}
        </div>`;
      }).join("");
      document.getElementById("modal-picker").classList.add("open");
    }

    function renderLobby() {
      const matchBanner = document.getElementById("match-status-banner");
      if (state.em_partida) {
        const faseTxt = state.gameflow_phase && state.gameflow_phase !== "None"
          ? ` (${state.gameflow_phase})`
          : "";
        matchBanner.style.display = "block";
        matchBanner.textContent = `Partida em andamento${faseTxt}`;
      } else {
        matchBanner.style.display = "none";
        matchBanner.textContent = "";
      }

      renderChampSelect();

      const lobbyStage = document.querySelector(".lobby-stage");
      const cBox = document.getElementById("colegas-box");
      if (state.em_partida) {
        if (lobbyStage) lobbyStage.style.display = "none";
        if (cBox) cBox.style.display = "none";
        return;
      } else {
        if (lobbyStage) lobbyStage.style.display = "block";
      }

      const invBox = document.getElementById("invites-box");
      const convites = state.convites_recebidos || [];
      if (convites.length) {
        invBox.style.display = "block";
        document.getElementById("invites-list").innerHTML = convites.map(inv => `
          <div class="friend-row">
            <div>
              <strong>${inv.fromSummonerName || "Convite"}</strong>
              <div style="font-size:0.7rem;color:var(--muted);">${inv.gameMode || "Lobby"}</div>
            </div>
            <div class="friend-actions">
              <button class="btn-sm" style="border-color:var(--success);" onclick='sendCmd({type:"invite_action", invitationId:${JSON.stringify(inv.invitationId)}, action:"accept"})'>Aceitar</button>
              <button class="btn-sm" style="border-color:var(--danger);" onclick='sendCmd({type:"invite_action", invitationId:${JSON.stringify(inv.invitationId)}, action:"decline"})'>Recusar</button>
            </div>
          </div>`).join("");
      } else {
        invBox.style.display = "none";
      }

      const modos = state.modos_disponiveis || [];
      const mObj = modos.find(m => m.key === state.modo_jogo);
      document.getElementById("mode-pill").textContent = (mObj ? mObj.label : "Jogo Dinâmico") + " ▾";

      const br = document.getElementById("block-reason");
      if (state.conflitos && state.conflitos.length) {
        br.style.display = "block";
        br.textContent = state.conflitos.join(" • ");
      } else {
        br.style.display = "none";
      }

      const btnQ = document.getElementById("btn-main-queue");
      const btnCancel = document.getElementById("btn-cancel-queue");
      const esconderProntoMembroDinamico = state.modo_jogo === "dinamico" && !state.is_leader;
      const mostrarPronto = typeof state.mostrar_btn_pronto === "boolean"
        ? state.mostrar_btn_pronto
        : !esconderProntoMembroDinamico;

      if (!state.is_leader && !mostrarPronto) {
        btnQ.style.display = "none";
        if (btnCancel) btnCancel.style.display = "none";
      } else {
        btnQ.style.display = "block";
        if (btnCancel) btnCancel.style.display = state.is_leader ? "inline-flex" : "none";
        btnQ.textContent = state.is_leader ? "ENCONTRAR PARTIDA" : "PRONTO";
        btnQ.disabled = !!state.acao_bloqueada;
      }

      const slotsEl = document.getElementById("slots-container");
      const draftEl = document.getElementById("draft-container");
      const draftCtrlEl = document.getElementById("draft-controls-box");

      if (state.modo_jogo !== "dinamico" && state.lobby_ativo) {
        slotsEl.style.display = "none";
        draftEl.style.display = "flex";
        draftEl.innerHTML = (state.elenco_time || []).map(m => {
          const lanesHtml = m.eh_voce
            ? `<span class="lane-chip btn-lane" title="Alterar rota primária" onclick="openDraftLanePicker(0)">${(m.lanes && m.lanes[0]) || "BOTTOM"} ▾</span>
               <span class="lane-chip btn-lane" title="Alterar rota secundária" onclick="openDraftLanePicker(1)">${(m.lanes && m.lanes[1]) || "UTILITY"} ▾</span>`
            : (m.lanes || []).map(l => `<span class="lane-chip">${l}</span>`).join(" ");
          return `
          <div class="draft-member-row">
            <div><strong>${m.nome}</strong> ${m.eh_voce ? '(Você)' : ''} ${m.is_leader ? '👑' : ''}</div>
            <div style="display:flex;gap:4px;flex-wrap:wrap;">${lanesHtml}</div>
          </div>`;
        }).join("");

        const [primDraft] = obterLanesAtuaisDraft();
        const slotRef = (state.slots && state.slots[0]) || {};
        const sp1Id = slotRef.spell1 || 4;
        const sp2Id = slotRef.spell2 || 12;
        const sp1 = SPELLS[sp1Id] || SPELLS[4];
        const sp2 = SPELLS[sp2Id] || SPELLS[12];
        const rCfg = runasConfig["slot_0"] || {};
        const pInfo = (runasCatalogo.perkInfo || {})[(rCfg.selectedPerkIds || [])[0]] || {};
        const sStyle = (runasCatalogo.styles || []).find(st => st.id === rCfg.subStyleId) || {};

        draftCtrlEl.style.display = "block";
        draftCtrlEl.innerHTML = `
          <div class="spells-row" style="border-radius:10px;border:1px solid #26354a;">
            <button type="button" class="spell-btn" onclick="openSpellPicker(0, 1, '${primDraft}')">
              <img src="${DDRAGON}/img/spell/${sp1.img}.png" />${sp1.name}
            </button>
            <button type="button" class="spell-btn" onclick="openSpellPicker(0, 2, '${primDraft}')">
              <img src="${DDRAGON}/img/spell/${sp2.img}.png" />${sp2.name}
            </button>
          </div>
          <div class="runes-strip" style="margin:8px 0 0;" onclick="openRunasModal(0)">
            <div class="rune-emblem">
              <img class="rune-emblem-main" src="${pInfo.icon || ''}" onerror="this.style.opacity=0" />
              <img class="rune-emblem-sub" src="${sStyle.icon || ''}" onerror="this.style.opacity=0" />
            </div>
            <div class="rune-strip-info">
              <div class="rune-strip-title">${rCfg.nome || 'Runa Slot 1'}</div>
              <div class="rune-strip-sub">${pInfo.name || 'Configurar'}</div>
            </div>
          </div>`;
      } else {
        slotsEl.style.display = "grid";
        draftEl.style.display = "none";
        if (draftCtrlEl) {
          draftCtrlEl.style.display = "none";
          draftCtrlEl.innerHTML = "";
        }
        const slots = state.slots && state.slots.length ? state.slots : [{championId:0,positionPreference:"MIDDLE",spell1:4,spell2:12},{championId:0,positionPreference:"TOP",spell1:4,spell2:12}];
        slotsEl.innerHTML = slots.slice(0, 2).map((s, idx) => {
          const cid = s.championId || 0;
          const cname = nomeChampPorId(cid);
          const imgName = formatarNomeDDragon(cname);
          const rota = (s.positionPreference || "TOP").toUpperCase();
          const ehPrio = (state.priority_positions || []).includes(rota);
          const sp1 = SPELLS[s.spell1 || 4] || SPELLS[4];
          const sp2 = SPELLS[s.spell2 || 12] || SPELLS[12];
          const rCfg = runasConfig[`slot_${idx}`] || {};
          const pInfo = (runasCatalogo.perkInfo || {})[(rCfg.selectedPerkIds || [])[0]] || {};
          const sStyle = (runasCatalogo.styles || []).find(st => st.id === rCfg.subStyleId) || {};
          return `
            <div class="slot-card">
              <div class="champ-box" onclick="openChampPicker(${idx})">
                <img src="${imgName ? 'https://ddragon.leagueoflegends.com/cdn/img/champion/splash/'+imgName+'_0.jpg' : ''}" onerror="this.style.opacity=0" />
                <div class="champ-label">${cname}</div>
              </div>
              <button class="role-btn" onclick="openRolePicker(${idx})">
                ${ehPrio ? '<span class="role-prio"></span>' : ''}${rota}
              </button>
              <div class="spells-row">
                <button class="spell-btn" onclick="openSpellPicker(${idx}, 1, '${rota}')">
                  <img src="${DDRAGON}/img/spell/${sp1.img}.png" />${sp1.name}
                </button>
                <button class="spell-btn" onclick="openSpellPicker(${idx}, 2, '${rota}')">
                  <img src="${DDRAGON}/img/spell/${sp2.img}.png" />${sp2.name}
                </button>
              </div>
              <div class="runes-strip" onclick="openRunasModal(${idx})">
                <div class="rune-emblem">
                  <img class="rune-emblem-main" src="${pInfo.icon || ''}" onerror="this.style.opacity=0" />
                  <img class="rune-emblem-sub" src="${sStyle.icon || ''}" onerror="this.style.opacity=0" />
                </div>
                <div class="rune-strip-info">
                  <div class="rune-strip-title">${rCfg.nome || 'Runa Slot '+(idx+1)}</div>
                  <div class="rune-strip-sub">${pInfo.name || 'Configurar'}</div>
                </div>
              </div>
            </div>`;
        }).join("");
      }

      if (cBox) {
        if (state.colegas && state.colegas.length) {
          cBox.style.display = "block";
          document.getElementById("colegas-list").innerHTML = state.colegas.map(c => {
            const ids = c.champion_ids || c.champions || [];
            const champsHtml = ids.filter(id => id > 0).map(id => {
              const cname = nomeChampPorId(id);
              const imgName = formatarNomeDDragon(cname);
              const src = imgName ? `${DDRAGON}/img/champion/${imgName}.png` : "";
              return `<img src="${src}" title="${cname}" onerror="this.style.opacity=0" style="width:28px;height:28px;border-radius:6px;border:1px solid var(--gold);object-fit:cover;" />`;
            }).join("");
            const nomesChamps = ids.filter(id => id > 0).map(id => nomeChampPorId(id)).join(" / ");
            return `<div class="friend-row" style="gap:8px;">
              <div style="display:flex;align-items:center;gap:8px;min-width:0;">
                <div style="display:flex;gap:4px;flex-shrink:0;">${champsHtml}</div>
                <div style="min-width:0;">
                  <div style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis;font-weight:700;">${c.nome}</div>
                  ${nomesChamps ? `<div style="font-size:0.68rem;color:var(--gold-bright);white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${nomesChamps}</div>` : ''}
                </div>
              </div>
              <span style="font-size:0.75rem;color:var(--muted);flex-shrink:0;">${(c.lanes||[]).join(" / ")}</span>
            </div>`;
          }).join("");
        } else {
          cBox.style.display = "none";
        }
      }
    }

    function renderSocial() {
      const list = document.getElementById("friends-list");
      const amigos = state.amigos_online || [];
      if (!amigos.length) {
        list.innerHTML = `<div style="color:var(--muted); font-size:0.84rem;">Nenhum amigo online.</div>`;
        return;
      }
      list.innerHTML = amigos.map(a => `
        <div class="friend-row">
          <div><strong>${a.nome}</strong><div style="font-size:0.7rem;color:var(--muted);">${a.status}</div></div>
          <div class="friend-actions">
            <button class="btn-sm" onclick='abrirChat(${JSON.stringify(a)})'>Chat</button>
            <button class="btn-sm" onclick='sendCmd({type:"invite_friend", nome:${JSON.stringify(a.nome)}, puuid:${JSON.stringify(a.puuid)}, summoner_id:${a.summoner_id||0}})'>Convidar</button>
          </div>
        </div>`).join("");
    }

    function openModeModal() {
      document.getElementById("picker-search").style.display = "none";
      document.getElementById("picker-title").textContent = "Escolher Modo de Jogo";
      document.getElementById("picker-grid").innerHTML = (state.modos_disponiveis || []).map(m =>
        `<div class="opt-card" onclick="sendCmd({type:'selecionar_modo', modo:'${m.key}'}); closeModal('modal-picker')">${m.label}</div>`
      ).join("");
      document.getElementById("modal-picker").classList.add("open");
    }

    function openChampPicker(slot) {
      pickerModo = "slot";
      slotPickerAtual = slot;
      document.getElementById("picker-title").textContent = `Campeão (Slot ${slot})`;
      const search = document.getElementById("picker-search");
      search.style.display = "block";
      search.value = "";
      filtrarChamps("");
      document.getElementById("modal-picker").classList.add("open");
      setTimeout(() => search.focus(), 80);
    }

    function openChampSelectPicker() {
      pickerModo = "champ_select";
      const ac = (state.champ_select || {}).acaoAtual || {};
      document.getElementById("picker-title").textContent =
        ac.type === "ban" ? "Escolher Campeão para Banir" : "Escolher Campeão";
      const search = document.getElementById("picker-search");
      search.style.display = "block";
      search.value = "";
      filtrarChamps("");
      document.getElementById("modal-picker").classList.add("open");
      setTimeout(() => search.focus(), 80);
    }

    function filtrarChamps(termo) {
      const q = (termo || "").trim().toLowerCase();
      const keys = Object.keys(presets)
        .filter(k => k.toLowerCase().includes(q))
        .sort((a, b) => a.localeCompare(b));
      document.getElementById("picker-grid").innerHTML = keys.length
        ? keys.map(k => {
            const imgName = formatarNomeDDragon(k);
            const iniciais = k.replace(/[^a-zA-Z]/g, "").slice(0, 2).toUpperCase() || "?";
            const mediaHtml = imgName
              ? `<img src="${DDRAGON}/img/champion/${imgName}.png" onerror="this.outerHTML='<div style=\\'width:42px;height:42px;border-radius:8px;margin:0 auto 4px;display:flex;align-items:center;justify-content:center;background:#0b1017;border:1px solid var(--border);color:var(--gold-bright);font-weight:800;\\'>${iniciais}</div>';" />`
              : `<div style="width:42px;height:42px;border-radius:8px;margin:0 auto 4px;display:flex;align-items:center;justify-content:center;background:#0b1017;border:1px solid var(--border);color:var(--gold-bright);font-weight:800;">${iniciais}</div>`;
            const safeKey = k.replace(/\\/g, "\\\\").replace(/'/g, "\\'");
            const acaoClick = pickerModo === "champ_select"
              ? `const inp=document.getElementById('cs-champ-input'); if(inp) inp.value='${safeKey}'; closeModal('modal-picker'); confirmarAcaoChampSelect();`
              : `sendCmd({type:'trocar_campeao', slot:${slotPickerAtual}, nome:'${safeKey}'}); closeModal('modal-picker')`;
            return `<div class="opt-card" onclick="${acaoClick}">
              ${mediaHtml}
              ${k.toUpperCase()}
            </div>`;
          }).join("")
        : `<div style="grid-column:1/-1;color:var(--muted);font-size:0.82rem;text-align:center;">Nenhum campeão encontrado.</div>`;
    }

    function openRolePicker(slot) {
      document.getElementById("picker-search").style.display = "none";
      document.getElementById("picker-title").textContent = `Rota (Slot ${slot})`;
      const prios = state.priority_positions || [];
      document.getElementById("picker-grid").innerHTML = POSICOES.map(r => {
        const ehPrio = prios.includes(r);
        return `<div class="opt-card" style="display:flex;align-items:center;justify-content:center;gap:6px;${ehPrio ? 'border-color:var(--blue);' : ''}" onclick="sendCmd({type:'trocar_rota', slot:${slot}, rota:'${r}'}); closeModal('modal-picker')">
          ${ehPrio ? '<span class="role-prio" style="flex-shrink:0;"></span>' : ''}${r}
        </div>`;
      }).join("");
      document.getElementById("modal-picker").classList.add("open");
    }

    function openSpellPicker(slot, spIdx, rota, isChampSelect = false) {
      csLoadoutModo = !!isChampSelect;
      document.getElementById("picker-search").style.display = "none";
      document.getElementById("picker-title").textContent =
        isChampSelect ? `Feitiço ${spIdx} (Champ Select)` : `Feitiço ${spIdx} (Slot ${slot})`;
      document.getElementById("picker-grid").innerHTML = Object.entries(SPELLS)
        .filter(([id]) => rota === "JUNGLE" || Number(id) !== 11)
        .map(([id, info]) => {
          const cmd = isChampSelect
            ? `sendCmd({type:'trocar_spell', slot:0, spell_index:${spIdx}, spell_id:${id}, champ_select:true}); closeModal('modal-picker')`
            : `sendCmd({type:'trocar_spell', slot:${slot}, spell_index:${spIdx}, spell_id:${id}}); closeModal('modal-picker')`;
          return `<div class="opt-card" onclick="${cmd}"><img src="${DDRAGON}/img/spell/${info.img}.png" />${info.name}</div>`;
        })
        .join("");
      document.getElementById("modal-picker").classList.add("open");
    }

    function cliqueBotaoFila() {
      if (state.is_leader) document.getElementById("modal-queue-mode").classList.add("open");
      else sendCmd({ type: "pronto" });
    }
    function iniciarFilaComModo(auto) {
      closeModal("modal-queue-mode");
      sendCmd({ type: "auto_accept", enabled: auto });
      sendCmd({ type: "fila_entrar" });
    }

    function abrirChat(amigo) {
      chatAtivo = amigo;
      document.getElementById("chat-title").textContent = `Chat · ${amigo.nome}`;
      document.getElementById("modal-chat").classList.add("open");
      const pull = () => sendCmd({ type: "get_chat_history", conv_id: amigo.conv_id, puuid: amigo.puuid });
      pull();
      if (chatTimer) clearInterval(chatTimer);
      chatTimer = setInterval(pull, 2500);
    }
    function fecharChat() {
      if (chatTimer) clearInterval(chatTimer);
      chatAtivo = null;
      closeModal("modal-chat");
    }
    function enviarMsgChat() {
      if (!chatAtivo) return;
      const inp = document.getElementById("chat-input");
      const texto = inp.value.trim();
      if (!texto) return;
      sendCmd({ type: "send_chat_message", conv_id: chatAtivo.conv_id, puuid: chatAtivo.puuid, nome: chatAtivo.nome, texto });
      inp.value = "";
    }

    function openRunasModal(slot, isChampSelect = false) {
      csLoadoutModo = !!isChampSelect;
      const key = `slot_${slot}`;
      const atual = runasConfig[key] || { slot, nome: `Runa Slot ${slot+1}`, primaryStyleId: 8000, subStyleId: 8100, selectedPerkIds: [8005,9111,9104,8014,8139,8135,5005,5008,5011] };
      runaEditando = JSON.parse(JSON.stringify(atual));
      renderRunasModal();
      document.getElementById("modal-runas").classList.add("open");
    }
    function renderRunasModal() {
      const body = document.getElementById("runas-body");
      const styles = runasCatalogo.styles || [];
      const prim = styles.find(s => s.id === runaEditando.primaryStyleId) || styles[0];
      const sub = styles.find(s => s.id === runaEditando.subStyleId) || styles[1];
      let html = `<div style="font-size:0.76rem;color:var(--muted);">Primária</div><div class="rune-row">` +
        styles.map(st => `<div class="rune-chip ${st.id===runaEditando.primaryStyleId?'sel':''}" onclick="runaEditando.primaryStyleId=${st.id};renderRunasModal()"><img src="${st.icon}" /></div>`).join("") + `</div>`;
      if (prim) {
        prim.slots.forEach((sl, idx) => {
          html += `<div class="rune-row">` + sl.runes.map(rk => `<div class="rune-chip ${runaEditando.selectedPerkIds[idx]===rk.id?'sel':''}" onclick="runaEditando.selectedPerkIds[${idx}]=${rk.id};renderRunasModal()"><img src="${rk.icon}" title="${rk.name}" /></div>`).join("") + `</div>`;
        });
      }
      html += `<div style="font-size:0.76rem;color:var(--muted);margin-top:8px;">Secundária</div><div class="rune-row">` +
        styles.filter(st => st.id !== runaEditando.primaryStyleId).map(st => `<div class="rune-chip ${st.id===runaEditando.subStyleId?'sel':''}" onclick="runaEditando.subStyleId=${st.id};renderRunasModal()"><img src="${st.icon}" /></div>`).join("") + `</div>`;
      if (sub) {
        sub.slots.slice(1).forEach((sl, idx) => {
          const pIdx = 4 + (idx % 2);
          html += `<div class="rune-row">` + sl.runes.map(rk => `<div class="rune-chip ${runaEditando.selectedPerkIds[pIdx]===rk.id?'sel':''}" onclick="runaEditando.selectedPerkIds[${pIdx}]=${rk.id};renderRunasModal()"><img src="${rk.icon}" title="${rk.name}" /></div>`).join("") + `</div>`;
        });
      }
      html += `<div style="font-size:0.76rem;color:var(--muted);margin-top:8px;">Fragmentos</div>`;
      (runasCatalogo.fragmentRows || []).forEach((row, rIdx) => {
        const fIdx = 6 + rIdx;
        html += `<div class="rune-row">` + row.map(it => `<button class="btn-sm" style="${runaEditando.selectedPerkIds[fIdx]===it.id?'border-color:var(--blue);background:#1b3644;':''}" onclick="runaEditando.selectedPerkIds[${fIdx}]=${it.id};renderRunasModal()">${it.name}</button>`).join("") + `</div>`;
      });
      body.innerHTML = html;
    }
    function salvarRunasModal() {
      const key = `slot_${runaEditando.slot}`;
      sendCmd({ type: "salvar_runa", slot_key: key, config: runaEditando, champ_select: csLoadoutModo });
      csLoadoutModo = false;
      closeModal("modal-runas");
    }

    if (token) iniciarApp();
  </script>
</body>
</html>
"""


@app.get("/", response_class=HTMLResponse)
def index():
    return HTMLResponse(content=HTML_PAGE)
