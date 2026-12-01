from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import json, os, hashlib, threading

DB = 'users.json'
lock = threading.Lock()
app = FastAPI()

app.add_middleware(
    CORSMiddleware, allow_origins=['*'],
    allow_methods=['*'], allow_headers=['*'],
)

def load():
    if not os.path.exists(DB): return {}
    with open(DB, 'r', encoding='utf-8') as f: return json.load(f)

def save(data):
    with open(DB, 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False, indent=2)

def pw_hash(p: str) -> str:
    return hashlib.sha256(p.encode()).hexdigest()

class Auth(BaseModel):
    nickname: str
    password: str

class SaveReq(Auth):
    balance: int

@app.get('/api/health')
def health(): return {'ok': True}

@app.post('/api/register')
def register(req: Auth):
    n = req.nickname.strip()
    if len(n) < 2: raise HTTPException(400, 'Никнейм слишком короткий')
    if len(req.password) < 3: raise HTTPException(400, 'Пароль слишком короткий')
    with lock:
        db = load()
        if n in db: raise HTTPException(400, 'Никнейм уже занят')
        db[n] = {'password': pw_hash(req.password), 'balance': 100}
        save(db)
    return {'ok': True, 'nickname': n, 'balance': 100, 'message': 'Аккаунт создан'}

@app.post('/api/login')
def login(req: Auth):
    n = req.nickname.strip()
    with lock:
        db = load()
    u = db.get(n)
    if not u: raise HTTPException(404, 'Аккаунт не найден')
    if u['password'] != pw_hash(req.password): raise HTTPException(400, 'Неверный пароль')
    return {'ok': True, 'nickname': n, 'balance': u.get('balance', 100), 'message': 'Вход выполнен'}

@app.post('/api/save')
def save_balance(req: SaveReq):
    n = req.nickname.strip()
    with lock:
        db = load()
        u = db.get(n)
        if not u or u['password'] != pw_hash(req.password):
            raise HTTPException(404, 'Аккаунт не найден')
        u['balance'] = max(0, int(req.balance))
        save(db)
    return {'ok': True, 'balance': u['balance']}

@app.post('/api/load')
def load_balance(req: Auth):
    n = req.nickname.strip()
    with lock:
        db = load()
    u = db.get(n)
    if not u or u['password'] != pw_hash(req.password):
        raise HTTPException(404, 'Аккаунт не найден')
    return {'ok': True, 'nickname': n, 'balance': u.get('balance', 100)}
