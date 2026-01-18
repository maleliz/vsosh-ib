import aiosqlite
import asyncio
from datetime import datetime, timedelta
import os

DB_PATH = os.getenv("DB_PATH", "scs.db")

async def init_db():
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("""
            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY,
                user_id TEXT,
                username TEXT,
                created_at TEXT,
                confirmed INTEGER DEFAULT 0
            )
        """)
        await db.execute("""
            CREATE TABLE IF NOT EXISTS arms (
                username TEXT PRIMARY KEY,
                armed_until TEXT,
                used INTEGER DEFAULT 0
            )
        """)
        await db.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT,
                username TEXT,
                type TEXT,
                details TEXT
            )
        """)
        await db.execute("""
            CREATE TABLE IF NOT EXISTS password_resets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT,
                username TEXT,
                reason TEXT,
                new_password TEXT
            )
        """)
        await db.commit()

async def insert_session(session_id, user_id, username, created_at, confirmed=False):
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("""
            INSERT OR REPLACE INTO sessions (session_id, user_id, username, created_at, confirmed)
            VALUES (?, ?, ?, ?, ?)
        """, (session_id, user_id, username, created_at, 1 if confirmed else 0))
        await db.commit()

async def get_sessions(username):
    async with aiosqlite.connect(DB_PATH) as db:
        cursor = await db.execute("""
            SELECT session_id, user_id, username, created_at, confirmed
            FROM sessions WHERE username = ? ORDER BY created_at DESC
        """, (username,))
        rows = await cursor.fetchall()
        return [{"session_id": r[0], "user_id": r[1], "username": r[2], "created_at": r[3], "confirmed": bool(r[4])} for r in rows]

async def insert_arm(username, armed_until):
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("""
            INSERT OR REPLACE INTO arms (username, armed_until, used)
            VALUES (?, ?, 0)
        """, (username, armed_until))
        await db.commit()

async def get_arm(username):
    async with aiosqlite.connect(DB_PATH) as db:
        cursor = await db.execute("""
            SELECT armed_until, used FROM arms WHERE username = ?
        """, (username,))
        row = await cursor.fetchone()
        if row:
            return {"armed_until": row[0], "used": bool(row[1])}
        return None

async def consume_arm(username):
    async with aiosqlite.connect(DB_PATH) as db:
        await db.execute("""
            UPDATE arms SET used = 1 WHERE username = ?
        """, (username,))
        await db.commit()

async def insert_event(username, event_type, details):
    async with aiosqlite.connect(DB_PATH) as db:
        ts = datetime.now().isoformat()
        await db.execute("""
            INSERT INTO events (ts, username, type, details)
            VALUES (?, ?, ?, ?)
        """, (ts, username, event_type, details))
        await db.commit()

async def get_recent_sessions(username, limit=10):
    async with aiosqlite.connect(DB_PATH) as db:
        cursor = await db.execute("""
            SELECT session_id, created_at, confirmed
            FROM sessions WHERE username = ? ORDER BY created_at DESC LIMIT ?
        """, (username, limit))
        rows = await cursor.fetchall()
        return [{"session_id": r[0], "created_at": r[1], "confirmed": bool(r[2])} for r in rows]

async def get_all_usernames():
    async with aiosqlite.connect(DB_PATH) as db:
        cursor = await db.execute("""
            SELECT DISTINCT username FROM sessions
        """)
        rows = await cursor.fetchall()
        return [r[0] for r in rows]
    
async def get_global_recent_sessions(limit=50):
    """Возвращает последние сессии по всей системе, независимо от пользователя."""
    async with aiosqlite.connect(DB_PATH) as db:
        # Берем последние N записей, сортируем по времени создания (свежие сверху)
        cursor = await db.execute("""
            SELECT session_id, username, created_at, confirmed
            FROM sessions ORDER BY created_at DESC LIMIT ?
        """, (limit,))
        rows = await cursor.fetchall()
        return [
            {
                "session_id": r[0], 
                "username": r[1], 
                "created_at": r[2], 
                "confirmed": bool(r[3])
            } 
            for r in rows
        ]


async def insert_password_reset(username, reason, new_password):
    """Логирует смену пароля."""
    async with aiosqlite.connect(DB_PATH) as db:
        ts = datetime.now().isoformat()
        await db.execute("""
            INSERT INTO password_resets (ts, username, reason, new_password)
            VALUES (?, ?, ?, ?)
        """, (ts, username, reason, new_password))
        await db.commit()


async def get_password_reset_history(username, limit=10):
    """Возвращает историю смены паролей для пользователя."""
    async with aiosqlite.connect(DB_PATH) as db:
        cursor = await db.execute("""
            SELECT ts, reason, new_password FROM password_resets
            WHERE username = ? ORDER BY ts DESC LIMIT ?
        """, (username, limit))
        rows = await cursor.fetchall()
        return [{"ts": r[0], "reason": r[1], "new_password": r[2]} for r in rows]


async def get_last_password_reset_time(username):
    """Возвращает время последней смены пароля."""
    async with aiosqlite.connect(DB_PATH) as db:
        cursor = await db.execute("""
            SELECT ts FROM password_resets
            WHERE username = ? ORDER BY ts DESC LIMIT 1
        """, (username,))
        row = await cursor.fetchone()
        return row[0] if row else None