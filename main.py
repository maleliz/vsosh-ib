import asyncio
import logging
from datetime import datetime, timedelta
from fastapi import FastAPI, HTTPException
import uvicorn
from dotenv import load_dotenv

import db
import keycloak
import bot  # Импортируем наш модуль бота

load_dotenv()

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

from contextlib import asynccontextmanager

# Конфигурация порогов безопасности
PASSWORD_RESET_THRESHOLD = 2  # Сколько неудачных входов до смены пароля на одного пользователя
GLOBAL_ATTACK_THRESHOLD = 5  # Сколько неудачных входов до глобальной атаки
RESET_COOLDOWN = 3600  # Минимум секунд между сменами пароля одного пользователя

@asynccontextmanager
async def lifespan(app: FastAPI):
    # 1. Инициализация БД
    await db.init_db()
    
    # 2. Запуск фоновых задач
    poll_task = asyncio.create_task(poll_sessions())
    bot_task = asyncio.create_task(bot.start_bot_process())
    
    yield
    
    # 3. Завершение работы
    poll_task.cancel()
    bot_task.cancel()
    await bot.bot.session.close()

app = FastAPI(lifespan=lifespan)

# --- ФУНКЦИИ БЕЗОПАСНОСТИ ---
async def reset_user_password(username, reason, token):
    """Меняет пароль пользователю и завершает его сессии."""
    try:
        user = keycloak.get_user_by_username(username, token)
        if not user:
            logger.error(f"User {username} not found in Keycloak")
            return False
        
        user_id = user["id"]
        new_password = bot.generate_secure_password()
        
        # Меняем пароль
        keycloak.set_user_password(user_id, new_password, token)
        
        # Завершаем все активные сессии
        keycloak.reset_user_sessions(user_id, token)
        
        # Логируем
        await db.insert_password_reset(username, reason, new_password)
        await db.insert_event(username, "auto_password_reset", reason)
        
        # Отправляем алерт
        await bot.send_alert(
            f"🔐 <b>AUTO PASSWORD RESET</b>\n"
            f"User: <code>{username}</code>\n"
            f"Reason: {reason}\n"
            f"New password: <code>{new_password}</code>"
        )
        
        logger.warning(f"Auto password reset for {username}: {reason}")
        return True
        
    except Exception as e:
        logger.error(f"Failed to reset password for {username}: {e}")
        return False


async def check_and_reset_passwords(token):
    """Проверяет активность по каждому пользователю и меняет пароли при необходимости."""
    users_to_check = set(await db.get_all_usernames())
    for username_raw in users_to_check:
        username = username_raw.lower()
    if bot.DEFAULT_USER:
        users_to_check.add(bot.DEFAULT_USER)
    
    for username in users_to_check:
        try:
            recent = await db.get_recent_sessions(username, 10)
            
            # Считаем неподтвержденные входы подряд
            unconfirmed_streak = 0
            for s in recent:
                if not s["confirmed"]:
                    unconfirmed_streak += 1
                else:
                    break
            
            # Если 3+ неудачи подряд - меняем пароль
            if unconfirmed_streak >= PASSWORD_RESET_THRESHOLD:
                # Проверяем кулдаун (чтобы не менять пароль слишком часто)
                last_reset = await db.get_last_password_reset_time(username)
                if last_reset:
                    last_reset_dt = datetime.fromisoformat(last_reset)
                    if datetime.now() - last_reset_dt < timedelta(seconds=RESET_COOLDOWN):
                        logger.info(f"Password reset for {username} in cooldown, skipping")
                        continue
                
                # Меняем пароль
                reason = f"Auto-reset due to {unconfirmed_streak} failed login attempts"
                await reset_user_password(username, reason, token)
                
        except Exception as e:
            logger.error(f"Error checking password for {username}: {e}")



async def poll_sessions():
    logger.info("Starting session poller...")
    while True:
        await asyncio.sleep(3) # Интервал проверки
        
        try:
            token = keycloak.get_admin_token()
        except Exception as e:
            logger.error(f"Keycloak connect error: {e}")
            continue

        # Собираем список пользователей для проверки:
        # 1. Все, кто когда-либо логинился (из БД)
        # 2. Юзер по умолчанию (admin), чтобы поймать первый вход
        users_to_check = set(await db.get_all_usernames())
        if bot.DEFAULT_USER:
            users_to_check.add(bot.DEFAULT_USER)

        for username in users_to_check:
            try:
                # Получаем User ID из Keycloak
                user_kc = keycloak.get_user_by_username(username, token)
                if not user_kc: continue
                user_id = user_kc["id"]
                
                # Получаем активные сессии из Keycloak
                kc_sessions = keycloak.get_user_sessions(user_id, token)
                
                # Получаем локальную историю сессий
                local_sessions = await db.get_sessions(username)
                local_map = {s["session_id"]: s for s in local_sessions}
                for sess in kc_sessions:
                    sess_id = sess["id"]
                    # Берем последние 5 символов ID для логов, чтобы было читаемо
                    short_id = sess_id[-5:] 
                    is_confirmed = False
                    
                    # Ищем сессию в локальной памяти
                    local_session = local_map.get(sess_id)

                    # --- СЦЕНАРИЙ 1: ЭТО НОВАЯ СЕССИЯ ---
                    if not local_session:
                        logger.info(f"🆕 [...{short_id}] New session detected. Checking rules...")
                        created_at = datetime.fromtimestamp(sess["start"] / 1000).isoformat()
                        ip_addr = sess.get("ipAddress", "unknown")
                        
                        # Приводим к нижнему регистру для надежности
                        target_user = username.lower()
                        
                        # Проверяем разрешение в БД
                        arm = await db.get_arm(target_user)
                        
                        now_ts = datetime.now()
                        
                        # Логика проверки
                        if arm:
                            is_time_valid = datetime.fromisoformat(arm["armed_until"]) >= now_ts
                            if not arm["used"] and is_time_valid:
                                logger.info(f"✅ [...{short_id}] ARM VALID! Confirming session.")
                                is_confirmed = True
                                await db.consume_arm(target_user) # Сжигаем разрешение
                                await bot.send_alert(f"🟢 <b>Login Successful</b>\nUser: {username}\nIP: {ip_addr}")
                            else:
                                logger.warning(f"❌ [...{short_id}] ARM invalid (Used={arm['used']}, TimeValid={is_time_valid})")
                        else:
                            logger.warning(f"❌ [...{short_id}] NO ARM FOUND for user '{target_user}'")

                        # Записываем решение в БД
                        await db.insert_session(sess_id, user_id, username, created_at, is_confirmed)

                    # --- СЦЕНАРИЙ 2: МЫ УЖЕ ЗНАЕМ ЭТУ СЕССИЮ ---
                    else:
                        is_confirmed = local_session["confirmed"]
                        
                        # 🔄 ПЕРЕОЦЕНКА: если сессия еще не подтверждена, 
                        # проверяем ARM еще раз (может быть был выдан после первой проверки)
                        if not is_confirmed:
                            logger.info(f"🔄 [...{short_id}] Unconfirmed session exists. Rechecking ARM...")
                            target_user = username.lower()
                            arm = await db.get_arm(target_user)
                            
                            now_ts = datetime.now()
                            if arm and not arm["used"] and datetime.fromisoformat(arm["armed_until"]) >= now_ts:
                                logger.info(f"✅ [...{short_id}] ARM NOW VALID! Confirming existing session.")
                                is_confirmed = True
                                await db.consume_arm(target_user)
                                await db.insert_session(sess_id, user_id, username, local_session["created_at"], True)
                                ip_addr = sess.get("ipAddress", "unknown")
                                await bot.send_alert(f"🟢 <b>Login Confirmed</b>\nUser: {username}\nIP: {ip_addr}")


                    # --- КАЗНЬ ИЛИ ПОМИЛОВАНИЕ ---
                    if not is_confirmed:
                        logger.info(f"⛔ [...{short_id}] Terminating unauthorized session!")
                        try:
                            # Убиваем сессию в Keycloak
                            keycloak.delete_session(sess_id, token)
                            
                            # Отправляем алерт (только если это новая сессия)
                            if not local_session:
                                ip_addr = sess.get("ipAddress", "unknown")
                                await bot.send_alert(
                                    f"🔴 <b>Login BLOCKED</b>\n"
                                    f"User: {username}\n"
                                    f"IP: {ip_addr}\n"
                                    f"Session: {short_id}\n"
                                    f"Status: No Telegram approval"
                                )
                        except Exception as e:
                            logger.error(f"Failed to kill session: {e}")
                    else:
                        # Сессия подтверждена, не трогаем
                        pass

            except Exception as e:
                logger.error(f"Error checking user {username}: {e}")

        # --- ГЛОБАЛЬНЫЙ МОНИТОРИНГ АТАК ---
        # Проверяем последние 20 попыток по всей системе
        global_recent = await db.get_global_recent_sessions(20)
        streak = 0
        affected_users = set()
        
        for s in global_recent:
            if not s["confirmed"]:
                streak += 1
                affected_users.add(s["username"])
            else:
                break
        
        if streak >= GLOBAL_ATTACK_THRESHOLD:
            # Если 5+ неудач подряд — это КРИТИЧЕСКАЯ АТАКА
            # Меняем пароли на ВСЕ аккаунты в системе!
            logger.critical(f"GLOBAL ATTACK: {streak} failures. RESETTING ALL PASSWORDS IN SYSTEM!")
            
            # Получаем всех пользователей
            all_users = set(await db.get_all_usernames())
            if bot.DEFAULT_USER:
                all_users.add(bot.DEFAULT_USER)
            
            # Меняем пароль каждому
            for user in all_users:
                # Еще раз проверяем кулдаун перед глобальной сменой
                last_reset = await db.get_last_password_reset_time(user)
                if last_reset:
                    last_reset_dt = datetime.fromisoformat(last_reset)
                    if datetime.now() - last_reset_dt < timedelta(seconds=RESET_COOLDOWN):
                        logger.info(f"Skipping {user} - password reset in cooldown")
                        continue
                
                reason = f"GLOBAL ATTACK DETECTED: {streak} failed attempts - CRITICAL SYSTEM RESET"
                await reset_user_password(user, reason, token)
        
        # --- ПРОВЕРКА И СБРОС ПАРОЛЕЙ НА УРОВНЕ ПОЛЬЗОВАТЕЛЯ ---
        await check_and_reset_passwords(token)

@app.get("/sessions")
async def get_sessions(username: str):
    token = keycloak.get_admin_token()
    user = keycloak.get_user_by_username(username, token)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    user_id = user["id"]
    kc_sessions = keycloak.get_user_sessions(user_id,  token)
    local_sessions = await db.get_sessions(username)
    local_dict = {s["session_id"]: s for s in local_sessions}
    result = []
    for sess in kc_sessions:
        sess_id = sess["id"]
        local = local_dict.get(sess_id, {})
        if not local:
            created_at = datetime.fromtimestamp(sess["start"] / 1000).isoformat()
            await db.insert_session(sess_id, user_id, username, created_at, False)
        result.append({
            "session_id": sess_id,
            "ip": sess.get("ipAddress", "unknown"),
            "started": datetime.fromtimestamp(sess["start"] / 1000).isoformat(),
            "confirmed": local.get("confirmed", False)
        })
    return result

@app.get("/report")
async def get_report(username: str):
    recent = await db.get_recent_sessions(username, 10)
    streak = 0
    for s in recent:
        if not s["confirmed"]:
            streak += 1
        else:
            break
    if streak >= 2:
        count = streak
        first_in_streak = recent[streak - 1]["created_at"]
        last_unconfirmed_sessions = recent[:streak]
    else:
        count = 0
        first_in_streak = None
        last_unconfirmed_sessions = []
    return {
        "count_unconfirmed_in_a_row": count,
        "last_unconfirmed_sessions": last_unconfirmed_sessions,
        "timestamp_of_first_in_streak": first_in_streak
    }

@app.get("/health")
async def health():
    return {"status": "ok"}

@app.get("/password-resets/{username}")
async def get_password_reset_history(username: str):
    """Возвращает историю смены паролей для пользователя."""
    history = await db.get_password_reset_history(username, 20)
    return {
        "username": username,
        "password_resets": history,
        "count": len(history)
    }

@app.get("/report/global")
async def get_global_report():
    # Проверяем последние 50 входов
    recent = await db.get_global_recent_sessions(50)
    
    streak = 0
    streak_sessions = []
    
    for s in recent:
        if not s["confirmed"]:
            streak += 1
            streak_sessions.append(s)
        else:
            break
            
    status = "ok"
    if streak >= 2:
        status = "warning"
    if streak >= 5:
        status = "critical"

    return {
        "system_status": status,
        "global_unconfirmed_streak": streak,
        "recent_suspicious_activity": streak_sessions
    }

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)