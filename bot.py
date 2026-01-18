import os
import logging
import string
import random
from datetime import datetime, timedelta
from aiogram import Bot, Dispatcher, types
from aiogram.filters import Command
from aiogram.client.default import DefaultBotProperties
from aiogram.enums import ParseMode
from dotenv import load_dotenv

import db
import keycloak

load_dotenv()

TOKEN = os.getenv("TELEGRAM_BOT_TOKEN")
# Получаем ID админа как число. Если не задано - 0 (никто не имеет доступа)
ADMIN_ID = int(os.getenv("TELEGRAM_ADMIN_ID", 0))
DEFAULT_USER = os.getenv("DEFAULT_TARGET_USER", "admin")

# Настройка логирования
logger = logging.getLogger(__name__)

# Инициализация
bot = Bot(token=TOKEN, default=DefaultBotProperties(parse_mode=ParseMode.HTML))
dp = Dispatcher()


def generate_secure_password(length=16):
    """Генерирует безопасный случайный пароль."""
    chars = string.ascii_letters + string.digits + "!@#$%^&*"
    return ''.join(random.choice(chars) for _ in range(length))

# --- Проверка прав ---
def is_admin(user_id: int) -> bool:
    return user_id == ADMIN_ID

# --- Команда /start ---
@dp.message(Command("start"))
async def cmd_start(message: types.Message):
    if not is_admin(message.from_user.id):
        logger.warning(f"Unauthorized access from ID {message.from_user.id}")
        return

    await message.answer(
        f"🛡 <b>SCS Security Bot</b>\n\n"
        f"Система активна. Я слушаю только ID {ADMIN_ID}.\n\n"
        f"<b>Команды:</b>\n"
        f"/arm - Открыть доступ для <b>{DEFAULT_USER}</b> (60с)\n"
        f"/arm <code>username</code> - Открыть доступ для другого юзера\n"
        f"/resetpwd - Сменить пароль {DEFAULT_USER}\n"
        f"/resetpwd <code>username</code> - Сменить пароль другого пользователя\n"
        f"/status - Проверить статус"
    )

# --- Команда /arm (Взвод охраны) ---
@dp.message(Command("arm"))
async def cmd_arm(message: types.Message):
    if not is_admin(message.from_user.id):
        return

    # Парсим аргументы: /arm или /arm ivan
    args = message.text.split()
    target_username = args[1] if len(args) > 1 else DEFAULT_USER

    # Время действия - 60 секунд
    armed_until = (datetime.now() + timedelta(seconds=60)).isoformat()
    
    # Записываем в БД
    await db.insert_arm(target_username.lower(), armed_until)
    await db.insert_event(target_username, "armed_telegram", f"Armed manually via Bot")

    await message.answer(
        f"🔓 <b>ДОСТУП РАЗРЕШЕН</b>\n"
        f"User: <code>{target_username}</code>\n"
        f"Time: 60 sec"
    )
    logger.info(f"Access armed for {target_username} via Telegram")

# --- Команда /status ---
@dp.message(Command("status"))
async def cmd_status(message: types.Message):
    if not is_admin(message.from_user.id): return
    await message.answer("✅ Система работает штатно.\nМониторинг Keycloak активен.")


# --- Команда /resetpwd (смена пароля) ---
@dp.message(Command("resetpwd"))
async def cmd_resetpwd(message: types.Message):
    if not is_admin(message.from_user.id):
        return

    # Парсим аргументы: /resetpwd или /resetpwd ivan
    args = message.text.split()
    target_username = args[1] if len(args) > 1 else DEFAULT_USER
    
    try:
        token = keycloak.get_admin_token()
        user = keycloak.get_user_by_username(target_username, token)
        
        if not user:
            await message.answer(f"❌ Пользователь <code>{target_username}</code> не найден.")
            return
        
        user_id = user["id"]
        new_password = generate_secure_password()
        
        # Меняем пароль
        keycloak.set_user_password(user_id, new_password, token)
        
        # Логируем смену
        await db.insert_password_reset(target_username, "manual_reset_via_telegram", new_password)
        await db.insert_event(target_username, "password_reset", "Password changed manually via Telegram")
        
        # Завершаем все сессии пользователя
        keycloak.reset_user_sessions(user_id, token)
        
        # Логируем событие завершения сессий
        await db.insert_event(target_username, "password_reset_sessions_terminated", f"All sessions terminated after password reset via Telegram")
        
        await message.answer(
            f"🔑 <b>ПАРОЛЬ ИЗМЕНЕН</b>\n"
            f"User: <code>{target_username}</code>\n"
            f"New password: <code>{new_password}</code>\n\n"
            f"<b>Все активные сессии завершены.</b>"
        )
        logger.info(f"Password reset for {target_username} via Telegram")
        
    except Exception as e:
        logger.error(f"Password reset error: {e}")
        await message.answer(f"❌ Ошибка при смене пароля: {str(e)}")


# --- Функции для вызова из main.py ---
async def start_bot_process():
    """Запускает polling бота"""
    try:
        await bot.delete_webhook(drop_pending_updates=True)
        await dp.start_polling(bot, handle_signals=False)
    except Exception as e:
        logger.error(f"Bot polling error: {e}")

async def send_alert(text: str):
    """Отправка уведомлений админу"""
    if not ADMIN_ID or ADMIN_ID == 0:
        logger.warning(f"ADMIN_ID not configured, cannot send alert: {text[:100]}...")
        return
    try:
        await bot.send_message(ADMIN_ID, text)
        logger.debug(f"Alert sent to {ADMIN_ID}")
    except Exception as e:
        logger.error(f"Failed to send telegram alert to {ADMIN_ID}: {e}")
        logger.error(f"Alert text: {text[:100]}...")