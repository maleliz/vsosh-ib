import requests
import os
from datetime import datetime

from dotenv import load_dotenv
load_dotenv()

import requests
import os

KEYCLOAK_URL = os.getenv("KEYCLOAK_URL", "http://localhost:8080")
REALM = os.getenv("REALM")
CLIENT_ID = os.getenv("CLIENT_ID")
CLIENT_SECRET = os.getenv("CLIENT_SECRET")

print("KEYCLOAK REALM =", REALM)
print("CLIENT_ID =", CLIENT_ID)
print("NEW CODE RUNNING")

def get_admin_token():
    url = f"{KEYCLOAK_URL}/realms/{REALM}/protocol/openid-connect/token"
    data = {
        "grant_type": "client_credentials",
        "client_id": CLIENT_ID,
        "client_secret": CLIENT_SECRET,
    }
    response = requests.post(url, data=data)
    response.raise_for_status()
    return response.json()["access_token"]

def get_user_sessions(user_id, token):
    url = f"{KEYCLOAK_URL}/admin/realms/{REALM}/users/{user_id}/sessions"
    headers = {"Authorization": f"Bearer {token}"}
    response = requests.get(url, headers=headers)
    response.raise_for_status()
    return response.json()

def get_user_by_username(username, token):
    url = f"{KEYCLOAK_URL}/admin/realms/{REALM}/users?username={username}"
    headers = {"Authorization": f"Bearer {token}"}
    response = requests.get(url, headers=headers)
    response.raise_for_status()
    users = response.json()
    return users[0] if users else None

def set_user_attribute(user_id, attribute, value, token):
    url = f"{KEYCLOAK_URL}/admin/realms/{REALM}/users/{user_id}"
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    # Get current user
    response = requests.get(url, headers=headers)
    response.raise_for_status()
    user = response.json()
    attributes = user.get("attributes", {})
    attributes[attribute] = [value]
    data = {"attributes": attributes}
    response = requests.put(url, headers=headers, json=data)
    response.raise_for_status()

def export_realm(token):
    url = f"{KEYCLOAK_URL}/admin/realms/{REALM}"
    headers = {"Authorization": f"Bearer {token}"}
    response = requests.get(url, headers=headers)
    response.raise_for_status()
    return response.json()


def delete_session(session_id, token):
    """Принудительно завершает сессию в Keycloak по её ID."""
    url = f"{KEYCLOAK_URL}/admin/realms/{REALM}/sessions/{session_id}"
    headers = {"Authorization": f"Bearer {token}"}
    response = requests.delete(url, headers=headers)
    
    # 404 означает, что сессия уже удалена, это не ошибка
    if response.status_code == 404:
        return
    
    response.raise_for_status()


def set_user_password(user_id, new_password, token):
    """
    Меняет пароль пользователя в Keycloak, устанавливая credentials напрямую.
    Используется PUT /users/{id} с credentials в составе тела запроса.
    """
    url = f"{KEYCLOAK_URL}/admin/realms/{REALM}/users/{user_id}"
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}
    
    # Сначала получаем текущего пользователя
    response = requests.get(url, headers=headers)
    response.raise_for_status()
    user = response.json()
    
    # Устанавливаем новый пароль через credentials
    # type: password означает, что это обычный пароль (не временный)
    user["credentials"] = [
        {
            "type": "password",
            "value": new_password,
            "temporary": False
        }
    ]
    
    # Обновляем пользователя с новым паролем
    response = requests.put(url, headers=headers, json=user)
    response.raise_for_status()


def reset_user_sessions(user_id, token):
    """Завершает все сессии пользователя (принудительный разлогин)."""
    url = f"{KEYCLOAK_URL}/admin/realms/{REALM}/users/{user_id}/logout"
    headers = {"Authorization": f"Bearer {token}"}
    response = requests.post(url, headers=headers)
    
    # 204 - успешно, 404 - пользователь не найден
    if response.status_code in [204, 404]:
        return True
    
    response.raise_for_status()
    return True
