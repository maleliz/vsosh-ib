# Session Confirmation System (SCS) MVP

A minimal demo-ready MVP for session approval with Keycloak integration.

## Setup

1. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

2. **Configure Keycloak:**
   - Start Keycloak locally (e.g., via Docker: `docker run -p 8080:8080 quay.io/keycloak/keycloak:latest start-dev`)
   - Create a realm (or use 'master')
   - Create a client 'admin-cli' with client credentials grant
   - Set client secret in .env
   - Create users for testing

3. **Configure .env:**
   Copy .env.example to .env and fill in Keycloak details.

4. **Run the service:**
   ```bash
   python main.py
   ```

## Demo Steps

1. Start Keycloak and SCS service.

2. Login from browser A to Keycloak: session appears unconfirmed in GET /sessions?username=...

3. POST /arm with username, then login from browser B within 60s: session becomes confirmed, visible in Keycloak user attributes.

4. Login from browser C without arm: unconfirmed.

5. After 2+ unconfirmed sessions in a row: check logs for WARN, GET /report shows streak.

## Endpoints

- POST /arm: Arm confirmation for user
- GET /sessions?username=...: List sessions with confirmation status
- GET /report?username=...: Report on unconfirmed streaks
- GET /report/global: Global system attack status
- GET /password-resets/{username}: View password reset history
- GET /health: Health check

## Auto Password Reset

The system automatically resets passwords when suspicious activity is detected:

- **Per-user**: If 3+ unconfirmed login attempts in a row → password is reset for that user
- **Global attack**: If 5+ failed attempts across system → passwords reset for all affected users
- **Cooldown**: Minimum 1 hour between resets for the same user (to prevent spam)

### Manual password reset via Telegram Bot:
```
/resetpwd              - Reset password for default user
/resetpwd username     - Reset password for specific user
```

The new password is generated securely and sent via Telegram.

## curl examples:

```bash
# Arm confirmation for user 'max'
curl -X POST http://localhost:8080/realms/demo/protocol/openid-connect/token -d "client_id=admin-cli" -d"grant_type=password" -d "username=max" -d "password=max"
```

```bash
# Arm confirmation for user 'alice'
curl -X POST http://localhost:8080/realms/demo/protocol/openid-connect/token -d "client_id=admin-cli" -d"grant_type=password" -d "username=alice" -d "password=alice"
```

```bash
# View password reset history
curl http://localhost:8000/password-resets/alice
```

```bash
# Check global attack status
curl http://localhost:8000/report/global
```