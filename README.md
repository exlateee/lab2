Практическая работа №2 Реализация регистрации и аутентификации пользователей
1. Цель работы

Получить практические навыки реализации регистрации и аутентификации пользователей в веб-приложении, безопасного хранения паролей и защиты от многократных неудачных попыток входа.

2. Ход работы
 2.1. Подготовка окружения Python

Создано виртуальное окружение и установлены зависимости:

```powershell
python -m venv venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\venv\Scripts\Activate.ps1
pip install "fastapi[standard]" sqlalchemy asyncpg "passlib[argon2]" pydantic
pip list
```

Проверка, что пакеты установлены: `fastapi`, `uvicorn`, `sqlalchemy`, `asyncpg`, `passlib`, `argon2-cffi`, `pydantic`.

**[СКРИНШОТ 1: активированный venv — в начале строки видно `(venv)`]**

**[СКРИНШОТ 2: вывод `pip list` с установленными пакетами]**

---

### 2.2. Запуск инфраструктуры PostgreSQL + pgAdmin

Файл `docker-compose.yml`:

```yaml
version: '3.8'

services:
  db:
    image: postgres:16
    container_name: lab2_postgres
    environment:
      POSTGRES_USER: app
      POSTGRES_PASSWORD: app
      POSTGRES_DB: appdb
    ports:
      - "5432:5432"
    volumes:
      - postgres_data:/var/lib/postgresql/data

  pgadmin:
    image: dpage/pgadmin4
    container_name: lab2_pgadmin
    environment:
      PGADMIN_DEFAULT_EMAIL: admin@admin.com
      PGADMIN_DEFAULT_PASSWORD: admin
    ports:
      - "5050:80"
    depends_on:
      - db

volumes:
  postgres_data:
```

Команды запуска:

```powershell
docker compose up -d --build
docker ps
```









---

### 2.3. Проектирование модели БД

Таблица `users`:

| Поле | Тип | Ограничения | Назначение |
|---|---|---|---|
| `id` | BIGINT | PRIMARY KEY, AUTOINCREMENT | Уникальный идентификатор |
| `email` | VARCHAR(255) | NOT NULL, UNIQUE | Email пользователя (нормализованный) |
| `password_hash` | VARCHAR(255) | NOT NULL | Хеш пароля |
| `password_salt` | VARCHAR(64) | NOT NULL | Случайная соль |
| `failed_login_attempts` | INTEGER | NOT NULL, DEFAULT 0, CHECK (>= 0) | Счётчик неудачных попыток |
| `locked_until` | TIMESTAMPTZ | NULL | Время окончания блокировки |
| `created_at` | TIMESTAMPTZ | NOT NULL, DEFAULT now() | Дата регистрации |

Ограничения целостности на уровне СУБД:
- первичный ключ по `id`;
- уникальность `email` (UNIQUE);
- обязательные поля `NOT NULL`;
- неотрицательность счётчика попыток (`CHECK (failed_login_attempts >= 0)`).

**[СКРИНШОТ 5: pgAdmin — структура таблицы `users` (Columns / Constraints)]**

---

### 2.4. Структура проекта

```
Lab4/
├── docker-compose.yml
├── .env
├── requirements.txt
└── app/
    ├── __init__.py
    ├── database.py
    ├── models.py
    ├── schemas.py
    ├── security.py
    └── main.py
```

Файл `.env`:

```env
DATABASE_URL=postgresql+asyncpg://app:app@localhost:5432/appdb
```

Файл `requirements.txt`:

```
fastapi[standard]
sqlalchemy
asyncpg
passlib[argon2]
pydantic
python-dotenv
```

---

### 2.5. Реализация кода

#### `app/database.py`

```python
import os
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker
from sqlalchemy.orm import DeclarativeBase
from dotenv import load_dotenv

load_dotenv()
DATABASE_URL = os.getenv("DATABASE_URL")

engine = create_async_engine(DATABASE_URL, echo=False)
SessionLocal = async_sessionmaker(engine, expire_on_commit=False)

class Base(DeclarativeBase):
    pass

async def get_session():
    async with SessionLocal() as session:
        yield session
```

#### `app/models.py`

```python
from datetime import datetime
from sqlalchemy import BigInteger, String, Integer, DateTime, CheckConstraint, func
from sqlalchemy.orm import Mapped, mapped_column
from app.database import Base

class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("failed_login_attempts >= 0", name="ck_failed_attempts_non_negative"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    password_salt: Mapped[str] = mapped_column(String(64), nullable=False)
    failed_login_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0, server_default="0")
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
```

#### `app/security.py`

```python
import hashlib
import hmac
import secrets

def generate_salt() -> str:
    return secrets.token_hex(16)

def hash_password(password: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode(), salt.encode(), 200_000
    ).hex()

def verify_password(password: str, salt: str, expected_hash: str) -> bool:
    actual = hash_password(password, salt)
    return hmac.compare_digest(actual, expected_hash)
```

#### `app/schemas.py`

```python
from pydantic import BaseModel, EmailStr, Field

class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)

class LoginRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)

class UserResponse(BaseModel):
    id: int
    email: EmailStr
```

#### `app/main.py`

```python
from datetime import datetime, timedelta, timezone
from fastapi import FastAPI, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.database import get_session, engine, Base
from app.models import User
from app.schemas import RegisterRequest, LoginRequest, UserResponse
from app.security import generate_salt, hash_password, verify_password

app = FastAPI(title="Lab 2 Auth API")

MAX_FAILED_ATTEMPTS = 3
LOCK_MINUTES = 5

def normalize_email(email: str) -> str:
    local, _, domain = email.partition("@")
    local = local.split("+", 1)[0].lower()
    return f"{local}@{domain.lower()}"

@app.on_event("startup")
async def on_startup():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

@app.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
async def register(data: RegisterRequest, session: AsyncSession = Depends(get_session)):
    email = normalize_email(str(data.email))
    salt = generate_salt()
    pwd_hash = hash_password(data.password, salt)

    user = User(
        email=email,
        password_hash=pwd_hash,
        password_salt=salt,
        failed_login_attempts=0,
        locked_until=None,
    )
    session.add(user)
    try:
        await session.commit()
    except IntegrityError:
        await session.rollback()
        raise HTTPException(status_code=409, detail="Email already registered")
    await session.refresh(user)
    return UserResponse(id=user.id, email=user.email)

@app.post("/login")
async def login(data: LoginRequest, session: AsyncSession = Depends(get_session)):
    email = normalize_email(str(data.email))
    result = await session.execute(select(User).where(User.email == email))
    user = result.scalar_one_or_none()

    if user is None:
        raise HTTPException(status_code=401, detail="Invalid credentials")

    now = datetime.now(timezone.utc)
    if user.locked_until and user.locked_until > now:
        raise HTTPException(status_code=423, detail="Account locked. Try later.")

    if not verify_password(data.password, user.password_salt, user.password_hash):
        user.failed_login_attempts += 1
        if user.failed_login_attempts >= MAX_FAILED_ATTEMPTS:
            user.locked_until = now + timedelta(minutes=LOCK_MINUTES)
            user.failed_login_attempts = 0
        await session.commit()
        raise HTTPException(status_code=401, detail="Invalid credentials")

    user.failed_login_attempts = 0
    user.locked_until = None
    await session.commit()
    return {"status": "ok", "message": "Login successful", "user_id": user.id}
```

---

### 2.6. Запуск приложения

```powershell
uvicorn app.main:app --reload
```

Сервер доступен по адресу `http://127.0.0.1:8000`, документация Swagger — `http://127.0.0.1:8000/docs`.

**[СКРИНШОТ 6: терминал с запущенным uvicorn — `Application startup complete`]**

**[СКРИНШОТ 7: Swagger UI `/docs` с эндпоинтами `POST /register` и `POST /login`]**

---

## 3. Тестирование API

### 3.1. Успешная регистрация

```powershell
curl -i -X POST http://127.0.0.1:8000/register `
  -H "Content-Type: application/json" `
  -d '{\"email\":\"test@example.com\",\"password\":\"super_secret_password\"}'
```

Ожидаемый ответ: `HTTP/1.1 201 Created`, тело `{"id":1,"email":"test@example.com"}`.

**[СКРИНШОТ 8: ответ 201 Created на регистрацию]**

---

### 3.2. Повторная регистрация с тем же email

```powershell
curl -i -X POST http://127.0.0.1:8000/register `
  -H "Content-Type: application/json" `
  -d '{\"email\":\"test@example.com\",\"password\":\"super_secret_password\"}'
```

Ожидаемый ответ: `HTTP/1.1 409 Conflict`, `{"detail":"Email already registered"}`.

**[СКРИНШОТ 9: ответ 409 Conflict]**

---

### 3.3. Регистрация с некорректными данными

```powershell
curl -i -X POST http://127.0.0.1:8000/register `
  -H "Content-Type: application/json" `
  -d '{\"email\":\"not-an-email\",\"password\":\"123\"}'
```

Ожидаемый ответ: `HTTP/1.1 422 Unprocessable Entity` с описанием ошибок валидации.

**[СКРИНШОТ 10: ответ 422]**

---

### 3.4. Успешный вход

```powershell
curl -i -X POST http://127.0.0.1:8000/login `
  -H "Content-Type: application/json" `
  -d '{\"email\":\"test@example.com\",\"password\":\"super_secret_password\"}'
```

Ожидаемый ответ: `HTTP/1.1 200 OK`, `{"status":"ok","message":"Login successful","user_id":1}`.

**[СКРИНШОТ 11: ответ 200 OK]**

---

### 3.5. Три неудачные попытки подряд

```powershell
curl -i -X POST http://127.0.0.1:8000/login -H "Content-Type: application/json" -d '{\"email\":\"test@example.com\",\"password\":\"wrong\"}'
curl -i -X POST http://127.0.0.1:8000/login -H "Content-Type: application/json" -d '{\"email\":\"test@example.com\",\"password\":\"wrong\"}'
curl -i -X POST http://127.0.0.1:8000/login -H "Content-Type: application/json" -d '{\"email\":\"test@example.com\",\"password\":\"wrong\"}'
```

Ожидаемый результат: три ответа `401 Unauthorized`. После третьей попытки пользователь блокируется на 5 минут.

**[СКРИНШОТ 12: три ответа 401 подряд]**

---

### 3.6. Вход во время блокировки

```powershell
curl -i -X POST http://127.0.0.1:8000/login `
  -H "Content-Type: application/json" `
  -d '{\"email\":\"test@example.com\",\"password\":\"super_secret_password\"}'
```

Ожидаемый ответ: `HTTP/1.1 423 Locked`, `{"detail":"Account locked. Try later."}`.

**[СКРИНШОТ 13: ответ 423 Locked]**

---

### 3.7. Вход с несуществующим пользователем

```powershell
curl -i -X POST http://127.0.0.1:8000/login `
  -H "Content-Type: application/json" `
  -d '{\"email\":\"ghost@example.com\",\"password\":\"any\"}'
```

Ожидаемый ответ: `HTTP/1.1 401 Unauthorized`, `{"detail":"Invalid credentials"}`.

**[СКРИНШОТ 14: ответ 401 для несуществующего пользователя]**

---

### 3.8. Нормализация email

Регистрируем `example@example.com`, затем пытаемся войти как `example+v@example.com`:

```powershell
curl -i -X POST http://127.0.0.1:8000/register -H "Content-Type: application/json" -d '{\"email\":\"example@example.com\",\"password\":\"super_secret_password\"}'
curl -i -X POST http://127.0.0.1:8000/login -H "Content-Type: application/json" -d '{\"email\":\"example+v@example.com\",\"password\":\"super_secret_password\"}'
```

Ожидаемый результат: вход успешен (`200 OK`), так как часть после `+` отбрасывается при нормализации.

**[СКРИНШОТ 15: вход с `example+v@example.com` проходит успешно]**

---

## 4. Проверка данных в pgAdmin

Выполняем SQL-запрос:

```sql
SELECT id, email, password_hash, password_salt, failed_login_attempts, locked_until
FROM users;
```

Видно, что:
- у пользователей с одинаковым паролем разные `password_hash` и `password_salt`;
- `failed_login_attempts` и `locked_until` заполняются после неудачных попыток.

**[СКРИНШОТ 16: результат SELECT из таблицы users]**

Проверка ограничения UNIQUE на уровне БД:

```sql
INSERT INTO users (email, password_hash, password_salt, failed_login_attempts)
VALUES ('test@example.com', 'x', 'y', 0);
```

Ожидается ошибка `duplicate key value violates unique constraint`.

**[СКРИНШОТ 17: ошибка UNIQUE constraint при попытке вставить дубль email]**
6. Вывод

В ходе работы реализован HTTP API на FastAPI с эндпоинтами `/register` и `/login`, настроено подключение к PostgreSQL через asyncpg/SQLAlchemy, реализовано безопасное хранение паролей (PBKDF2 с индивидуальной солью), защита от перебора (блокировка на 5 минут после 3 неудач), обработка ошибок с корректными HTTP-кодами (201, 401, 409, 422, 423), ограничения целостности на уровне БД (PK, UNIQUE, NOT NULL, CHECK), а также нормализация email.


---

Если нужно — могу дополнительно сделать **титульный лист** под требования твоего вуза или сократить отчёт до 3–4 страниц.
