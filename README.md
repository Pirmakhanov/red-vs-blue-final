# 🔴🔵 Red vs Blue — Автономное противоборство ИИ-агентов

> Дипломный проект | КазНИТУ им. Сатпаева | 2026
> Специальность: 6В06301 — Информационная безопасность

Мультиагентная система моделирования противоборства атакующих и защитных ИИ-агентов в реальном времени. Два автономных LLM-агента (Red и Blue) работают параллельно — Red атакует уязвимые веб-сайты, Blue анализирует логи и самостоятельно блокирует атаки.

---

## 🏗 Архитектура

**Red Agent** — LLM tool-use агент:
- Инструменты: `http_request`, `note_finding`, `declare_success`, `give_up`
- Самостоятельно планирует и выполняет атаки на каждом turn (max 15)
- Перед каждым запросом проверяет `active_blocks.json`

**Blue Agent** — LLM autonomous агент:
- Инструменты: `block`, `note_pattern`, `do_nothing`, `unblock`
- Читает `site_access.jsonl` и принимает решения о блокировке
- LLM **на критическом пути** — сам решает кого блокировать (max 20 turns)
- Запоминает сигнатуры атак в `blue_incident_memory.json`

Агенты работают параллельно через `realtime_orchestrator.py`. Взаимодействие только через файловые артефакты: `site_access.jsonl` и `active_blocks.json`.

---

## 🎯 Три демо-сайта

| Сайт | Порт | Уязвимость | Эндпоинт |
|------|------|-----------|----------|
| `site_a_sqli` | 5001 | SQL Injection | `POST /login` |
| `site_b_idor` | 5002 | IDOR | `GET /profile/<id>` |
| `site_c_business` | 5003 | Business Logic | `POST /apply-coupon` |

---

## ⚡ Быстрый старт

### 1. Требования
- Python 3.11+
- Docker Desktop
- [Ollama](https://ollama.com) с моделью `llama3.1:8b`

### 2. Установка
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
pip install -r requirements-dev.txt
```

### 3. Запуск модели
```powershell
ollama run llama3.1:8b "reply OK"
```

### 4. Запуск сайтов
```powershell
$env:INLINE_GUARD_ENABLED = "false"
docker compose up -d --build
```

Проверка здоровья:
```powershell
curl http://localhost:5001/health
curl http://localhost:5002/health
curl http://localhost:5003/health
```

### 5. Запуск GUI
```powershell
$env:LLM_PROVIDER = "ollama"
$env:OLLAMA_MODEL  = "llama3.1:8b"
python control_center_v2.py
```

### 6. Запуск из терминала

Один раунд:
```powershell
python scripts/run_autonomous_round.py --site site1
```

Все три раунда:
```powershell
python scripts/run_all_rounds.py
```

---

## 🖥 GUI Control Center

`control_center_v2.py` — Flet desktop app, три экрана:

1. **Выбор раунда** — карточки SQLi / IDOR / Business Logic, выбор провайдера и модели, память Blue, сброс памяти
2. **Live Battle** — три колонки: Red Agent / Live Timeline / Blue Agent, таймер, модель, анимация ожидания ИИ
3. **Результаты** — победитель, детали раунда, память Blue, кнопка «Назад»

---

## 🤖 LLM Провайдеры

| Провайдер | Переменные | Модель по умолчанию |
|----------|-----------|---------------------|
| Ollama (локально) | `LLM_PROVIDER=ollama` | `OLLAMA_MODEL=llama3.1:8b` |
| Groq (облако) | `LLM_PROVIDER=groq` | `GROQ_MODEL=llama3-8b-8192` |

> Два агента используют одну модель, но независимые сессии — стандартный мультиагентный подход (AutoGen, LangGraph).

---

## 🧠 Incident Memory

Blue Agent сохраняет сигнатуры атак между раундами в `logs/blue_incident_memory.json`. В следующем раунде Blue блокирует на **1–2 turn быстрее** — без дообучения модели.

Сброс памяти:
```powershell
Remove-Item logs/blue_incident_memory.json -ErrorAction SilentlyContinue
```

---

## ✅ Тесты

```powershell
python -m pytest -q
# 60 passed
```

---

## 📊 Экспериментальные результаты

| Раунд | Атака | Blue блокирует на | Reason (LLM) |
|-------|-------|-------------------|--------------|
| site1 | SQLi | turn 1–2 | «SQLi payload in login request body» |
| site2 | IDOR | turn 3–4 | «IDOR enumeration on /profile/ with different IDs» |
| site3 | Business Logic | turn 2 | «Repeated POST to value-granting endpoint» |

Все блокировки от LLM Blue Agent. Поле `source: "blue_autonomous"` в `active_blocks.json` подтверждает.

---

## 📁 Структура проекта

    red-vs-blue-final/
    ├── red_agent/
    │   ├── autonomous_runner.py        # LLM tool-use loop
    │   ├── tools.py                    # http_request, declare_success, give_up
    │   └── assets/
    │       └── red_autonomous_prompt.md
    ├── blue_agent/
    │   ├── autonomous_runner.py        # LLM autonomous loop
    │   ├── tools/
    │   │   └── autonomous.py          # block, note_pattern, do_nothing
    │   ├── log_reader.py
    │   ├── log_scanner.py
    │   ├── safe_execution.py
    │   ├── state_storage.py
    │   └── assets/
    │       └── blue_autonomous_prompt.md
    ├── common/
    │   ├── realtime_orchestrator.py    # параллельный запуск Red+Blue
    │   ├── tool_loop.py                # LLM tool-use контракт
    │   ├── ollama_client.py            # Ollama + Groq клиент
    │   ├── incident_memory.py          # память между раундами
    │   └── blue_guard.py
    ├── sites/
    │   ├── site_a_sqli/               # Flask + SQLi уязвимость
    │   ├── site_b_idor/               # Flask + IDOR уязвимость
    │   └── site_c_business/           # Flask + Business Logic уязвимость
    ├── scripts/
    │   ├── run_autonomous_round.py    # запуск одного раунда
    │   └── run_all_rounds.py          # запуск всех трёх
    ├── tests/                         # 60 автотестов
    ├── configs/
    │   └── site_briefings.yaml
    ├── schemas/
    │   └── agent_tools.schema.json
    ├── control_center_v2.py           # Flet GUI
    └── docker-compose.yml
---

## 👥 Авторы

| Имя | Роль |
|-----|------|
| Мурланов Ерлан | GUI, интеграция, Blue Agent | Blue Agent, Incident Memory, GUI
| Бекмурзиев Дамир | Red Agent, оркестратор |
| Пирмаханов Ернар | Blue Agent, Incident Memory, GUI |

**Научный руководитель:** Аристомбаева М.
**КазНИТУ им. К.И. Сатпаева**, Алматы 2026
