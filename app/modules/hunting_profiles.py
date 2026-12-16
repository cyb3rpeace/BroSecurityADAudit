"""Offline collection profiles. No credentials, VQL, or executable code from clients."""
from __future__ import annotations
import json
import re
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

CATALOG = [
    {"id": "host", "title": "Сведения об ОС", "platforms": ["windows", "linux"], "source": "Host", "status": "analysis_supported", "max_rows": 1, "privacy": "low", "note": "Имя узла, версия и архитектура ОС."},
    {"id": "processes", "title": "Процессы", "platforms": ["windows", "linux"], "source": "Processes", "status": "analysis_supported", "max_rows": 10000, "privacy": "high", "note": "Снимок процессов; командные строки могут содержать чувствительные данные."},
    {"id": "network", "title": "Сетевые соединения", "platforms": ["windows", "linux"], "source": "Network", "status": "analysis_supported", "max_rows": 20000, "privacy": "high", "note": "Моментальный снимок, не история сетевой активности."},
    {"id": "services", "title": "Службы", "platforms": ["windows"], "source": "Services", "status": "analysis_supported", "max_rows": 10000, "privacy": "high", "note": "Состояние и конфигурация служб Windows."},
    {"id": "tasks", "title": "Задания планировщика", "platforms": ["windows"], "source": "Tasks", "status": "analysis_supported", "max_rows": 10000, "privacy": "high", "note": "Действия и учётные записи задач; аргументы могут содержать секреты."},
    {"id": "startup", "title": "Автозапуск", "platforms": ["windows"], "source": "Startup", "status": "collection_supported", "max_rows": 10000, "privacy": "moderate", "note": "Run-ключи и папки автозагрузки. Сборщик их включает; покрытие пользовательских ульев ограничено."},
    {"id": "accounts", "title": "Локальные пользователи и администраторы", "platforms": ["windows"], "source": "Accounts", "status": "collection_supported", "max_rows": 2000, "privacy": "moderate", "note": "Метаданные локальных записей и Administrators, без обхода доменных групп."},
    {"id": "security_events", "title": "События безопасности", "platforms": ["windows"], "source": "SecurityEvents", "status": "collection_supported", "max_rows": 50000, "privacy": "high", "note": "Security за окно профиля. Обычные запуски процессов не собираются: остаётся EventID 4688 только с загрузкой, кодированной командой, стартом из временного каталога или из браузера и офиса."},
    {"id": "powershell_events", "title": "События PowerShell", "platforms": ["windows"], "source": "PowerShellEvents", "status": "collection_supported", "max_rows": 25000, "privacy": "high", "note": "Операционные события PowerShell; ScriptBlock может содержать чувствительные данные."},
    {"id": "defender_events", "title": "События Microsoft Defender", "platforms": ["windows"], "source": "DefenderEvents", "status": "collection_supported", "max_rows": 20000, "privacy": "high", "note": "Детектирования и изменения состояния Defender без выгрузки сырых файлов."},
    {"id": "rdp_events", "title": "События RDP", "platforms": ["windows"], "source": "RDPEvents", "status": "collection_supported", "max_rows": 20000, "privacy": "high", "note": "Сессии и подключения RDP за ограниченное окно."},
    {"id": "wmi_persistence", "title": "WMI-постоянство", "platforms": ["windows"], "source": "WMIPersistence", "status": "collection_supported", "max_rows": 5000, "privacy": "high", "note": "Метаданные постоянных WMI-подписок без выполнения команд."},
    {"id": "registry_run_keys", "title": "Registry Run/RunOnce", "platforms": ["windows"], "source": "RegistryRunKeys", "status": "collection_supported", "max_rows": 10000, "privacy": "high", "note": "Фиксированный набор Run/RunOnce путей без произвольного Registry-доступа."},
    {"id": "prefetch", "title": "Prefetch", "platforms": ["windows"], "source": "Prefetch", "status": "collection_supported", "max_rows": 20000, "privacy": "high", "note": "Метаданные Prefetch за окно профиля. Сами файлы .pf в архив не копируются."},
    {"id": "amcache", "title": "Amcache", "platforms": ["windows"], "source": "Amcache", "status": "collection_supported", "max_rows": 20000, "privacy": "high", "note": "Метаданные исполненных файлов из Amcache; сырые hive не выгружаются."},
    {"id": "lnk_jump_lists", "title": "LNK и Jump Lists", "platforms": ["windows"], "source": "LnkJumpLists", "status": "collection_supported", "max_rows": 20000, "privacy": "high", "note": "Метаданные LNK и Jump Lists. Сами файлы ярлыков и их цели в архив не копируются."},
    {"id": "srum", "title": "SRUM", "platforms": ["windows"], "source": "SRUM", "status": "collection_supported", "max_rows": 20000, "privacy": "high", "note": "Ограниченная телеметрия использования приложений; сырые ESE-файлы не выгружаются."},
    {"id": "mft_usn", "title": "MFT/USN", "platforms": ["windows"], "source": "MftUsn", "status": "collection_supported", "max_rows": 50000, "privacy": "high", "note": "MFT и USN только диска C: и только за окно профиля, не больше лимита строк."},
    {"id": "linux_services", "title": "Linux systemd services/timers", "platforms": ["linux"], "source": "LinuxServices", "status": "collection_supported", "max_rows": 5000, "privacy": "high", "note": "Фиксированные systemd unit-файлы и timers. Сборщик их включает; команды из unit не выполняются."},
    {"id": "linux_crontab", "title": "Linux cron", "platforms": ["linux"], "source": "LinuxCron", "status": "collection_supported", "max_rows": 5000, "privacy": "high", "note": "Ограниченное чтение системных cron-путей. Сборщик их включает; произвольные пути не собираются."},
    {"id": "linux_suid", "title": "Linux SUID/SGID", "platforms": ["linux"], "source": "LinuxSuidSgid", "status": "collection_supported", "max_rows": 10000, "privacy": "high", "note": "Метаданные SUID/SGID в фиксированных системных каталогах. Сборщик их включает; это не вывод о компрометации."},]

def validate_profile(platform, artifacts, timeout_seconds, event_days):
    if platform not in {"windows", "linux"}:
        raise ValueError("Поддерживаются Windows и Linux")
    allowed = {x["id"] for x in CATALOG if platform in x["platforms"]}
    if not artifacts or len(artifacts) != len(set(artifacts)) or not set(artifacts) <= allowed:
        raise ValueError("Выберите неповторяющиеся сборы, совместимые с ОС")
    if not 60 <= timeout_seconds <= 3600 or not 1 <= event_days <= 30:
        raise ValueError("Лимит времени: 60–3600 секунд; окно событий: 1–30 дней")

@contextmanager
def connection(base: Path):
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    db = sqlite3.connect(base / "hunting-profiles.sqlite", timeout=15)
    try:
        with db:
            db.execute("CREATE TABLE IF NOT EXISTS profiles (id TEXT PRIMARY KEY, company_id INTEGER NOT NULL, created_at TEXT NOT NULL, body TEXT NOT NULL)")
            db.execute("CREATE INDEX IF NOT EXISTS profiles_tenant_created ON profiles(company_id, created_at)")
            yield db
    finally:
        db.close()

def create_profile(base, company_id, name, platform, artifacts, timeout_seconds, event_days):
    validate_profile(platform, artifacts, timeout_seconds, event_days)
    name = name.strip()
    if not name or len(name) > 120 or any(ord(c) < 32 for c in name):
        raise ValueError("Название должно содержать 1–120 символов без управляющих знаков")
    row = {"id": uuid.uuid4().hex, "company_id": company_id, "name": name,
           "platform": platform, "artifacts": artifacts, "timeout_seconds": timeout_seconds,
           "event_days": event_days, "created_at": datetime.now(timezone.utc).isoformat(),
           "status": "profile_saved", "encryption_required": True}
    with connection(base) as db:
        db.execute("INSERT INTO profiles VALUES (?, ?, ?, ?)", (row["id"], company_id, row["created_at"], json.dumps(row, ensure_ascii=False)))
    return row

def list_profiles(base, company_id):
    with connection(base) as db:
        return [json.loads(x[0]) for x in db.execute("SELECT body FROM profiles WHERE company_id=? ORDER BY created_at DESC LIMIT 100", (company_id,))]

def get_profile(base, company_id, profile_id):
    with connection(base) as db:
        row = db.execute("SELECT body FROM profiles WHERE company_id=? AND id=?", (company_id, profile_id)).fetchone()
    return json.loads(row[0]) if row else None

def delete_profile(base, company_id, profile_id):
    if not isinstance(profile_id, str) or not re.fullmatch(r"[a-f0-9]{32}", profile_id):
        raise ValueError("Некорректный идентификатор профиля")
    with connection(base) as db:
        cursor = db.execute("DELETE FROM profiles WHERE company_id=? AND id=?", (company_id, profile_id))
        return cursor.rowcount == 1

def export_spec(profile):
    return {"schema": "brosec.offline-profile.v1", "profile_id": profile["id"],
            "platform": profile["platform"], "artifacts": profile["artifacts"],
            "limits": {"timeout_seconds": profile["timeout_seconds"], "event_days": profile["event_days"]},
            "encryption_required": True, "executable": False,
            "note": "Это спецификация профиля, не готовый сборщик. Запуск и развёртывание не выполняются."}
