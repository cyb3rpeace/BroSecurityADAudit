"""AI-assisted Threat Hunting reasoning helpers.

The model receives bounded, tenant-scoped evidence and must cite the supplied
source/row references. It is an assistant for hypotheses and intersections, not
an incident verdict.
"""
from __future__ import annotations

import os
from typing import Any
import requests


def ask_hunting(runtime: dict[str, Any], question: str, analysis: dict[str, Any]) -> str:
    findings = analysis.get("findings", [])[:80]
    context = {
        "ruleset": analysis.get("ruleset"),
        "rows_reviewed": analysis.get("rows_reviewed", {}),
        "triage_summary": analysis.get("triage_summary", {}),
        "citations": [{"source": item.get("source"), "row_number": item.get("row_number"), "rule_id": item.get("rule_id")} for item in findings],
        "findings": findings,
        "limitations": analysis.get("limitations", []),
    }
    payload = {
        "model": runtime.get("model_name") or os.getenv("LLM_MODEL_NAME") or "llama3",
        "messages": [
            {"role": "system", "content": (
                "Ты помощник форензик-аналитика Threat Hunting. Отвечай на русском. "
                "Работай только с переданным evidence. Для каждого вывода указывай source и row_number. "
                "Разделяй факты, гипотезы и пробелы. Не называй эвристику подтверждённым взломом. "
                "Предложи безопасные следующие проверки и containment только после сохранения evidence."
            )},
            {"role": "user", "content": f"Evidence JSON:\n{context}\n\nВопрос аналитика:\n{question}"},
        ],
    }
    url = (runtime.get("api_url") or os.getenv("LLM_API_URL") or "").rstrip("/")
    if url and not url.endswith("/chat/completions"):
        url += "/chat/completions"
    if not url:
        raise RuntimeError("AI endpoint не настроен")
    key = runtime.get("api_key") or os.getenv("LLM_API_KEY") or ""
    response = requests.post(url, json=payload, headers={"Authorization": f"Bearer {key}"} if key else {}, timeout=120)
    response.raise_for_status()
    body = response.json()
    if isinstance(body, dict) and body.get("choices"):
        return str(body["choices"][0]["message"]["content"])
    if isinstance(body, dict) and isinstance(body.get("message"), dict):
        return str(body["message"].get("content") or body["message"].get("response") or "")
    raise RuntimeError("Модель вернула ответ в неизвестном формате")
