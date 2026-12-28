"""Один запрос к Claude для «ИИ-разбора». Запускается службой на Python из /opt/netmon/venv,
где установлена официальная библиотека anthropic. Вход — JSON на stdin, выход — одна строка
JSON на stdout. Ключ берётся из переменной ANTHROPIC_API_KEY (её передаёт служба).
"""
import json
import sys

import anthropic


def main():
    req = json.load(sys.stdin)
    client = anthropic.Anthropic(timeout=600.0, max_retries=2)
    try:
        with client.beta.messages.stream(
            model=req["model"],
            max_tokens=32000,
            thinking={"type": "adaptive"},
            output_config={"effort": "high"},
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",       # если модель откажется (тема безопасности) — запасная модель
            system=req["system"],
            messages=[{"role": "user", "content": [
                {"type": "text", "text": "<report>\n" + req["report"] + "\n</report>"},
                {"type": "text", "text": req["question"]},
            ]}],
        ) as stream:
            msg = stream.get_final_message()
    except anthropic.AuthenticationError:
        return {"ok": False, "error": "неверный API-ключ Claude"}
    except anthropic.PermissionDeniedError as ex:
        return {"ok": False, "error": f"нет доступа: {ex.message}"}
    except anthropic.RateLimitError:
        return {"ok": False, "error": "превышен лимит запросов Claude — попробуйте позже"}
    except anthropic.BadRequestError as ex:
        return {"ok": False, "error": f"запрос отклонён: {ex.message}"}
    except anthropic.APIStatusError as ex:
        return {"ok": False, "error": f"ошибка Claude API ({ex.status_code}): {ex.message}"}
    except anthropic.APIConnectionError:
        return {"ok": False, "error": "нет связи с api.anthropic.com"}
    text = "".join(b.text for b in msg.content if b.type == "text")
    usage = {"in": msg.usage.input_tokens, "out": msg.usage.output_tokens}
    if msg.stop_reason == "refusal":
        det = getattr(msg, "stop_details", None)
        why = getattr(det, "explanation", None) or getattr(det, "category", None) or ""
        return {"ok": False, "error": f"модель отказалась разбирать отчёт {why}".strip(),
                "usage": usage, "model": msg.model}
    if msg.stop_reason == "max_tokens":
        text += "\n\n_(ответ обрезан по длине)_"
    return {"ok": True, "text": text, "model": msg.model, "usage": usage}


if __name__ == "__main__":
    try:
        out = main()
    except Exception as ex:          # любая другая ошибка — в интерфейс, а не в никуда
        out = {"ok": False, "error": repr(ex)[:500]}
    print(json.dumps(out, ensure_ascii=False))
