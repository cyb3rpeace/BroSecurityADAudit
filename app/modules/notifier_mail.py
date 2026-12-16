"""HTML-отчеты по корпоративному SMTP."""

from __future__ import annotations

import html
import os
import smtplib
from email.message import EmailMessage
from pathlib import Path


_SEV = {
    "critical": ("#ef4444", "Критический"),
    "high": ("#f59e0b", "Высокий"),
    "medium": ("#e879f9", "Средний"),
    "low": ("#22d3ee", "Низкий"),
    "info": ("#a1a1aa", "Справка"),
}


def _badge(severity: str) -> str:
    color, label = _SEV.get(severity.lower(), ("#a1a1aa", severity or "Отметка"))
    return (
        f'<span style="display:inline-block;padding:3px 10px;border-radius:999px;'
        f'background:{color};color:#09090b;font-size:12px;font-weight:600;">{html.escape(label)}</span>'
    )


def _rows(findings: list[dict]) -> str:
    cards = []
    for item in findings[:25]:
        host = html.escape(str(item.get("hostname", "") or "объект не указан"))
        title = html.escape(str(item.get("title", "") or "Находка"))
        cards.append(
            '<table role="presentation" width="100%" cellpadding="0" cellspacing="0" '
            'style="margin:0 0 10px;background:#18181b;border-radius:16px;">'
            '<tr><td style="padding:14px 16px;">'
            f'{_badge(str(item.get("severity", "")))}'
            f'<div style="padding-top:8px;font-size:15px;font-weight:650;line-height:1.35;color:#fafafa;">{title}</div>'
            f'<div style="padding-top:4px;font-size:13px;color:#a1a1aa;">{host}</div>'
            "</td></tr></table>"
        )
    if not cards:
        return '<div style="color:#a1a1aa;font-size:14px;">Новых находок в этом письме нет.</div>'
    return "".join(cards)


def _counts(findings: list[dict]) -> str:
    order = ("critical", "high", "medium", "low")
    chips = []
    for key in order:
        amount = sum(1 for item in findings if str(item.get("severity", "")).lower() == key)
        if not amount:
            continue
        color, label = _SEV[key]
        chips.append(
            f'<td style="padding:0 8px 0 0;">'
            f'<div style="background:#18181b;border-radius:16px;padding:12px 16px;min-width:96px;">'
            f'<div style="color:#a1a1aa;font-size:12px;">{label}</div>'
            f'<div style="color:{color};font-size:26px;font-weight:750;line-height:1.15;padding-top:4px;">{amount}</div>'
            f"</div></td>"
        )
    if not chips:
        return ""
    return f'<table role="presentation" style="border-collapse:separate;margin:0 0 18px;"><tr>{"".join(chips)}</tr></table>'


def platform_url() -> str:
    return (os.getenv("APP_PUBLIC_URL") or "").strip().rstrip("/")


def usable_address(value: str) -> str:
    text = (value or "").strip()
    if text.count("@") != 1:
        return ""
    domain = text.split("@", 1)[1].lower()
    if domain in {"local", "company.local", "example.com", "example.local"}:
        return ""
    return text


def send_report(
    company_name: str,
    summary: str,
    findings: list[dict],
    pdf_path: str | None = None,
    recipient: str | None = None,
    channel: dict | None = None,
    subject: str | None = None,
    headline: str | None = None,
    include_findings: bool = True,
) -> dict[str, str | bool]:
    channel = channel or {}
    server = (channel.get("server") or os.getenv("SMTP_SERVER") or "").strip()
    sender = usable_address(channel.get("sender") or "") or usable_address(os.getenv("SMTP_FROM") or "") or usable_address(channel.get("username") or "") or usable_address(os.getenv("SMTP_USER") or "")
    target = usable_address(recipient or "") or usable_address(os.getenv("SMTP_TO") or "") or usable_address(channel.get("username") or "") or usable_address(os.getenv("SMTP_USER") or "")
    if not server or server.endswith("company.local") or not sender or not target:
        return {"ok": False, "error": "Почта не настроена: укажите сервер, адрес отправителя и получателя."}
    port = int(channel.get("port") or os.getenv("SMTP_PORT") or "587")
    security = (channel.get("security") or "").strip().lower()
    username = (channel.get("username") or os.getenv("SMTP_USER") or "").strip()
    password = channel.get("password") if channel.get("password") is not None else (os.getenv("SMTP_PASSWORD") or "")
    message = EmailMessage()
    message["Subject"] = subject or f"Паспорт безопасности домена — {company_name}"
    message["From"] = sender
    message["To"] = target
    link = platform_url()
    plain = summary or "Сводка проверки BroSec Audit AD."
    if link:
        plain = plain + "\n\nПерейти в платформу: " + link
    message.set_content(plain)
    shown = findings[:25]
    more = len(findings) - len(shown)
    more_line = f'<p style="margin:12px 0 0;color:#a1a1aa;font-size:12px;">В письме первые {len(shown)} из {len(findings)}. Остальные {more} остаются в консоли.</p>' if more > 0 else ""
    title = headline or "Паспорт безопасности домена"
    findings_block = ""
    if include_findings:
        findings_block = f"""
        <tr><td style="padding:8px 28px 0;color:#fafafa;font-size:14px;font-weight:650;">Находки</td></tr>
        <tr><td style="padding:10px 28px 0;">
          {_rows(shown)}
          {more_line}
        </td></tr>"""
    button = ""
    if link:
        button = (
            '<tr><td style="padding:18px 28px 0;">'
            f'<a href="{html.escape(link, quote=True)}" '
            'style="display:inline-block;background:#e879f9;color:#09090b;text-decoration:none;'
            'font-weight:650;font-size:14px;padding:12px 18px;border-radius:999px;">Перейти в платформу</a>'
            "</td></tr>"
        )
    logo = Path(__file__).resolve().parents[1] / "static" / "logo.png"
    mark = '<img src="cid:brosec-logo" width="64" height="64" alt="" style="display:block;border-radius:16px;border:0;">' if logo.is_file() else ""
    html_body = f"""<!DOCTYPE html>
<html lang="ru"><head><meta charset="utf-8"></head><body style="margin:0;padding:0;background:#09090b;color:#fafafa;font-family:Segoe UI,Arial,sans-serif;">
  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#09090b;">
    <tr><td align="center" style="padding:32px 16px;">
      <table role="presentation" width="640" cellpadding="0" cellspacing="0" style="width:640px;max-width:640px;background:#111113;border-radius:20px;">
        <tr><td style="padding:22px 28px 8px;">
          <table role="presentation" cellpadding="0" cellspacing="0"><tr>
            <td style="padding-right:14px;vertical-align:middle;">{mark}</td>
            <td style="vertical-align:middle;">
              <div style="color:#e879f9;font-size:11px;letter-spacing:.14em;font-weight:650;">BROSEC AUDIT AD</div>
              <div style="font-size:22px;font-weight:650;line-height:1.3;padding-top:4px;">{html.escape(title)}</div>
            </td>
          </tr></table>
        </td></tr>
        <tr><td style="padding:4px 28px 0;color:#a1a1aa;font-size:14px;">{html.escape(company_name)}</td></tr>
        <tr><td style="padding:16px 28px 0;">{_counts(shown) if include_findings else ""}</td></tr>
        <tr><td style="padding:4px 28px 0;">
          <div style="background:#18181b;border-radius:16px;padding:16px 18px;color:#e4e4e7;font-size:14px;line-height:1.5;white-space:pre-wrap;">{html.escape(summary or "Сводка проверки BroSec Audit AD.")}</div>
        </td></tr>
        {findings_block}
        {button}
        <tr><td style="padding:16px 28px 24px;color:#71717a;font-size:12px;line-height:1.5;">Пароли, билеты и значения cpassword в письмо не попадают. Закрытие находки выполняется в консоли.</td></tr>
      </table>
    </td></tr>
  </table>
</body></html>"""
    message.add_alternative(html_body, subtype="html")
    if logo.is_file():
        part = message.get_payload()[-1]
        part.add_related(logo.read_bytes(), maintype="image", subtype="png", cid="<brosec-logo>")
    attachment = Path(pdf_path) if pdf_path else None
    if attachment and attachment.is_file():
        message.add_attachment(
            attachment.read_bytes(),
            maintype="application",
            subtype="pdf",
            filename=attachment.name,
        )
    try:
        if security == "ssl" or (not security and port == 465):
            smtp_cm = smtplib.SMTP_SSL(server, port, timeout=20)
        else:
            smtp_cm = smtplib.SMTP(server, port, timeout=20)
        with smtp_cm as smtp:
            smtp.ehlo()
            if security == "starttls" or (not security and port == 587):
                smtp.starttls()
                smtp.ehlo()
            if username and password and password != "password":
                smtp.login(username, password)
            smtp.send_message(message)
    except (OSError, smtplib.SMTPException) as exc:
        return {"ok": False, "error": f"Письмо не отправлено: {exc}"}
    return {"ok": True, "error": ""}
