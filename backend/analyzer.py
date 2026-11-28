from __future__ import annotations

from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from email.utils import parsedate_to_datetime
from html.parser import HTMLParser
from ipaddress import ip_address
import hashlib
import json
import re
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any
from urllib.parse import urlsplit

MAX_UPLOAD_BYTES = 10 * 1024 * 1024
ALLOWED_EXTENSIONS = {".eml", ".json"}
HEADER_NAMES = (
    "From", "To", "Cc", "Reply-To", "Subject", "Date", "Message-ID",
    "Return-Path", "Received", "X-Originating-IP", "X-Sender-IP",
    "Authentication-Results", "DKIM-Signature",
)
EMAIL_RE = re.compile(r"(?<![\w.+-])[\w.+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+(?![\w.-])")
URL_RE = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>\"'`]+")
DOMAIN_RE = re.compile(r"(?i)(?<![@\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63})(?![\w.-])")
V4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
V6_RE = re.compile(r"(?i)(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}(?![\w:])")
HASH_RE = re.compile(r"(?i)(?<![0-9a-f])(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-f])")
DATE_PATTERNS = [
    ("iso8601", re.compile(r"\b\d{4}-\d{2}-\d{2}(?:[T ][0-2]\d:[0-5]\d(?::[0-5]\d)?(?:\.\d+)?(?:Z|[+-][0-2]\d:?\d{2})?)?\b")),
    ("date_dmy", re.compile(r"\b(?:0?[1-9]|[12]\d|3[01])[/-](?:0?[1-9]|1[0-2])[/-](?:19|20)\d{2}\b")),
]


class VisibleText(HTMLParser):
    """Extract visible text and URL-bearing attributes without executing HTML."""
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.references: list[str] = []
        self.hidden_depth = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag.lower() in {"script", "style", "noscript"}:
            self.hidden_depth += 1
        for key, value in attrs:
            if value and key.lower() in {"href", "src", "action", "formaction", "poster"}:
                self.references.append(value)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() in {"script", "style", "noscript"} and self.hidden_depth:
            self.hidden_depth -= 1

    def handle_data(self, data: str) -> None:
        if not self.hidden_depth:
            self.parts.append(data)


def clean_filename(value: str) -> str:
    # Treat both path separators as separators regardless of host OS.
    name = PureWindowsPath(value).name
    name = PurePosixPath(name).name
    name = re.sub(r"[^A-Za-z0-9._() -]", "_", name).strip(" .")
    return name[:180] or "evidence"


def classify(value: str) -> str:
    return "observed" if value else "observed"


def normalize_indicator(kind: str, value: str) -> str:
    if kind in {"urls", "domains", "emails"}:
        return value.rstrip(".,;:!?)]}").lower()
    return value.lower()


def extract_indicators(text: str, source: str, *, classification: str = "observed") -> dict[str, list[dict[str, str]]]:
    found: dict[str, list[dict[str, str]]] = {k: [] for k in ("emails", "domains", "urls", "ipv4", "ipv6", "hashes", "dates")}

    def add(kind: str, value: str) -> None:
        value = value.strip().rstrip(".,;:!?)]}")
        if not value:
            return
        key = normalize_indicator(kind, value)
        if any(normalize_indicator(kind, x["value"]) == key and x["source"] == source for x in found[kind]):
            return
        found[kind].append({"value": value, "source": source, "classification": classification})

    for match in URL_RE.finditer(text):
        raw = match.group(0).rstrip(".,;:!?)]}")
        add("urls", raw)
        candidate = raw if "://" in raw else "https://" + raw
        # Indicator extraction must remain best-effort: malformed bracketed
        # IPv6 literals can make urllib.parse raise ValueError here.
        try:
            host = urlsplit(candidate).hostname
        except ValueError:
            host = None
        if host:
            try:
                ip_address(host)
            except ValueError:
                if "." in host:
                    add("domains", host)
    for match in EMAIL_RE.finditer(text):
        add("emails", match.group(0))
        domain = match.group(0).rsplit("@", 1)[1]
        add("domains", domain)
    for match in DOMAIN_RE.finditer(text):
        add("domains", match.group(0))
    for match in V4_RE.finditer(text):
        try:
            ip = ip_address(match.group(0))
            if ip.version == 4:
                add("ipv4", str(ip))
        except ValueError:
            pass
    for match in V6_RE.finditer(text):
        raw = match.group(0).strip("[]")
        try:
            ip = ip_address(raw)
            if ip.version == 6:
                add("ipv6", str(ip))
        except ValueError:
            pass
    for match in HASH_RE.finditer(text):
        add("hashes", match.group(0))
    for label, pattern in DATE_PATTERNS:
        for match in pattern.finditer(text):
            add("dates", match.group(0))
            found["dates"][-1]["format"] = label
    return found


def _decode_payload(part: Any) -> bytes:
    try:
        payload = part.get_payload(decode=True)
        if payload is not None:
            return payload
    except Exception:
        pass
    raw = part.get_payload()
    if isinstance(raw, str):
        return raw.encode(part.get_content_charset() or "utf-8", errors="replace")
    return b""


def _part_text(part: Any) -> str:
    try:
        content = part.get_content()
        return content if isinstance(content, str) else ""
    except Exception:
        payload = _decode_payload(part)
        return payload.decode(part.get_content_charset() or "utf-8", errors="replace")


def _date_event(header: str, value: str, order: int) -> dict[str, Any] | None:
    candidate = value.rsplit(";", 1)[-1].strip() if header.lower() == "received" else value.strip()
    try:
        parsed = parsedate_to_datetime(candidate)
        if parsed.tzinfo is None:
            return {"event": header, "original": value, "utc": None, "source": f"header:{header}", "classification": "observed", "note": "Fuso ausente; conversão para UTC não realizada."}
        return {"event": header, "original": value, "utc": parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"), "source": f"header:{header}", "classification": "derived", "order": order}
    except (TypeError, ValueError, OverflowError):
        return None


def _correlations(indicators: dict[str, list[dict[str, str]]]) -> list[dict[str, Any]]:
    relations: list[dict[str, Any]] = []
    for kind, values in indicators.items():
        grouped: dict[str, list[dict[str, str]]] = {}
        for item in values:
            grouped.setdefault(normalize_indicator(kind, item["value"]), []).append(item)
        for group in grouped.values():
            sources = sorted({item["source"] for item in group})
            if len(sources) > 1:
                relations.append({"type": "repeated_indicator", "indicator_type": kind, "value": group[0]["value"], "sources": sources, "justification": "O mesmo valor foi extraído em mais de um campo ou parte do mesmo arquivo.", "classification": "derived"})
    for item in indicators.get("urls", []):
        try:
            host = urlsplit(item["value"] if "://" in item["value"] else "https://" + item["value"]).hostname
        except ValueError:
            host = None
        if host and "." in host:
            relations.append({"type": "url_host", "url": item["value"], "domain": host.lower(), "sources": [item["source"]], "justification": "O hostname foi lido da própria URL; relação sintática, não atribuição de controle.", "classification": "derived"})
    return relations


def _suggestions(indicators: dict[str, list[dict[str, str]]]) -> dict[str, list[str]]:
    mapping = {
        "domains": ["RDAP.org", "Google Public DNS", "Wayback Machine"],
        "ipv4": ["ARIN", "Hurricane Electric BGP", "RIPEstat"],
        "ipv6": ["ARIN", "Hurricane Electric BGP", "RIPEstat"],
        "urls": ["URLScan.io", "VirusTotal", "PhishTank"],
        "hashes": ["VirusTotal"],
        "emails": ["Message Header Analyzer"],
    }
    return {kind: mapping.get(kind, []) for kind, items in indicators.items() if items}


def _response(filename: str, extension: str, raw: bytes, fields: list[dict[str, Any]], indicators: dict[str, list[dict[str, str]]], *, identity: dict[str, list[str]] | None = None, attachments: list[dict[str, Any]] | None = None, mime_parts: list[dict[str, Any]] | None = None, timeline: list[dict[str, Any]] | None = None, alerts: list[dict[str, str]] | None = None) -> dict[str, Any]:
    count = sum(len(items) for items in indicators.values())
    now = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    return {
        "evidence": {"filename": filename, "format": extension.lstrip("."), "size_bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(), "processed_at_utc": now, "classification": "derived"},
        "summary": {"indicator_count": count, "attachment_count": len(attachments or []), "field_count": len(fields)},
        "identity": identity or {}, "fields": fields, "indicators": indicators,
        "attachments": attachments or [], "mime_parts": mime_parts or [],
        "timeline": sorted(timeline or [], key=lambda x: x.get("utc") or ""),
        "correlations": _correlations(indicators), "suggested_sources": _suggestions(indicators),
        "alerts": alerts or [],
        "limitations": [
            "A análise é local e automatizada; requer interpretação humana.",
            "Nenhuma URL foi aberta e nenhum recurso externo foi carregado.",
            "Não houve consulta de reputação, DNS, RDAP ou validação criptográfica de SPF/DKIM/DMARC.",
            "A extração de datas do corpo é indicativa e pode incluir texto que não representa evento real.",
            "Anexos não são executados; somente metadados, tamanho e hash são calculados.",
        ],
    }


def analyze_eml(filename: str, raw: bytes) -> dict[str, Any]:
    message = BytesParser(policy=policy.default).parsebytes(raw)
    if not any(message.get(name) for name in ("From", "To", "Subject", "Date", "Message-ID", "MIME-Version", "Return-Path")):
        raise ValueError("O arquivo não contém cabeçalhos EML reconhecidos.")
    fields: list[dict[str, Any]] = []
    identity: dict[str, list[str]] = {}
    timeline: list[dict[str, Any]] = []
    auth: list[dict[str, str]] = []
    alerts: list[dict[str, str]] = []
    indicator_text: list[tuple[str, str]] = []
    order = 0
    for name in HEADER_NAMES:
        values = message.get_all(name, [])
        if values:
            identity[name.lower().replace("-", "_")] = [str(v) for v in values]
        for value in values:
            value_s = str(value)
            fields.append({"name": name, "value": value_s, "source": f"header:{name}", "classification": "observed"})
            indicator_text.append((value_s, f"header:{name}"))
            if name.lower() in {"date", "received"}:
                order += 1
                event = _date_event(name, value_s, order)
                if event:
                    timeline.append(event)
            if name.lower() == "authentication-results":
                for method, result in re.findall(r"(?i)\b(spf|dkim|dmarc)\s*=\s*([a-z0-9_-]+)", value_s):
                    auth.append({"mechanism": method.lower(), "result": result.lower(), "header": name, "context": value_s, "classification": "observed"})

    attachments: list[dict[str, Any]] = []
    mime_parts: list[dict[str, Any]] = []
    content_blocks: list[tuple[str, str]] = []
    for index, part in enumerate(message.walk()):
        if part.is_multipart():
            continue
        content_type = part.get_content_type().lower()
        filename_part = part.get_filename()
        payload = _decode_payload(part)
        mime_parts.append({"part": index, "content_type": content_type, "disposition": part.get_content_disposition(), "filename": filename_part, "size_bytes": len(payload), "content_id": part.get("Content-ID"), "classification": "observed"})
        if filename_part or part.get_content_disposition() == "attachment":
            safe_name = clean_filename(filename_part or f"attachment-{index}")
            attachments.append({"filename": safe_name, "extension": PurePosixPath(safe_name).suffix.lower(), "mime_type": content_type, "size_bytes": len(payload), "sha256": hashlib.sha256(payload).hexdigest(), "executed": False, "classification": "derived"})
            continue
        if content_type in {"text/plain", "text/html"}:
            content = _part_text(part)
            if content_type == "text/html":
                parser = VisibleText(); parser.feed(content)
                for ref in parser.references:
                    content_blocks.append((ref, f"body:html_attribute:{index}"))
                content = " ".join(parser.parts) + " " + " ".join(parser.references)
            content_blocks.append((content, f"body:{content_type}:{index}"))

    indicators: dict[str, list[dict[str, str]]] = {k: [] for k in ("emails", "domains", "urls", "ipv4", "ipv6", "hashes", "dates")}
    for text, source in indicator_text + content_blocks:
        extracted = extract_indicators(text, source)
        for key, items in extracted.items(): indicators[key].extend(items)
    for key in indicators:
        seen: set[tuple[str, str]] = set(); unique=[]
        for item in indicators[key]:
            marker=(normalize_indicator(key,item["value"]),item["source"])
            if marker not in seen: seen.add(marker); unique.append(item)
        indicators[key]=unique

    for date_item in indicators["dates"]:
        if date_item["source"].startswith("body:"):
            timeline.append({"event": "Data declarada no corpo", "original": date_item["value"], "utc": None, "source": date_item["source"], "classification": "observed", "note": "Data textual; fuso e significado não inferidos."})

    if auth:
        alerts.append({"title": "Resultados de autenticação observados", "detail": "Os valores SPF/DKIM/DMARC foram copiados do cabeçalho Authentication-Results. Não houve consulta DNS nem validação criptográfica; PASS não confirma legitimidade do remetente.", "classification": "observed"})
    if not attachments:
        alerts.append({"title": "Nenhum anexo identificado", "detail": "A estrutura MIME analisada não apresentou partes tratadas como anexos.", "classification": "observed"})
    else:
        alerts.append({"title": "Anexos não executados", "detail": "Foram calculados metadados e SHA-256 localmente; nenhum anexo foi aberto ou executado.", "classification": "observed"})
    alerts.append({"title": "Links não acessados", "detail": "URLs foram extraídas do conteúdo; a aplicação não as abriu e não enviou indicadores a serviços externos.", "classification": "observed"})
    result = _response(filename, ".eml", raw, fields, indicators, identity=identity, attachments=attachments, mime_parts=mime_parts, timeline=timeline, alerts=alerts)
    result["authentication"] = auth
    return result


def _walk_json(value: Any, path: str = "data") -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    if isinstance(value, dict):
        for key, child in value.items():
            child_path = f"{path}.{key}"
            if isinstance(child, (dict, list)):
                found.extend(_walk_json(child, child_path))
            else:
                found.append({"name": str(key), "value": child, "path": child_path, "classification": "observed"})
    elif isinstance(value, list):
        for index, child in enumerate(value):
            child_path=f"{path}[{index}]"
            if isinstance(child, (dict, list)):
                found.extend(_walk_json(child, child_path))
            else:
                found.append({"name": f"[{index}]", "value": child, "path": child_path, "classification": "observed"})
    else:
        found.append({"name": "data", "value": value, "path": path, "classification": "observed"})
    return found


def analyze_json(filename: str, raw: bytes) -> dict[str, Any]:
    try:
        data=json.loads(raw.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"JSON inválido: {exc}") from exc
    fields=_walk_json(data)
    indicators: dict[str, list[dict[str, str]]] = {k: [] for k in ("emails", "domains", "urls", "ipv4", "ipv6", "hashes", "dates")}
    timeline=[]
    for field in fields:
        value=field["value"]
        if isinstance(value, str):
            source=field["path"]
            extracted=extract_indicators(value,source)
            for key,items in extracted.items(): indicators[key].extend(items)
            if re.search(r"(?i)(date|time|timestamp|created|updated|received|sent|data|hora)",field["name"]):
                if value:
                    normalized = None
                    note = "Campo possivelmente temporal; UTC não calculado."
                    try:
                        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
                        if parsed.tzinfo is not None:
                            normalized = parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
                            note = "Conversão para UTC derivada do fuso informado no valor original."
                    except ValueError:
                        pass
                    timeline.append({"event": field["name"], "original": value, "utc": normalized, "source": source, "classification": "derived" if normalized else "observed", "note": note})
    for key in indicators:
        seen=set(); unique=[]
        for item in indicators[key]:
            marker=(normalize_indicator(key,item["value"]),item["source"])
            if marker not in seen:seen.add(marker);unique.append(item)
        indicators[key]=unique
    alerts=[
        {"title":"JSON tratado como estrutura de dados", "detail":"Campos desconhecidos são exibidos por caminho; nenhum significado investigativo foi presumido.", "classification":"observed"},
        {"title":"Nenhuma consulta externa realizada", "detail":"Indicadores foram extraídos localmente. Fontes OSINT são sugestões para consulta manual.", "classification":"observed"},
    ]
    return _response(filename,".json",raw,fields,indicators,timeline=timeline,alerts=alerts)


def analyze_upload(filename: str, raw: bytes) -> dict[str, Any]:
    safe_name=clean_filename(filename)
    extension=PurePosixPath(safe_name).suffix.lower()
    if extension not in ALLOWED_EXTENSIONS:
        raise ValueError("Formato não permitido. Envie apenas arquivos .eml ou .json.")
    if not raw:
        raise ValueError("O arquivo está vazio.")
    if len(raw)>MAX_UPLOAD_BYTES:
        raise ValueError(f"Arquivo acima do limite de {MAX_UPLOAD_BYTES // (1024*1024)} MB.")
    if extension==".eml": return analyze_eml(safe_name,raw)
    return analyze_json(safe_name,raw)






