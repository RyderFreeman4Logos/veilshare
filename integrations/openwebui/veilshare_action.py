"""
title: VeilShare
description: Publish the selected conversation snapshot to your encrypted VeilShare vault.
version: 0.1.0
license: MIT OR Apache-2.0
"""

import asyncio
import http.client
import json
import logging
import math
import re
import socket
from html import unescape
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from open_webui.models.chats import Chats
from open_webui.socket.main import get_user_id_from_session_pool
from pydantic import BaseModel, Field

MAX_MESSAGES = 4096
MAX_REQUEST_BYTES = 16 * 1024 * 1024
MAX_RESPONSE_BYTES = 16 * 1024
MAX_SAFE_INTEGER = (1 << 53) - 1
LOGGER = logging.getLogger("veilshare.action")
LEGACY_TOOL_MARKUP = re.compile(
    r"<\s*details\b[^<]*?\btype\s*=\s*(?:['\"]\s*)?tool_calls\b", re.IGNORECASE
)
LEGACY_TOOL_ERROR = (
    "A saved tool call could not be converted safely. This conversation was not shared."
)
PRIVATE_KEYS = {
    "access_token",
    "api_key",
    "authorization",
    "avatar",
    "avatar_url",
    "cookie",
    "email",
    "file_path",
    "filepath",
    "headers",
    "local_path",
    "password",
    "path",
    "profile_image_url",
    "secret",
    "system",
    "system_prompt",
    "token",
}


class ShareError(Exception):
    """An error message safe to show without including input or credentials."""


def record(value):
    return value if isinstance(value, dict) else {}


def items(value):
    return value if isinstance(value, list) else []


def text(value):
    return value if isinstance(value, str) and value else None


def identifier(value):
    value = text(value)
    if value and all(ord(char) >= 32 for char in value):
        try:
            if len(value.encode()) <= 256:
                return value
        except UnicodeError:
            pass
    return None


def nonnegative_int(value):
    return value if type(value) is int and 0 <= value <= MAX_SAFE_INTEGER else None


def part_text(value):
    if isinstance(value, str):
        return value
    return "".join(
        part["text"]
        for part in items(value)
        if isinstance(part, dict)
        and part.get("type")
        in {"text", "input_text", "output_text", "summary_text", "reasoning_text"}
        and isinstance(part.get("text"), str)
    )


def private_key(key):
    name = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", key).lower().replace("-", "_")
    return name in PRIVATE_KEYS or name.endswith(("_token", "_secret", "_api_key"))


def safe_tool_value(value, depth=0):
    """Preserve tool JSON while excluding known private fields and embedded binaries."""
    if depth > 16:
        raise ShareError("Tool metadata exceeds the archive nesting limit.")
    if isinstance(value, str):
        if LEGACY_TOOL_MARKUP.search(unescape(value)):
            raise ShareError(LEGACY_TOOL_ERROR)
        if value.startswith("data:") and ";base64," in value:
            return None
        if depth == 0 and value.lstrip().startswith(("{", "[")):
            try:
                parsed = json.loads(value)
            except ValueError:
                return value
            except RecursionError:
                raise ShareError(
                    "Tool metadata exceeds the archive nesting limit."
                ) from None
            return safe_tool_value(parsed, depth + 1)
        return value
    if isinstance(value, list):
        return [safe_tool_value(item, depth + 1) for item in value]
    if isinstance(value, dict):
        return {
            key: safe_tool_value(item, depth + 1)
            for key, item in value.items()
            if not private_key(key)
        }
    if type(value) is int and abs(value) > MAX_SAFE_INTEGER:
        # JSON in native tool outputs can carry integers JavaScript cannot represent.
        return str(value)
    if type(value) is float and not math.isfinite(value):
        raise ShareError("Tool metadata contains a non-finite number.")
    return value


def legacy_json(value):
    try:
        return json.loads(value) if value else None
    except (ValueError, RecursionError):
        raise ShareError(LEGACY_TOOL_ERROR) from None


def legacy_tool_value(value):
    # These serializers may encode an existing JSON object as a JSON string.
    if isinstance(value, str) and value.lstrip().startswith(("{", "[")):
        value = legacy_json(value)
    return safe_tool_value(value)


def legacy_calls(attrs):
    if attrs.get("done") == "false":
        raise ShareError("Wait until the selected conversation has finished.")
    status = "completed" if attrs.get("done") == "true" else None
    if "content" in attrs or "results" in attrs:
        calls, results = (
            legacy_json(attrs.get("content")),
            legacy_json(attrs.get("results")),
        )
        if (
            not isinstance(calls, list)
            or not calls
            or (results is not None and not isinstance(results, list))
        ):
            raise ShareError(LEGACY_TOOL_ERROR)
        outputs = {}
        for result in results or []:
            result = record(result)
            call_id = identifier(result.get("tool_call_id"))
            if not call_id or call_id in outputs:
                raise ShareError(LEGACY_TOOL_ERROR)
            outputs[call_id] = result.get("content")
        grouped = []
        for call in calls:
            call = record(call)
            call_id = identifier(call.get("id"))
            function = record(call.get("function"))
            name = identifier(function.get("name"))
            if not call_id or not name:
                raise ShareError(LEGACY_TOOL_ERROR)
            grouped.append(
                {
                    "id": call_id,
                    "name": name,
                    "arguments": legacy_tool_value(function.get("arguments")),
                    "result": legacy_tool_value(outputs.pop(call_id, None)),
                    "status": status,
                }
            )
        if outputs:
            raise ShareError(LEGACY_TOOL_ERROR)
        return grouped
    name = identifier(attrs.get("name"))
    if not name:
        raise ShareError(LEGACY_TOOL_ERROR)
    return [
        {
            "id": identifier(attrs.get("id")),
            "name": name,
            "arguments": legacy_tool_value(legacy_json(attrs.get("arguments"))),
            "result": legacy_tool_value(legacy_json(attrs.get("result"))),
            "status": status,
        }
    ]


class LegacyToolMarkup(HTMLParser):
    """Use parsed tag boundaries to remove tools without rewriting surrounding Markdown."""

    def __init__(self, source):
        super().__init__(convert_charrefs=False)
        self.line_offsets = [0, *(match.end() for match in re.finditer("\n", source))]
        self.source = source
        self.start = None
        self.spans = []
        self.calls = []

    def source_offset(self):
        line, column = self.getpos()
        return self.line_offsets[line - 1] + column

    def handle_starttag(self, tag, attrs):
        if tag != "details":
            return
        if self.start is not None:
            raise ShareError(LEGACY_TOOL_ERROR)
        if any(
            key == "type" and (value or "").strip().lower() == "tool_calls"
            for key, value in attrs
        ):
            values = dict(attrs)
            if len(values) != len(attrs):
                raise ShareError(LEGACY_TOOL_ERROR)
            self.start = self.source_offset()
            self.calls.extend(legacy_calls(values))

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag == "details" and self.start is not None:
            self.finish(self.source_offset() + len(self.get_starttag_text()))

    def handle_endtag(self, tag):
        if tag == "details" and self.start is not None:
            self.finish(self.source.index(">", self.source_offset()) + 1)

    def finish(self, end):
        self.spans.append((self.start, end))
        self.start = None

    def extract(self):
        self.feed(self.source)
        self.close()
        parts = []
        last_end = 0
        for start, end in self.spans:
            parts.append(self.source[last_end:start])
            last_end = end
        parts.append(self.source[last_end:])
        clean = "".join(parts)
        # HTMLParser can skip malformed, commented, or literal raw-text markup.
        if self.start is not None or LEGACY_TOOL_MARKUP.search(unescape(clean)):
            raise ShareError(LEGACY_TOOL_ERROR)
        return clean, self.calls


def remove_legacy_tools(value):
    if not value or "<details" not in unescape(value).lower():
        return value, []
    return LegacyToolMarkup(value).extract()


def reasoning_entries(message, output):
    entries = [entry for entry in output if entry.get("type") == "reasoning"]
    if not entries:
        reasoning = message.get("reasoning")
        entries = items(reasoning) or [reasoning or message.get("reasoning_content")]
    result = []
    for entry in entries:
        entry_data = record(entry)
        summary = text(part_text(entry_data.get("summary")))
        reasoning = text(entry) or text(
            part_text(entry_data.get("text") or entry_data.get("content"))
        )
        if summary or reasoning:
            value = {"summary": summary, "text": reasoning}
            if value not in result:
                result.append(value)
    return result


def tool_calls(message, output):
    results = {
        entry.get("call_id"): entry
        for entry in output
        if entry.get("type") == "function_call_output"
        and identifier(entry.get("call_id"))
    }
    calls = [entry for entry in output if entry.get("type") == "function_call"]
    result = []
    for source in calls or items(message.get("tool_calls")):
        call = record(source)
        function = record(call.get("function")) or call
        name = identifier(function.get("name"))
        if not name:
            continue
        call_id = identifier(call.get("call_id") or call.get("id"))
        reply = results.get(call_id, {})
        raw_result = part_text(reply.get("output")) if reply else call.get("result")
        result.append(
            {
                "id": call_id,
                "name": name,
                "arguments": safe_tool_value(function.get("arguments")),
                "result": safe_tool_value(raw_result),
                "status": identifier(reply.get("status") or call.get("status")),
            }
        )
    return result


def source_url(value):
    value = text(value)
    if (
        not value
        or len(value.encode()) > 8192
        or any(char.isspace() or ord(char) < 32 for char in value)
    ):
        return None
    try:
        url = urlsplit(value)
        if (
            url.scheme not in {"https", "http"}
            or not url.hostname
            or url.username
            or url.password
        ):
            return None
        query = parse_qsl(url.query, max_num_fields=128)
        if any(private_key(name) for name, _ in query):
            return None
        return urlunsplit(url._replace(fragment=""))
    except ValueError:
        return None


def sources(message):
    result = []
    for source in items(message.get("sources") or message.get("citations")):
        source = record(source)
        nested = record(source.get("source"))
        documents = items(source.get("document"))
        fields = {
            "id": identifier(source.get("id") or nested.get("id")),
            "title": text(
                source.get("title") or nested.get("name") or nested.get("title")
            ),
            "url": source_url(source.get("url") or nested.get("url")),
            "text": text(source.get("text"))
            or text("\n\n".join(item for item in documents if isinstance(item, str))),
        }
        if any(fields.values()):
            result.append(fields)
    return result


def attachments(message):
    result = []
    for attachment in items(message.get("attachments_meta") or message.get("files")):
        attachment = record(attachment)
        file = record(attachment.get("file"))
        metadata = record(file.get("meta")) or record(attachment.get("meta"))
        name = text(
            attachment.get("name") or file.get("filename") or metadata.get("name")
        )
        fields = {
            "id": identifier(attachment.get("id") or file.get("id")),
            "name": name.replace("\\", "/").rsplit("/", 1)[-1] if name else None,
            "mime_type": identifier(
                attachment.get("mime_type") or metadata.get("content_type")
            ),
            "size_bytes": nonnegative_int(
                attachment.get("size_bytes", metadata.get("size"))
            ),
        }
        if any(value is not None for value in fields.values()):
            result.append(fields)
    return result


def usage(message):
    source = record(message.get("usage")) or record(message.get("info"))
    prompt = record(source.get("prompt_tokens_details"))
    completion = record(source.get("completion_tokens_details"))
    fields = {
        "prompt_tokens": nonnegative_int(
            source.get("prompt_tokens", source.get("input_tokens"))
        ),
        "completion_tokens": nonnegative_int(
            source.get("completion_tokens", source.get("output_tokens"))
        ),
        "total_tokens": nonnegative_int(source.get("total_tokens")),
        "reasoning_tokens": nonnegative_int(
            source.get("reasoning_tokens", completion.get("reasoning_tokens"))
        ),
        "cached_tokens": nonnegative_int(
            source.get("cached_tokens", prompt.get("cached_tokens"))
        ),
    }
    return {key: value for key, value in fields.items() if value is not None} or None


def export_message(message, parent, expose_system_prompt):
    role = message.get("role")
    if role not in {"system", "user", "assistant", "tool"}:
        raise ShareError(
            "The selected conversation contains an unsupported message role."
        )
    base = {"id": message["id"], "parent_id": parent, "role": role, "content": ""}
    if role == "system" and not expose_system_prompt:
        return base
    output = [item for item in items(message.get("output")) if isinstance(item, dict)]
    if role == "assistant" and (
        message.get("done") is False
        or any(
            item.get("status")
            in {"in_progress", "pending", "queued", "requires_approval"}
            for item in output
        )
    ):
        raise ShareError("Wait until the selected conversation has finished.")

    raw, legacy_raw = remove_legacy_tools(text(message.get("content")))
    rendered = "".join(
        part_text(item.get("content"))
        for item in output
        if item.get("type") == "message"
    )
    rendered, legacy_rendered = remove_legacy_tools(rendered)
    base["content"] = rendered or raw or ""
    base["model"] = identifier(message.get("selectedModelId") or message.get("model"))
    base["timestamp"] = nonnegative_int(message.get("timestamp"))
    source_raw, legacy_source_raw = remove_legacy_tools(
        text(message.get("raw_content"))
    )
    source_raw = source_raw or raw
    if source_raw and source_raw != base["content"]:
        base["raw_content"] = source_raw
    base["reasoning"] = reasoning_entries(message, output)
    base["tool_calls"] = tool_calls(message, output)
    tool_ids = {call["id"] for call in base["tool_calls"] if call["id"]}
    for call in legacy_rendered + legacy_raw + legacy_source_raw:
        if call["id"] in tool_ids or call in base["tool_calls"]:
            continue
        base["tool_calls"].append(call)
        if call["id"]:
            tool_ids.add(call["id"])
    base["sources"] = sources(message)
    base["attachments_meta"] = attachments(message)
    base["usage"] = usage(message)
    return base


def snapshot(chat, leaf, expose_system_prompt):
    stored = record(chat.chat)
    messages = record(record(stored.get("history")).get("messages"))
    selected = record(messages.get(leaf))
    if selected.get("role") != "assistant":
        raise ShareError("Select a saved assistant message to share.")
    ancestry = []
    seen = set()
    current = leaf
    while current is not None:
        current_message = record(messages.get(current))
        if (
            current in seen
            or len(seen) >= MAX_MESSAGES
            or current_message.get("id") != current
        ):
            raise ShareError("The selected message has missing or invalid ancestry.")
        parent = current_message.get("parentId")
        if "parentId" not in current_message or (
            parent is not None and not identifier(parent)
        ):
            raise ShareError("The selected message has missing or invalid ancestry.")
        ancestry.append(export_message(current_message, parent, expose_system_prompt))
        seen.add(current)
        current = parent
    if not (ancestry[0]["content"].strip() or ancestry[0]["tool_calls"]):
        raise ShareError("The selected message has no finished answer or tool call.")
    params = record(stored.get("params"))
    original = identifier(stored.get("originalChatId"))
    branch_point = identifier(stored.get("branchPointMessageId"))
    return {
        "chat_id": chat.id,
        "leaf_message_id": leaf,
        "ordered_messages": list(reversed(ancestry)),
        "title": text(chat.title) or "Untitled conversation",
        "system_prompt": (text(params.get("system")) or text(stored.get("system")))
        if expose_system_prompt
        else None,
        "clone_source_chat_id": original
        if original != chat.id and branch_point in seen
        else None,
        "mode": "normal",
    }


class UnixConnection(http.client.HTTPConnection):
    def __init__(self, path, timeout):
        super().__init__("localhost", timeout=timeout)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


def connection(valves):
    if valves.daemon_socket:
        if not valves.daemon_socket.startswith("/"):
            raise ShareError("Configure an absolute publisher socket path.")
        return UnixConnection(valves.daemon_socket, timeout=60)
    try:
        url = urlsplit(valves.daemon_url)
        if (
            url.scheme != "http"
            or url.hostname not in {"127.0.0.1", "::1"}
            or url.username is not None
            or url.password is not None
            or url.path not in {"", "/"}
            or url.query
            or url.fragment
            or not url.port
        ):
            raise ValueError
    except ValueError:
        raise ShareError(
            "Configure a publisher socket or an explicit loopback HTTP address."
        ) from None
    return http.client.HTTPConnection(url.hostname, url.port, timeout=60)


def publish(valves, payload):
    token = valves.local_api_token
    if not re.fullmatch(r"[!-~]{16,256}", token):
        raise ShareError("Configure the VeilShare local API token.")
    try:
        encoded = json.dumps(
            payload, ensure_ascii=False, allow_nan=False, separators=(",", ":")
        ).encode()
    except (ValueError, RecursionError, UnicodeError):
        raise ShareError(
            "The selected conversation contains invalid archive data."
        ) from None
    if len(encoded) > MAX_REQUEST_BYTES:
        raise ShareError("The selected conversation exceeds the archive request limit.")
    client = connection(valves)
    try:
        client.request(
            "POST",
            "/api/v1/share",
            encoded,
            {
                "Content-Type": "application/json",
                "Authorization": "Bearer " + token,
            },
        )
        response = client.getresponse()
        if not 200 <= response.status < 300:
            if (
                response.status == 400
                or response.status == 413
                or response.status == 422
            ):
                raise ShareError("The publisher rejected the snapshot or its size.")
            if response.status in {401, 403}:
                raise ShareError("The publisher rejected its local API token.")
            raise ShareError(
                "The publisher is unavailable or busy. Retry the same share."
            )
        if (
            response.getheader("Content-Type", "").split(";", 1)[0].strip().lower()
            != "application/json"
        ):
            raise ShareError("The publisher returned an invalid response.")
        body = response.read(MAX_RESPONSE_BYTES + 1)
        if len(body) > MAX_RESPONSE_BYTES:
            raise ShareError("The publisher response exceeds its size limit.")
        return validate_receipt(json.loads(body), len(payload["ordered_messages"]))
    except (OSError, http.client.HTTPException):
        raise ShareError(
            "The publisher connection failed. Retry the same share."
        ) from None
    except (ValueError, RecursionError):
        raise ShareError("The publisher returned an invalid response.") from None
    finally:
        client.close()


def validate_receipt(data, expected_count):
    result = record(data)
    share_id = text(result.get("share_id")) or ""
    revision = nonnegative_int(result.get("revision"))
    count = nonnegative_int(result.get("count"))
    action = result.get("action")
    link = text(result.get("share_url")) or ""
    url = urlsplit(link)
    fragment = parse_qsl(url.fragment, strict_parsing=True, max_num_fields=2)
    params = dict(fragment)
    identity = params.get("key", "")
    if (
        not re.fullmatch(r"[a-f0-9]{32}", share_id)
        or not revision
        or count != expected_count
        or action not in ("created", "updated", "forked", "unchanged")
        or url.scheme != "https"
        or not url.hostname
        or url.username is not None
        or url.password is not None
        or url.query
        or any(ord(char) < 32 or char.isspace() for char in link)
        or len(fragment) != 2
        or params.get("s") != share_id
        or not re.fullmatch(r"AGE-SECRET-KEY-PQ-1[A-Z0-9]{58}", identity)
    ):
        raise ShareError("The publisher did not return a valid share link.")
    return action, revision, count, link


async def notify(emitter, tone, message):
    if emitter is not None:
        try:
            await emitter(
                {"type": "notification", "data": {"type": tone, "content": message}}
            )
        except Exception:  # noqa: BLE001 - Socket.IO errors may carry request data.
            LOGGER.warning("VeilShare notification delivery failed")


class Action:
    icon_url = "data:image/svg+xml,%3Csvg%20xmlns='http://www.w3.org/2000/svg'%20viewBox='0%200%2024%2024'%20fill='none'%20stroke='currentColor'%20stroke-width='2'%3E%3Crect%20x='5'%20y='10'%20width='14'%20height='11'%20rx='2'/%3E%3Cpath%20d='M8%2010V7a4%204%200%200%201%208%200v3m-4%204v3'/%3E%3C/svg%3E"

    class Valves(BaseModel):
        daemon_url: str = Field(default="http://127.0.0.1:18421")
        daemon_socket: str = Field(default="")
        local_api_token: str = Field(default="", repr=False)
        allowed_user_ids: str = Field(
            default="", description="Comma-separated Open WebUI publisher user IDs."
        )
        include_system_prompt: bool = Field(default=False)

    def __init__(self):
        self.valves = self.Valves()
        self.dialogs = set()

    async def action(
        self, body: dict, __user__=None, __event_emitter__=None, __event_call__=None
    ):
        valves = self.valves
        user_id = identifier(record(__user__).get("id"))
        allowed = {value.strip() for value in valves.allowed_user_ids.split(",")}
        if not user_id or user_id not in allowed:
            await notify(
                __event_emitter__,
                "error",
                "This account is not enabled to publish to VeilShare.",
            )
            return
        chat_id, leaf, session = (
            identifier(record(body).get(key)) for key in ("chat_id", "id", "session_id")
        )
        if not chat_id or not leaf or not session or __event_call__ is None:
            await notify(
                __event_emitter__,
                "error",
                "Share from an open, saved conversation in the browser.",
            )
            return
        try:
            if (
                await asyncio.to_thread(get_user_id_from_session_pool, session)
                != user_id
            ):
                raise ShareError("The browser session is no longer connected.")
            chat = await Chats.get_chat_by_id_and_user_id(chat_id, user_id)
            if chat is None or chat.id != chat_id or chat.user_id != user_id:
                raise ShareError(
                    "The saved conversation is unavailable to this account."
                )
            selected = await asyncio.to_thread(
                snapshot, chat, leaf, valves.include_system_prompt
            )
            receipt = await asyncio.wait_for(
                asyncio.to_thread(publish, valves, selected), timeout=65
            )
        except ShareError as error:
            await notify(__event_emitter__, "error", str(error))
            return
        except TimeoutError:
            await notify(
                __event_emitter__,
                "error",
                "The publisher timed out. Retry the same share.",
            )
            return
        except Exception:  # noqa: BLE001 - Never expose an exception carrying chat or HTTP data.
            await notify(
                __event_emitter__, "error", "The selected snapshot could not be shared."
            )
            return

        task = asyncio.create_task(
            deliver_link(__event_call__, __event_emitter__, session, receipt)
        )
        self.dialogs.add(task)
        task.add_done_callback(self.dialogs.discard)


LINK_DIALOG = r"""
const dialog = document.createElement('dialog');
if (typeof dialog.showModal !== 'function') return false;
dialog.id = 'veilshare-link-dialog';
dialog.setAttribute('aria-label', 'VeilShare link');
dialog.style.cssText = 'box-sizing:border-box;width:min(92vw,30rem);padding:1rem;border:1px solid GrayText;border-radius:0.8rem;background:Canvas;color:CanvasText;color-scheme:light dark';
const message = document.createElement('p');
message.textContent = 'This link unlocks the entire vault. Share it only with intended readers.';
const field = document.createElement('input');
field.type = 'text';
field.readOnly = true;
field.value = link;
field.setAttribute('aria-label', 'VeilShare link');
field.style.cssText = 'box-sizing:border-box;display:block;width:100%;margin-block:0.7rem;padding:0.5rem;font-size:1rem;border:1px solid GrayText;border-radius:0.4rem';
const copy = document.createElement('button');
copy.type = 'button';
copy.textContent = 'Copy link';
copy.autofocus = true;
const close = document.createElement('button');
close.type = 'button';
close.textContent = 'Close';
for (const button of [copy, close]) {
  button.style.cssText = 'min-height:44px;padding:0.4rem 0.9rem;margin-inline-end:0.5rem;border:1px solid GrayText;border-radius:0.4rem';
}
const status = document.createElement('p');
status.setAttribute('role', 'status');
copy.addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(link);
  } catch {
    field.focus();
    field.select();
    field.setSelectionRange(0, field.value.length);
    if (!document.execCommand?.('copy')) {
      status.textContent = 'Use Copy in the selection menu.';
      return;
    }
  }
  status.textContent = 'Link copied.';
});
close.addEventListener('click', () => dialog.close());
dialog.addEventListener('close', () => dialog.remove(), {once: true});
dialog.append(message, field, copy, close, status);
document.getElementById(dialog.id)?.remove();
document.body.append(dialog);
try {
  dialog.showModal();
  return true;
} catch {
  dialog.remove();
  return false;
}
"""


async def deliver_link(caller, emitter, session, receipt):
    outcome, revision, count, link = receipt
    try:
        shown = await asyncio.wait_for(
            caller(
                {
                    "type": "execute",
                    "data": {
                        "code": "const link = " + json.dumps(link) + ";\n" + LINK_DIALOG,
                        "session_id": session,
                    },
                }
            ),
            timeout=8,
        )
    except Exception:  # noqa: BLE001 - Socket.IO errors may carry the link.
        shown = False
    if shown is not True:
        shown = await show_link_input(caller, session, link)
    if shown:
        await notify(
            emitter,
            "success",
            f"VeilShare {outcome}, revision {revision}, {count} messages.",
        )
    else:
        await notify(
            emitter,
            "warning",
            "The snapshot was published. Share it again to recover its link.",
        )


async def show_link_input(caller, session, link):
    try:
        acknowledged = await asyncio.wait_for(
            caller(
                {
                    "type": "input",
                    "data": {
                        "title": "VeilShare link",
                        "message": "Copy this link for the intended readers. It unlocks the entire vault.",
                        "value": link,
                        "session_id": session,
                    },
                }
            ),
            timeout=90,
        )
    except Exception:  # noqa: BLE001 - Socket.IO errors may carry the link.
        return False
    return not (isinstance(acknowledged, dict) and "error" in acknowledged)
