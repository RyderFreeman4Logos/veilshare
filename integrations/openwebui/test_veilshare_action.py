import asyncio
import json
import socketserver
import sys
import tempfile
import threading
import types
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

# Mirror the Open WebUI imports without loading its database or the Socket.IO server.
for module in (
    "open_webui",
    "open_webui.models",
    "open_webui.models.chats",
    "open_webui.socket",
    "open_webui.socket.main",
):
    sys.modules[module] = types.ModuleType(module)
sys.modules["open_webui.models.chats"].Chats = SimpleNamespace(
    get_chat_by_id_and_user_id=AsyncMock()
)
sys.modules["open_webui.socket.main"].get_user_id_from_session_pool = lambda _: "owner"

import veilshare_action as action

SHARE_ID = "0123456789abcdef0123456789abcdef"
# Test-only sentinel with the production shape, no identity or live vault.
SYNTHETIC_IDENTITY = "AGE-SECRET-KEY-PQ-1" + "A" * 58
SYNTHETIC_LINK = (
    f"https://share.example.test/view/#s={SHARE_ID}&key={SYNTHETIC_IDENTITY}"
)
TOKEN = "synthetic-local-publisher-token"


def fixture():
    rows = {
        "root": {
            "id": "root",
            "parentId": None,
            "role": "system",
            "content": "stored prompt",
        },
        "question": {
            "id": "question",
            "parentId": "root",
            "role": "user",
            "content": "Question",
            "files": [
                {
                    "id": "file",
                    "name": "dir/note.txt",
                    "path": "/private/docs/note.txt",
                    "meta": {"content_type": "text/plain", "size": 123},
                    "bytes": "binary",
                }
            ],
        },
        "answer": {
            "id": "answer",
            "parentId": "question",
            "role": "assistant",
            "content": "raw answer",
            "done": True,
            "model": "test-model",
            "timestamp": 1728000000,
            "output": [
                {
                    "type": "reasoning",
                    "status": "completed",
                    "content": [{"type": "output_text", "text": "stored"}],
                },
                {
                    "type": "function_call",
                    "call_id": "one",
                    "name": "research",
                    "status": "completed",
                    "arguments": json.dumps(
                        {
                            "question": "details",
                            "sessionToken": "private",
                            "x-api-key": "private",
                        }
                    ),
                },
                {
                    "type": "function_call_output",
                    "call_id": "one",
                    "status": "completed",
                    "output": [
                        {
                            "type": "input_text",
                            "text": '{"answer": 3, "Authorization":"private"}',
                        }
                    ],
                },
                {
                    "type": "message",
                    "content": [{"type": "output_text", "text": "final answer"}],
                },
            ],
            "sources": [
                {
                    "source": {
                        "id": "source",
                        "name": "Research",
                        "url": "https://example.test/#private",
                    },
                    "document": ["excerpt"],
                    "metadata": [{"email": "private@example.test"}],
                }
            ],
            "usage": {
                "prompt_tokens": 12,
                "completion_tokens": 3,
                "completion_tokens_details": {"reasoning_tokens": 2},
            },
        },
        "future": {
            "id": "future",
            "parentId": "answer",
            "role": "user",
            "content": "future private",
        },
        "sibling": {
            "id": "sibling",
            "parentId": "question",
            "role": "assistant",
            "content": "sibling private",
        },
    }
    return SimpleNamespace(
        id="chat",
        title="Synthetic title",
        user_id="owner",
        chat={
            "history": {"messages": rows, "currentId": "sibling"},
            "messages": [{"role": "assistant", "content": "unused flat history"}],
            "params": {"system": "explicit opt-in"},
            "originalChatId": "old-chat",
            "branchPointMessageId": "question",
        },
    )


def receipt():
    return {
        "share_id": SHARE_ID,
        "revision": 2,
        "count": 3,
        "action": "updated",
        "share_url": SYNTHETIC_LINK,
        "feed_url": "https://share.example.test/v1/feed.json",
    }


class SnapshotTests(unittest.TestCase):
    def test_exact_selected_branch_and_structured_whitelist(self):
        snapshot = action.snapshot(fixture(), "answer", False)
        root, question, answer = snapshot["ordered_messages"]
        self.assertEqual(
            [m["id"] for m in (root, question, answer)], ["root", "question", "answer"]
        )
        self.assertEqual(
            root, {"id": "root", "parent_id": None, "role": "system", "content": ""}
        )
        self.assertIsNone(snapshot["system_prompt"])
        self.assertEqual(snapshot["clone_source_chat_id"], "old-chat")
        self.assertEqual(
            question["attachments_meta"],
            [
                {
                    "id": "file",
                    "name": "note.txt",
                    "mime_type": "text/plain",
                    "size_bytes": 123,
                },
            ],
        )
        self.assertEqual(answer["content"], "final answer")
        self.assertEqual(answer["raw_content"], "raw answer")
        self.assertEqual(answer["reasoning"], [{"summary": None, "text": "stored"}])
        self.assertEqual(
            answer["tool_calls"],
            [
                {
                    "id": "one",
                    "name": "research",
                    "arguments": {"question": "details"},
                    "result": {"answer": 3},
                    "status": "completed",
                }
            ],
        )
        self.assertEqual(
            answer["sources"],
            [
                {
                    "id": "source",
                    "title": "Research",
                    "url": "https://example.test/",
                    "text": "excerpt",
                },
            ],
        )
        self.assertEqual(
            answer["usage"],
            {"prompt_tokens": 12, "completion_tokens": 3, "reasoning_tokens": 2},
        )
        self.assertNotIn("private", json.dumps(snapshot))

    def test_system_is_explicit_and_clone_requires_branch_point(self):
        chat = fixture()
        chat.chat["branchPointMessageId"] = "future"
        snapshot = action.snapshot(chat, "answer", True)
        self.assertEqual(snapshot["system_prompt"], "explicit opt-in")
        self.assertEqual(snapshot["ordered_messages"][0]["content"], "stored prompt")
        self.assertIsNone(snapshot["clone_source_chat_id"])

    def test_unfinished_corrupt_or_empty_selected_branch_is_rejected(self):
        for mutate in (
            lambda rows: rows["answer"].update(done=False),
            lambda rows: rows["answer"]["output"][0].update(status="in_progress"),
            lambda rows: rows["answer"].update(parentId="missing"),
            lambda rows: rows["answer"].update(parentId="answer"),
            lambda rows: rows["answer"].update(
                content="", output=[], reasoning="unfinished draft"
            ),
            lambda rows: rows["answer"].update(id="different"),
        ):
            chat = fixture()
            mutate(chat.chat["history"]["messages"])
            with self.assertRaises(action.ShareError):
                action.snapshot(chat, "answer", False)
        with self.assertRaises(action.ShareError):
            action.snapshot(fixture(), "future", False)


class ActionTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.action = action.Action()
        self.lookup = AsyncMock(return_value=fixture())
        self.emitter = AsyncMock()
        self.dialog = AsyncMock(return_value={"confirmed": True})
        self.body = {
            "chat_id": "chat",
            "id": "answer",
            "session_id": "socket",
            "messages": ["forged prompt"],
        }

    async def invoke(self, user="owner", connected="owner"):
        with (
            patch.object(action.Chats, "get_chat_by_id_and_user_id", self.lookup),
            patch.object(
                action, "get_user_id_from_session_pool", return_value=connected
            ),
            patch.object(
                action, "publish", return_value=("updated", 2, 3, SYNTHETIC_LINK)
            ) as publish,
        ):
            result = await self.action.action(
                self.body, {"id": user}, self.emitter, self.dialog
            )
        return result, publish

    async def test_return_excludes_link_dialog_contains_link(self):
        self.action.valves.allowed_user_ids = " owner, other "
        dialog_open, dismiss_dialog = asyncio.Event(), asyncio.Event()

        async def hold_dialog(_):
            dialog_open.set()
            await dismiss_dialog.wait()
            return {"confirmed": True}

        self.dialog.side_effect = hold_dialog
        result, publish = await self.invoke()
        self.assertIsNone(result)
        await asyncio.wait_for(dialog_open.wait(), timeout=2)
        self.lookup.assert_awaited_once_with("chat", "owner")
        self.assertNotIn("forged prompt", json.dumps(publish.call_args.args[1]))
        event = self.dialog.call_args.args[0]
        self.assertEqual(event["type"], "input")
        self.assertEqual(event["data"]["session_id"], "socket")
        self.assertEqual(event["data"]["value"], SYNTHETIC_LINK)
        self.emitter.assert_not_awaited()
        dismiss_dialog.set()
        await asyncio.gather(*self.action.dialogs)
        self.assertNotIn(SYNTHETIC_IDENTITY, str(self.emitter.call_args_list))
        self.assertEqual(self.emitter.call_args.args[0]["data"]["type"], "success")

    async def test_default_deny_and_disconnected_browser_prevent_lookup(self):
        result, publish = await self.invoke()
        self.assertIsNone(result)
        publish.assert_not_called()
        self.lookup.assert_not_awaited()
        self.action.valves.allowed_user_ids = "owner"
        result, publish = await self.invoke(connected="other")
        self.assertIsNone(result)
        publish.assert_not_called()
        self.lookup.assert_not_awaited()
        self.dialog.assert_not_awaited()

    async def test_forged_chat_and_non_owner_are_rejected(self):
        self.action.valves.allowed_user_ids = "owner"
        for returned_id, returned_owner in [("other-chat", "owner"), ("chat", "other")]:
            self.lookup.return_value.id = returned_id
            self.lookup.return_value.user_id = returned_owner
            result, publish = await self.invoke()
            self.assertIsNone(result)
            publish.assert_not_called()
        self.dialog.assert_not_awaited()

    async def test_dialog_failures_do_not_leak_link(self):
        self.action.valves.allowed_user_ids = "owner"
        self.dialog.side_effect = ConnectionError(SYNTHETIC_LINK)
        result, publish = await self.invoke()
        await asyncio.gather(*self.action.dialogs)
        self.assertIsNone(result)
        publish.assert_called_once()
        self.assertNotIn(SYNTHETIC_IDENTITY, str(self.emitter.call_args_list))
        self.assertEqual(self.emitter.call_args.args[0]["data"]["type"], "warning")


class LocalPublisher(BaseHTTPRequestHandler):
    def do_POST(self):
        self.server.request_details = (
            self.path,
            self.headers["Authorization"],
            json.loads(self.rfile.read(int(self.headers["Content-Length"]))),
        )
        self.send_response(self.server.status)
        response = json.dumps(self.server.receipt).encode()
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        if self.server.status == 302:
            self.send_header("Location", "https://example.invalid/")
        self.end_headers()
        self.wfile.write(response)

    def log_message(self, format, *args):
        pass


class TransportTests(unittest.TestCase):
    def exercise(self, server, valves, status=200):
        server.status, server.receipt = status, receipt()
        valves.local_api_token = TOKEN
        expected = action.snapshot(fixture(), "answer", False)
        thread = threading.Thread(target=server.handle_request)
        thread.start()
        try:
            if status == 302:
                with self.assertRaises(action.ShareError):
                    action.publish(valves, expected)
            else:
                reply = action.publish(valves, expected)
                self.assertEqual(reply, ("updated", 2, 3, SYNTHETIC_LINK))
            self.assertEqual(
                server.request_details, ("/api/v1/share", "Bearer " + TOKEN, expected)
            )
        finally:
            thread.join(timeout=3)

    def test_loopback_and_reject_redirect(self):
        with HTTPServer(("127.0.0.1", 0), LocalPublisher) as server:
            self.exercise(
                server,
                action.Action.Valves(
                    daemon_url=f"http://127.0.0.1:{server.server_port}"
                ),
            )
            self.exercise(
                server,
                action.Action.Valves(
                    daemon_url=f"http://127.0.0.1:{server.server_port}"
                ),
                302,
            )

    def test_unix_socket_overrides_tcp(self):
        with tempfile.TemporaryDirectory() as directory:
            socket_path = str(Path(directory) / "publisher.sock")
            with socketserver.UnixStreamServer(socket_path, LocalPublisher) as server:
                self.exercise(
                    server,
                    action.Action.Valves(
                        daemon_socket=socket_path, daemon_url="https://never.invalid"
                    ),
                )

    def test_only_numeric_loopback_root_urls(self):
        for url in (
            "http://localhost:18421",
            "http://127.0.0.1:18421/wrong",
            "http://example.test:18421",
            "http://user@127.0.0.1:18421",
            "http://127.0.0.1:18421?write=yes",
            "https://127.0.0.1:18421",
        ):
            with self.subTest(url=url), self.assertRaises(action.ShareError):
                action.connection(action.Action.Valves(daemon_url=url))

    def test_receipt_rejects_different_share_extra_parameters_and_wrong_count(self):
        for changes in (
            {"share_id": "a" * 32},
            {"count": 4},
            {"share_url": SYNTHETIC_LINK + "&key=extra"},
            {"share_url": SYNTHETIC_LINK.replace("https://", "http://")},
        ):
            with self.assertRaises((ValueError, action.ShareError)):
                action.validate_receipt(receipt() | changes, expected_count=3)


if __name__ == "__main__":
    unittest.main()
