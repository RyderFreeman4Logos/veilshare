# VeilShare for Open WebUI

This Action shares the saved conversation branch ending at the assistant message you select. It reads that branch from your account on the server and sends it to the local VeilShare publisher. When publication completes, Open WebUI opens a dialog with a copyable link. A link gives its holder access to the entire vault, including future shares. Give it only to the intended readers.

## Install

1. Start the VeilShare publisher with its local HTTP or Unix socket listener. For a containerized Open WebUI, mount the publisher's **socket directory** at `/app/backend/data/veilshare` and set `daemon_socket` to `/app/backend/data/veilshare/publisher.sock`. Mount the directory so both processes can see the replacement socket after a restart. For a `0700` directory, the Open WebUI process needs the matching host UID after container user-namespace mapping to traverse it and access the socket. Keep both permissions restricted to the intended processes.
2. In Open WebUI, create a Function from [veilshare_action.py](veilshare_action.py), enable it, and attach it to the models on which you want a share button. Keep it scoped to those models or enable it globally if all allowed publishers should see it on every model.
3. In the Function valves, set `local_api_token` to the token configured in the local publisher. Set `allowed_user_ids` to a comma-separated list of Open WebUI account IDs approved to share the vault. The default empty list denies every account. Use the server-issued user IDs, separately from email addresses.
4. For a local non-container install, leave `daemon_socket` blank and use `http://127.0.0.1:18421` in `daemon_url`. The Action accepts an explicit numeric loopback address and port. A container on a normal Docker bridge needs the socket mount because its loopback address belongs to the container.

Click the VeilShare Action below a completed answer. Cancel or close the dialog if you do not need the link. If a disconnect interrupts delivery, select the same message and share again to recover the link.

The snapshot includes available text, stored reasoning, tools, sources, attachment metadata, and token counts on the selected branch. The Action converts older saved tool blocks to structured tool entries and rejects a snapshot if a recognized block cannot be converted safely. Review the selected conversation before publishing, including its tool output. `include_system_prompt` defaults to false. Turning it on includes system text explicitly stored in the conversation. The Action reads no uploaded file contents.

## Verify locally

Use Python 3.11 or later and Pydantic 2. The tests use synthetic conversations, an emulated browser callback, and local HTTP/Unix mock publishers.

```sh
uv run --no-project --with 'pydantic>=2,<3' python -m unittest discover -s integrations/openwebui -v
```
