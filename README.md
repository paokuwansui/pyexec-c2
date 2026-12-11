# PyExec2 Rebuild

PyExec2 Rebuild is a plugin-first command-and-control platform built with Python, FastAPI, and a React Web client. It provides encrypted Beacon transport, configurable payload generation, approval-gated operations, file transfer tickets, and an AI Agent interface.

Use it only on systems and networks you own or are explicitly authorized to test.
<img width="1260" height="686" alt="屏幕截图 2026-11-27 024233" src="https://github.com/user-attachments/assets/a648bc52-5cd5-4f49-90ea-c014c2a64c89" />
<img width="1262" height="695" alt="屏幕截图 2026-11-27 022901" src="https://github.com/user-attachments/assets/7a4008db-ed0a-4fb2-8e10-cad7879c8a09" />
<img width="1248" height="683" alt="屏幕截图 2026-11-27 024253" src="https://github.com/user-attachments/assets/a48e7bfc-9ab8-4691-af3c-fd4014636219" />

## Features

- Control plane API with role-based tokens
- React Web console with a path-token gate
- HTTP, HTTPS, TCP, UDP, and DNS Beacon transports
- Per-protocol listener configuration
- Encrypted payload configuration and protocol upgrades
- Linux and Windows implant plugins
- Server-side approval policy for AI and human operators
- AI Agent with tool calls, operation notes, memory, and approval integration
- File Manager with server artifacts, upload/download tickets, per-ticket IP allowlists, usage limits, and expiry
- Unified data-plane listener for payload downloads and target file transfer
- Local command history, templates, notebooks, and Beacon notes
- Automatic Beacon-online notifications

## Requirements

- Python 3.12 or newer
- Node.js 20.19 or newer
- npm
- Linux or Windows for the control plane; Linux or Windows for implant targets

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

Install and build the Web client:

```bash
cd clients/web
npm ci
npm run build
cd ../..
```

## Configuration

Create local configuration from the provided examples:

```bash
cp config/server.example.json config/server.json
cp config/web.example.json config/web.json
cp config/proxy.example.json config/proxy.json
```

The control plane creates local credentials on first start:

```text
data/server_token.txt
data/ai_token.txt
data/ai_approval_token.txt
```

Put the human token into `config/web.json`:

```json
{
  "server": "http://127.0.0.1:61324",
  "token": "<human-token>"
}
```

Local runtime files, logs, credentials, and downloaded artifacts are excluded from version control. Do not commit them.

## HTTPS Certificate

For a local/lab HTTPS listener, generate a self-signed certificate:

```bash
python3 scripts/generate_https_cert.py
```

Or click **生成 HTTPS 自签名证书** in the listener page.

This writes:

```text
config/server.crt
config/server.key
```

The script keeps the private key at mode `0600`. The generated certificate includes `localhost`, the local hostname, and local interface IPs. With a real certificate, replace these two files with your CA-issued certificate and key.

## Running

Start the control plane:

```bash
python3 run.py --host 0.0.0.0 --port 61324
```

Start the Web client:

```bash
python3 clients/web_backend.py --config config/web.json --host 127.0.0.1 --port 61323
```

The Web client prints a path token on startup:

```text
http://127.0.0.1:61323/<web-path-token>/
```

The Web path token is stored in:

```text
clients/local_data/web_gate_token.txt
```

and remains stable across Web client restarts.

The data-plane listener is started from the File Manager page:

```text
File Manager → Data Plane Listener → Save and Start
```

The data plane serves all three routes on its configured port:

```text
/p/<payload-token>                         payload download
/u/<upload-ticket>/                        target file upload
/d/<download-ticket>/<folder>/<file>.file  target file download
```

Closing the data plane makes payload generation, payload download, target upload, and target download unavailable together. Browser File Manager upload/download remains available through the authenticated control plane.

## DNS Tunnel Configuration

For a DNS transport, the listener requires a real DNS domain and a reachable authoritative server.

Example listener settings:

```text
Listen host: 0.0.0.0
Listen port: 53/UDP
Public host: SERVER_PUBLIC_IP
DNS domain: tunnel.example.com
DNS resolver: 8.8.8.8
DNS resolver port: 53
```

Configure DNS delegation at the domain provider, for example:

```text
tunnel.example.com. NS ns1.example.com.
ns1.example.com.    A  SERVER_PUBLIC_IP
```

The implant sends encoded requests in subdomains:

```text
<data-labels>.tunnel.example.com
```

The DNS listener validates the configured domain suffix and returns encoded responses in TXT records. The implant uses the system resolver or the configured resolver; it does not send raw DNS payloads directly to the server IP.

## File Transfers

Upload ticket:

```text
PUT /u/<upload-ticket>/
```

Upload requests provide the original name through `X-File-Name`. The server generates a random storage folder and stores the file with an appended `.file` suffix.

Download ticket:

```text
GET /d/<download-ticket>/<random-folder>/<original-name>.file
```

Each ticket has independent settings:

- Source IP allowlist
- Maximum file size
- Usage count or unlimited use
- Expiry time or unlimited validity
- Upload or download direction

Invalid paths, expired tickets, exhausted tickets, and IP mismatches return `401` with an empty response body.

## AI Agent

Open AI Mode in the Web client and configure an OpenAI-compatible or Anthropic-compatible endpoint. AI tool calls require an operation note. In `per_action` mode, write operations enter the approval queue before execution.

AI file-transfer workflow:

- `file.collect` makes a Beacon upload a local file to the server.
- `file.push` makes a Beacon download a server artifact to a target path.
- `file.ticket.create`, `file.ticket.update`, and `file.ticket.delete` manage transfer routes.
- `file.ticket.delete_invalid` removes all invalid transfer routes.
- `data_plane.get` checks whether payload and file-transfer service is listening.
- Payload generation and file-transfer task creation are rejected while the data plane is stopped.

## Project Layout

```text
server_core/          Control plane, runtime, payloads, transports, file manager
server_plugins/       Server-side plugins
implant_plugins/      Linux and Windows implant plugins
transport_plugins/    HTTP, HTTPS, TCP, UDP, and DNS transports
clients/web/          React Web client
clients/web_backend.py
tests/                Regression tests
config/               Configuration examples
scripts/              Launchers
```

## Tests

```bash
python3 -m pytest -q
```

## Security Notes

- Change all generated tokens before exposing the service outside a trusted environment.
- Bind the Web client to a trusted interface. Do not expose it directly to the public Internet.
- Use TLS certificates for HTTPS listeners.
- Restrict data-plane ports with firewall rules.
- Treat implant payloads and plugins as sensitive operational material.
- Keep `data/`, `runtime/`, `logs/`, `clients/local_data/`, TLS private keys, and local configuration out of version control.

## Legal and Ethical Use

This project is intended for authorized security testing, lab research, and defensive validation. You are responsible for complying with all applicable laws, contracts, and authorization requirements. Do not use this software against systems or networks without explicit permission. The authors and contributors provide no warranty and accept no liability for misuse or damage.
