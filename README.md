# tg_cache4_parser

Extract messages from a **Telegram Android `cache4.db`**.

You get a spreadsheet, a CSV, and one HTML chat view per conversation.

> ⚠️ **This is an analyst-assist tool. Its output is not evidence.**
> Verify every finding in your own validated tools.

---

## What it does

- Hashes the database (SHA-256) **before and after**.
- Opens it **read-only** (`mode=ro&immutable=1`).
- Decodes the message blob (`data` column) in `messages_v2` and `messages_topics`.
- **Checks every decoded row** against the plain columns:
  - blob message ID = `mid`
  - blob chat = `uid`
  - blob date = `date`
  - blob "sent" flag = `out`
- Gets names from the `users` and `chats` tables.
- Marks anything uncertain. It does not guess.

---

## Quick start

### 1. Install Python

- You need **Python 3.10 or newer**.
- Windows: get it from [python.org](https://www.python.org/downloads/).
  Tick **"Add Python to PATH"** during install.

### 2. Download this tool

- Click the green **Code** button, then **Download ZIP**, and unzip it.
- Or: `git clone <this repo URL>`

### 3. Install the one dependency

```
pip install -r requirements.txt
```

- This installs `openpyxl` for the Excel file.
- Without it, you still get the CSV and HTML.

### 4. Run it

Windows:

```
py tg_cache4_parser.py "C:\Case\cache4.db" -o "C:\Case\tg_output"
```

macOS / Linux:

```
python3 tg_cache4_parser.py /case/cache4.db -o /case/tg_output
```

**Work on a copy of the database, never the original.**

---

## Output files

| File | What it is |
|---|---|
| `telegram_messages.xlsx` | All messages, plus Users, Chats, Conversations and Provenance tabs |
| `telegram_messages.csv` | Same message rows. Raw text, UTF-8 |
| `chat_<id>.html` | One chat view per conversation. Sent on the right, received on the left |
| `provenance.json` | Hashes, tool version, row counts, device owner |
| `output_hashes.txt` | SHA-256 of every output file |

- Group chat files are named `chat_minus<id>.html`.

### Message columns

- **Source Table** and **Row ID (rowid)**: find the row in your own tools.
- **Chat ID / Chat Name**: the conversation.
- **Sender ID / Sender Name / Sender Basis**: who sent it, and how we know.
- **Direction**: Sent (`out=1`) or Received (`out=0`).
- **Date/Time (UTC)** and **Raw Timestamp** (Unix seconds).
- **Message Text**.
- **Decode Status** and **Notes**.

---

## Reading the Decode Status

| Status | Meaning |
|---|---|
| `OK` | Decoded. All checks passed. |
| `OK (see notes)` | Decoded and checked, but there is a caveat. Read the Notes column. |
| `MISMATCH` | Blob disagrees with the plain columns. **Do not rely on decoded fields.** |
| `FAILED` | Blob could not be decoded. Plain columns are still exported. |

In the Excel file:

- **Yellow** row = caveat, or sender not read directly from the blob.
- **Red** row = `MISMATCH` or `FAILED`.

## Reading the Sender Basis

| Value | Meaning |
|---|---|
| `from_id in blob` | Sender read directly from the message. |
| `INFERRED: out=1 -> device owner` | No sender in blob. Sent from this device. |
| `INFERRED: out=0 in 1:1 chat -> chat peer` | No sender in blob. One-to-one chat, so the other person. |
| `UNKNOWN: ...` | Could not be worked out. |

The **device owner** is the user with Telegram's "self" flag in the `users` table.

---

## Limits — please read

- **Layout was built from one database** (SQLite `user_version` 173).
  - Other Telegram versions may use different layouts.
  - These rows will show as `FAILED` or `MISMATCH`. They are not silently misread.
- **Service messages** (calls, timers) use labels from Telegram's public schema.
  - These are marked "likely". Verify them.
- **Media** files are not stored in `cache4.db`.
  - The MIME type comes from a byte scan. Treat it as a lead.
- **Edited messages** are flagged. The edit date is not extracted.
- **Not covered:**
  - deleted records in free pages
  - `-wal` / `-journal` files
  - secret chats (`enc_chats`)
  - scheduled messages
- **Times are UTC.** They are not converted to local time.
- The `users.name` and `chats.name` columns are lowercase search keys.
  - Display names come from the blobs instead.

---

## Testing

The tests use a **synthetic** database. No real data is included.

```
python -m unittest discover -s tests -v
```

The tests cover:

- one-to-one and group chats
- long and non-English text, and emoji
- replies, edits and calls
- a tampered date, which must show as `MISMATCH`
- an unknown blob type, which must show as `FAILED`

---

## Safety for case data

- `.gitignore` blocks `*.db` files and output folders.
- **Never commit case data or outputs to this repo.**

## Licence

MIT. See `LICENSE`.
