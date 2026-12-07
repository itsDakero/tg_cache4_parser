#!/usr/bin/env python3
"""
tg_cache4_parser - extract messages from a Telegram Android cache4.db.

Analyst-assist tool. Output is NOT evidence. Verify findings in validated tools.

What it does
  * Hashes the database (SHA-256) before and after.
  * Opens it read-only (SQLite URI mode=ro&immutable=1).
  * Decodes the TL-serialised "data" blob in messages_v2 (and messages_topics).
  * Cross-checks every decoded blob against the plain columns:
      blob id == mid, blob peer == uid, blob date == date, blob out flag == out.
  * Resolves user / group / channel names from the users and chats tables.
  * Writes CSV, XLSX (if openpyxl is installed), one HTML chat view per chat,
    and provenance.json.

The TL layout was derived from a real database (SQLite user_version 173) and is
validated per row. Rows that fail are still exported, with their plain-column
values and a decode_status explaining what failed. Nothing is guessed silently.

Usage
  python tg_cache4_parser.py path/to/cache4.db -o output_folder
"""
import argparse
import csv
import datetime as dt
import hashlib
import html
import json
import os
import pathlib
import platform
import re
import sqlite3
import struct
import sys

__version__ = "1.0.0"

# ---------------------------------------------------------------- constants --
MSG = 0x95ef6f2b            # message
MSG_SERVICE = 0x7a800e0a    # messageService (no flags2 word)
USER = 0x31774388           # user
CHANNEL = 0x1c32b11c        # channel / supergroup
CHAT = 0x41cbf256           # basic group
PEER = {0x59511722: "user", 0x36c6019a: "chat", 0xa2a5371e: "channel"}
FWD_HDR = 0x4e4df4bb
REPLY_HDR = 0x1b97dd66
MEDIA_EMPTY = 0x3ded6320

# Labels from Telegram's public TL schema. Marked "likely": verify.
ACTIONS = {0x80e11a7f: "Phone call (likely)",
           0x3c134d7b: "Auto-delete timer changed (likely)"}
CALL_REASONS = {0x85e42301: "missed (likely)", 0xe095c1a0: "disconnect (likely)",
                0x57adc690: "hangup (likely)", 0xfaf7e8c9: "busy (likely)"}

MESSAGE_TABLES = ["messages_v2", "messages_topics"]


# ------------------------------------------------------------- TL reader --
class Reader:
    def __init__(self, b):
        self.b, self.o = b, 0

    def i32(self):
        v = struct.unpack_from("<I", self.b, self.o)[0]
        self.o += 4
        return v

    def i64(self):
        v = struct.unpack_from("<q", self.b, self.o)[0]
        self.o += 8
        return v

    def raw(self):
        if self.o >= len(self.b):
            raise ValueError(f"string past end of blob at {self.o}")
        n = self.b[self.o]
        if n == 254:
            n = self.b[self.o + 1] | self.b[self.o + 2] << 8 | self.b[self.o + 3] << 16
            h = 4
        else:
            h = 1
        if self.o + h + n > len(self.b):
            raise ValueError(f"string overruns blob at {self.o}")
        v = self.b[self.o + h:self.o + h + n]
        self.o += (h + n + 3) & ~3
        return v

    def string(self):
        return self.raw().decode("utf-8")  # strict: bad UTF-8 -> parse error

    def peer(self):
        c = self.i32()
        if c not in PEER:
            raise ValueError(f"unknown Peer ctor {c:#010x} at offset {self.o - 4}")
        return PEER[c], self.i64()


def _fwd(r):
    c = r.i32()
    if c != FWD_HDR:
        raise ValueError(f"unknown forward-header ctor {c:#010x}")
    f = r.i32()
    if f & ~0xFFF:
        raise ValueError(f"unsupported forward-header flags {f:#x}")
    out = {}
    if f & 0x1:
        out["fwd_from_peer"] = r.peer()
    if f & 0x20:
        out["fwd_from_name"] = r.string()
    out["fwd_date"] = r.i32()
    if f & 0x4:
        r.i32()
    if f & 0x8:
        r.string()
    if f & 0x10:
        r.peer(); r.i32()
    if f & 0x100:
        r.peer()
    if f & 0x200:
        r.string()
    if f & 0x400:
        r.i32()
    if f & 0x40:
        r.string()
    return out


def _reply(r):
    c = r.i32()
    if c != REPLY_HDR:
        raise ValueError(f"unknown reply-header ctor {c:#010x}")
    f = r.i32()
    if f & ~(0x10 | 0x4 | 0x8 | 0x200):
        raise ValueError(f"unsupported reply-header flags {f:#x}")
    return r.i32() if f & 0x10 else None


def parse_message(b):
    """Decode a message blob up to and including the text. Raises on anything unknown."""
    r = Reader(b)
    ctor = r.i32()
    d = {"ctor": f"{ctor:#010x}"}
    if ctor == MSG:
        f = r.i32(); f2 = r.i32(); d["id"] = r.i32()
    elif ctor == MSG_SERVICE:
        f = r.i32(); f2 = 0; d["id"] = r.i32()
    else:
        raise ValueError(f"unknown message ctor {ctor:#010x}")
    d["flags"], d["flags2"] = f, f2
    d["out_flag"] = bool(f & 0x2)
    d["edited_flag"] = bool(f & 0x8000) if ctor == MSG else False

    if f & 0x100:
        d["from_id"] = r.peer()
    if ctor == MSG and f & (1 << 29):
        r.i32()                                   # from_boosts_applied
    d["peer"] = r.peer()
    if f & (1 << 28):
        d["saved_peer"] = r.peer()

    if ctor == MSG:
        if f & 0x4:
            d.update(_fwd(r))
        if f & 0x800:
            d["via_bot_id"] = r.i64()
        if f2 & 0x1:
            r.i64()                               # via_business_bot_id
        if f & 0x8:
            d["reply_to"] = _reply(r)
        d["date"] = r.i32()
        d["text"] = r.string()
        if f & 0x200:
            m = struct.unpack_from("<I", b, r.o)[0] if r.o + 4 <= len(b) else None
            if m is not None and m != MEDIA_EMPTY:
                d["media_ctor"] = f"{m:#010x}"
                mm = re.search(rb"[\x05-\x30]((?:image|video|audio|application)/[a-z0-9.+-]{2,40})", b[r.o:])
                if mm:
                    d["mime_scan"] = mm.group(1).decode()
    else:
        if f & 0x8:
            d["reply_to"] = _reply(r)
        d["date"] = r.i32()
        d["text"] = ""
        a = r.i32()
        d["action_ctor"] = f"{a:#010x}"
        label = ACTIONS.get(a, f"Service action {a:#010x} (not decoded)")
        try:
            if a == 0x80e11a7f:
                af = r.i32(); r.i64()
                if af & 1:
                    rc = r.i32()
                    label += f"; reason {CALL_REASONS.get(rc, f'{rc:#010x}')}"
                label += f"; duration {r.i32()} s" if af & 2 else "; no duration recorded"
                if af & 4:
                    label += "; video"
            elif a == 0x3c134d7b:
                r.i32(); label += f"; period {r.i32()} s"
        except Exception:
            label += "; action body not decoded"
        d["service"] = label
    return d


def parse_user(b):
    r = Reader(b)
    if r.i32() != USER:
        raise ValueError("unknown user ctor")
    f = r.i32(); r.i32(); uid = r.i64()
    u = {"id": uid, "first": "", "last": "", "username": "", "phone": "",
         "is_self": bool(f & 0x400)}
    if f & 1:
        r.i64()
    if f & 2:
        u["first"] = r.string()
    if f & 4:
        u["last"] = r.string()
    if f & 8:
        u["username"] = r.string()
    if f & 16:
        u["phone"] = r.string()
    return u


def parse_chat(b):
    r = Reader(b)
    c = r.i32()
    if c == CHANNEL:
        f = r.i32(); r.i32(); cid = r.i64()
        if f & 0x2000:
            r.i64()
        return {"id": cid, "title": r.string(), "kind": "channel/supergroup"}
    if c == CHAT:
        r.i32(); cid = r.i64()
        return {"id": cid, "title": r.string(), "kind": "basic group"}
    raise ValueError(f"unknown chat ctor {c:#010x}")


# ---------------------------------------------------------------- helpers --
def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def utc(ts):
    try:
        return dt.datetime.fromtimestamp(int(ts), dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return ""


def open_ro(path):
    uri = pathlib.Path(path).resolve().as_uri() + "?mode=ro&immutable=1"
    return sqlite3.connect(uri, uri=True)


def table_exists(c, name):
    return c.execute("select 1 from sqlite_master where type='table' and name=?", (name,)).fetchone() is not None


def cols_of(c, name):
    return {r[1] for r in c.execute(f'pragma table_info("{name}")')}


# ------------------------------------------------------------------ core --
def extract(db):
    sha_before = sha256(db)
    con = open_ro(db)
    c = con.cursor()

    users, user_rows = {}, []
    if table_exists(c, "users"):
        for rowid, uid, name, data in c.execute("select rowid, uid, name, data from users"):
            st = "OK"
            try:
                u = parse_user(data)
                if u["id"] != uid:
                    st = f"MISMATCH: blob id {u['id']} != uid"
            except Exception as e:
                u = {"id": uid, "first": "", "last": "", "username": "", "phone": "", "is_self": False}
                st = f"FAILED: {e}"
            u.update(rowid=rowid, search_name=name, status=st)
            users[uid] = u
            user_rows.append(u)

    chats, chat_rows = {}, []
    if table_exists(c, "chats"):
        for rowid, cid, name, data in c.execute("select rowid, uid, name, data from chats"):
            st = "OK"
            try:
                ch = parse_chat(data)
                if ch["id"] != cid:
                    st = f"MISMATCH: blob id {ch['id']} != uid"
            except Exception as e:
                ch = {"id": cid, "title": "", "kind": "?"}
                st = f"FAILED: {e}"
            ch.update(rowid=rowid, search_name=name, status=st)
            chats[cid] = ch
            chat_rows.append(ch)

    selfs = [u for u in user_rows if u["is_self"]]
    owner_id = selfs[0]["id"] if len(selfs) == 1 else None

    def user_name(uid):
        u = users.get(uid)
        if not u:
            return f"[user {uid} not in users table]"
        n = (u["first"] + " " + u["last"]).strip()
        if not n:
            n = f"[no name in blob; search key: {u['search_name']}]" if u["status"] != "OK" else "[no name]"
        if u["username"]:
            n += f" (@{u['username']})"
        return n

    def chat_name(dialog_id):
        if dialog_id > 0:
            return user_name(dialog_id)
        ch = chats.get(-dialog_id)
        if not ch:
            return f"[chat {-dialog_id} not in chats table]"
        if ch["title"]:
            return f"{ch['title']} [{ch['kind']}]"
        return f"[title not decoded; search key: {ch['search_name']}]"

    def peer_matches(peer, uid):
        kind, pid = peer
        return (kind == "user" and pid == uid) or (kind in ("chat", "channel") and pid == -uid)

    rows = []
    for table in MESSAGE_TABLES:
        if not table_exists(c, table):
            continue
        tc = cols_of(c, table)
        rtm_col = "reply_to_message_id" if "reply_to_message_id" in tc else "0"
        media_col = "media" if "media" in tc else "null"
        topic_col = "topic_id" if "topic_id" in tc else "null"
        q = (f"select rowid, mid, uid, date, out, read_state, {media_col}, {rtm_col}, {topic_col}, data "
             f"from {table} order by uid, date, mid")
        for rowid, mid, uid, date, out, rs, media, rtm, topic, data in c.execute(q):
            notes, status = [], "OK"
            rec = dict(source_table=table, rowid=rowid, mid=mid, chat_id=uid, chat_name=chat_name(uid),
                       chat_type="user" if uid > 0 else "group/channel", topic_id=topic,
                       direction="Sent" if out == 1 else "Received" if out == 0 else f"unknown ({out})",
                       date_utc=utc(date), raw_timestamp=date, read_state=rs, media_col=media,
                       reply_to_message_id_col=rtm, sender_id=None, sender_name="", sender_basis="",
                       message_text="", service_action="", reply_to_mid_blob=None, forwarded="",
                       edited_flag="", media_ctor="", mime_scan="", blob_ctor="",
                       blob_bytes=len(data) if data else 0)
            try:
                if not data:
                    raise ValueError("empty blob")
                d = parse_message(data)
                rec.update(blob_ctor=d["ctor"], message_text=d["text"], service_action=d.get("service", ""),
                           reply_to_mid_blob=d.get("reply_to"), edited_flag="Yes" if d["edited_flag"] else "",
                           media_ctor=d.get("media_ctor", ""), mime_scan=d.get("mime_scan", ""))
                if "fwd_date" in d:
                    fp = d.get("fwd_from_peer")
                    src = f"{fp[0]} {fp[1]}" if fp else d.get("fwd_from_name", "?")
                    rec["forwarded"] = f"from {src}; original date {utc(d['fwd_date'])} UTC"

                checks = []
                if d["id"] != mid:
                    checks.append(f"blob id {d['id']} != mid")
                if not peer_matches(d["peer"], uid):
                    checks.append(f"blob peer {d['peer']} != uid")
                if d["date"] != date:
                    checks.append(f"blob date {d['date']} != date column")
                if d["out_flag"] != (out == 1):
                    checks.append("blob out flag != out column")
                if rtm and d.get("reply_to") not in (None, rtm):
                    checks.append("reply id differs from column")
                if checks:
                    status = "MISMATCH: " + "; ".join(checks)

                if "from_id" in d:
                    k, sid = d["from_id"]
                    rec["sender_id"] = sid if k == "user" else -sid
                    rec["sender_basis"] = "from_id in blob" + ("" if k == "user" else f" ({k})")
                    if out == 1 and owner_id and sid != owner_id:
                        notes.append("from_id on sent message is not the owner")
                elif out == 1 and owner_id:
                    rec["sender_id"] = owner_id
                    rec["sender_basis"] = "INFERRED: out=1 -> device owner"
                elif out == 0 and uid > 0:
                    rec["sender_id"] = uid
                    rec["sender_basis"] = "INFERRED: out=0 in 1:1 chat -> chat peer"
                elif out == 0 and uid < 0:
                    rec["sender_basis"] = "UNKNOWN: group/channel message with no from_id (may be channel post)"
                else:
                    rec["sender_basis"] = "UNKNOWN: owner not identified"
                if rec["sender_id"] is not None:
                    rec["sender_name"] = user_name(rec["sender_id"]) if rec["sender_id"] > 0 else chat_name(rec["sender_id"])

                if d["ctor"] == f"{MSG_SERVICE:#010x}":
                    notes.append("service message; label from TL schema, verify")
                if rec["media_ctor"]:
                    notes.append("media present (file not in cache4.db); MIME from byte scan, verify"
                                 if rec["mime_scan"] else "media present; type not decoded")
                if not rtm and d.get("reply_to"):
                    notes.append("reply id in blob only (column empty)")
            except Exception as e:
                status = f"FAILED: {e}"
                rec["sender_basis"] = "UNKNOWN: blob not decoded"
            if status == "OK" and notes:
                status = "OK (see notes)"
            rec["decode_status"] = status
            rec["notes"] = "; ".join(notes)
            rows.append(rec)

    db_counts = {t: c.execute(f"select count(*) from {t}").fetchone()[0]
                 for t in MESSAGE_TABLES if table_exists(c, t)}
    meta = dict(tool=f"tg_cache4_parser {__version__}", python=platform.python_version(),
                source_file=os.path.basename(db), source_path=str(pathlib.Path(db).resolve()),
                sha256_before=sha_before, user_version=c.execute("pragma user_version").fetchone()[0],
                owner_id=owner_id, owner_name=user_name(owner_id) if owner_id else None,
                self_users_found=len(selfs), db_row_counts=db_counts, exported_rows=len(rows),
                processed_utc=dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S"))
    con.close()
    meta["sha256_after"] = sha256(db)
    meta["hash_unchanged"] = meta["sha256_before"] == meta["sha256_after"]
    return rows, user_rows, chat_rows, meta


# --------------------------------------------------------------- outputs --
COLS = [
    ("source_table", "Source Table", 14), ("rowid", "Row ID (rowid)", 10), ("mid", "Message ID (mid)", 10),
    ("chat_id", "Chat ID (uid)", 15), ("chat_name", "Chat Name", 28), ("chat_type", "Chat Type", 12),
    ("topic_id", "Topic ID", 8),
    ("sender_id", "Sender ID", 15), ("sender_name", "Sender Name", 28), ("sender_basis", "Sender Basis", 32),
    ("direction", "Direction", 10), ("date_utc", "Date/Time (UTC)", 19), ("raw_timestamp", "Raw Timestamp", 12),
    ("message_text", "Message Text", 60), ("service_action", "Service Action", 30),
    ("media_ctor", "Media Ctor", 12), ("mime_scan", "Media MIME (scan)", 14), ("forwarded", "Forwarded", 24),
    ("edited_flag", "Edited Flag", 8), ("reply_to_mid_blob", "Reply To mid (blob)", 10),
    ("reply_to_message_id_col", "reply_to_message_id (col)", 10), ("read_state", "read_state (col)", 8),
    ("media_col", "media (col)", 8), ("blob_ctor", "Blob Ctor", 12), ("blob_bytes", "Blob Bytes", 8),
    ("decode_status", "Decode Status", 18), ("notes", "Notes", 40),
]


def flagged(r):
    return r["decode_status"] != "OK" or not r["sender_basis"].startswith("from_id")


def write_csv(rows, path):
    with open(path, "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow([h for _, h, _ in COLS])
        for r in rows:
            w.writerow(["" if r.get(k) is None else r.get(k) for k, _, _ in COLS])


def summary_notes(rows, meta):
    n = lambda f: sum(1 for r in rows if f(r))
    return [
        ("STATUS", "Analyst-assist output. NOT evidence. Verify every finding in validated tools."),
        ("Tool", meta["tool"]), ("Source file", meta["source_file"]),
        ("SHA-256 before", meta["sha256_before"]), ("SHA-256 after", meta["sha256_after"]),
        ("Hash unchanged", str(meta["hash_unchanged"])),
        ("Opened as", "SQLite URI mode=ro&immutable=1 (read-only)"),
        ("SQLite user_version", meta["user_version"]), ("Processed (UTC)", meta["processed_utc"]),
        ("DB row counts", json.dumps(meta["db_row_counts"])), ("Exported rows", meta["exported_rows"]),
        ("Device owner", f"{meta['owner_id']} - {meta['owner_name']}" if meta["owner_id"]
         else f"NOT IDENTIFIED ({meta['self_users_found']} users with TL self flag)"),
        ("Decode OK", n(lambda r: r["decode_status"] == "OK")),
        ("Decode OK (see notes)", n(lambda r: r["decode_status"].startswith("OK (see"))),
        ("MISMATCH", n(lambda r: r["decode_status"].startswith("MISMATCH"))),
        ("FAILED", n(lambda r: r["decode_status"].startswith("FAILED"))),
        ("Sender inferred / unknown", n(lambda r: not r["sender_basis"].startswith("from_id"))),
        ("Validation", "Each blob is checked: id==mid, peer==uid, date==date, out-flag==out. Any mismatch -> MISMATCH."),
        ("Status meanings", "OK = parsed, all checks pass. OK (see notes) = pass with a caveat. "
                            "MISMATCH / FAILED = do not rely on decoded fields; plain columns are still exported."),
        ("Highlighted rows", "Any status other than OK, or sender not read from from_id."),
        ("Media", "messageMediaEmpty is treated as no media. MIME is a byte-scan heuristic. Media files are not in cache4.db."),
        ("Names", "From the users/chats blobs. users.name / chats.name columns are lowercase search keys."),
        ("Times", "UTC from Unix seconds. Not converted to local time."),
        ("Not covered", "Deleted records in freelist pages, WAL files, secret chats (enc_*), scheduled messages, edit dates."),
    ]


def write_xlsx(rows, user_rows, chat_rows, meta, path):
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Alignment, Font, PatternFill
        from openpyxl.utils import get_column_letter
    except ImportError:
        print("  ! openpyxl not installed - XLSX skipped (pip install openpyxl)")
        return False
    font = "Arial"
    hdr_fill = PatternFill("solid", fgColor="1F3864")
    flag_fill = PatternFill("solid", fgColor="FFF2CC")
    bad_fill = PatternFill("solid", fgColor="F8CBAD")
    clean = lambda v: "".join(ch for ch in v if ch in "\t\n\r" or ord(ch) >= 32) if isinstance(v, str) else v

    def header(ws, spec):
        for i, (h, w) in enumerate(spec, 1):
            cell = ws.cell(row=1, column=i, value=h)
            cell.font = Font(name=font, bold=True, color="FFFFFF")
            cell.fill = hdr_fill
            cell.alignment = Alignment(wrap_text=True, vertical="top")
            ws.column_dimensions[get_column_letter(i)].width = w
        ws.freeze_panes = "A2"

    wb = Workbook()
    ws = wb.active
    ws.title = "Messages"
    header(ws, [(h, w) for _, h, w in COLS])
    text_col = [k for k, _, _ in COLS].index("message_text") + 1
    for r in rows:
        vals = [clean(r.get(k)) for k, _, _ in COLS]
        if vals[text_col - 1] != r["message_text"]:
            vals[-1] = (vals[-1] + "; " if vals[-1] else "") + "control chars removed in XLSX (CSV has raw text)"
        ws.append(vals)
        fill = bad_fill if r["decode_status"].startswith(("FAILED", "MISMATCH")) else flag_fill if flagged(r) else None
        for cell in ws[ws.max_row]:
            cell.font = Font(name=font, size=10)
            cell.alignment = Alignment(wrap_text=cell.column == text_col, vertical="top")
            if fill:
                cell.fill = fill
    ws.auto_filter.ref = ws.dimensions

    wu = wb.create_sheet("Users")
    uc = [("rowid", "Row ID (users)", 12), ("id", "User ID", 15), ("first", "First Name", 18),
          ("last", "Last Name", 18), ("username", "Username", 20), ("phone", "Phone (blob)", 16),
          ("is_self", "Is Self (TL flag)", 10), ("search_name", "users.name (col)", 30), ("status", "Decode Status", 16)]
    header(wu, [(h, w) for _, h, w in uc])
    for u in user_rows:
        wu.append([clean(u.get(k)) for k, _, _ in uc])
        for cell in wu[wu.max_row]:
            cell.font = Font(name=font, size=10)

    wc = wb.create_sheet("Chats Table")
    cc = [("rowid", "Row ID (chats)", 12), ("id", "Chat ID", 15), ("title", "Title (blob)", 30),
          ("kind", "Kind", 18), ("search_name", "chats.name (col)", 30), ("status", "Decode Status", 16)]
    header(wc, [(h, w) for _, h, w in cc])
    for ch in chat_rows:
        wc.append([clean(ch.get(k)) for k, _, _ in cc])
        for cell in wc[wc.max_row]:
            cell.font = Font(name=font, size=10)

    ws2 = wb.create_sheet("Conversations")
    header(ws2, [("Chat ID", 15), ("Chat Name", 32), ("Messages", 10), ("Sent", 8), ("Received", 10),
                 ("First (UTC)", 19), ("Last (UTC)", 19), ("HTML file", 30)])
    for cid, rs in group_by_chat(rows).items():
        s = sum(1 for r in rs if r["direction"] == "Sent")
        ws2.append([cid, rs[0]["chat_name"], len(rs), s, len(rs) - s, rs[0]["date_utc"], rs[-1]["date_utc"],
                    html_name(cid)])
        for cell in ws2[ws2.max_row]:
            cell.font = Font(name=font, size=10)

    wn = wb.create_sheet("Provenance & Notes")
    wn.column_dimensions["A"].width = 28
    wn.column_dimensions["B"].width = 110
    for k, v in summary_notes(rows, meta):
        wn.append([k, v])
        wn.cell(wn.max_row, 1).font = Font(name=font, bold=True)
        wn.cell(wn.max_row, 2).font = Font(name=font)
        wn.cell(wn.max_row, 2).alignment = Alignment(wrap_text=True, vertical="top")
    wb.save(path)
    return True


def group_by_chat(rows):
    out = {}
    for r in sorted(rows, key=lambda r: (r["chat_id"], r["raw_timestamp"] or 0, r["mid"] or 0)):
        out.setdefault(r["chat_id"], []).append(r)
    return out


def html_name(cid):
    return f"chat_{cid}.html".replace("-", "minus")


CSS = """body{font-family:Arial,Helvetica,sans-serif;background:#e9eef3;margin:0;color:#111}
header{background:#1f3864;color:#fff;padding:14px 20px;position:sticky;top:0}
header h1{font-size:18px;margin:0 0 4px} header p{margin:2px 0;font-size:12px;opacity:.9}
.wrap{max-width:900px;margin:0 auto;padding:16px}
.day{text-align:center;margin:18px 0 8px;font-size:12px;color:#555}
.row{display:flex;margin:4px 0} .row.out{justify-content:flex-end} .row.svc{justify-content:center}
.b{max-width:70%;padding:8px 11px;border-radius:12px;font-size:14px;line-height:1.4;white-space:pre-wrap;overflow-wrap:anywhere}
.in .b{background:#fff;border-top-left-radius:2px} .out .b{background:#d9fdd3;border-top-right-radius:2px}
.svc .b{background:#f3f3f3;color:#444;font-style:italic}
.b.flag{outline:2px solid #e0a800} .b.bad{outline:3px solid #c00000}
.s{font-size:12px;font-weight:bold;color:#1f3864;margin-bottom:2px}
.m{font-size:11px;color:#666;margin-top:4px} .tag{font-size:11px;color:#8a5a00;display:block;margin-top:2px}
.legend{font-size:12px;background:#fff;padding:8px 12px;border-radius:8px;margin-bottom:10px}"""


def write_html(rows, meta, outdir):
    e = html.escape
    for cid, rs in group_by_chat(rows).items():
        p = [f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
             f"<title>Chat {cid}</title><style>{CSS}</style></head><body>",
             f"<header><h1>{e(rs[0]['chat_name'])} - chat {cid}</h1>",
             f"<p>Owner: {e(str(meta['owner_name']))} ({meta['owner_id']}) | {len(rs)} messages | times UTC</p>",
             f"<p>Source: {e(meta['source_file'])} | SHA-256 {meta['sha256_before']} | "
             f"{e(meta['tool'])} | NOT EVIDENCE - verify in your own tools</p></header>",
             "<div class='wrap'><div class='legend'>Right = sent by owner (out=1). Left = received (out=0). "
             "Amber outline = caveat. Red outline = decode failed or mismatched. "
             "Each bubble shows source table, rowid and mid.</div>"]
        day = None
        for r in rs:
            d = (r["date_utc"] or "unknown date")[:10]
            if d != day:
                p.append(f"<div class='day'>{e(d)}</div>")
                day = d
            svc = bool(r["service_action"])
            cls = "svc" if svc else ("out" if r["direction"] == "Sent" else "in")
            bad = r["decode_status"].startswith(("FAILED", "MISMATCH"))
            fl = " bad" if bad else " flag" if flagged(r) else ""
            body = e(r["message_text"])
            if svc:
                body = e(f"[{r['service_action']} - {r['direction'].lower()}]")
            tags = []
            if r["media_ctor"]:
                tags.append(f"[media {r['media_ctor']} {r['mime_scan']} - file not in DB]")
            if r["forwarded"]:
                tags.append(f"[forwarded {r['forwarded']}]")
            if r["reply_to_mid_blob"]:
                tags.append(f"[reply to mid {r['reply_to_mid_blob']}]")
            if r["edited_flag"]:
                tags.append("[edited flag]")
            if not r["sender_basis"].startswith("from_id"):
                tags.append(f"[{r['sender_basis']}]")
            if r["decode_status"] != "OK":
                tags.append(f"[{r['decode_status']}{'; ' + r['notes'] if r['notes'] else ''}]")
            sender = f"<div class='s'>{e(r['sender_name'] or 'Unknown sender')}</div>" if r["chat_id"] < 0 and not svc else ""
            p.append(f"<div class='row {cls}'><div class='b{fl}'>{sender}{body}"
                     + "".join(f"<span class='tag'>{e(t)}</span>" for t in tags)
                     + f"<div class='m'>{e(r['date_utc'])} UTC | {e(r['sender_name'])} | "
                       f"{e(r['source_table'])} rowid {r['rowid']} | mid {r['mid']}</div></div></div>")
        p.append("</div></body></html>")
        with open(os.path.join(outdir, html_name(cid)), "w", encoding="utf-8") as fh:
            fh.write("\n".join(p))


# ------------------------------------------------------------------- main --
def main(argv=None):
    ap = argparse.ArgumentParser(description="Extract messages from a Telegram Android cache4.db (read-only).")
    ap.add_argument("db", help="path to cache4.db")
    ap.add_argument("-o", "--out", default="tg_output", help="output folder (default: tg_output)")
    ap.add_argument("--no-html", action="store_true", help="skip the HTML chat views")
    ap.add_argument("--version", action="version", version=__version__)
    a = ap.parse_args(argv)

    if not os.path.isfile(a.db):
        sys.exit(f"Error: file not found: {a.db}")
    os.makedirs(a.out, exist_ok=True)
    print(f"tg_cache4_parser {__version__}")
    print(f"  source : {a.db}")

    rows, user_rows, chat_rows, meta = extract(a.db)
    print(f"  sha256 : {meta['sha256_before']}")
    print(f"  owner  : {meta['owner_id']} {meta['owner_name'] or ''}")

    write_csv(rows, os.path.join(a.out, "telegram_messages.csv"))
    write_xlsx(rows, user_rows, chat_rows, meta, os.path.join(a.out, "telegram_messages.xlsx"))
    if not a.no_html:
        write_html(rows, meta, a.out)
    with open(os.path.join(a.out, "provenance.json"), "w", encoding="utf-8") as fh:
        json.dump(meta, fh, indent=1, ensure_ascii=False)

    hashes = [f"{sha256(os.path.join(a.out, f))}  {f}" for f in sorted(os.listdir(a.out))
              if f != "output_hashes.txt"]
    with open(os.path.join(a.out, "output_hashes.txt"), "w", encoding="utf-8") as fh:
        fh.write("\n".join(hashes) + "\n")

    for k, v in summary_notes(rows, meta)[12:17]:
        print(f"  {k:<24}: {v}")
    if sum(meta["db_row_counts"].values()) != len(rows):
        print("  ! WARNING: exported rows != database rows")
    if not meta["hash_unchanged"]:
        print("  ! WARNING: source hash changed during processing")
    print(f"  output : {os.path.abspath(a.out)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
