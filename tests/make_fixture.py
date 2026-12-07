"""Build a small SYNTHETIC cache4.db for tests. Contains no real data."""
import sqlite3
import struct

p32 = lambda v: struct.pack("<I", v)
p64 = lambda v: struct.pack("<q", v)

OWNER, ALICE, BOB, GROUP = 1000000001, 1000000002, 1000000003, 2000000001


def tl_str(s):
    b = s.encode("utf-8") if isinstance(s, str) else s
    if len(b) < 254:
        h = bytes([len(b)])
    else:
        h = bytes([254]) + struct.pack("<I", len(b))[:3]
    out = h + b
    return out + b"\x00" * (-len(out) % 4)


def peer_user(uid): return p32(0x59511722) + p64(uid)
def peer_chat(cid): return p32(0x36c6019a) + p64(cid)


def message(mid, peer, date, text, out=False, from_id=None, reply_to=None, media_empty=True, edited=False):
    f = 0
    if out: f |= 0x2
    if from_id: f |= 0x100
    if reply_to: f |= 0x8
    if media_empty: f |= 0x200
    if edited: f |= 0x8000
    b = p32(0x95ef6f2b) + p32(f) + p32(0) + p32(mid)
    if from_id: b += peer_user(from_id)
    b += peer
    if reply_to: b += p32(0x1b97dd66) + p32(0x10) + p32(reply_to)
    b += p32(date) + tl_str(text)
    if media_empty: b += p32(0x3ded6320)
    if edited: b += p32(date + 60)
    return b + b"\x01\x20\x00\x00"


def call(mid, peer, date, out=False, from_id=None):
    f = 0x200 | (0x2 if out else 0) | (0x100 if from_id else 0)
    b = p32(0x7a800e0a) + p32(f) + p32(mid)
    if from_id: b += peer_user(from_id)
    return b + peer + p32(date) + p32(0x80e11a7f) + p32(1) + p64(42) + p32(0x85e42301)


def user(uid, first, last="", username="", phone="", is_self=False):
    f = 0x1 | 0x2 | (0x4 if last else 0) | (0x8 if username else 0) | (0x10 if phone else 0) | (0x400 if is_self else 0)
    b = p32(0x31774388) + p32(f) + p32(0) + p64(uid) + p64(1234)
    b += tl_str(first)
    if last: b += tl_str(last)
    if username: b += tl_str(username)
    if phone: b += tl_str(phone)
    return b


def chat(cid, title):
    return p32(0x41cbf256) + p32(0) + p64(cid) + tl_str(title)


LONG = "A long message. " * 30          # > 254 bytes -> long-string encoding
EXPECTED = {}                            # mid -> expected values, used by tests


def build(path):
    con = sqlite3.connect(path)
    con.executescript("""
    create table messages_v2(mid INTEGER, uid INTEGER, read_state INTEGER, send_state INTEGER, date INTEGER,
      data BLOB, out INTEGER, ttl INTEGER, media INTEGER, replydata BLOB, imp INTEGER, mention INTEGER,
      forwards INTEGER, replies_data BLOB, thread_reply_id INTEGER, is_channel INTEGER,
      reply_to_message_id INTEGER, custom_params BLOB, group_id INTEGER, reply_to_story_id INTEGER,
      primary key(mid, uid));
    create table users(uid INTEGER PRIMARY KEY, name TEXT, status INTEGER, data BLOB);
    create table chats(uid INTEGER PRIMARY KEY, name TEXT, data BLOB);
    pragma user_version = 173;
    """)
    con.execute("insert into users values(?,?,?,?)", (OWNER, "test owner;;;owner", 0, user(OWNER, "Test", "Owner", "owner", "440000000000", True)))
    con.execute("insert into users values(?,?,?,?)", (ALICE, "alice example;;;", 0, user(ALICE, "Alice", "Example")))
    con.execute("insert into users values(?,?,?,?)", (BOB, "bob;;;bobby", 0, user(BOB, "Bob", username="bobby")))
    con.execute("insert into chats values(?,?,?)", (GROUP, "test group", chat(GROUP, "Test Group")))

    t0 = 1780000000
    msgs = [
        # mid, uid, date, out, blob, reply_col, expected
        (1, ALICE, t0, 0, message(1, peer_user(ALICE), t0, "Hello"), 0,
         dict(text="Hello", sender=ALICE, status="OK", basis="INFERRED")),
        (2, ALICE, t0 + 10, 1, message(2, peer_user(ALICE), t0 + 10, "Hi Alice", out=True, from_id=OWNER), 0,
         dict(text="Hi Alice", sender=OWNER, status="OK", basis="from_id")),
        (3, ALICE, t0 + 20, 0, message(3, peer_user(ALICE), t0 + 20, "Reply é中\U0001F600", from_id=ALICE, reply_to=2), 2,
         dict(text="Reply é中\U0001F600", sender=ALICE, status="OK", basis="from_id")),
        (4, ALICE, t0 + 30, 1, message(4, peer_user(ALICE), t0 + 30, LONG, out=True, from_id=OWNER, edited=True), 0,
         dict(text=LONG, sender=OWNER, status="OK", basis="from_id")),
        (5, ALICE, t0 + 40, 0, call(5, peer_user(ALICE), t0 + 40), 0,
         dict(text="", sender=ALICE, status="OK (see notes)", basis="INFERRED")),
        (6, -GROUP, t0 + 50, 0, message(6, peer_chat(GROUP), t0 + 50, "Group hello", from_id=BOB), 0,
         dict(text="Group hello", sender=BOB, status="OK", basis="from_id")),
        (7, -GROUP, t0 + 60, 1, message(7, peer_chat(GROUP), t0 + 60, "Owner in group", out=True, from_id=OWNER), 0,
         dict(text="Owner in group", sender=OWNER, status="OK", basis="from_id")),
        # date column deliberately differs from blob -> MISMATCH
        (8, BOB, t0 + 70, 0, message(8, peer_user(BOB), t0 + 99, "Tampered"), 0,
         dict(text="Tampered", sender=BOB, status="MISMATCH", basis="INFERRED")),
        # unknown constructor -> FAILED, row still exported
        (9, BOB, t0 + 80, 0, p32(0xdeadbeef) + b"\x00" * 20, 0,
         dict(text="", sender=None, status="FAILED", basis="UNKNOWN")),
    ]
    for mid, uid, date, out, blob, rcol, exp in msgs:
        con.execute("insert into messages_v2(mid,uid,read_state,send_state,date,data,out,ttl,media,"
                    "reply_to_message_id,is_channel) values(?,?,3,0,?,?,?,0,-1,?,0)",
                    (mid, uid, date, blob, out, rcol))
        EXPECTED[mid] = exp
    con.commit()
    con.close()
    return EXPECTED


if __name__ == "__main__":
    import sys
    build(sys.argv[1] if len(sys.argv) > 1 else "synthetic_cache4.db")
