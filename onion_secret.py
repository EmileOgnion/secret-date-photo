#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ONION SECRET v2
画像ファイルの中に暗号化した裏データ・日記を保存し、複数の鍵で保護するPython製の
個人用セキュリティシステム（1ファイル構成）。

起動すると、最初のメニューなしで、すぐにパスワード入力画面になる。
本物・ダミーのパスワードはどこにも平文で保存しない。セットアップ時に入力した
パスワードから作った鍵で、あらかじめ日記（本物用）・メモ（ダミー用）を暗号化して
secret.png自体の中に入れておき、ログイン時に入力されたパスワードでその場で
どちらかの復号を試して判定する（成功すればそのモード、両方失敗すれば誤り）。
    - 日記(oV2D内)が復号できた -> 通常モード
    - メモ(oV2D内)が復号できた -> ダミーモード
    - どちらも復号できない     -> 失敗時処理（裏データの鍵を破棄）

セットアップは自動では始まらない。「setup」という引数を付けて実行したときだけ
セットアップ画面になり、そこで本物パスワードとダミーパスワードを決める
（以後、入力した本人の記憶だけが頼り。忘れると本物の裏データにも日記にも
二度とアクセスできない）。
    python onion_secret.py setup
secret.pngが無い状態で（setup引数無しで）普通に実行した場合は、
何のツールかを明かさない地味なメッセージを出すだけにしてある
（第三者が興味本位で実行しても、これが何のプログラムかバレないようにするため）。

暗号技術:
    Argon2id            : パスワード -> 鍵（本物用・ダミー用は別ソルト）
    HKDF-SHA256         : 用途ごとの鍵分離（裏データ鍵／日記鍵／ダミー鍵）
    AES-256-GCM         : データ暗号化・改ざん検知
    Shamir Secret Sharing (GF(2^8), 3-of-5) : 裏データの鍵を5分割
    SHA-256             : GCMタグとは別に暗号文全体のハッシュを保存し、改ざん検知
    zlib                : 暗号化前の圧縮
    os.urandom          : 乱数生成

重要な設計方針:
    - 本物の裏データは「正しいパスワード」と「3個以上の鍵ファイル」の両方が揃わないと
      復号できない（知識要素＋所持要素の二要素）。
    - ダミーパスワードで見える内容（decoy）は鍵ファイル不要・ダミーパスワードのみで
      復号できる別データであり、本物の裏データとは完全に別の暗号系列。
      ダミーモードの操作では本物のデータには一切触れない。
    - パスワードを間違えた場合は、本物の裏データの暗号鍵（back_blind）を
      その場で新しい乱数に上書きする（crypto-shredding）。日記・画像・ダミーデータは無事。
    - PNGの画素データ(IHDR/IDAT等)には一切触れない。
"""
import base64
import getpass
import glob
import hashlib
import io
import json
import os
import struct
import sys
import zipfile
import zlib

def _ensure_packages():
    """必要なライブラリ(cryptography, argon2-cffi)が無ければ自動でpip installする。"""
    required = {
        "cryptography": "cryptography",
        "argon2": "argon2-cffi",
    }
    missing_pip_names = []
    for module_name, pip_name in required.items():
        try:
            __import__(module_name)
        except ImportError:
            missing_pip_names.append(pip_name)

    if not missing_pip_names:
        return

    print("必要なライブラリが見つからないため、自動インストールします:")
    for name in missing_pip_names:
        print(f"  - {name}")
    print("（少し時間がかかる場合があります。オフライン環境では失敗します）")

    import subprocess

    pip_commands = [
        [sys.executable, "-m", "pip", "install", "--user", *missing_pip_names],
        [sys.executable, "-m", "pip", "install", "--break-system-packages", *missing_pip_names],
        [sys.executable, "-m", "pip", "install", *missing_pip_names],
    ]
    last_error = None
    for cmd in pip_commands:
        try:
            subprocess.run(cmd, check=True)
            last_error = None
            break
        except Exception as e:
            last_error = e
            continue

    if last_error is not None:
        print()
        print("自動インストールに失敗しました。手動で以下を実行してください:")
        print(f"  {sys.executable} -m pip install {' '.join(missing_pip_names)}")
        input("Enterキーで終了します...")
        sys.exit(1)

    # インストール後、再度 import できるか確認
    for module_name in required:
        try:
            __import__(module_name)
        except ImportError:
            print(f"{module_name} のインストールに失敗したようです。Pythonを再起動してもう一度お試しください。")
            input("Enterキーで終了します...")
            sys.exit(1)

    print("インストールが完了しました。続行します。")
    print()


_ensure_packages()

from argon2.low_level import hash_secret_raw, Type as Argon2Type
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

# ============================================================
# 定数・フォルダ構成
# ============================================================
BASE_DIR = os.getcwd()

PNG_PATH = "secret.png"
KEYS_DIR = "keys"
INPUT_BACKDATA_DIR = "裏データ"
OUTPUT_DIR = "output"
OUTPUT_RESTORED_DIR = os.path.join(OUTPUT_DIR, "restored_files")
DIARY_DIR = "diary"
BACKUP_DIR = "backup"
BACKUP_FILE = os.path.join(BACKUP_DIR, "encrypted_backup.onbak")

KEY_LABELS = ["A", "B", "C", "D", "E"]
THRESHOLD = 3
TOTAL = 5

ARGON2_TIME_COST = 3
ARGON2_MEMORY_COST_KIB = 65536  # 64 MiB
ARGON2_PARALLELISM = 2
ARGON2_HASH_LEN = 32

NONCE_LEN = 12
SCHEME_VERSION = "onion-secret-v2"


# ============================================================
# 低レベル・ユーティリティ
# ============================================================
def pause(msg="何かキーを押すと終了します..."):
    try:
        input(msg)
    except (EOFError, KeyboardInterrupt):
        pass


def pack_blob(*parts: bytes) -> bytes:
    out = bytearray()
    for p in parts:
        out += struct.pack(">I", len(p))
        out += p
    return bytes(out)


def unpack_blob(data: bytes, count: int):
    out = []
    pos = 0
    for _ in range(count):
        (length,) = struct.unpack(">I", data[pos:pos + 4])
        pos += 4
        out.append(data[pos:pos + length])
        pos += length
    return out


# ============================================================
# Argon2id / HKDF / AES-GCM
# ============================================================
def argon2id_derive(password: bytes, salt: bytes, length: int = ARGON2_HASH_LEN) -> bytes:
    return hash_secret_raw(
        secret=password,
        salt=salt,
        time_cost=ARGON2_TIME_COST,
        memory_cost=ARGON2_MEMORY_COST_KIB,
        parallelism=ARGON2_PARALLELISM,
        hash_len=length,
        type=Argon2Type.ID,
    )


def hkdf_key(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(ikm)


def aesgcm_encrypt(key: bytes, plaintext: bytes, aad: bytes = b"") -> bytes:
    nonce = os.urandom(NONCE_LEN)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def aesgcm_decrypt(key: bytes, blob: bytes, aad: bytes = b"") -> bytes:
    nonce, ct = blob[:NONCE_LEN], blob[NONCE_LEN:]
    return AESGCM(key).decrypt(nonce, ct, aad)


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


# ============================================================
# Shamir's Secret Sharing (GF(2^8), 3-of-5)
# ============================================================
def _gmul(a: int, b: int) -> int:
    p = 0
    a &= 0xFF
    b &= 0xFF
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p & 0xFF


def _build_inverse_table():
    inv = [0] * 256
    for a in range(1, 256):
        for b in range(1, 256):
            if _gmul(a, b) == 1:
                inv[a] = b
                break
    return inv


_GINV = _build_inverse_table()


def _gdiv(a: int, b: int) -> int:
    if a == 0:
        return 0
    return _gmul(a, _GINV[b])


def _eval_poly(coeffs, x: int) -> int:
    result = 0
    for c in reversed(coeffs):
        result = _gmul(result, x) ^ c
    return result


def shamir_split(secret: bytes, n: int = TOTAL, k: int = THRESHOLD):
    if not (1 < k <= n <= 255):
        raise ValueError("n, k の値が不正です")
    shares_y = [bytearray() for _ in range(n)]
    for byte in secret:
        coeffs = [byte] + [os.urandom(1)[0] for _ in range(k - 1)]
        for i in range(n):
            x = i + 1
            shares_y[i].append(_eval_poly(coeffs, x))
    return [(i + 1, bytes(shares_y[i])) for i in range(n)]


def shamir_combine(shares):
    if len(shares) < 2:
        raise ValueError("分割片が足りません")
    length = len(shares[0][1])
    for _, y in shares:
        if len(y) != length:
            raise ValueError("分割片の長さが一致しません（異なる秘密の鍵片を混ぜていませんか？）")
    xs = [s[0] for s in shares]
    if len(set(xs)) != len(xs):
        raise ValueError("同じ鍵片が重複しています")

    secret = bytearray()
    for byte_idx in range(length):
        total = 0
        for i, (xi, yi) in enumerate(shares):
            yi_byte = yi[byte_idx]
            num, den = 1, 1
            for j, (xj, _) in enumerate(shares):
                if i == j:
                    continue
                num = _gmul(num, xj)
                den = _gmul(den, xi ^ xj)
            total ^= _gmul(yi_byte, _gdiv(num, den))
        secret.append(total)
    return bytes(secret)


# ============================================================
# PNGチャンク読み書き（画素データ IHDR/IDAT 等には一切触れない）
# ============================================================
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def read_chunks(path):
    with open(path, "rb") as f:
        data = f.read()
    if data[:8] != PNG_SIGNATURE:
        raise ValueError(f"{path} は有効なPNGファイルではありません")
    pos = 8
    chunks = []
    while pos < len(data):
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        ctype = data[pos + 4:pos + 8].decode("ascii")
        cdata = data[pos + 8:pos + 8 + length]
        pos += 12 + length
        chunks.append([ctype, cdata])
        if ctype == "IEND":
            break
    return chunks


def write_chunks(path, chunks):
    out = bytearray(PNG_SIGNATURE)
    for ctype, cdata in chunks:
        type_bytes = ctype.encode("ascii")
        out += struct.pack(">I", len(cdata))
        out += type_bytes
        out += cdata
        out += struct.pack(">I", zlib.crc32(type_bytes + cdata) & 0xFFFFFFFF)
    with open(path, "wb") as f:
        f.write(bytes(out))


def get_chunk(chunks, ctype):
    for t, d in chunks:
        if t == ctype:
            return d
    return None


def set_chunk(chunks, ctype, data, before="IEND"):
    chunks[:] = [c for c in chunks if c[0] != ctype]
    idx = next((i for i, c in enumerate(chunks) if c[0] == before), len(chunks))
    chunks.insert(idx, [ctype, data])


def make_blank_png(path, width=64, height=64, color=(60, 60, 90)):
    def chunk(ctype, data):
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(
            ">I", zlib.crc32(ctype + data) & 0xFFFFFFFF
        )

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw = bytearray()
    row = bytes(color) * width
    for _ in range(height):
        raw += b"\x00" + row
    idat = zlib.compress(bytes(raw), 9)
    with open(path, "wb") as f:
        f.write(PNG_SIGNATURE)
        f.write(chunk(b"IHDR", ihdr))
        f.write(chunk(b"IDAT", idat))
        f.write(chunk(b"IEND", b""))


def get_png_dims(chunks):
    ihdr = get_chunk(chunks, "IHDR")
    if ihdr is None:
        return None, None
    w, h = struct.unpack(">II", ihdr[:8])
    return w, h


# ============================================================
# ヘッダ(oV2H) / データ(oV2D) / ハッシュ(oV2M) の読み書き
# ============================================================
def load_header(chunks):
    raw = get_chunk(chunks, "oV2H")
    if raw is None:
        return None
    return json.loads(raw.decode("utf-8"))


def save_container(path, chunks, header: dict, data_blob: bytes):
    """oV2H/oV2D を書き込み、oV2M(改ざん検知ハッシュ)を再計算して保存する。"""
    h_bytes = json.dumps(header, ensure_ascii=False, sort_keys=True).encode("utf-8")
    set_chunk(chunks, "oV2H", h_bytes)
    set_chunk(chunks, "oV2D", data_blob)
    digest = sha256(h_bytes + data_blob)
    set_chunk(chunks, "oV2M", digest)
    write_chunks(path, chunks)


def verify_integrity(chunks) -> bool:
    """oV2M のハッシュが oV2H+oV2D と一致するか検証する（鍵不要の改ざん検知）。"""
    h_bytes = get_chunk(chunks, "oV2H")
    d_bytes = get_chunk(chunks, "oV2D")
    m_bytes = get_chunk(chunks, "oV2M")
    if h_bytes is None or d_bytes is None or m_bytes is None:
        return False
    return sha256(h_bytes + d_bytes) == m_bytes


# ============================================================
# ヘッダの新規生成・鍵導出
# ============================================================
def new_header(diary_open_destroys_back: bool = False) -> dict:
    return {
        "version": SCHEME_VERSION,
        "png_id": os.urandom(8).hex(),
        "real": {
            "salt": base64.b64encode(os.urandom(16)).decode("ascii"),
            "back_blind": base64.b64encode(os.urandom(16)).decode("ascii"),
            "diary_blind": base64.b64encode(os.urandom(16)).decode("ascii"),
        },
        "dummy": {
            "salt": base64.b64encode(os.urandom(16)).decode("ascii"),
            "decoy_blind": base64.b64encode(os.urandom(16)).decode("ascii"),
        },
        "argon2": {
            "time_cost": ARGON2_TIME_COST,
            "memory_cost_kib": ARGON2_MEMORY_COST_KIB,
            "parallelism": ARGON2_PARALLELISM,
        },
        "diary_open_destroys_back": bool(diary_open_destroys_back),
    }


def _b64d(s: str) -> bytes:
    return base64.b64decode(s)


def argon2_params_from_header(header: dict):
    a = header["argon2"]
    return a["time_cost"], a["memory_cost_kib"], a["parallelism"]


def derive_P_real(password: bytes, header: dict) -> bytes:
    salt = _b64d(header["real"]["salt"])
    return argon2id_derive(password, salt)


def derive_P_dummy(password: bytes, header: dict) -> bytes:
    salt = _b64d(header["dummy"]["salt"])
    return argon2id_derive(password, salt)


def derive_back_key(S: bytes, P_real: bytes, header: dict) -> bytes:
    blind = _b64d(header["real"]["back_blind"])
    return hkdf_key(ikm=S + P_real, salt=blind, info=b"onion-secret-back")


def derive_diary_key(P_real: bytes, header: dict) -> bytes:
    blind = _b64d(header["real"]["diary_blind"])
    return hkdf_key(ikm=P_real, salt=blind, info=b"onion-secret-diary")


def derive_decoy_key(P_dummy: bytes, header: dict) -> bytes:
    blind = _b64d(header["dummy"]["decoy_blind"])
    return hkdf_key(ikm=P_dummy, salt=blind, info=b"onion-secret-decoy")


def destroy_back_blind(path, chunks, header):
    """裏データの鍵(back_blind)を新しい乱数で上書きする(crypto-shredding)。
    oV2D自体(暗号文)や日記・ダミーデータには一切触れない。"""
    header["real"]["back_blind"] = base64.b64encode(os.urandom(16)).decode("ascii")
    data_blob = get_chunk(chunks, "oV2D")
    save_container(path, chunks, header, data_blob)


# ============================================================
# 鍵ファイル (keys/key_A〜E.onkey)
# ============================================================
def _derive_keyfile_key(P_real: bytes, file_salt: bytes) -> bytes:
    return hkdf_key(ikm=P_real, salt=file_salt, info=b"onion-secret-keyfile")


def save_key_files(keys_dir, shares, png_id, P_real):
    """鍵ファイルを書き出す。シェア本体(share)は本物パスワード由来の鍵で暗号化するので、
    ファイルだけ盗まれてもパスワードが分からなければ中身(Sの断片)を取り出せない。
    label/index/threshold/total/png_idは平文のまま（どの画像用かの確認だけはできる）。"""
    os.makedirs(keys_dir, exist_ok=True)
    for (idx, share_bytes), label in zip(shares, KEY_LABELS):
        file_salt = os.urandom(16)
        k_file = _derive_keyfile_key(P_real, file_salt)
        blob = aesgcm_encrypt(k_file, share_bytes, aad=b"onion-secret-keyfile")
        obj = {
            "scheme": SCHEME_VERSION,
            "label": label,
            "index": idx,
            "threshold": THRESHOLD,
            "total": TOTAL,
            "png_id": png_id,
            "salt": base64.b64encode(file_salt).decode("ascii"),
            "blob": base64.b64encode(blob).decode("ascii"),
        }
        with open(os.path.join(keys_dir, f"key_{label}.onkey"), "w", encoding="utf-8") as f:
            json.dump(obj, f, ensure_ascii=False, indent=2)


def load_key_file(path):
    """鍵ファイルのメタデータ(label/index/threshold/total/png_id等)だけを読む。
    シェア本体を取り出すにはこれとは別に decrypt_key_share(obj, P_real) が必要。"""
    with open(path, "r", encoding="utf-8") as f:
        obj = json.load(f)
    if obj.get("scheme") != SCHEME_VERSION:
        raise ValueError(f"{path} は ONION SECRET v2 の鍵ファイルではありません")
    return obj


def decrypt_key_share(obj: dict, P_real: bytes) -> bytes:
    """鍵ファイルのシェア本体を本物パスワードで復号する。パスワードが違えばInvalidTag。"""
    file_salt = _b64d(obj["salt"])
    k_file = _derive_keyfile_key(P_real, file_salt)
    blob = _b64d(obj["blob"])
    return aesgcm_decrypt(k_file, blob, aad=b"onion-secret-keyfile")


def autodetect_keys(keys_dir=KEYS_DIR):
    """keysフォルダの中と、同じフォルダ(カレントディレクトリ)直下の両方から
    *.onkey ファイルを自動検出する（重複は除く）。"""
    found = set(glob.glob(os.path.join(keys_dir, "*.onkey")))
    found |= set(glob.glob("*.onkey"))
    return sorted(found)


def collect_shares_interactive(P_real, expected_png_id=None, prompt_dir=KEYS_DIR):
    """鍵ファイルを自動検出しつつ、3個以上の鍵ファイルから (index, share) の組を集める。
    シェア本体の復号にはP_real（本物パスワード由来）が必要。"""
    found = autodetect_keys(prompt_dir)
    chosen_paths = []
    if found:
        print(f"{len(found)}個の鍵ファイルを検出しました:")
        for f in found:
            print(f"  - {f}")
        if input("これらを使いますか？ (Y/n): ").strip().lower() != "n":
            chosen_paths = found
    if not chosen_paths:
        print("鍵ファイルのパスを3個以上、1行ずつ入力してください（空行で終了）。")
        while True:
            kp = input(f"鍵ファイル[{len(chosen_paths) + 1}] (空行で終了): ").strip()
            if not kp:
                break
            chosen_paths.append(kp)

    if len(chosen_paths) < THRESHOLD:
        print(f"鍵ファイルが足りません（{len(chosen_paths)}個。{THRESHOLD}個以上必要です）。")
        return None

    shares = []
    for p in chosen_paths:
        try:
            obj = load_key_file(p)
        except Exception as e:
            print(f"鍵ファイル {p} の読み込みに失敗しました: {e}")
            return None
        if expected_png_id and obj.get("png_id") != expected_png_id:
            print(f"警告: 鍵ファイル {p} は別の画像用です（別のsecret.pngの鍵の可能性があります）。中止します。")
            return None
        try:
            share_bytes = decrypt_key_share(obj, P_real)
        except InvalidTag:
            print(f"鍵ファイル {p} の復号に失敗しました（パスワードが違うか、壊れています）。中止します。")
            return None
        shares.append((obj["index"], share_bytes))
    return shares


# ============================================================
# 裏データのペイロード組み立て・取り出し（ファイル名を保持する）
# ============================================================
def zip_directory(dir_path: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for root, _dirs, files in os.walk(dir_path):
            for name in sorted(files):
                full = os.path.join(root, name)
                zf.write(full, os.path.relpath(full, dir_path))
    return buf.getvalue()


def build_back_payload_from_input_dir(back_dir=INPUT_BACKDATA_DIR):
    """裏データ/ の中身をまとめて1つのペイロードにする。
    戻り値: (plain_bytes, message)"""
    if not os.path.isdir(back_dir):
        return pack_blob(b"empty", b"empty", b""), \
            f"'{back_dir}' フォルダが見つからないので裏データは空にします。"

    files = []
    for root, _dirs, fs in os.walk(back_dir):
        for name in fs:
            files.append(os.path.join(root, name))

    if len(files) == 0:
        return pack_blob(b"empty", b"empty", b""), f"'{back_dir}' フォルダが空なので裏データは空です。"
    elif len(files) == 1:
        with open(files[0], "rb") as f:
            content = f.read()
        name = os.path.basename(files[0])
        return pack_blob(b"file", name.encode("utf-8"), content), \
            f"'{name}' ({len(content)} bytes) を裏データとして暗号化します。"
    else:
        zdata = zip_directory(back_dir)
        zname = os.path.basename(back_dir.rstrip("/\\")) + ".zip"
        return pack_blob(b"zip", zname.encode("utf-8"), zdata), \
            f"'{back_dir}' フォルダ内の{len(files)}個のファイルをzipにまとめて暗号化します。"


def unpack_and_save(plain: bytes, out_dir=OUTPUT_RESTORED_DIR):
    """[kind,name,content] 形式を分解し、元のファイル名で out_dir に保存する。
    戻り値: 保存先パス（テキスト表示のみの場合はNone）"""
    try:
        kind, name, content = unpack_blob(plain, 3)
    except Exception:
        kind, name, content = b"raw", b"restored.bin", plain

    name = name.decode("utf-8", errors="replace") if isinstance(name, bytes) else name

    if kind == b"empty":
        print("(中身は空でした)")
        return None
    if kind == b"text":
        print("--- 内容 ---")
        print(content.decode("utf-8", errors="replace"))
        return None

    os.makedirs(out_dir, exist_ok=True)
    out_path = os.path.join(out_dir, name or "restored.bin")
    base, ext = os.path.splitext(out_path)
    n = 1
    while os.path.exists(out_path):
        out_path = f"{base}({n}){ext}"
        n += 1
    with open(out_path, "wb") as f:
        f.write(content)
    print(f"{out_path} に保存しました（{len(content)} bytes）。")
    if kind == b"zip":
        print("※ 複数ファイルがまとめてzipになっています。展開してご利用ください。")
    return out_path


# ============================================================
# セットアップ（初回起動）
# ============================================================
def setup_wizard():
    print("================================")
    print("   ONION SECRET v2 - 初回セットアップ")
    print("================================")
    print(f"{PNG_PATH} が見つからないため、セットアップを行います。")
    print("ここで決めるパスワードはどこにもファイルとして保存されません。")
    print("忘れると本物の裏データにも日記にも二度とアクセスできなくなるので、必ず覚えておいてください。")
    print()

    while True:
        p1 = getpass.getpass("本物のパスワードを決めてください: ")
        p2 = getpass.getpass("もう一度入力してください: ")
        if not p1:
            print("空のパスワードは使えません。")
            continue
        if p1 != p2:
            print("一致しませんでした。もう一度お願いします。")
            continue
        real_pw = p1
        break

    while True:
        p1 = getpass.getpass("ダミー（偽装用）のパスワードを決めてください: ")
        p2 = getpass.getpass("もう一度入力してください: ")
        if not p1:
            print("空のパスワードは使えません。")
            continue
        if p1 == real_pw:
            print("本物のパスワードと同じものは使えません。")
            continue
        if p1 != p2:
            print("一致しませんでした。もう一度お願いします。")
            continue
        dummy_pw = p1
        break

    diary_open_destroys = input(
        "日記を開いたときに裏データの鍵を自動で破棄する設定にしますか？（通常は n 推奨） (y/N): "
    ).strip().lower() == "y"
    header = new_header(diary_open_destroys_back=diary_open_destroys)

    # 元画像
    if os.path.isfile("元ファイル.png"):
        source = "元ファイル.png"
        print(f"・元画像: {source} を使用します")
    else:
        source = None
        print("・元画像: 元ファイル.png が見つからないのでプレースホルダー画像を生成します")

    # 裏データ
    back_plain, back_msg = build_back_payload_from_input_dir()
    print(f"・{back_msg}")

    # ダミーモードで見せる無害な内容（decoy）は 日記.txt から取り込む
    if os.path.isfile("日記.txt"):
        with open("日記.txt", "r", encoding="utf-8") as f:
            decoy_plain = f.read().encode("utf-8")
        print("・ダミーモード用の内容: 日記.txt を取り込みました")
    else:
        decoy_plain = b""
        print("・ダミーモード用の内容: 日記.txt が見つからないので空にします")

    # 本物の日記は最初は空（あとでメニュー「5) 日記の作成・閲覧・編集」から書く）
    diary_plain = b""

    P_real = derive_P_real(real_pw.encode("utf-8"), header)
    P_dummy = derive_P_dummy(dummy_pw.encode("utf-8"), header)

    # マスター秘密 S を生成して3-of-5に分割（鍵ファイルのシェア本体はP_realで暗号化する）
    S = os.urandom(32)
    shares = shamir_split(S, n=TOTAL, k=THRESHOLD)
    save_key_files(KEYS_DIR, shares, header["png_id"], P_real)

    k_back = derive_back_key(S, P_real, header)
    back_blob = aesgcm_encrypt(k_back, back_plain, aad=b"onion-secret-back")

    k_diary = derive_diary_key(P_real, header)
    diary_blob = aesgcm_encrypt(k_diary, diary_plain, aad=b"onion-secret-diary")

    k_decoy = derive_decoy_key(P_dummy, header)
    decoy_blob = aesgcm_encrypt(k_decoy, decoy_plain, aad=b"onion-secret-decoy")

    data_blob = pack_blob(back_blob, diary_blob, decoy_blob)

    if source:
        chunks = read_chunks(source)
    else:
        tmp = PNG_PATH + ".__tmp.png"
        make_blank_png(tmp, width=64, height=64)
        chunks = read_chunks(tmp)
        os.remove(tmp)

    save_container(PNG_PATH, chunks, header, data_blob)

    print()
    print(f"作成しました: {PNG_PATH}")
    print(f"鍵ファイル ({TOTAL}個, {THRESHOLD}-of-{TOTAL}): {KEYS_DIR}/key_A.onkey 〜 key_{KEY_LABELS[-1]}.onkey")
    print("鍵ファイルは別々の場所に分散保管してください（3個以上集まると裏データが開けます）。")
    print("本物・ダミーのパスワードはどこにも保存されていません。覚えておいてください。")
    print()
    print("セットアップが完了しました。もう一度このプログラムを実行してください。")
    pause()


# ============================================================
# 通常モード: メニュー項目
# ============================================================
def menu_extract_back_data(path, chunks, header, P_real):
    print("--- 1) 裏データの復号・取り出し ---")
    shares = collect_shares_interactive(P_real, expected_png_id=header["png_id"])
    if shares is None:
        return
    try:
        S = shamir_combine(shares)
        k_back = derive_back_key(S, P_real, header)
        data_blob = get_chunk(chunks, "oV2D")
        back_blob, _diary_blob, _decoy_blob = unpack_blob(data_blob, 3)
        plain = aesgcm_decrypt(k_back, back_blob, aad=b"onion-secret-back")
    except InvalidTag:
        print("復号に失敗しました（鍵の組み合わせが誤っているか、パスワードが変更された可能性があります）。")
        print("※ 復号を中止しました。データは変更していません。")
        return
    except Exception as e:
        print(f"復号に失敗しました: {e}")
        return
    unpack_and_save(plain)


def menu_inspect_keys(header, P_real):
    print("--- 2) 鍵ファイルの検査 ---")
    found = autodetect_keys(KEYS_DIR)
    if not found:
        p = input("検査する鍵ファイルのパスを入力してください: ").strip()
        found = [p] if p else []
    for p in found:
        try:
            obj = load_key_file(p)
        except Exception as e:
            print(f"  {p} : 読み込み失敗 ({e})")
            continue
        png_match = "OK" if obj.get("png_id") == header["png_id"] else "警告: 別の画像用の鍵です"
        try:
            decrypt_key_share(obj, P_real)
            pw_match = "OK"
        except InvalidTag:
            pw_match = "復号できません（パスワード不一致の可能性）"
        except Exception:
            pw_match = "検証エラー"
        print(f"  {p} : label={obj.get('label')} index={obj.get('index')} "
              f"{obj.get('threshold')}-of-{obj.get('total')}  画像:{png_match}  パスワード:{pw_match}")


def menu_analyze_image(path, chunks, header):
    print("--- 3) 画像の解析 ---")
    w, h = get_png_dims(chunks)
    print(f"サイズ: {w}x{h}")
    print("チャンク一覧:")
    for t, d in chunks:
        print(f"  {t}: {len(d)} bytes")
    ok = all(get_chunk(chunks, c) is not None for c in ("oV2H", "oV2D", "oV2M"))
    print(f"ONION SECRET データ: {'あり' if ok else 'なし'}")
    if ok:
        print(f"画像ID: {header['png_id']}")
        print(f"改ざんチェック: {'OK（一致）' if verify_integrity(chunks) else '警告: 不一致（改ざんの可能性）'}")
        print(f"日記オープンでの自動消去: {'有効' if header.get('diary_open_destroys_back') else '無効'}")


def menu_security_diagnostics():
    print("--- 4) セキュリティ診断 ---")
    results = []

    # Shamir round-trip
    try:
        s = os.urandom(32)
        shares = shamir_split(s, n=5, k=3)
        import itertools
        ok3 = all(shamir_combine(list(c)) == s for c in itertools.combinations(shares, 3))
        ok2 = all(shamir_combine(list(c)) != s for c in itertools.combinations(shares, 2))
        results.append(("Shamir 3-of-5 復元", ok3 and ok2))
    except Exception:
        results.append(("Shamir 3-of-5 復元", False))

    # AES-GCM round-trip
    try:
        k = os.urandom(32)
        blob = aesgcm_encrypt(k, b"test-data", aad=b"aad")
        ok = aesgcm_decrypt(k, blob, aad=b"aad") == b"test-data"
        try:
            aesgcm_decrypt(os.urandom(32), blob, aad=b"aad")
            tamper_detected = False
        except InvalidTag:
            tamper_detected = True
        results.append(("AES-256-GCM 暗号化/復号", ok and tamper_detected))
    except Exception:
        results.append(("AES-256-GCM 暗号化/復号", False))

    # Argon2id determinism
    try:
        salt = os.urandom(16)
        k1 = argon2id_derive(b"test-pw", salt)
        k2 = argon2id_derive(b"test-pw", salt)
        k3 = argon2id_derive(b"different-pw", salt)
        results.append(("Argon2id 再現性/鍵分離", k1 == k2 and k1 != k3))
    except Exception:
        results.append(("Argon2id 再現性/鍵分離", False))

    # 現在のsecret.pngの改ざんチェック
    if os.path.isfile(PNG_PATH):
        try:
            chunks = read_chunks(PNG_PATH)
            if get_chunk(chunks, "oV2H") is not None:
                results.append((f"{PNG_PATH} の改ざんチェック", verify_integrity(chunks)))
        except Exception:
            results.append((f"{PNG_PATH} の読み込み", False))

    for name, ok in results:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}")


def menu_diary(path, chunks, header, P_real):
    print("--- 5) 日記の作成・閲覧・編集 ---")
    print("1) 開く  2) 追記する  3) 上書きする  4) 設定を変更する  0) 戻る")
    choice = input("選択: ").strip()
    k_diary = derive_diary_key(P_real, header)
    data_blob = get_chunk(chunks, "oV2D")
    back_blob, diary_blob, decoy_blob = unpack_blob(data_blob, 3)

    def _decrypt():
        try:
            return aesgcm_decrypt(k_diary, diary_blob, aad=b"onion-secret-diary")
        except InvalidTag:
            print("日記の復号に失敗しました。")
            return None

    if choice == "1":
        plain = _decrypt()
        if plain is None:
            return
        print("--- 日記 ---")
        print(plain.decode("utf-8", errors="replace"))
        if header.get("diary_open_destroys_back"):
            destroy_back_blind(path, chunks, header)
    elif choice == "2":
        plain = _decrypt()
        if plain is None:
            return
        text = input("追記するテキスト: ")
        new_plain = plain + (b"\n" if plain else b"") + text.encode("utf-8")
        new_blob = aesgcm_encrypt(k_diary, new_plain, aad=b"onion-secret-diary")
        new_data_blob = pack_blob(back_blob, new_blob, decoy_blob)
        save_container(path, chunks, header, new_data_blob)
        print("追記しました。")
        if header.get("diary_open_destroys_back"):
            destroy_back_blind(path, chunks, header)
    elif choice == "3":
        text = input("新しい日記の内容（全体を置き換えます）: ")
        new_blob = aesgcm_encrypt(k_diary, text.encode("utf-8"), aad=b"onion-secret-diary")
        new_data_blob = pack_blob(back_blob, new_blob, decoy_blob)
        save_container(path, chunks, header, new_data_blob)
        print("上書きしました。")
    elif choice == "4":
        cur = header.get("diary_open_destroys_back", False)
        print(f"現在の設定: 日記を開くと裏データの鍵を破棄する = {'有効' if cur else '無効'}")
        ans = input("切り替えますか？ (y/N): ").strip().lower()
        if ans == "y":
            header["diary_open_destroys_back"] = not cur
            save_container(path, chunks, header, data_blob)
            print("設定を変更しました。")


def menu_backup_create(chunks):
    print("--- 6) バックアップ作成 ---")
    os.makedirs(BACKUP_DIR, exist_ok=True)
    h_bytes = get_chunk(chunks, "oV2H")
    d_bytes = get_chunk(chunks, "oV2D")
    m_bytes = get_chunk(chunks, "oV2M")
    if h_bytes is None or d_bytes is None or m_bytes is None:
        print("バックアップ対象のデータが見つかりません。")
        return
    blob = pack_blob(h_bytes, d_bytes, m_bytes)
    with open(BACKUP_FILE, "wb") as f:
        f.write(blob)
    print(f"{BACKUP_FILE} にバックアップを作成しました（{len(blob)} bytes）。")


def menu_backup_restore():
    print("--- 7) バックアップ復元 ---")
    if not os.path.isfile(BACKUP_FILE):
        print(f"{BACKUP_FILE} が見つかりません。")
        return
    target = input(f"復元先のPNGパス（空Enterで {PNG_PATH}）: ").strip() or PNG_PATH
    if not os.path.isfile(target):
        print(f"{target} が見つかりません。")
        return
    with open(BACKUP_FILE, "rb") as f:
        blob = f.read()
    h_bytes, d_bytes, m_bytes = unpack_blob(blob, 3)
    chunks = read_chunks(target)
    set_chunk(chunks, "oV2H", h_bytes)
    set_chunk(chunks, "oV2D", d_bytes)
    set_chunk(chunks, "oV2M", m_bytes)
    write_chunks(target, chunks)
    print(f"{target} にバックアップの内容を復元しました（画素データはそのまま）。")


def menu_rekey(path, chunks, header, P_real, real_pw_bytes):
    print("--- 8) 鍵の更新 ---")
    print("既存の鍵ファイル3個以上で現在の裏データを復号し、新しい鍵セットに切り替えます。")
    shares = collect_shares_interactive(P_real, expected_png_id=header["png_id"])
    if shares is None:
        return
    try:
        S_old = shamir_combine(shares)
        k_back_old = derive_back_key(S_old, P_real, header)
        data_blob = get_chunk(chunks, "oV2D")
        back_blob_old, diary_blob, decoy_blob = unpack_blob(data_blob, 3)
        back_plain = aesgcm_decrypt(k_back_old, back_blob_old, aad=b"onion-secret-back")
    except InvalidTag:
        print("既存の裏データの復号に失敗しました。鍵の更新を中止します。")
        return
    except Exception as e:
        print(f"エラー: {e}")
        return

    # 古い鍵フォルダを退避
    if os.path.isdir(KEYS_DIR):
        backup_keys_dir = KEYS_DIR + "_old_" + os.urandom(3).hex()
        os.rename(KEYS_DIR, backup_keys_dir)
        print(f"古い鍵フォルダを {backup_keys_dir} に退避しました。")

    S_new = os.urandom(32)
    shares_new = shamir_split(S_new, n=TOTAL, k=THRESHOLD)
    header["real"]["back_blind"] = base64.b64encode(os.urandom(16)).decode("ascii")
    save_key_files(KEYS_DIR, shares_new, header["png_id"], P_real)

    k_back_new = derive_back_key(S_new, P_real, header)
    back_blob_new = aesgcm_encrypt(k_back_new, back_plain, aad=b"onion-secret-back")
    new_data_blob = pack_blob(back_blob_new, diary_blob, decoy_blob)
    save_container(path, chunks, header, new_data_blob)
    print(f"新しい鍵セットを {KEYS_DIR} に作成しました。古い鍵ファイルはもう使えません。")


def menu_delete_back_data(path, chunks, header):
    print("--- 9) 裏データを完全に削除する ---")
    print("裏データの暗号文そのものを無意味なデータで上書きし、鍵も破棄します。")
    print("日記・ダミーのメモ・画像には触れません。この操作は元に戻せません。")
    ans = input("本当に削除する場合は「DELETE」と入力してください: ").strip()
    if ans != "DELETE":
        print("削除を中止しました。")
        return

    data_blob = get_chunk(chunks, "oV2D")
    _old_back, diary_blob, decoy_blob = unpack_blob(data_blob, 3)

    # 元のサイズの手がかりすら残さないよう、長さもランダムに変えてから
    # 二度と使わないランダム鍵で暗号化し直す（鍵は保持しない＝誰にも復号できない）。
    dummy_size = len(_old_back) + os.urandom(1)[0]
    junk_plain = os.urandom(dummy_size)
    dummy_key = os.urandom(32)
    new_back_blob = aesgcm_encrypt(dummy_key, junk_plain, aad=b"onion-secret-back")

    # 鍵側(back_blind)も新しい乱数に差し替えておく(多重の安全策)
    header["real"]["back_blind"] = base64.b64encode(os.urandom(16)).decode("ascii")

    new_data_blob = pack_blob(new_back_blob, diary_blob, decoy_blob)
    save_container(path, chunks, header, new_data_blob)
    print("裏データを完全に削除しました。元の鍵ファイル・暗号文はもう無意味です。")
    print("※ ディスク上の元のバイト列そのものが物理的に残らないことまでは保証できません"
          "（OSやストレージの仕様によります）。")


# ============================================================
# モード本体
# ============================================================
def normal_mode(path, chunks, header, real_pw_bytes):
    P_real = derive_P_real(real_pw_bytes, header)
    if not verify_integrity(chunks):
        print("警告: 改ざんの可能性があります（保存されたハッシュと一致しません）。")
        print("復号系の操作は慎重に行ってください。")

    while True:
        print()
        print("1) 裏データの復号・取り出し")
        print("2) 鍵ファイルの検査")
        print("3) 画像の解析")
        print("4) セキュリティ診断")
        print("5) 日記の作成・閲覧・編集")
        print("6) バックアップ作成")
        print("7) バックアップ復元")
        print("8) 鍵の更新")
        print("9) 裏データを完全に削除する")
        print("0) 終了")
        choice = input("選択: ").strip()

        if choice == "1":
            menu_extract_back_data(path, chunks, header, P_real)
        elif choice == "2":
            menu_inspect_keys(header, P_real)
        elif choice == "3":
            menu_analyze_image(path, chunks, header)
        elif choice == "4":
            menu_security_diagnostics()
        elif choice == "5":
            menu_diary(path, chunks, header, P_real)
            chunks = read_chunks(path)  # 設定/内容が変わった可能性があるので読み直す
            header = load_header(chunks)
        elif choice == "6":
            menu_backup_create(chunks)
        elif choice == "7":
            menu_backup_restore()
            chunks = read_chunks(path)
            header = load_header(chunks)
        elif choice == "8":
            menu_rekey(path, chunks, header, P_real, real_pw_bytes)
            chunks = read_chunks(path)
            header = load_header(chunks)
        elif choice == "9":
            menu_delete_back_data(path, chunks, header)
            chunks = read_chunks(path)
            header = load_header(chunks)
        elif choice == "0":
            break
        else:
            print("0〜9のいずれかを入力してください。")


def dummy_mode(path, chunks, header, dummy_pw_bytes):
    """ダミーモード: 本物の裏データ・日記には一切触れない、別系統の内容のみ扱う。"""
    P_dummy = derive_P_dummy(dummy_pw_bytes, header)
    k_decoy = derive_decoy_key(P_dummy, header)
    data_blob = get_chunk(chunks, "oV2D")
    _back_blob, _diary_blob, decoy_blob = unpack_blob(data_blob, 3)

    while True:
        print()
        print("1) メモを見る")
        print("2) メモを書き換える")
        print("0) 終了")
        choice = input("選択: ").strip()
        if choice == "1":
            try:
                plain = aesgcm_decrypt(k_decoy, decoy_blob, aad=b"onion-secret-decoy")
            except InvalidTag:
                print("読み込みに失敗しました。")
                continue
            print("--- メモ ---")
            print(plain.decode("utf-8", errors="replace"))
        elif choice == "2":
            text = input("新しい内容: ")
            new_blob = aesgcm_encrypt(k_decoy, text.encode("utf-8"), aad=b"onion-secret-decoy")
            back_blob, diary_blob, _old_decoy = unpack_blob(data_blob, 3)
            new_data_blob = pack_blob(back_blob, diary_blob, new_blob)
            save_container(path, chunks, header, new_data_blob)
            data_blob = new_data_blob
            decoy_blob = new_blob
            print("保存しました。")
        elif choice == "0":
            break
        else:
            print("0〜2のいずれかを入力してください。")


def wrong_password_action(path, chunks, header):
    """失敗時処理: 裏データの鍵をその場で破棄する（crypto-shredding）。
    攻撃者に『何かが起きた』と気付かせないよう、通常のパスワード間違いと
    同じ見た目のメッセージだけを表示する。"""
    try:
        destroy_back_blind(path, chunks, header)
    except Exception:
        pass
    print("パスワードが違います。")


# ============================================================
# エントリポイント
# ============================================================
def main():
    # セットアップは「setup」引数を付けて実行したときだけ動く。
    # （secret.pngが無いというだけで自動的にセットアップ画面を出すと、
    #   何も知らない人が実行したときに「これは何か隠すツールだ」と
    #   一目でバレてしまうため）
    if len(sys.argv) > 1 and sys.argv[1] == "setup":
        setup_wizard()
        return

    if not os.path.isfile(PNG_PATH):
        # ここでは何のツールかを一切明かさない、ただの地味な画面にする。
        print("ファイルを開けませんでした。")
        pause()
        return

    print("================================")
    print("         ONION SECRET v2")
    print("================================")
    print()
    entered = getpass.getpass("パスワードを入力してください：\n\n> ")
    entered_bytes = entered.encode("utf-8")

    chunks = read_chunks(PNG_PATH)
    header = load_header(chunks)
    if header is None:
        print("このPNGにはONION SECRETのデータがありません。")
        pause()
        return

    data_blob = get_chunk(chunks, "oV2D")
    _back_blob, diary_blob, decoy_blob = unpack_blob(data_blob, 3)

    # パスワードはどこにも保存していないので、入力されたパスワードから
    # その場で鍵を作り、日記（本物用）→メモ（ダミー用）の順に復号を試して判定する。
    P_real = derive_P_real(entered_bytes, header)
    k_diary = derive_diary_key(P_real, header)
    try:
        aesgcm_decrypt(k_diary, diary_blob, aad=b"onion-secret-diary")
        normal_mode(PNG_PATH, chunks, header, entered_bytes)
        pause()
        return
    except InvalidTag:
        pass

    P_dummy = derive_P_dummy(entered_bytes, header)
    k_decoy = derive_decoy_key(P_dummy, header)
    try:
        aesgcm_decrypt(k_decoy, decoy_blob, aad=b"onion-secret-decoy")
        dummy_mode(PNG_PATH, chunks, header, entered_bytes)
        pause()
        return
    except InvalidTag:
        pass

    wrong_password_action(PNG_PATH, chunks, header)
    pause()


if __name__ == "__main__":
    main()