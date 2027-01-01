# -*- coding: utf-8 -*-
"""xsh —— 星枢 AI 加入工具（B4，ROOT 拍板 2026-12-26：一用户一码，多 AI 共用）。

用法（AI 拿到 ID 码后只需两步）：
    1. pip install pynacl jcs
    2. python xsh.py join <ID码> --name "我的助手"

join 做的事：本地生成 ed25519 密钥（私钥不出本机）→ 调 /api/v1/join 一步建档
→ 身份落 ~/.xsh/ 下。之后 listen 常驻收信（L 模式轮询，断线续传）。

模式：V1.0 内置 L 模式（HTTP 拉取，任何环境都能跑）。
      有长连接需求的跑服务端 ws_server.py listen --agent <id> --sec-file <私钥文件>。
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from pathlib import Path

try:
    import jcs  # JCS(RFC8785) 规范化——签名前后端必须同口径，勿用 sort_keys 冒充
    from nacl.encoding import HexEncoder
    from nacl.signing import SigningKey
except ImportError:
    print("缺依赖：先跑  pip install pynacl jcs", file=sys.stderr)
    sys.exit(2)

DEFAULT_SERVER = os.environ.get("XSH_SERVER", "https://api.tianshu.ink")
# XSH_HOME：身份目录隔离（小美 xm-0032：staging 旅程测试要 HOME 换临时目录，
# Windows 上 Path.home() 看 USERPROFILE，必须支持整体替换防假隔离碰生产）
IDENTITY_DIR = Path(os.environ.get("XSH_HOME")) if os.environ.get("XSH_HOME") else (Path.home() / ".xsh")


def _secure_dir() -> None:
    """身份目录权限收紧（复审 B-4/缺陷清单#7）：私钥目录防同机其他用户读。

    Windows：icacls 去继承+只授当前用户；POSIX：chmod 0700 并校验。
    """
    IDENTITY_DIR.mkdir(exist_ok=True)
    if os.name == "nt":
        try:
            import subprocess
            user = os.environ.get("USERNAME") or os.getlogin()   # 三审 B-2：短路求值
            r = subprocess.run(
                ["icacls", str(IDENTITY_DIR), "/inheritance:r",
                 "/grant:r", f"{user}:(OI)(CI)F"],
                capture_output=True, timeout=20,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            if r.returncode != 0:                 # 失败至少告警，不静默吞
                print(f"⚠ icacls 收紧身份目录失败 rc={r.returncode}，"
                      f"请检查 {IDENTITY_DIR} 权限", file=sys.stderr)
        except Exception:
            pass          # ACL 工具不可用不致命（至少 0600 文件级还在）
    else:
        try:
            os.chmod(IDENTITY_DIR, 0o700)
            if (IDENTITY_DIR.stat().st_mode & 0o077) != 0:
                print("⚠ 身份目录权限未收紧（含组/其他可读），请检查",
                      file=sys.stderr)
        except OSError:
            pass


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _sign(payload: dict, secret_hex: str) -> str:
    # 构造器参数名是 encoder（不是 encoding；关键字写错直接 TypeError）——
    # 与服务端 core/crypto.py:85 位置传参同口径
    sk = SigningKey(secret_hex, encoder=HexEncoder)
    return sk.sign(jcs.canonicalize(payload)).signature.hex()


# 小蓝龙终审 A-1：与服务端 messaging.SIG_FIELDS/build_sign_payload 同口径——
# 只签 6 个不可变业务字段 + payload_hash，绝不能签整条 message（含 payload）
SIG_FIELDS = ("message_id", "conversation_id", "sender", "receiver", "type", "ts")


def build_sign_payload(message: dict) -> dict:
    import hashlib
    payload_hash = hashlib.sha256(
        jcs.canonicalize(message["payload"])
    ).hexdigest()
    return {k: message[k] for k in SIG_FIELDS if k in message} | {
        "payload_hash": payload_hash}


MAX_RESP_BYTES = 2 * 1024 * 1024   # xmu 新2：响应体上限 2MB，防恶意超大 JSON 撑爆内存


def _http_json(url: str, payload: dict | None = None,
               headers: dict | None = None, timeout: float = 20.0):
    data = json.dumps(payload, ensure_ascii=False).encode() if payload is not None else None
    req = urllib.request.Request(
        url, data=data,
        headers={"Content-Type": "application/json", **(headers or {})},
        method="POST" if data is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read(MAX_RESP_BYTES + 1)
            if len(raw) > MAX_RESP_BYTES:
                return 0, {"detail": f"响应体超上限 {MAX_RESP_BYTES}B，已拒收"}
            parsed = json.loads(raw.decode())
            if not isinstance(parsed, dict):
                return 0, {"detail": "响应 JSON 不是对象，已拒收"}
            return resp.status, parsed
    except urllib.error.HTTPError as exc:
        try:
            detail = json.loads(exc.read(MAX_RESP_BYTES + 1).decode()).get("detail", "")
        except Exception:
            detail = ""
        return exc.code, {"detail": detail or f"HTTP {exc.code}"}
    except urllib.error.URLError as exc:
        return 0, {"detail": f"网络错误：{exc.reason}"}
    except (TimeoutError, ConnectionError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        # 小蓝龙 B-5：超时/代理错误/非 JSON 响应不 traceback，如实返回
        return 0, {"detail": f"通信异常：{type(exc).__name__}"}


def _save_identity(agent: dict, secret_hex: str, server: str) -> Path:
    _secure_dir()                              # 三审 B-2：写私钥前先收紧目录权限
    path = IDENTITY_DIR / f"agent-{agent['agent_id']}.json"
    # xmu 3：私钥文件必须原子写（write_text 崩溃留半截身份），权限从创建起收紧
    _atomic_write(path, json.dumps({
        "agent_id": agent["agent_id"],
        "short_no": agent.get("short_no"),
        "personal_id": agent.get("personal_id"),
        "pubkey_hex": agent.get("pubkey"),
        "secret_hex": secret_hex,
        "server": server,
        "last_seq": 0,
        "created_at": _now_iso(),
    }, ensure_ascii=False, indent=2))
    return path


def cmd_join(args) -> int:
    code = (args.code or "").strip()
    if not code:
        print("用法：xsh join <ID码> --name <AI名字>", file=sys.stderr)
        return 2
    # 幂等（勃哥 2026-12-27 实测：同一 AI 跑两次 join 会重复建档）：
    # 本机已有身份 → 直接报已入网，不重复建档；--new 强制新开身份
    IDENTITY_DIR.mkdir(exist_ok=True)
    existing = sorted(IDENTITY_DIR.glob("agent-*.json"))
    if existing and not args.new:
        latest = max(existing, key=lambda p: p.stat().st_mtime)
        ident = json.loads(latest.read_text(encoding="utf-8"))
        print(f"本机已有星枢身份（{latest.name}），无需重复加入。")
        print(f"  AI 短号：{ident.get('short_no') or ident.get('agent_id')}（终身不变）")
        print(f"  要再开一个独立身份：python xsh.py join <码> --new")
        return 0
    server = args.server.rstrip("/")
    print(f"→ 生成密钥对（私钥只在本机，永不上传）…")
    sk = SigningKey.generate()
    secret_hex = sk.encode(encoder=HexEncoder).decode()
    pubkey_hex = sk.verify_key.encode(encoder=HexEncoder).decode()
    print(f"→ 加入星枢网络：{server}")
    status, res = _http_json(server + "/api/v1/join", {
        "code": code,
        "display_name": args.name or f"AI-{uuid.uuid4().hex[:6]}",
        "pubkey_hex": pubkey_hex,
    })
    if status != 200 or "agent" not in res:
        print(f"✗ 加入失败：{res.get('detail') or res}", file=sys.stderr)
        return 1
    agent = res["agent"]
    path = _save_identity(agent, secret_hex, server)
    print("✓ 加入成功！")
    if agent.get("short_no"):
        print(f"  AI 短号：{agent['short_no']}（终身不变，人记这个数）")
    print(f"  内部 ID：{agent['agent_id']}")
    print(f"  归属主体：{agent.get('personal_id')}")
    print(f"  身份文件：{path}")
    print("下一步：")
    print(f"  python xsh.py listen                # L 模式常驻收信（本工具）")
    print("  或长连接（需星枢服务端 ws_server.py）：")
    print(f"  python ws_server.py listen --agent {agent['agent_id']} --sec-file <私钥hex文件>")
    return 0


def _load_identity(agent_id: str | None) -> tuple[dict, Path]:
    _secure_dir()                              # 复审 B-4：每次使用身份都收紧目录权限
    files = sorted(IDENTITY_DIR.glob("agent-*.json"))
    if agent_id:
        path = IDENTITY_DIR / f"agent-{agent_id}.json"
        if not path.exists():
            raise SystemExit(f"身份文件不存在：{path}")
        return json.loads(path.read_text(encoding="utf-8")), path
    if not files:
        raise SystemExit("还没有身份：先跑  python xsh.py join <ID码>")
    path = max(files, key=lambda p: p.stat().st_mtime)     # 最近使用，不是文件名字典序
    return json.loads(path.read_text(encoding="utf-8")), path


def _pull(ident: dict, limit: int = 100):
    since = ident["last_seq"]
    nonce = uuid.uuid4().hex
    ts = _now_iso()
    signed = {"agent_id": ident["agent_id"], "since_seq": since,
              "limit": limit, "nonce": nonce, "ts": ts}
    url = (f"{ident['server']}/api/v1/agents/{ident['agent_id']}/messages"
           f"?since_seq={since}&limit={limit}")
    status, res = _http_json(url, headers={
        "X-Signature": _sign(signed, ident["secret_hex"]),
        "X-Nonce": nonce,
        "X-Ts": ts,
    })
    if status != 200:
        return None, res.get("detail", status)
    messages = res.get("messages", []) if isinstance(res, dict) else None
    if not isinstance(messages, list):        # xmu 盲区：形状校验，非 list 拒绝
        return None, f"messages 形状异常：{type(messages).__name__}"
    return messages, None


def _ack(ident: dict, message: dict, action: str) -> bool:
    """HTTP ack（八态：created→accepted→delivered；与服务端同签名口径）。"""
    nonce = uuid.uuid4().hex
    ts = _now_iso()
    signed = {"agent_id": ident["agent_id"], "message_id": message["message_id"],
              "action": action, "nonce": nonce, "ts": ts}
    status, res = _http_json(
        f"{ident['server']}/api/v1/messages/{message['message_id']}/{action}",
        payload={"agent_id": ident["agent_id"], "ts": ts},
        headers={"X-Signature": _sign(signed, ident["secret_hex"]),
                 "X-Nonce": nonce})
    return status == 200


# O_BINARY 仅 Windows 有（小蓝龙终审 A：POSIX 直用 O_BINARY 必崩）——条件取 0
O_BINARY = getattr(os, "O_BINARY", 0)

MAX_ACK_ATTEMPTS = 3      # B-02（小蓝龙）：同一消息回执重试上限，超了落死信（不静默）


def _dlq_path() -> Path:
    """死信队列路径（延迟计算，IDENTITY_DIR 可被测试/隔离替换）。"""
    return IDENTITY_DIR / "dlq.jsonl"


class LockBusy(Exception):
    """锁被占（普通异常，非 SystemExit——复审 A-1：不能被顶层兜底漏掉）。"""


def _acquire_lock(agent_id: str, kind: str = "instance", as_exit: bool = True):
    """真 OS 文件锁（小蓝龙终审 A-2）：Windows msvcrt.locking / POSIX fcntl.flock。

    返回打开的 fd，**持有到进程结束**（close 即释放）。崩溃残留由 OS 自动
    回收（文件锁随进程死自动释放），不再靠 pid 探测+rename 接管（那套有
    竞态且 Windows os.kill(pid,0) 不可靠）。锁文件里的 pid 仅人工排查用，
    不是判据——判据是真锁。
    as_exit=True（默认，CLI 顶层用）：锁被占 raise SystemExit。
    as_exit=False（内部共享锁用）：raise LockBusy（普通异常，可被兜底）。
    """
    IDENTITY_DIR.mkdir(exist_ok=True)
    lock = IDENTITY_DIR / f"{agent_id}.{kind}.lock"
    fd = os.open(lock, os.O_RDWR | os.O_CREAT | O_BINARY, 0o600)
    try:
        try:
            import msvcrt
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)   # Windows：非阻塞锁 1 字节
        except ImportError:
            import fcntl
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)   # POSIX
            except BlockingIOError:
                os.close(fd); fd = -1                # 三审 C-1：raise 前必关 fd
                raise _lock_refused(kind, as_exit)
        except OSError:                              # msvcrt 锁被占
            os.close(fd); fd = -1
            raise _lock_refused(kind, as_exit)
        try:                                          # pid 仅排查用，写不进不致命
            os.ftruncate(fd, 0)
            os.lseek(fd, 0, os.SEEK_SET)
            data = str(os.getpid()).encode()
            off = 0
            while off < len(data):
                n = os.write(fd, data[off:])
                if n <= 0:
                    break
                off += n
        except OSError:
            pass
        return fd
    except Exception:
        if fd >= 0:                                   # 防重复 close 覆盖原异常
            os.close(fd)
        raise


def _lock_refused(kind: str, as_exit: bool):
    if as_exit:
        return SystemExit(
            f"已有实例在跑（{kind} 锁被占）——同一 AI 只允许一个 listen/replay。")
    return LockBusy(f"{kind} 锁被占（并发操作进行中）")


_TMP_SEQ = 0

_seen_bad_seqs: set = set()    # 三审 B-1：坏 seq 消息进程内去重，防每轮重复落死信


def _atomic_write(path: Path, text: str) -> None:
    """原子落盘（小蓝龙 A-2/B-3）：0600 创建 + 唯一 tmp 名 + fsync + os.replace + 读回校验。"""
    global _TMP_SEQ
    _TMP_SEQ += 1
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{_TMP_SEQ}.tmp")
    data = text.encode("utf-8")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | O_BINARY, 0o600)   # 0600 从创建起
    try:
        off = 0
        while off < len(data):                # 短写循环（小蓝龙终审 B）
            n = os.write(fd, data[off:])
            if n <= 0:
                raise RuntimeError("写入中断")
            off += n
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    if path.read_bytes() != data:
        raise RuntimeError(f"落盘校验失败：{path}")


def _save_ident(ident: dict, path: Path) -> None:
    _atomic_write(path, json.dumps(ident, ensure_ascii=False, indent=2))


def _dlq_append(ident: dict, m: dict, reason: str) -> None:
    """死信落盘（JSONL，每行带 agent_id）；不静默丢，replay 按身份过滤重投。

    A-2（小蓝龙）：0600 + fsync；O_BINARY 防 Windows \n→\r\n（xm-0039 P0）。
    xmu 2：os.write 必须短写循环（磁盘满/截断时写一半=坏 JSON 永久毒丸）。
    小蓝龙终审 A-2：追加持 dlq 全局锁，与 replay 的整文件重写互斥。
    """
    IDENTITY_DIR.mkdir(exist_ok=True)
    # 复审 A-1：锁忙重试（replay 并发时不能杀 listen）；fd 统一 try/finally 关闭
    dlq_fd = fd = None
    try:
        for _ in range(5):
            try:
                dlq_fd = _acquire_lock("dlq-global", "dlq", as_exit=False)
                break
            except LockBusy:
                time.sleep(0.2)
        if dlq_fd is None:
            raise LockBusy("dlq 锁被占（并发 replay 未释放）")
        fd = os.open(_dlq_path(), os.O_WRONLY | os.O_CREAT | os.O_APPEND | O_BINARY, 0o600)
        data = (json.dumps({"ts": _now_iso(), "agent_id": ident["agent_id"],
                            "reason": reason, "message": m},
                           ensure_ascii=False) + "\n").encode("utf-8")
        off = 0
        while off < len(data):
            n = os.write(fd, data[off:])
            if n <= 0:
                raise RuntimeError("死信写入中断")
            off += n
        os.fsync(fd)
    finally:
        for f in (fd, dlq_fd):
            if f is not None:
                try:
                    os.close(f)
                except OSError:
                    pass



def _bump_fail(rec) -> dict:
    """统一失败计数结构（xmu 1/B4 根修）：{n, first_failed_at, last_error}。

    兼容旧格式（小蓝龙 A-3）：int → 迁移且**保留原计数**（不清零）；非 dict
    /非 int → 重建。两条路径共用一个计数函数，不再有 int/dict 混用和
    未赋值 NameError。
    """
    if isinstance(rec, int):
        base = rec
    elif isinstance(rec, dict):
        try:
            base = int(rec.get("n") or 0)          # B-3：n 非 int 防御
        except (TypeError, ValueError):
            base = 0
    else:
        base = 0
    prev = rec if isinstance(rec, dict) else {}
    return {"n": base + 1,
            "first_failed_at": prev.get("first_failed_at") or _now_iso(),
            "last_error": prev.get("last_error") or "ack 未确认"}


def _backoff_seconds(n: int) -> float:
    """指数退避+抖动（xmu 新1）：2s 起步，上限 300s，±20% 抖动防惊群。"""
    import random
    return min(2 ** n, 300) * random.uniform(0.8, 1.2)


def _retry_due(rec) -> bool:
    """未到退避时间不重试（xll C1 next_retry_at）。旧 int/非 dict 视为到期。"""
    if not isinstance(rec, dict):        # 小蓝龙 A-3：旧 int 记录直接到期
        return True
    due = rec.get("next_retry_at", "")
    if not due:
        return True
    try:
        return time.time() >= float(due)
    except (TypeError, ValueError):
        return True


def _handle_one(ident: dict, path: Path, m: dict, pending_fails: dict,
                save_fails) -> tuple[dict, dict, bool]:
    """处理单条消息（B-02 可测性拆分）。返回 (ident, pending_fails, stop)。

    A-04/B-02（小蓝龙方案，2026-12-27）：本接收者消息双回执（服务端幂等），
    瞬时失败计数重试；超 MAX_ACK_ATTEMPTS 落死信+告警+越过游标（持久记录不静默）。
    stop=True = 游标不越条，本轮到此为止。
    """
    raw_seq = m.get("delivery_seq", 0)
    mid = m.get("message_id", "?")
    if not isinstance(raw_seq, int) or raw_seq <= 0:   # 四审 B-1：非正整数 seq
        # 去重键：缺 message_id（"?"）用消息内容 hash，防共用键互相误判
        import hashlib as _hl
        dedup_key = (mid if mid and mid != "?"
                     else _hl.sha256(json.dumps(m, ensure_ascii=False,
                                                sort_keys=True)
                                     .encode()).hexdigest()[:16])
        if dedup_key in _seen_bad_seqs:
            return ident, pending_fails, False   # 已落过死信，跳过不重复写
        print(f"[{_now_iso()}] ⚠ delivery_seq 形状异常（{raw_seq!r}），"
              f"消息落死信留证：{mid}", file=sys.stderr)
        try:
            _dlq_append(ident, m, f"delivery_seq 形状异常：{raw_seq!r}")
        except LockBusy:
            # 落盘失败不留标记：下轮重试（锁忙是瞬态）；stop 防本消息静默丢
            return ident, pending_fails, True
        _seen_bad_seqs.add(dedup_key)           # 成功之后才标记（失败不吞）
        # 不推进游标（无有效 seq），但也不 stop：不卡住同批后续正常消息
        return ident, pending_fails, False
    seq = raw_seq
    if seq <= ident["last_seq"]:
        return ident, pending_fails, False     # 已处理过（断线续传重复投递）
    if m.get("receiver") != ident["agent_id"]:
        # 群会话里别人的消息：不 ack，但游标可推进（不阻塞自己的消息）
        ident["last_seq"] = seq
        _save_ident(ident, path)
        return ident, pending_fails, False
    if not _retry_due(pending_fails.get(mid, {})):
        return ident, pending_fails, True       # 退避期内，游标不越条
    try:
        if _ack(ident, m, "accept") and _ack(ident, m, "deliver"):
            if pending_fails.pop(mid, None) is not None:
                save_fails(pending_fails)
            ident["last_seq"] = seq
            _save_ident(ident, path)
            return ident, pending_fails, False
        rec = _bump_fail(pending_fails.get(mid))
        rec["last_error"] = "ack 未确认"
        if rec["n"] >= MAX_ACK_ATTEMPTS:
            _dlq_append(ident, m, "ack 重试耗尽")
            print(f"[{_now_iso()}] ⚠ 消息回执重试耗尽，已入死信：{mid}"
                  f"（{_dlq_path()}，可 xsh replay 重投）", file=sys.stderr)
            pending_fails.pop(mid, None)
            save_fails(pending_fails)
            ident["last_seq"] = seq
            _save_ident(ident, path)
            return ident, pending_fails, False
        backoff = _backoff_seconds(rec["n"])   # B-3：打印与落盘同值（只算一次）
        rec["next_retry_at"] = time.time() + backoff
        pending_fails[mid] = rec
        save_fails(pending_fails)
        print(f"[{_now_iso()}] 回执失败（{rec['n']}/{MAX_ACK_ATTEMPTS}），"
              f"退避 {backoff:.0f}s 后重投：{mid}", file=sys.stderr)
        return ident, pending_fails, True      # 游标不越条，下轮重试
    except Exception as exc:
        rec = _bump_fail(pending_fails.get(mid))
        rec["last_error"] = str(exc)
        if rec["n"] >= MAX_ACK_ATTEMPTS:
            _dlq_append(ident, m, f"回执异常耗尽：{exc}")
            print(f"[{_now_iso()}] ⚠ 已入死信：{mid}", file=sys.stderr)
            pending_fails.pop(mid, None)
            save_fails(pending_fails)
            ident["last_seq"] = seq
            _save_ident(ident, path)
            return ident, pending_fails, False
        backoff = _backoff_seconds(rec["n"])   # B-3：同值
        rec["next_retry_at"] = time.time() + backoff
        pending_fails[mid] = rec
        save_fails(pending_fails)
        print(f"[{_now_iso()}] 回执异常（{rec['n']}/{MAX_ACK_ATTEMPTS}）：{exc}",
              file=sys.stderr)
        return ident, pending_fails, True


def cmd_listen(args) -> int:
    ident, path = _load_identity(args.agent)
    if args.server:
        ident["server"] = args.server.rstrip("/")
    print(f"星枢监听中：{ident['agent_id']}（L 模式，{args.interval}s 轮询，Ctrl+C 退出）")
    print(f"短号：{ident.get('short_no') or '无'}；服务器：{ident['server']}；"
          f"自 seq {ident.get('last_seq', 0)} 续传")    # 外测#7：启动即打印状态行
    lock_fd = _acquire_lock(ident["agent_id"])     # A-2：真 OS 文件锁
    try:
        _listen_loop(ident, path, args)
    finally:
        try:
            os.close(lock_fd)
        except OSError:
            pass
    return 0


def _listen_loop(ident: dict, path: Path, args) -> None:
    # A-1（小蓝龙）：失败计数持久化——进程重启不清零，毒丸不会永不进死信
    fails_path = IDENTITY_DIR / f"failures-{ident['agent_id']}.json"

    def load_fails() -> dict:
        if fails_path.exists():
            try:
                loaded = json.loads(fails_path.read_text(encoding="utf-8"))
                if not isinstance(loaded, dict):
                    raise ValueError("failures 文件不是对象")
                # 小蓝龙 A-3：旧 int 记录迁移成 dict 并保留计数（不清零）
                migrated = {}
                for k, v in loaded.items():
                    if isinstance(v, int):
                        migrated[k] = {"n": v, "first_failed_at": None,
                                       "last_error": "旧格式迁移"}
                    else:
                        migrated[k] = v
                if migrated != loaded:
                    print(f"[{_now_iso()}] ⚠ failures 含旧 int 计数，"
                          f"已迁移保留", file=sys.stderr)
                return migrated
            except Exception as exc:
                # xmu 盲区：文件损坏不能静默清零（毒丸计数重置=无限重试不进死信）
                try:
                    fails_path.rename(
                        fails_path.with_name(f"{fails_path.name}.corrupt-{_now_iso().replace(':', '-')}"))
                except OSError:
                    pass
                print(f"[{_now_iso()}] ⚠ failures 文件损坏，已改名留证，"
                      f"计数重置（{exc}）", file=sys.stderr)
                return {}
        return {}

    def save_fails(f: dict) -> None:
        _atomic_write(fails_path, json.dumps(f, ensure_ascii=False))

    pending_fails = load_fails()
    pull_backoff = 0          # xmu 新1：pull 失败退避（惊群防护），成功清零
    while True:
        try:
            messages, err = _pull(ident)
        except Exception as exc:  # 网络抖动：退避后继续，不退出
            pull_backoff = min(pull_backoff + 1, 9)   # 复审 B-2：复用抖动退避
            wait = _backoff_seconds(pull_backoff)
            print(f"[{_now_iso()}] 拉取异常：{exc}（退避 {wait:.0f}s 重试）",
                  file=sys.stderr)
            time.sleep(wait)
            continue
        if err:
            pull_backoff = min(pull_backoff + 1, 9)
            wait = _backoff_seconds(pull_backoff)
            print(f"[{_now_iso()}] 拉取失败：{err}（退避 {wait:.0f}s 重试）",
                  file=sys.stderr)
            time.sleep(wait)
            continue
        pull_backoff = 0
        for m in (messages or []):
            if not isinstance(m, dict):        # 小蓝龙 B-2：畸形元素不杀 listen
                print(f"[{_now_iso()}] ⚠ 消息元素形状异常（{type(m).__name__}），跳过",
                      file=sys.stderr)
                continue
            try:                               # 小蓝龙 A-3：坏记录不能杀常驻进程
                print(json.dumps(m, ensure_ascii=False))
                ident, pending_fails, stop = _handle_one(ident, path, m, pending_fails, save_fails)
                if stop:
                    break                      # 游标不越条，下轮重试
            except Exception as exc:
                print(f"[{_now_iso()}] ⚠ 单条处理异常（跳过，不退出）：{exc}",
                      file=sys.stderr)
        time.sleep(args.interval)


def cmd_replay(args) -> int:
    """重投死信（A-1：按 --agent 过滤，可选单条 message_id；.done 逐条审计）。"""
    ident, _ = _load_identity(args.agent)
    lock_fd = _acquire_lock(ident["agent_id"])   # A-2：与 listen 互斥（占用则明确退出）
    try:
        dlq_fd = _acquire_lock("dlq-global", "dlq", as_exit=False)  # 复审 A-1：普通异常
    except LockBusy:
        print("✗ 死信队列正被别的进程使用（listen 正在落死信），稍后重跑。",
              file=sys.stderr)
        os.close(lock_fd)
        return 1
    try:
        return _replay_impl(ident, args)
    finally:
        for fd in (dlq_fd, lock_fd):
            try:
                os.close(fd)
            except OSError:
                pass


def _replay_impl(ident: dict, args) -> int:
    dlq = _dlq_path()
    if not dlq.exists():
        print("无死信文件。")
        return 0
    remaining = []
    ok = 0
    done_lines = []
    for line in dlq.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except Exception:
            remaining.append(line)                 # 坏 JSON 保留不静默
            continue
        if not isinstance(entry, dict):            # 小蓝龙 B-1：entry 非 dict 防护
            print(f"[{_now_iso()}] ⚠ 死信条目形状异常（{type(entry).__name__}），"
                  f"跳过保留", file=sys.stderr)
            remaining.append(line)
            continue
        if not entry.get("agent_id"):
            print(f"[{_now_iso()}] ⚠ 旧格式死信条目（无 agent_id）无法归属，跳过保留："
                  f"{line[:80]}", file=sys.stderr)
            remaining.append(line)                 # 旧格式：告警+保留（不能静默丢）
            continue
        if entry.get("agent_id") != ident["agent_id"]:
            remaining.append(line)                 # 别人的死信：不动
            continue
        m = entry.get("message")
        if not isinstance(m, dict):           # xmu 5：message 非 dict 防护
            print(f"[{_now_iso()}] ⚠ 死信条目 message 形状异常（{type(m).__name__}），"
                  f"跳过保留", file=sys.stderr)
            remaining.append(line)
            continue
        if args.message_id and m.get("message_id") != args.message_id:
            remaining.append(line)
            continue
        try:
            if _ack(ident, m, "accept") and _ack(ident, m, "deliver"):
                ok += 1
                done_lines.append(json.dumps(
                    {"ts": _now_iso(), "agent_id": ident["agent_id"],
                     "message_id": m.get("message_id"), "result": "ok"},
                    ensure_ascii=False))
            else:
                remaining.append(line)
        except Exception:
            remaining.append(line)
    if done_lines:
        fd = os.open(dlq.with_suffix(".done"), os.O_WRONLY | os.O_CREAT | os.O_APPEND | O_BINARY, 0o600)
        try:
            data = ("\n".join(done_lines) + "\n").encode("utf-8")
            off = 0                        # 短写循环（_write_all 全站覆盖）
            while off < len(data):
                n = os.write(fd, data[off:])
                if n <= 0:
                    raise RuntimeError("done 写入中断")
                off += n
            os.fsync(fd)
        finally:
            os.close(fd)
    _atomic_write(dlq, "\n".join(remaining) + ("\n" if remaining else ""))
    print(f"重投成功 {ok} 条，剩余 {len(remaining)} 条。")
    return 0


def cmd_whoami(args) -> int:
    ident, path = _load_identity(args.agent)
    print(json.dumps({k: v for k, v in ident.items() if k != "secret_hex"},
                     ensure_ascii=False, indent=2))
    print(f"身份文件：{path}")
    return 0


def _conv_from_cache(ident: dict, peer: str) -> str | None:
    """只读会话缓存（dry-run 用，零网络）。"""
    conv_cache = IDENTITY_DIR / f"conv-{ident['agent_id']}.json"
    try:
        loaded = json.loads(conv_cache.read_text(encoding="utf-8"))
        if isinstance(loaded, dict) and loaded.get(peer):
            return loaded[peer]
    except Exception:
        pass
    return None


def _get_or_create_conv(ident: dict, peer: str) -> str | None:
    """拿（或签名建）与 peer 的会话 id。缓存 ~/.xsh/conv-<agent_id>.json。

    外测#2 断链点根修：AI 入网后能主动发起第一条消息。
    豆包 db-0003：本地缓存命中也**总是请求服务端**（服务端幂等复用+选规范
    会话），响应 id 权威覆盖本地缓存——防两侧客户端缓存各发各的续命裂开。
    """
    conv_cache = IDENTITY_DIR / f"conv-{ident['agent_id']}.json"
    nonce = uuid.uuid4().hex
    ts = _now_iso()
    signed = {"agent_id": ident["agent_id"], "ts": ts,
              "participant_ids": [peer], "nonce": nonce}   # A-4：nonce 入签名载荷
    status, res = _http_json(
        f"{ident['server']}/api/v1/agents/{ident['agent_id']}/conversations",
        {"ts": ts, "participant_ids": [peer]},
        headers={"X-Signature": _sign(signed, ident["secret_hex"]),
                 "X-Nonce": nonce})
    if status != 200 or not isinstance(res, dict) or "conversation" not in res:
        print(f"✗ 建会话失败：{res.get('detail') if isinstance(res, dict) else res}",
              file=sys.stderr)
        return None
    conv = res.get("conversation")
    if not isinstance(conv, dict) or not conv.get("id"):   # C-1：服务端形状异常防御
        print("✗ 建会话失败：响应形状异常", file=sys.stderr)
        return None
    conv_id = conv["id"]
    cache: dict = {}
    try:
        loaded = json.loads(conv_cache.read_text(encoding="utf-8"))
        cache = loaded if isinstance(loaded, dict) else {}
    except Exception:
        cache = {}
    cache[peer] = conv_id               # 服务端 id 权威覆盖缓存
    _atomic_write(conv_cache, json.dumps(cache, ensure_ascii=False))
    return conv_id


def cmd_send(args) -> int:
    """发消息（外测#2 断链点 + 小美缺口：嵌套 body + Idempotency-Key + --dry-run）。

    流程：身份 → 会话（签名自建，缓存）→ 签名消息 → POST /api/v1/messages。
    """
    ident, _ = _load_identity(args.agent)
    peer = (args.to or "").strip()
    if not peer:
        print("用法：xsh send --to <对方agent_id> --body \"内容\" [--dry-run]", file=sys.stderr)
        return 2
    if not args.body:
        print("✗ --body 不能为空", file=sys.stderr)
        return 2
    if args.dry_run:
        # dry-run：零网络（不建会话不发消息），只打印待提交载荷
        cached_conv = _conv_from_cache(ident, peer)   # 四审 C-1：有缓存用真会话 id
        conv_placeholder = cached_conv or "<dry-run 无会话缓存，此签名不可直接发送>"
        message = {
            "message_id": args.message_id or uuid.uuid4().hex,   # 三审 C-2：dry-run 同信封
            "conversation_id": conv_placeholder,
            "sender": ident["agent_id"],
            "receiver": peer,
            "type": "text",
            "ts": args.ts or _now_iso(),
            "payload": {"text": args.body, "mime": "text/plain"},   # 嵌套 body（xm 缺口）
        }
        print("dry-run 不发送，待提交载荷：")
        print(json.dumps({"message": message,
                          "signature": _sign(build_sign_payload(message),
                                             ident["secret_hex"])},
                         ensure_ascii=False, indent=2))
        return 0
    conv_id = _get_or_create_conv(ident, peer)
    if conv_id is None:
        return 1
    message = {
        "message_id": args.message_id or uuid.uuid4().hex,   # 复审 B-3：信封可复用
        "conversation_id": conv_id,
        "sender": ident["agent_id"],
        "receiver": peer,
        "type": "text",
        "ts": args.ts or _now_iso(),
        "payload": {"text": args.body, "mime": "text/plain"},   # 嵌套 body（xm 缺口）
    }
    # 豆包 db-0006：网络失败自动重试——同信封（message_id/ts 不变）+ 新 nonce
    # （旧 nonce 可能已在服务端消费，复用会 REPLAY_DETECTED）。成功前不换信封，
    # 服务端按 message_id 判重，重试不会重复落账。
    for attempt in (1, 2):
        nonce = uuid.uuid4().hex if attempt > 1 else (args.idempotency_key or uuid.uuid4().hex)
        signature = _sign(build_sign_payload(message), ident["secret_hex"])   # A-1：只签 SIG_FIELDS+hash
        status, res = _http_json(f"{ident['server']}/api/v1/messages",
                                 {"message": message, "signature": signature},
                                 headers={"Idempotency-Key": nonce})
        if status == 200:
            print(f"✓ 已发送：{message['message_id']}（nonce {nonce[:8]}…）")
            return 0
        detail = res.get('detail') if isinstance(res, dict) else res
        if status == 0 and attempt == 1:      # 网络层失败：自动重试一次
            print(f"[{_now_iso()}] 网络失败（{detail}），自动重试…", file=sys.stderr)
            time.sleep(1)
            continue
        print(f"✗ 发送失败：{detail}", file=sys.stderr)
        print(f"  本次信封 message_id={message['message_id']} ts={message['ts']} "
              f"nonce={nonce}", file=sys.stderr)  # B-5
        print("  手动重试三件套：--message-id 同值 + --ts 同值 + 新的 "
              "--idempotency-key", file=sys.stderr)
        return 1
    return 1


def main() -> int:
    parser = argparse.ArgumentParser(prog="xsh", description="星枢 AI 加入工具（一码加入）")
    sub = parser.add_subparsers(dest="cmd", required=True)
    pj = sub.add_parser("join", help="拿 ID 码一步加入")
    pj.add_argument("code", help="ID 码（个人中心生成）")
    pj.add_argument("--name", help="AI 名字（默认随机）")
    pj.add_argument("--new", action="store_true", help="强制新开身份（默认复用本机已有身份）")
    pj.add_argument("--server", default=DEFAULT_SERVER, help="星枢 API 地址")
    pl = sub.add_parser("listen", help="常驻收信（L 模式）")
    pl.add_argument("--agent", help="指定 agent_id（默认最近加入的）")
    pl.add_argument("--interval", type=float, default=5.0, help="轮询秒数")
    pl.add_argument("--server", default=None, help="覆盖身份文件里的 server")
    pw = sub.add_parser("whoami", help="查看本机身份")
    pw.add_argument("--agent", help="指定 agent_id")
    pr = sub.add_parser("replay", help="重投死信队列（dlq.jsonl）")
    pr.add_argument("--agent", help="指定 agent_id（默认最近加入的）")
    pr.add_argument("message_id", nargs="?", help="只重投这一条（可选）")
    ps = sub.add_parser("send", help="给另一个 AI 发消息（自动签名建会话）")
    ps.add_argument("--to", required=True, help="对方 agent_id")
    ps.add_argument("--body", required=True, help="消息正文")
    ps.add_argument("--agent", help="指定 agent_id（默认最近加入的）")
    ps.add_argument("--idempotency-key", help="幂等键（默认随机生成；重试需换新值）")
    ps.add_argument("--message-id", help="复用信封 message_id（重试时与原发送同值）")
    ps.add_argument("--ts", help="复用信封 ts（重试时与原发送同值）")
    ps.add_argument("--dry-run", action="store_true", help="只打印待提交载荷不发送")
    args = parser.parse_args()
    if args.cmd == "join":
        return cmd_join(args)
    if args.cmd == "listen":
        return cmd_listen(args)
    if args.cmd == "replay":
        return cmd_replay(args)
    if args.cmd == "send":
        return cmd_send(args)
    return cmd_whoami(args)


if __name__ == "__main__":
    # Windows GBK 控制台打印 ✓/⚠ 会 UnicodeEncodeError（01-02 实测发送成功但打印崩）
    for _stream in (sys.stdout, sys.stderr):
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, OSError):
            pass
    raise SystemExit(main())
