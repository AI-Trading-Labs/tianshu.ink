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


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _sign(payload: dict, secret_hex: str) -> str:
    # 构造器参数名是 encoder（不是 encoding；关键字写错直接 TypeError）——
    # 与服务端 core/crypto.py:85 位置传参同口径
    sk = SigningKey(secret_hex, encoder=HexEncoder)
    return sk.sign(jcs.canonicalize(payload)).signature.hex()


def _http_json(url: str, payload: dict | None = None,
               headers: dict | None = None, timeout: float = 20.0):
    data = json.dumps(payload, ensure_ascii=False).encode() if payload is not None else None
    req = urllib.request.Request(
        url, data=data,
        headers={"Content-Type": "application/json", **(headers or {})},
        method="POST" if data is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as exc:
        try:
            detail = json.loads(exc.read().decode()).get("detail", "")
        except Exception:
            detail = ""
        return exc.code, {"detail": detail or f"HTTP {exc.code}"}
    except urllib.error.URLError as exc:
        return 0, {"detail": f"网络错误：{exc.reason}"}


def _save_identity(agent: dict, secret_hex: str, server: str) -> Path:
    IDENTITY_DIR.mkdir(exist_ok=True)
    path = IDENTITY_DIR / f"agent-{agent['agent_id']}.json"
    path.write_text(json.dumps({
        "agent_id": agent["agent_id"],
        "short_no": agent.get("short_no"),
        "personal_id": agent.get("personal_id"),
        "pubkey_hex": agent.get("pubkey"),
        "secret_hex": secret_hex,
        "server": server,
        "last_seq": 0,
        "created_at": _now_iso(),
    }, ensure_ascii=False, indent=2), encoding="utf-8")
    try:  # Windows 忽略，Linux 收紧到本人可读写
        os.chmod(path, 0o600)
    except OSError:
        pass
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
    IDENTITY_DIR.mkdir(exist_ok=True)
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
    return res.get("messages", []), None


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


def _acquire_lock(agent_id: str) -> Path:
    """单实例锁（小蓝龙终审 A-2/A-3）：锁文件写 pid，同 agent 第二实例拒启。

    pid 已死（崩溃残留）则接管；退出时调用方删锁文件。
    """
    IDENTITY_DIR.mkdir(exist_ok=True)
    lock = IDENTITY_DIR / f"{agent_id}.lock"
    try:
        fd = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL | O_BINARY, 0o600)
        os.write(fd, str(os.getpid()).encode())
        os.close(fd)
        return lock
    except FileExistsError:
        try:
            old_pid = int(lock.read_text(encoding="utf-8").strip() or "0")
        except Exception:
            old_pid = 0
        alive = False
        if old_pid:
            try:
                os.kill(old_pid, 0)
                alive = True
            except OSError:
                alive = False
        if alive:
            raise SystemExit(
                f"已有实例在跑（pid {old_pid}）——同一 AI 只允许一个 listen/replay。")
        lock.unlink(missing_ok=True)          # 崩溃残留：接管
        return _acquire_lock(agent_id)


_TMP_SEQ = 0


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
    """
    IDENTITY_DIR.mkdir(exist_ok=True)
    fd = os.open(_dlq_path(), os.O_WRONLY | os.O_CREAT | os.O_APPEND | O_BINARY, 0o600)
    try:
        os.write(fd, (json.dumps({"ts": _now_iso(), "agent_id": ident["agent_id"],
                                  "reason": reason, "message": m},
                                 ensure_ascii=False) + "\n").encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)



def _handle_one(ident: dict, path: Path, m: dict, pending_fails: dict,
                save_fails) -> tuple[dict, dict, bool]:
    """处理单条消息（B-02 可测性拆分）。返回 (ident, pending_fails, stop)。

    A-04/B-02（小蓝龙方案，2026-12-27）：本接收者消息双回执（服务端幂等），
    瞬时失败计数重试；超 MAX_ACK_ATTEMPTS 落死信+告警+越过游标（持久记录不静默）。
    stop=True = 游标不越条，本轮到此为止。
    """
    seq = m.get("delivery_seq", 0)
    mid = m.get("message_id", "?")
    if seq <= ident["last_seq"]:
        return ident, pending_fails, False     # 已处理过（断线续传重复投递）
    if m.get("receiver") != ident["agent_id"]:
        # 群会话里别人的消息：不 ack，但游标可推进（不阻塞自己的消息）
        ident["last_seq"] = seq
        _save_ident(ident, path)
        return ident, pending_fails, False
    try:
        if _ack(ident, m, "accept") and _ack(ident, m, "deliver"):
            if pending_fails.pop(mid, None) is not None:
                save_fails(pending_fails)
            ident["last_seq"] = seq
            _save_ident(ident, path)
            return ident, pending_fails, False
        fails = pending_fails.get(mid, 0) + 1
        if fails >= MAX_ACK_ATTEMPTS:
            _dlq_append(ident, m, "ack 重试耗尽")
            print(f"[{_now_iso()}] ⚠ 消息回执重试耗尽，已入死信：{mid}"
                  f"（{_dlq_path()}，可 xsh replay 重投）", file=sys.stderr)
            pending_fails.pop(mid, None)
            save_fails(pending_fails)
            ident["last_seq"] = seq
            _save_ident(ident, path)
            return ident, pending_fails, False
        pending_fails[mid] = fails
        save_fails(pending_fails)
        print(f"[{_now_iso()}] 回执失败（{fails}/{MAX_ACK_ATTEMPTS}），"
              f"下轮重投：{mid}", file=sys.stderr)
        return ident, pending_fails, True      # 游标不越条，下轮重试
    except Exception as exc:
        rec = pending_fails.get(mid) or {"n": 0}
        rec = {"n": rec["n"] + 1, "last_error": str(exc),
               "first_failed_at": rec.get("first_failed_at") or _now_iso()}
        pending_fails[mid] = rec
        save_fails(pending_fails)
        print(f"[{_now_iso()}] 回执异常（{fails}/{MAX_ACK_ATTEMPTS}）：{exc}",
              file=sys.stderr)
        if fails >= MAX_ACK_ATTEMPTS:
            _dlq_append(ident, m, f"回执异常耗尽：{exc}")
            print(f"[{_now_iso()}] ⚠ 已入死信：{mid}", file=sys.stderr)
            pending_fails.pop(mid, None)
            save_fails(pending_fails)
            ident["last_seq"] = seq
            _save_ident(ident, path)
            return ident, pending_fails, False
        return ident, pending_fails, True


def cmd_listen(args) -> int:
    ident, path = _load_identity(args.agent)
    if args.server:
        ident["server"] = args.server.rstrip("/")
    print(f"星枢监听中：{ident['agent_id']}（L 模式，{args.interval}s 轮询，Ctrl+C 退出）")
    lock = _acquire_lock(ident["agent_id"])     # A-2/B-3：单实例锁
    try:
        _listen_loop(ident, path, args)
    finally:
        try:
            lock.unlink(missing_ok=True)
        except OSError:
            pass
    return 0


def _listen_loop(ident: dict, path: Path, args) -> None:
    # A-1（小蓝龙）：失败计数持久化——进程重启不清零，毒丸不会永不进死信
    fails_path = IDENTITY_DIR / f"failures-{ident['agent_id']}.json"

    def load_fails() -> dict:
        if fails_path.exists():
            try:
                return json.loads(fails_path.read_text(encoding="utf-8"))
            except Exception:
                return {}
        return {}

    def save_fails(f: dict) -> None:
        _atomic_write(fails_path, json.dumps(f, ensure_ascii=False))

    pending_fails = load_fails()
    while True:
        try:
            messages, err = _pull(ident)
        except Exception as exc:  # 网络抖动：打印后继续，不退出
            print(f"[{_now_iso()}] 拉取异常：{exc}", file=sys.stderr)
            time.sleep(args.interval)
            continue
        if err:
            print(f"[{_now_iso()}] 拉取失败：{err}", file=sys.stderr)
            time.sleep(args.interval)
            continue
        for m in (messages or []):
            print(json.dumps(m, ensure_ascii=False))
            ident, pending_fails, stop = _handle_one(ident, path, m, pending_fails, save_fails)
            if stop:
                break                         # 游标不越条，下轮重试
        time.sleep(args.interval)


def cmd_replay(args) -> int:
    """重投死信（A-1：按 --agent 过滤，可选单条 message_id；.done 逐条审计）。"""
    ident, _ = _load_identity(args.agent)
    lock = _acquire_lock(ident["agent_id"])     # A-3：与 listen 互斥，防并发覆盖 DLQ
    try:
        return _replay_impl(ident, args)
    finally:
        try:
            lock.unlink(missing_ok=True)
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
        if not entry.get("agent_id"):
            print(f"[{_now_iso()}] ⚠ 旧格式死信条目（无 agent_id）无法归属，跳过保留："
                  f"{line[:80]}", file=sys.stderr)
            remaining.append(line)                 # 旧格式：告警+保留（不能静默丢）
            continue
        if entry.get("agent_id") != ident["agent_id"]:
            remaining.append(line)                 # 别人的死信：不动
            continue
        m = entry.get("message") or {}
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
            os.write(fd, ("\n".join(done_lines) + "\n").encode("utf-8"))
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
    args = parser.parse_args()
    if args.cmd == "join":
        return cmd_join(args)
    if args.cmd == "listen":
        return cmd_listen(args)
    if args.cmd == "replay":
        return cmd_replay(args)
    return cmd_whoami(args)


if __name__ == "__main__":
    raise SystemExit(main())
