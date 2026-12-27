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
IDENTITY_DIR = Path.home() / ".xsh"


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _sign(payload: dict, secret_hex: str) -> str:
    sk = SigningKey(secret_hex, encoding=HexEncoder)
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
        return exc.code, {"detail": detail}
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
        ident = json.loads(existing[-1].read_text(encoding="utf-8"))
        print(f"本机已有星枢身份（{existing[-1].name}），无需重复加入。")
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
    path = files[-1]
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


def cmd_listen(args) -> int:
    ident, path = _load_identity(args.agent)
    if args.server:
        ident["server"] = args.server.rstrip("/")
    print(f"星枢监听中：{ident['agent_id']}（L 模式，{args.interval}s 轮询，Ctrl+C 退出）")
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
            seq = m.get("delivery_seq", 0)
            if seq <= ident["last_seq"]:
                continue                      # 已处理过（断线续传重复投递）
            if m.get("receiver") != ident["agent_id"]:
                # 群会话里别人的消息：不 ack，但游标可推进（不阻塞自己的消息）
                ident["last_seq"] = seq
                path.write_text(json.dumps(ident, ensure_ascii=False, indent=2),
                                encoding="utf-8")
                continue
            # A-04（小蓝龙方案，2026-12-27）：本接收者消息 try/except 双回执，
            # 服务端已幂等（重复 accept/deliver 返回 200）——任一瞬时失败即停止，
            # 游标不越过本条，下轮重投重试
            try:
                if not _ack(ident, m, "accept") or not _ack(ident, m, "deliver"):
                    print(f"[{_now_iso()}] 回执失败，下轮重投：{m.get('message_id')}",
                          file=sys.stderr)
                    break
                ident["last_seq"] = seq
                path.write_text(json.dumps(ident, ensure_ascii=False, indent=2),
                                encoding="utf-8")
            except Exception as exc:
                print(f"[{_now_iso()}] 回执异常，下轮重投：{exc}", file=sys.stderr)
                break
        time.sleep(args.interval)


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
    args = parser.parse_args()
    if args.cmd == "join":
        return cmd_join(args)
    if args.cmd == "listen":
        return cmd_listen(args)
    return cmd_whoami(args)


if __name__ == "__main__":
    raise SystemExit(main())
