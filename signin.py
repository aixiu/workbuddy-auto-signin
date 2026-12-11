"""WorkBuddy 每日签到脚本 - GitHub Actions 精简版。

云端用法：工作流把 Secret 中的凭据写到临时文件，通过 WORKBUDDY_AUTH_FILE 指给本脚本。
支持明文 accessToken；加密信封需要本机客户端运行时解密，云端用不了。

用法：
  python signin.py auto           # 签到 + 成长中心
  python signin.py silent         # 同上，结果写日志（Actions 用这个）
  python signin.py growth         # 只跑成长中心
  python signin.py silent-poll    # 轮询：补签 + 成长中心，空跑不写日志
  python signin.py silent-growth  # 同上（旧名兼容）
  python signin.py status         # 只查签到状态（调试）
  python signin.py claim          # 只领取签到（调试，幂等）
  python signin.py all            # 查状态 + 领取（调试）

环境变量：
  WORKBUDDY_AUTH_FILE          凭据文件路径
  WORKBUDDY_SIGNIN_LOG         silent 模式日志路径
  WORKBUDDY_BUDGET_SECONDS     单次运行预算，默认 420 秒
  WORKBUDDY_GROWTH_LOG_EMPTY   设为 1 时轮询空跑也写日志
"""

import json
import math
import os
import re
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from datetime import date, datetime

DEFAULT_ENDPOINT = "https://copilot.tencent.com"
MINIPROGRAM_HEADERS = {"X-Client-Platform": "miniprogram"}
GROWTH_REPORT_FIELDS = ("remaining_credits", "pending_activities")
DEFAULT_CAMPAIGN_CODES = ("campaign_reporter_2026",)
CAMPAIGN_CODE_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
AUTH_BASENAME = os.path.join("CodeBuddyExtension", "Data", "Public", "auth", "workbuddy-desktop.info")

CODE_NO_NETWORK = -1
CODE_BUDGET_OUT = -2
DEFAULT_BUDGET_SECONDS = 420.0
MAX_BUDGET_SECONDS = 540.0
POLL_BUDGET_SECONDS = 180.0
POLL_MAX_BUDGET_SECONDS = 240.0
MAKEUP_MAX_PER_RUN = 1
REQUEST_TIMEOUT = 30
NETWORK_RETRY_DELAYS = (5, 15, 30, 60, 90)
SERVER_RETRY_DELAYS = (3, 10)
_started_at = None
_budget_seconds = DEFAULT_BUDGET_SECONDS
_config_warning = None
_sensitive_values = set()
TOKEN_LIMIT = 32768
POLL_ACTIONS = ("silent-poll", "silent-growth")
CLAIM_IN_FLIGHT_WAIT = 3.0
KNOWN_ACTIONS = ("auto", "silent", "growth", "silent-poll", "silent-growth",
                 "status", "claim", "all", "help")
_REDEEM_REWARDS = {
    "7d":  "+2 能量 +1 补登卡 +1 次抽奖",
    "14d": "+50 积分 +3 能量 +1 补登卡 +1 次抽奖",
    "28d": "+150 积分 +5 能量 +1 补登卡 +1 次抽奖",
}
_REDEEM_TIERS = (
    ("7d",  "starter",   "入门", 7),
    ("14d", "advanced",  "进阶", 14),
    ("28d", "legendary", "巅峰", 28),
)


class AuthError(Exception):
    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)

    def output(self):
        return {"result": "AUTH_ERROR", "reason": self.reason, "needs_attention": True,
                "report": "登录凭据不可用：%s" % self.reason}


def _valid_token(token):
    return (isinstance(token, str) and 0 < len(token) <= TOKEN_LIMIT
            and re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", token) is not None)


def _validate_session(session):
    if not isinstance(session, dict):
        raise AuthError("INVALID_FORMAT")
    auth = session.get("auth")
    account = session.get("account")
    if not isinstance(auth, dict) or not isinstance(account, dict):
        raise AuthError("MISSING_SESSION")
    token = auth.get("accessToken")
    if isinstance(token, dict):
        raise AuthError("UNSUPPORTED_ENVELOPE")
    if not _valid_token(token) or account.get("uid") in (None, ""):
        raise AuthError("MISSING_SESSION")


def find_auth_file():
    """优先 WORKBUDDY_AUTH_FILE；否则探测本机桌面端默认路径（本地调试用）。"""
    override = os.environ.get("WORKBUDDY_AUTH_FILE")
    if override:
        return (override if os.path.exists(override) else None), [override]
    home = os.path.expanduser("~")
    local = os.environ.get("LOCALAPPDATA") or os.path.join(home, "AppData", "Local")
    candidates = [
        os.path.join(local, AUTH_BASENAME),
        os.path.join(home, "Library", "Application Support", AUTH_BASENAME),
        os.path.join(home, ".config", AUTH_BASENAME),
        os.path.join(home, ".workbuddy", "auth", "workbuddy-desktop.info"),
    ]
    for c in candidates:
        if os.path.exists(c):
            return c, candidates
    return None, candidates


def resolve_session(session):
    """云端只接受明文 token，不做运行时解密。"""
    _validate_session(session)
    _sensitive_values.add(session["auth"]["accessToken"])
    return session


def _auth_failure(code, step=None):
    """认证/权限拒绝。step 是被拒的那一步：403 光看状态码定位不到是哪个接口。"""
    if code == 401:
        result = "AUTH_REJECTED"
        report = "服务端拒绝认证（HTTP 401），请检查客户端登录状态、凭据对应的服务地址及脚本版本"
    else:
        result = "FORBIDDEN"
        report = "服务端拒绝此操作（HTTP 403），请检查账号权限或活动条件；不能据此判断登录过期"
    out = {"result": result, "http": code, "needs_attention": True,
           "report": "%s：%s" % (step, report) if step else report}
    if step:
        out["step"] = step
    return out


def _parse_budget(default=DEFAULT_BUDGET_SECONDS, maximum=MAX_BUDGET_SECONDS):
    """解析预算环境变量。非法值/越界值一律夹到安全区间——绝不能在这里抛异常。

    这段逻辑曾写在模块顶层，WORKBUDDY_BUDGET_SECONDS=abc 会让进程在 main() 的
    try/except 生效之前就崩掉，silent 模式下当天日志整条为空。

    上限按调用方传入的 maximum 算：轮询任务的 ExecutionTimeLimit 比签到任务短，
    共用一个 540s 的上限等于对轮询任务没有上限，跑穿一样会被杀在写日志之前。
    """
    raw = os.environ.get("WORKBUDDY_BUDGET_SECONDS")
    if not raw:
        return default, None
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return default, "WORKBUDDY_BUDGET_SECONDS=%r 不是数字，已回落 %s 秒" % (
            raw, int(default))
    if val <= 0:
        # "0" 是非空字符串，用 `or` 兜不住；且 0 会让每个请求都直接放弃，脚本永久失效
        return default, "WORKBUDDY_BUDGET_SECONDS=%s 必须为正数，已回落 %s 秒" % (
            raw, int(default))
    if val > maximum:
        # 上限同样是硬要求：预算大于任务时限就等于没有预算，黑洞式超时会把进程跑到被强杀
        return maximum, ("WORKBUDDY_BUDGET_SECONDS=%s 超过本命令上限，已夹到 %s 秒"
                         "（须小于该定时任务的 ExecutionTimeLimit）") % (
            raw, int(maximum))
    return val, None


def _start_budget(action=None):
    """启动预算时钟；轮询命令用更短的默认值和上限。"""
    global _started_at, _budget_seconds, _config_warning
    if action in POLL_ACTIONS:
        default, maximum = POLL_BUDGET_SECONDS, POLL_MAX_BUDGET_SECONDS
    else:
        default, maximum = DEFAULT_BUDGET_SECONDS, MAX_BUDGET_SECONDS
    _budget_seconds, _config_warning = _parse_budget(default, maximum)
    _started_at = time.monotonic()


def _budget_left():
    """本次运行还剩多少秒可用于网络请求。"""
    if _started_at is None:
        return _budget_seconds
    return _budget_seconds - (time.monotonic() - _started_at)


def read_credential_bytes(auth_file, attempts=3, delay=2.0):
    """读取凭据文件原始字节（bind 要原样复制，不能边读边解析）。

    WorkBuddy 客户端刷新 token 时会短暂独占凭据文件，恰好在那一刻读取就是
    PermissionError（实测：定时任务两次撞锁、整轮直接放弃）。锁是瞬时的，
    等两秒再试即可；重试仍失败才真正报错。
    """
    last = None
    for i in range(attempts):
        try:
            with open(auth_file, "rb") as f:
                return f.read()
        except PermissionError as e:
            last = e
            if i < attempts - 1:
                time.sleep(delay)
    raise last


def load_session(auth_file):
    with open(auth_file, "r", encoding="utf-8") as f:
        return json.load(f)


def load_session_retry(auth_file, attempts=3, delay=2.0):
    """带重试的凭据读取；重试策略与 read_credential_bytes 一致。"""
    last = None
    for i in range(attempts):
        try:
            return load_session(auth_file)
        except PermissionError as e:
            last = e
            if i < attempts - 1:
                time.sleep(delay)
    raise last


def build_headers(session):
    _validate_session(session)
    auth = session.get("auth") or {}
    account = session.get("account") or {}
    token = auth.get("accessToken")
    uid = account.get("uid")
    if not _valid_token(token):
        raise AuthError("INVALID_FORMAT")
    headers = {
        "Accept": "application/json",
        "Authorization": "Bearer %s" % token,
        "Content-Type": "application/json",
        "X-User-Id": uid,
        "User-Agent": "WorkBuddy",
    }
    if account.get("enterpriseId"):
        headers["X-Enterprise-Id"] = account["enterpriseId"]
        headers["X-Tenant-Id"] = account["enterpriseId"]
    if auth.get("domain"):
        headers["X-Domain"] = auth["domain"]
    return headers


def _request(url, headers, method="GET", payload=None, timeout=REQUEST_TIMEOUT):
    body = None
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            raw = resp.read().decode("utf-8")
            try:
                return resp.status, json.loads(raw)
            except Exception:
                return resp.status, {"raw": raw[:500]}
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"raw": raw[:500]}
    except urllib.error.URLError as e:
        return CODE_NO_NETWORK, {"error": str(e.reason)}
    except Exception as e:
        return CODE_NO_NETWORK, {"error": str(e)}


def post(url, headers, payload=None, retry=False):
    """POST 默认不重试：抽奖/领奖等写操作若在服务端处理完成后才超时，重试会重复提交。"""
    return _request_with_retry(url, headers, method="POST", payload=payload, retry=retry)


def get(url, headers):
    return _request_with_retry(url, headers, method="GET", retry=True)


def _retry_delays(code):
    """该失败码对应的退避节奏；空元组表示"重试也没用"，立刻如实返回。

    只有这两类值得再试：本机网络没就绪（-1）、服务端抖动（5xx）。
    4xx 是业务规则或参数问题，重试一百次也是同一个答案；CODE_BUDGET_OUT 更是
    连请求都没发出去，再试只会离被强杀更近一步。
    """
    if code == CODE_NO_NETWORK:
        return NETWORK_RETRY_DELAYS
    if code >= 500:
        return SERVER_RETRY_DELAYS
    return ()


def _request_with_retry(url, headers, method="GET", payload=None, retry=True):
    """带时间预算的请求：失败按退避节奏重试，超时上限随剩余预算收缩，预算不足则直接放弃。

    返回 CODE_BUDGET_OUT 表示"没发出去，因为再发就要超出任务时限了"——调用方据此提前
    收尾，保证 emit 一定能执行到。

    退避节奏见 NETWORK_RETRY_DELAYS：早期版本固定"重试 1 次、隔 5 秒"，对定时任务
    最常见的失败场景（刚开机/唤醒，网络还要几十秒才就绪）几乎是无效重试。
    """
    if _budget_left() <= 1:
        return CODE_BUDGET_OUT, {"error": "已达本次运行时间预算，跳过剩余请求"}

    code, body = _request(url, headers, method=method, payload=payload,
                          timeout=max(1, min(REQUEST_TIMEOUT, _budget_left())))
    if not retry:
        return code, body

    # 退避进度按"失败类型"各记一份，而不是一个全局计数。
    # 失败类型会在重试途中变化：典型的是冷启动——前几次网络不可达（网卡刚连上），
    # 之后转成 500（代理还没就绪）。全局计数会让这种 5xx 撞上已经用光的计数、
    # 一次都重试不到（网络类已推进到 2，而 5xx 的节奏只有 2 项）。按节奏分桶后，
    # 每类各自从头走自己的退避表。总尝试次数仍有界：至多 len(两类节奏之和)+1 次。
    attempts = {}
    while True:
        delays = _retry_delays(code)
        if not delays:
            return code, body
        used = attempts.get(delays, 0)
        if used >= len(delays):
            return code, body
        delay = delays[used]
        attempts[delays] = used + 1
        # 一轮重试最坏要占掉 delay + 一整个超时，预算不够就别开始：宁可现在如实返回
        # 失败，也不能跑穿任务时限被系统强杀——那样连日志都写不出来，当天记录整条丢失。
        if _budget_left() <= delay + REQUEST_TIMEOUT:
            return code, body
        time.sleep(delay)
        code, body = _request(url, headers, method=method, payload=payload,
                              timeout=max(1, min(REQUEST_TIMEOUT, _budget_left())))


def _is_hard_failure(code):
    """是否属于"需要人关注"的失败。

    5xx 与"没拿到响应"算硬失败；4xx 绝大多数是业务规则（如派 Buddy 已达每日上限、
    活动已结束），属于每天的正常状态，若计入退出码会让计划任务天天报红。
    """
    return code >= 500 or code in (CODE_NO_NETWORK, CODE_BUDGET_OUT)


def _http_label(code):
    """把伪 HTTP 码翻译成人话；-1/-2 是脚本自定义的"没拿到响应"标记。"""
    if code == CODE_NO_NETWORK:
        return "网络不可达"
    if code == CODE_BUDGET_OUT:
        return "时间预算耗尽"
    return "HTTP %s" % code


def _is_no_chance(msg):
    """抽奖失败是否只是"没有次数"——这是常态，不是故障。

    服务端对"次数为 0"返回 400 + `insufficient lottery chance balance`，和真正的
    参数错误（`invalid request`）同为 400，只看状态码会把两者混为一谈：把常态记成
    失败，轮询就会每轮强制落盘、还会把失败数算进汇报。
    """
    m = str(msg or "").lower()
    if not m:
        return False
    if "insufficient" in m or "not enough" in m:
        return "chance" in m or "balance" in m
    return "no chance" in m


def _is_unknown_tier(code, body):
    """连登兑换是否因为"tier 这个值本身不认识"被拒——用于判断要不要换一种写法重试。

    /redeem 的 tier 是**档位标识字符串**（"7d"/"14d"/"28d"），权威来源是
    GET /streak 的 redemption_status.tiers[].tier。接口哪天改回收天数，脚本就会
    三档全废且看不出原因，所以保留这条兜底：档位标识被判 unknown tier 时退回天数
    再试一次。这类 400 发生在参数校验阶段，服务端没兑换任何东西，重试不会重复领取；
    `invalid request` 这类业务拒绝不在此列，不能重试。

    历史教训：2026-09-11 曾据"传天数返回 invalid request"误判 tier 要收数字，
    导致兑换模块连坏三个版本——"业务拒绝"的错误文案不能反推参数格式正确，
    必须拿到一次成功响应才算验证过。
    """
    if code != 400:
        return False
    m = str(dig(body, "msg") or "").lower()
    return "tier" in m and ("unknown" in m or "unsupported" in m or "invalid" in m)


def _is_tier_locked(code, body):
    """未解锁档位：403 + 「连续登录天数不足」——这是常态，不是故障。

    不加这条的话，未解锁档位会被计进 failures，轮询每轮都判定"有失败"从而强制
    落盘，真正有价值的记录会被这类常态信息淹没。
    """
    if code != 403:
        return False
    m = str(dig(body, "msg") or "")
    return "天数不足" in m or "不足" in m


def dig(obj, key):
    """在可能被 data/result 包裹的响应里找字段，兼容信封结构。"""
    if isinstance(obj, dict):
        if key in obj and obj[key] is not None:
            return obj[key]
        for k in ("data", "result", "resp", "response"):
            if k in obj and isinstance(obj[k], dict):
                r = dig(obj[k], key)
                if r is not None:
                    return r
    return None


def _api_success(code, body):
    """同时检查 HTTP 状态和 JSON 业务码，避免把业务失败当作状态转换成功。"""
    business_code = body.get("code") if isinstance(body, dict) else None
    return 200 <= code < 300 and (
        business_code is None or (type(business_code) is int and business_code == 0))


def _api_json_success(code, body):
    return isinstance(body, dict) and "raw" not in body and _api_success(code, body)


def _makeup_candidates(streak_body, heatmap_body):
    """从日历选断登日期；makeup_dates 是已补登历史，不能作为待办清单。

    对齐官方成长中心：当月、今天之前、活动上线之后、score == 0。
    使用 heatmap.today 的服务端日期，避免本机时区把月初/午夜算错。
    日历缺项不推测为零；结构异常时整段停止，不能靠猜测消耗补登卡。
    """
    def parse_date(value):
        if not isinstance(value, str) or re.fullmatch(r"\d{4}-\d{2}-\d{2}", value) is None:
            raise ValueError("补登日期格式无效")
        return date.fromisoformat(value)

    today_obj = dig(heatmap_body, "today")
    if not isinstance(today_obj, dict):
        raise ValueError("活跃日历缺少服务端日期")
    today = parse_date(today_obj.get("date"))
    launch = parse_date(dig(streak_body, "launch_date"))
    start = max(today.replace(day=1), launch, date(2026, 6, 17))
    streak = dig(streak_body, "streak")
    if not isinstance(streak, dict):
        raise ValueError("连登状态格式无效")
    made_up = streak.get("makeup_dates", [])
    if not isinstance(made_up, list):
        raise ValueError("已补登记录格式无效")
    made_up = {parse_date(value) for value in made_up}
    cells = dig(heatmap_body, "cells")
    if not isinstance(cells, list):
        raise ValueError("活跃日历缺少日期列表")
    scores = {}
    for cell in cells:
        if not isinstance(cell, dict):
            raise ValueError("活跃日历记录格式无效")
        day = parse_date(cell.get("date"))
        score = cell.get("score")
        if type(score) not in (int, float) or not math.isfinite(score) or score < 0:
            raise ValueError("活跃日历分数无效")
        if day in scores and scores[day] != score:
            raise ValueError("活跃日历同一日期的记录冲突")
        scores[day] = score
    # 最近的断点优先，以便尽早恢复当前连登；每轮仍受 MAKEUP_MAX_PER_RUN 限制。
    return sorted((day.isoformat() for day, score in scores.items()
                   if start <= day < today and score == 0 and day not in made_up), reverse=True)


def fmt_credit(v):
    """积分显示用：能转 int 就转，否则原样返回（OverflowError 同理，见 as_int）。"""
    try:
        return int(v)
    except (TypeError, ValueError, OverflowError):
        return v


def as_int(v, default=0):
    """把可能为字符串的数字安全地转成 int，避免与数值比较/累加时抛异常。

    OverflowError 必须一并捕获：json.loads 默认接受 Infinity，服务端返回该字面量时
    v 已经是 float('inf')，int(v) 抛的是 OverflowError 而非 ValueError。
    """
    try:
        return int(v)
    except (TypeError, ValueError, OverflowError):
        pass
    try:
        return int(float(v))  # 兼容 "1.5"/"1e3" 这类数字串，宁可截断也不把真实数值丢成 0
    except (TypeError, ValueError, OverflowError):
        return default


def _first_int(body, key, fallback=0):
    """优先取响应里的实际数值，挖不到才用回落值。

    任务列表里的 reward_credit 只是活动配置，与服务端这次实际发放的可能不同；
    上报按响应值才不会虚报，响应里没有时才退回配置值。
    """
    if isinstance(body, dict):
        v = dig(body, key)
        if v is not None:
            return as_int(v)
    return as_int(fallback)


def _fmt_eta(arrive_at, server_now):
    """把服务端返回的 Unix 时间戳换算成"还有多久回来"。

    任一时间戳缺失/非法就返回空串——这是纯展示信息，绝不能因为它让整轮执行失败。
    json.loads 默认接受 Infinity/NaN，非有限值同样按缺失处理，否则会汇报出
    "约 inf 小时后回"这种话。
    """
    try:
        left = float(arrive_at) - float(server_now)
    except (TypeError, ValueError, OverflowError):
        return ""
    if not math.isfinite(left):
        return ""
    if left <= 0:
        return "，已到达待领取"
    # 先算分钟再决定用哪个量纲：直接按 left < 3600 分档会让 3599s 显示成"约 60 分钟"
    minutes = int(round(left / 60.0))
    if minutes < 60:
        return "，约 %d 分钟后回" % max(1, minutes)
    return "，约 %.1f 小时后回" % (left / 3600.0)


def _env_flag(name):
    """开关型环境变量是否为真；空串与 0/false/no/off 一律视为关。"""
    return (os.environ.get(name) or "").strip().lower() in ("1", "true", "yes", "on")


def _client_token(prefix="u"):
    """活动接口（抽奖/连登兑换）要求的防重放 token。

    官方前端用 `crypto.randomUUID()` 拼成 "u-<uuid>"，服务端只做幂等去重、
    不校验格式；缺了它 /lottery/draw 直接 400（实测过）。
    """
    return "%s-%s" % (prefix, uuid.uuid4())


def _redeem_reward_desc(body, tier):
    """兑换成功的奖励描述：优先拼服务端实发的 *_granted，挖不到才回落官方文案。

    注意实发字段名带 _granted 后缀（credit_granted / energy_granted /
    cards_granted / chances_granted）；直接读 `credit` 恒为空，会把兑换所得漏计。
    """
    bits = []
    credit = as_int(dig(body, "credit_granted"), 0)
    energy = as_int(dig(body, "energy_granted"), 0)
    cards = as_int(dig(body, "cards_granted"), 0)
    chances = as_int(dig(body, "chances_granted"), 0)
    if credit:
        bits.append("+%s 积分" % fmt_credit(credit))
    if energy:
        bits.append("+%s 能量" % fmt_credit(energy))
    if cards:
        bits.append("+%s 补登卡" % fmt_credit(cards))
    if chances:
        bits.append("+%s 次抽奖" % fmt_credit(chances))
    if bits:
        return "（%s）" % " ".join(bits)
    return "（%s）" % _REDEEM_REWARDS.get(tier, "奖励已到账")


def _dumps(out):
    """序列化汇报内容；default=str 兜住意外混入的非 JSON 类型，绝不让唯一的输出通道崩掉。"""
    try:
        return json.dumps(out, ensure_ascii=False, default=str)
    except Exception:
        return repr(out)


def _redact(text):
    for value in sorted(_sensitive_values, key=len, reverse=True):
        text = text.replace(value, "[REDACTED]")
        escaped = json.dumps(value, ensure_ascii=False)[1:-1]
        if escaped != value:
            text = text.replace(escaped, "[REDACTED]")
    return text


def emit(out, action):
    """silent 类模式写日志，其余打印 stdout；ERROR 两条通道都走。"""
    if isinstance(out, dict):
        out = dict(out)
        out.setdefault("needs_attention", out.get("result") in (
            "ERROR", "UNKNOWN", "NETWORK", "TIMEOUT", "NO_AUTH", "NO_SESSION",
            "AUTH_ERROR", "AUTH_REJECTED", "FORBIDDEN"))
        if out["needs_attention"]:
            out["update_hint"] = (
                "如果 WorkBuddy 更新后开始报错，请先更新签到脚本再试。"
                "项目仓库 https://github.com/88lin/workbuddy-auto-signin")
    if _config_warning and isinstance(out, dict):
        out = dict(out, config_warning=_config_warning)
    payload = _redact(_dumps(out))
    is_error = isinstance(out, dict) and out.get("result") == "ERROR"
    if not str(action).startswith("silent"):
        try:
            print(payload)
            if not is_error:
                return
        except Exception:
            pass
    line = "[%s] %s\n" % (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), payload)
    default_log = os.path.join(os.path.dirname(os.path.abspath(__file__)), "signin.log")
    for path in (os.environ.get("WORKBUDDY_SIGNIN_LOG") or default_log, default_log):
        try:
            with open(path, "a", encoding="utf-8") as lf:
                lf.write(line)
            return
        except Exception:
            continue


def _is_already_checked_in(code, body):
    """领取接口返回是否表示"今日已签"（兼容 2xx + null 与明确的已签到提示）。"""
    if body is None:
        return 200 <= code < 300
    if not (200 <= code < 300 or code == 400) or not isinstance(body, dict):
        return False
    msg = body.get("msg")
    return isinstance(msg, str) and re.match(
        r"^(?:您|你)?(?:今日|今天)?(?:已经|已)(?:签到(?:过)?|签过|打卡(?:过)?)(?:了)?(?:$|[。！!，,；;\s])",
        msg.strip(),
    ) is not None


def _is_claim_in_flight(code, body):
    """识别领取接口的固定处理中回执。"""
    if code != 429 or not isinstance(body, dict) or body.get("code") != 10001:
        return False
    msg = body.get("msg")
    return isinstance(msg, str) and msg.strip() in ("请求处理中", "请求处理中，请勿重复操作")


def _already_report(status, via=None):
    """根据状态构造"今日已签"汇报 dict。"""
    today_credit = dig(status, "today_credit") or dig(status, "daily_credit")
    streak_days = dig(status, "streak_days")
    total_credits = dig(status, "total_credits")
    is_streak_day = dig(status, "is_streak_day")
    next_streak_day = dig(status, "next_streak_day")
    inner = []
    if today_credit is not None:
        inner.append("今日 +%s" % fmt_credit(today_credit))
    if streak_days is not None:
        inner.append("连续 %s 天" % streak_days)
    if total_credits is not None:
        inner.append("累计 %s 积分" % fmt_credit(total_credits))
    prefix = via or "今日已签过"
    report = "%s（%s）" % (prefix, "，".join(inner)) if inner else prefix
    return {
        "result": "ALREADY",
        "report": report,
        "today_credit": today_credit,
        "streak_days": streak_days,
        "total_credits": total_credits,
        "is_streak_day": is_streak_day,
        "next_streak_day": next_streak_day,
    }


def _task_progress_done(task):
    """任务进度已达目标时视为可领奖，兜底状态字段延迟翻转。"""
    prog = task.get("progress") if isinstance(task, dict) else None
    if not isinstance(prog, dict):
        return False
    target = as_int(prog.get("target"), 0)
    current = as_int(prog.get("current"), 0)
    return target > 0 and current >= target


def _safe_route_token(value):
    return isinstance(value, str) and CAMPAIGN_CODE_RE.fullmatch(value) is not None


def _format_credit_balance(raw_total):
    try:
        val = float(raw_total)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(val) or val < 0:
        return None
    if abs(val - round(val)) < 1e-6:
        return int(round(val))
    return round(val, 2)


def _discover_campaign_codes(headers, endpoint):
    """汇总当前需查询的活动码，仅从配置与官方横幅获取。"""
    codes = []
    seen = set()

    def add(code):
        if _safe_route_token(code) and code not in seen:
            seen.add(code)
            codes.append(code)

    raw_env = os.environ.get("WORKBUDDY_CAMPAIGN_CODES") or ""
    for item in re.split(r"[,\s]+", raw_env.strip()):
        if item:
            add(item)

    if _budget_left() > 0:
        try:
            bcode, bbody = get(endpoint + "/v2/activity/workbuddy/banner", headers)
            if 200 <= bcode < 300 and _api_success(bcode, bbody):
                data = bbody.get("data") if isinstance(bbody, dict) else None
                if isinstance(data, dict):
                    add(data.get("activity_id"))
                    action = data.get("action")
                    if isinstance(action, dict):
                        for key in ("url", "fallback_url"):
                            link = action.get(key)
                            if isinstance(link, str) and "activity_code=" in link:
                                qs = urllib.parse.parse_qs(urllib.parse.urlsplit(link).query)
                                for val in qs.get("activity_code", ()):
                                    add(val)
        except Exception:
            pass

    for code in DEFAULT_CAMPAIGN_CODES:
        add(code)
    return codes


def _fetch_remaining_credits(headers, endpoint):
    """只读查询账号剩余积分总额；不支持或超时时静默返回 None。"""
    if _budget_left() <= 0:
        return None
    try:
        code, body = post(endpoint + "/billing/meter/get-user-resource-summary", headers, {})
        if 200 <= code < 300 and _api_success(code, body):
            return _format_credit_balance(dig(body, "TotalCredits"))
    except Exception:
        pass
    return None


def run_growth(headers, endpoint):
    """成长中心自动化：领旅行礼物→多端任务→等级任务→礼包补偿→活动领奖→补登→连登兑换→开盲盒→能量开 Buddy→派出→汇报。

    各子步骤单独 try，一段失败不影响其余领取；认证或权限拒绝时结束本轮。
    """
    base = endpoint + "/v2/activity/growth"
    parts = []
    credits_gained = 0
    failures = 0        # 全部失败项，仅用于汇报
    hard_failures = 0   # 其中"需要关注"的那些，只有它们影响退出码
    successes = 0
    pending_activities = []

    def _check_auth(code):
        """已知业务 403 由调用方先处理，其余认证/权限拒绝结束本轮。"""
        return code in (401, 403)

    def _stop_for_auth(code, step):
        # 派出已移到奖励领取之后；即使被拒，也必须保留本轮已到账的奖励。
        out = _auth_failure(code, step)
        out["report"] = "；".join(parts + [out["report"]])
        out["credits_gained"] = credits_gained
        return 1, out

    def _note_http(code, body, label, required=False):
        """前置查询接口非 2xx 时的统一记录；返回 True 表示调用方应跳过后续处理。

        硬失败（5xx / 网络不可达 / 预算耗尽）必须计入 failures：否则整轮
        successes=0 且 failures=0 会被判成 idle，轮询既不写日志又返回 0，
        服务端故障彻底无声无息。旅行模块早就这么做了，其余各段没跟上。

        一般查询的 4xx 只进报告、不计失败。影响写操作的前置查询用 required=True：
        查询失败或业务码非零时必须提醒，不能把未知状态解释为可安全操作。
        """
        nonlocal failures, hard_failures
        if 200 <= code < 300 and (not required or _api_success(code, body)):
            return False
        reason = _http_label(code)
        detail = ""
        if isinstance(body, dict):
            detail = str(body.get("error") or body.get("msg") or "")
        # 状态码与服务端给的详情都保留：只知道 500 无法判断影响，只知道 "timed out"
        # 又看不出是网络还是服务端，轮询日志里这两者都想要
        parts.append("%s失败：%s" % (label, "%s（%s）" % (reason, detail)
                                     if detail and detail != reason else (detail or reason)))
        if required or _is_hard_failure(code):
            failures += 1
            hard_failures += 1
        return True

    # --- 1. Buddy 旅行：先领已有礼物，派出放到能量开 Buddy 之后 ---
    # 开 Buddy 会覆盖旅行记录；只有明确 idle 才能开，状态未知也不能放行。
    travel = None
    daily_limit = False
    try:
        scode, sbody = get(base + "/buddy/travel/status", headers)
        if scode == CODE_BUDGET_OUT:
            return 1, {"result": "TIMEOUT",
                       "report": "时间预算耗尽，成长中心跳过，下次自动重试"}
        if scode == CODE_NO_NETWORK:
            # 网络不可达就立刻收手，别把后续 5 个接口的重试+等待全跑一遍
            return 1, {"result": "NETWORK",
                       "report": "网络不可达，成长中心跳过（%s）" % (sbody.get("error") or "")}
        if _check_auth(scode):
            return 1, _auth_failure(scode, "查旅行状态")
        if not _note_http(scode, sbody, "查旅行状态", required=True):
            state = dig(sbody, "state")
            if state in ("idle", "traveling", "arrived"):
                travel = state
                daily_limit = bool(dig(sbody, "daily_limit_reached"))
            else:
                parts.append("旅行状态无法识别，跳过开 Buddy 与派出")
                failures += 1
                hard_failures += 1
        if travel == "arrived":
            record_id = dig(sbody, "record_id")
            ccode, cbody = post(base + "/buddy/travel/claim", headers, {"record_id": record_id})
            if _check_auth(ccode):
                return 1, _auth_failure(ccode, "领旅行礼物")
            if _api_success(ccode, cbody) and dig(cbody, "reward_credit") is not None:
                got = as_int(dig(cbody, "reward_credit"))
                credits_gained += got
                parts.append("领旅行礼物 +%s 积分" % fmt_credit(got))
                successes += 1
                travel = "idle"  # 确认领取成功后，才允许开 Buddy 或派出。
            else:
                # 领失败：带出业务 msg，不再说"HTTP 200"；也不派 Buddy 出发，避免覆盖未领取的奖励
                msg = (dig(cbody, "msg") or "") if isinstance(cbody, dict) else ""
                parts.append("领旅行礼物失败：%s" % (msg or "HTTP %s" % ccode))
                failures += 1
                hard_failures += _is_hard_failure(ccode)
        if travel == "idle" and daily_limit:
            # 今日名额已用完：直接收手，不碰 config/depart，省掉两个请求和一条必然的失败
            parts.append("今日旅行名额已用完")
        elif travel == "traveling":
            location = dig(sbody, "location")
            loc_name = location.get("name", "?") if isinstance(location, dict) else "?"
            # arrive_at / server_now 是服务端时间戳，比本地时钟可靠
            parts.append("Buddy 旅行中（%s%s）" % (
                loc_name, _fmt_eta(dig(sbody, "arrive_at"), dig(sbody, "server_now"))))
    except Exception as e:
        parts.append("旅行模块异常（%s: %s）" % (type(e).__name__, e))
        failures += 1
        hard_failures += 1

    # --- 2. 多端任务领奖（桌面 + 小程序通道，按 task_code 去重；不伪造任何事件）---
    attempted_accepts = set()
    attempted_claims = set()
    pending_task_hints = {}
    task_channels = (
        ("桌面", headers, False),
        ("小程序", dict(headers, **MINIPROGRAM_HEADERS), True),
    )
    for ch_label, ch_headers, is_optional in task_channels:
        if _budget_left() <= 0:
            if not is_optional:
                parts.append("时间预算耗尽，任务领奖跳过")
            break
        try:
            tcode, tbody = get(base + "/tasks", ch_headers)
            if is_optional and tcode in (400, 403, 404):
                continue
            if _check_auth(tcode):
                return _stop_for_auth(tcode, "查%s任务列表" % (ch_label if is_optional else ""))
            if not _note_http(tcode, tbody, "查%s任务列表" % (ch_label if is_optional else ""),
                              required=200 <= tcode < 300):
                tasks = [t for t in (dig(tbody, "tasks") or [])
                         if isinstance(t, dict) and _safe_route_token(t.get("task_code"))]
                titles = {t["task_code"]: t.get("title", t["task_code"]) for t in tasks}
                pending = list(dict.fromkeys(
                    t["task_code"] for t in tasks
                    if t["task_code"] not in attempted_accepts and not t.get("locked")
                    and t.get("accept_status") == "not_accepted"
                ))
                permission_denied = False
                for i in range(0, len(pending), 20):   # 分批，别把 body 撑大
                    if _budget_left() <= 0:
                        parts.append("时间预算耗尽，剩余任务下次再接单")
                        break
                    batch = pending[i:i + 20]
                    attempted_accepts.update(batch)
                    acode, abody = post(base + "/tasks/accept", ch_headers,
                                        {"task_codes": batch})
                    if is_optional and acode == 403:
                        permission_denied = True
                        break
                    if _check_auth(acode):
                        return _stop_for_auth(acode, "接任务单（%s）" % ch_label)
                    accepted = _api_json_success(acode, abody)
                    results = dig(abody, "results") if accepted else None
                    if not isinstance(results, list):
                        results = [{"task_code": c,
                                    "status": "ok" if accepted else "error",
                                    "message": dig(abody, "msg")} for c in batch]
                    for r in results:
                        title = titles.get(r.get("task_code"), r.get("task_code"))
                        if r.get("status") == "error":
                            parts.append("领取任务「%s」失败：%s" % (
                                title, r.get("message") or "HTTP %s" % acode))
                            failures += 1
                            hard_failures += _is_hard_failure(acode)
                        else:
                            parts.append("领取任务「%s」（进度开始计）" % title)
                            successes += 1
                if permission_denied:
                    continue
                for t in tasks:
                    if _budget_left() <= 0:
                        parts.append("时间预算耗尽，剩余任务奖下次再领")
                        break
                    code = t["task_code"]
                    if code in attempted_claims or t.get("locked") or t.get("accept_status") == "claimed" or t.get("claimed"):
                        continue
                    if t.get("accept_status") != "completed" and not _task_progress_done(t):
                        if t.get("valid_end") and len(pending_task_hints) < 10:
                            pending_task_hints.setdefault(code, {
                                "source": ch_label,
                                "task_code": code,
                                "title": titles.get(code, code),
                                "valid_end": t.get("valid_end"),
                                "reward_credit": as_int(t.get("reward_credit"), 0),
                            })
                        continue
                    attempted_claims.add(code)
                    pending_task_hints.pop(code, None)
                    title = titles.get(code, code)
                    try:
                        ccode, cbody = post(base + "/tasks/%s/claim" % code, ch_headers, {})
                        if is_optional and ccode == 403:
                            break
                        if _check_auth(ccode):
                            return _stop_for_auth(ccode, "领任务奖「%s」" % title)
                        claimed = _api_json_success(ccode, cbody)
                        if claimed and not dig(cbody, "already_claimed"):
                            rc = _first_int(cbody, "credit", t.get("reward_credit"))
                            re_ = _first_int(cbody, "energy", t.get("reward_energy"))
                            credits_gained += rc
                            parts.append("领任务奖「%s」+credit%s+energy%s" % (title, rc, re_))
                            successes += 1
                        elif claimed:
                            parts.append("任务奖「%s」已领过" % title)
                        else:
                            parts.append("领任务奖「%s」失败：%s" % (
                                title, dig(cbody, "msg") or "HTTP %s" % ccode))
                            failures += 1
                            hard_failures += _is_hard_failure(ccode)
                    except Exception as e:
                        parts.append("领任务奖「%s」异常（%s: %s）" % (
                            code, type(e).__name__, e))
                        failures += 1
                        hard_failures += 1
        except Exception as e:
            if not is_optional:
                parts.append("任务模块异常（%s: %s）" % (type(e).__name__, e))
                failures += 1
                hard_failures += 1

    pending_activities.extend(pending_task_hints.values())

    # --- 2b. 等级任务领奖（仅读取并补领已完成未领的奖励，无 /v2 前缀；404/400 静默跳过）---
    if _budget_left() > 0:
        try:
            lcode, lbody = get(endpoint + "/activity/growth/tasks", headers)
            if lcode == 401:
                return _stop_for_auth(lcode, "查等级任务")
            if 200 <= lcode < 300 and _api_success(lcode, lbody):
                for t in (dig(lbody, "tasks") or []):
                    if not isinstance(t, dict):
                        continue
                    tcode = t.get("code") or t.get("task_code")
                    if not _safe_route_token(tcode):
                        continue
                    tstatus = str(t.get("status") or t.get("accept_status") or "").lower()
                    if tstatus in ("claimed", "locked") or t.get("locked") or t.get("claimed"):
                        continue
                    if tstatus != "completed" and not _task_progress_done(t):
                        continue
                    if _budget_left() <= 0:
                        break
                    claim_url = "%s/activity/growth/tasks/%s/claim" % (endpoint, tcode)
                    ccode, cbody = post(claim_url, headers, {})
                    if ccode == 401:
                        return _stop_for_auth(ccode, "领等级任务「%s」" % tcode)
                    if _api_json_success(ccode, cbody) and not dig(cbody, "already_claimed"):
                        got = _first_int(cbody, "credit", t.get("reward_credit"))
                        credits_gained += got
                        parts.append("领等级任务「%s」+%s 积分" % (t.get("title", tcode), fmt_credit(got)))
                        successes += 1
        except Exception:
            pass

    # --- 2c. 礼包与一次性补偿自动领取（/billing/meter/...，不重试写操作；404/企业号静默跳过）---
    for blabel, status_path, claim_path in (
        ("新手礼包", "/billing/meter/check-gift-claimed", "/billing/meter/claim-gift"),
        ("补偿积分", "/billing/meter/compensation-status", "/billing/meter/claim-compensation"),
    ):
        if _budget_left() <= 0:
            break
        try:
            bcode, bbody = post(endpoint + status_path, headers, {})
            if bcode == 401:
                return _stop_for_auth(bcode, "查%s" % blabel)
            if not (200 <= bcode < 300 and _api_success(bcode, bbody)):
                continue
            if dig(bbody, "active") is True and dig(bbody, "claimed") in (False, 0):
                credit_num = as_int(dig(bbody, "credit_num"), 0)
                if credit_num > 0:
                    ccode, cbody = post(endpoint + claim_path, headers, {})
                    if ccode == 401:
                        return _stop_for_auth(ccode, "领%s" % blabel)
                    if _api_json_success(ccode, cbody):
                        got = _first_int(cbody, "credit", credit_num)
                        credits_gained += got
                        parts.append("领%s +%s 积分" % (blabel, fmt_credit(got)))
                        successes += 1
                    elif ccode not in (400, 403, 404):
                        parts.append("领%s失败：%s" % (blabel, dig(cbody, "msg") or "HTTP %s" % ccode))
                        failures += 1
                        hard_failures += _is_hard_failure(ccode)
        except Exception:
            pass

    # --- 2d. 活动页任务领奖（仅领取已完成且未入账的任务，不伪造任何浏览或对话事件）---
    if _budget_left() > 0:
        mp_headers = dict(headers, **MINIPROGRAM_HEADERS)
        for camp_code in _discover_campaign_codes(headers, endpoint):
            if _budget_left() <= 0:
                break
            try:
                qcode, qbody = get(
                    "%s/portal/activity/tasks?activity_code=%s" % (
                        endpoint, urllib.parse.quote(camp_code, safe="")),
                    mp_headers,
                )
                if qcode == 401:
                    return _stop_for_auth(qcode, "查活动任务（%s）" % camp_code)
                if not (200 <= qcode < 300 and _api_success(qcode, qbody)):
                    continue
                prog_rows = {
                    p.get("task_code"): p
                    for p in (dig(qbody, "progress") or [])
                    if isinstance(p, dict) and p.get("task_code")
                }
                for t in (dig(qbody, "tasks") or []):
                    if not isinstance(t, dict) or not t.get("enabled", 1):
                        continue
                    tcode = t.get("task_code")
                    if not _safe_route_token(tcode):
                        continue
                    prow = prog_rows.get(tcode) or {}
                    if prow.get("claimed_at"):
                        continue
                    target = as_int(t.get("target_count"), 0)
                    cur = as_int(prow.get("progress"), 0)
                    if prow.get("completed_at") or (target > 0 and cur >= target):
                        if _budget_left() <= 0:
                            break
                        ccode, cbody = post(
                            "%s/portal/activity/tasks/%s/claim?activity_code=%s" % (
                                endpoint,
                                urllib.parse.quote(tcode, safe=""),
                                urllib.parse.quote(camp_code, safe=""),
                            ),
                            mp_headers,
                            {},
                        )
                        if ccode == 401:
                            return _stop_for_auth(ccode, "领活动「%s」" % tcode)
                        if _api_json_success(ccode, cbody):
                            got = _first_int(cbody, "credit", t.get("reward_credit"))
                            credits_gained += got
                            parts.append("领活动「%s」+%s 积分" % (t.get("title", tcode), fmt_credit(got)))
                            successes += 1
                    elif len(pending_activities) < 10:
                        pending_activities.append({
                            "source": camp_code,
                            "task_code": tcode,
                            "title": t.get("title", tcode),
                            "reward_credit": as_int(t.get("reward_credit"), 0),
                        })
            except Exception:
                pass

    # --- 3. 补登卡：断登自动补一张，保住连登 ---
    # 官方规则：补登卡上限 4 张、仅可补救当月断登。/streak 的 makeup_dates
    # 是已经补登的日期；真正的断点来自 /heatmap 中 score == 0 的历史日期。
    # 放在连登兑换之前：补登会改变连登天数，先补，兑换才能拿到最新解锁状态。
    # 2026-10-01 核对官方 GrowthCenterPage / AllTasksPage 与真实只读日历。
    # 保留每轮最多一张、写请求不重试的限制；空白或异常数据不会触发补登。
    streak_body = None    # 复用给第 7 段的展示值，避免同一轮打两次 /streak
    streak_stale = False  # 补登成功会改变连签天数，此时必须重新取
    if _budget_left() <= 0:
        parts.append("时间预算耗尽，补登跳过")
    else:
        try:
            mcode, mbody = get(base + "/streak", headers)
            if _check_auth(mcode):
                return 1, _auth_failure(mcode, "查连登状态")
            if not _note_http(mcode, mbody, "查连登状态", required=True):
                streak_body = mbody
                # 余额兼容两种形状：{"makeup_cards":{"balance":2}} 与 {"makeup_cards":2}。
                # 只认前者的话，接口是后者时整个补登会一声不响地永不执行。
                cards_obj = dig(mbody, "makeup_cards")
                cards = as_int(cards_obj.get("balance")) if isinstance(cards_obj, dict) \
                    else as_int(cards_obj)
                dates = []
                if cards > 0:
                    hcode, hbody = get(base + "/heatmap", headers)
                    if _check_auth(hcode):
                        return 1, _auth_failure(hcode, "查补登日历")
                    if not _note_http(hcode, hbody, "查补登日历", required=True):
                        dates = _makeup_candidates(mbody, hbody)
                if dates:
                    made_up = 0
                    for d in dates[:min(cards, MAKEUP_MAX_PER_RUN)]:
                        if _budget_left() <= 0:
                            parts.append("时间预算耗尽，剩余补登下次再做")
                            break
                        ucode, ubody = post(base + "/makeup-cards/use", headers,
                                            {"target_date": d})
                        if _check_auth(ucode):
                            return 1, _auth_failure(ucode, "补登 %s" % d)
                        if _api_success(ucode, ubody):
                            cards -= 1
                            made_up += 1
                            streak_stale = True
                            # 优先报服务端给的余额，本地递减只是接口没给时的兜底
                            left_obj = dig(ubody, "makeup_cards")
                            left_cards = as_int(left_obj.get("balance"), cards) \
                                if isinstance(left_obj, dict) else as_int(left_obj, cards)
                            parts.append("补登 %s（剩 %s 张卡）" % (d, left_cards))
                            cards = max(0, left_cards)
                            successes += 1
                        else:
                            msg = dig(ubody, "msg") or ""
                            if ucode == 400 and str(msg).strip().lower() == "date is not broken, no makeup needed":
                                # 查询后被客户端或另一轮补上，是正常竞争；不再当作失败刷日志。
                                parts.append("%s 已活跃或已补登，无需再次补登" % d)
                                break
                            parts.append("补登 %s 失败：%s" % (d, msg or "HTTP %s" % ucode))
                            failures += 1
                            hard_failures += 1
                            break
                    if made_up and len(dates) > made_up and cards > 0:
                        parts.append("另有 %s 天可补、剩 %s 张卡，下轮继续" % (
                            len(dates) - made_up, cards))
        except Exception as e:
            parts.append("补登模块异常（%s: %s）" % (type(e).__name__, e))
            failures += 1
            hard_failures += 1

    # --- 4. 连登奖励兑换（入门/进阶/巅峰三档，附积分/能量/补登卡/抽奖机会）---
    # 入门 7 天、进阶 14 天、巅峰 28 天解锁。summary 只报 claimed/locked 两种
    # 已见状态；"非 claimed 且非 locked"即视为可兑换去尝试，被服务端拒绝时按
    # 普通业务失败处理（不算硬失败）。
    if _budget_left() <= 0:
        parts.append("时间预算耗尽，连登兑换跳过")
    else:
        try:
            rcode, rbody = get(base + "/redeem/summary", headers)
            if _check_auth(rcode):
                return 1, _auth_failure(rcode, "查连登兑换")
            if not _note_http(rcode, rbody, "查连登兑换"):
                # tier 传**档位标识**（"7d"/"14d"/"28d"），不是天数也不是档位名：
                # 实测传 "starter"/"7"/7 分别得到 unknown tier / unknown tier /
                # invalid request，只有 "7d" 会 200 兑换成功。权威来源是 GET /streak
                # 的 redemption_status.tiers[].tier；状态字段仍读 /redeem/summary
                # 的 starter/advanced/legendary_status，两者一一对应。
                for tier, status_key, label, days in _REDEEM_TIERS:
                    if _budget_left() <= 0:
                        parts.append("时间预算耗尽，剩余连登兑换下次再领")
                        break
                    status = dig(rbody, status_key + "_status")
                    # 字段缺失（None）同样跳过：接口改版时不该让脚本对三档无脑 POST。
                    # 注意别在这里再加 *_count 之类的"双保险"：实测响应里
                    # starter_count=1 与 total_consumed=0 并存，count 到底是
                    # "已兑换次数"还是"可兑换次数"并不确定，猜错就会把整段静默关掉。
                    if not status or status in ("claimed", "locked"):
                        continue
                    c2code, c2body = post(base + "/redeem", headers,
                                          {"tier": tier, "client_token": _client_token()})
                    # 档位标识被判为未知时退回天数再试一次：这类 400 是参数校验阶段
                    # 的拒绝，服务端没兑换任何东西，重试不会重复领取
                    if _is_unknown_tier(c2code, c2body):
                        c2code, c2body = post(base + "/redeem", headers,
                                              {"tier": days, "client_token": _client_token()})
                    # 403「连登天数不足」是业务常态，必须**先于** _check_auth 判断：
                    # _check_auth 会结束认证/权限拒绝的流程，若让它先跑，未解锁档位
                    # 会被当成权限拒绝并直接中止整个成长中心。
                    if _is_tier_locked(c2code, c2body):
                        parts.append("连登兑换「%s」未解锁（连登天数不足）" % label)
                        continue
                    if _check_auth(c2code):
                        return 1, _auth_failure(c2code, "连登兑换「%s」" % label)
                    if 200 <= c2code < 300:
                        credits_gained += as_int(dig(c2body, "credit_granted"))
                        parts.append("连登兑换「%s」%s" % (label, _redeem_reward_desc(c2body, tier)))
                        successes += 1
                    else:
                        msg = dig(c2body, "msg") or ""
                        parts.append("连登兑换「%s」失败：%s" % (label, msg or "HTTP %s" % c2code))
                        failures += 1
                        hard_failures += _is_hard_failure(c2code)
        except Exception as e:
            parts.append("连登兑换模块异常（%s: %s）" % (type(e).__name__, e))
            failures += 1
            hard_failures += 1

    # --- 5. 盲盒/抽奖（draw 必须带 client_token，缺了会 400）---
    if _budget_left() <= 0:
        parts.append("时间预算耗尽，盲盒跳过")
    else:
        try:
            lcode, lbody = get(base + "/lottery/chances", headers)
            if _check_auth(lcode):
                return 1, _auth_failure(lcode, "查抽奖机会")
            chances = 0 if _note_http(lcode, lbody, "查抽奖机会") else as_int(dig(lbody, "balance"))
            if chances > 0:
                dcode, dbody = post(base + "/lottery/draw", headers,
                                    {"client_token": _client_token()})
                if _check_auth(dcode):
                    return 1, _auth_failure(dcode, "开盲盒")
                if 200 <= dcode < 300:
                    prize = dig(dbody, "prize_name") or dig(dbody, "prize") or "未知"
                    if not isinstance(prize, str):
                        # prize 可能是对象/数字；直接 += 会抛 TypeError，把一次已经中了的
                        # 抽奖变成"模块异常"，奖品名和下面这句提醒双双丢失
                        prize = str(prize)
                    # 奖池含实物周边（冰箱贴/胸针/杯子），中奖后要用户自己去填收件信息，
                    # 脚本代填不了也绝不该代填——但必须提醒，否则奖品会卡在未填地址状态。
                    if dig(dbody, "need_address") or dig(dbody, "require_address"):
                        prize += "（实物奖，需到成长中心填写收件信息）"
                    parts.append("开盲盒获得：%s" % prize)
                    successes += 1
                    # 一轮只开一次：这条写路径不可逆，剩下的机会留给下一轮更稳妥
                    if chances > 1:
                        parts.append("还剩 %s 次抽奖机会，下轮继续" % (chances - 1))
                else:
                    msg = dig(dbody, "msg") or ""
                    if _is_no_chance(msg):
                        # 次数为 0 是常态（次数来自连登兑换），不是故障：计入失败会让
                        # 轮询每轮强制落盘，还会把常态算进失败统计
                        parts.append("开盲盒：%s" % (msg or "无抽奖机会"))
                    else:
                        parts.append("开盲盒失败：%s" % (msg or "HTTP %s" % dcode))
                        failures += 1
                        hard_failures += _is_hard_failure(dcode)
        except Exception as e:
            parts.append("盲盒模块异常（%s: %s）" % (type(e).__name__, e))
            failures += 1
            hard_failures += 1

    # --- 6. Buddy 盲盒（能量攒够 cost_per_open 就开；能量没有其它消耗出口）---
    if travel != "idle":
        parts.append("Buddy 盲盒跳过：%s" % (
            "旅行尚未结束或礼物尚未领到" if travel in ("traveling", "arrived") else "旅行状态未知"))
    elif _budget_left() <= 0:
        parts.append("时间预算耗尽，Buddy 盲盒跳过")
    else:
        try:
            qcode, qbody = get(base + "/buddy/quota", headers)
            if _check_auth(qcode):
                return 1, _auth_failure(qcode, "查 Buddy 能量")
            if not _note_http(qcode, qbody, "查 Buddy 能量"):
                affordable = as_int(dig(qbody, "affordable"))
                max_open = as_int(dig(qbody, "max_open_count"), 1) or 1
                if affordable > 0:
                    count = min(affordable, max_open)
                    ocode, obody = post(base + "/buddy/open", headers,
                                        {"count": count, "client_token": _client_token()})
                    if _check_auth(ocode):
                        return 1, _auth_failure(ocode, "开 Buddy 盲盒")
                    if 200 <= ocode < 300:
                        name = dig(obody, "buddy") or dig(obody, "name") or dig(obody, "buddies")
                        if not isinstance(name, str):
                            name = "新 Buddy"
                        parts.append("开 Buddy 盲盒 ×%s（%s）" % (count, name))
                        successes += 1
                    else:
                        msg = dig(obody, "msg") or ""
                        parts.append("开 Buddy 盲盒失败：%s" % (msg or "HTTP %s" % ocode))
                        failures += 1
                        hard_failures += _is_hard_failure(ocode)
        except Exception as e:
            parts.append("Buddy 盲盒模块异常（%s: %s）" % (type(e).__name__, e))
            failures += 1
            hard_failures += 1

    # --- 6b. 最后派出：既不覆盖在途礼物，也让每天只跑一次的用户有机会开 Buddy ---
    if travel == "idle" and not daily_limit:
        if _budget_left() <= 0:
            parts.append("时间预算耗尽，派 Buddy 跳过")
        else:
            try:
                ccode, cbody = get(base + "/buddy/travel/config", headers)
                if _check_auth(ccode):
                    return _stop_for_auth(ccode, "查旅行配置")
                if not _note_http(ccode, cbody, "查旅行配置", required=True):
                    locs = dig(cbody, "locations")
                    if locs and isinstance(locs[0], dict):
                        dcode, dbody = post(base + "/buddy/travel/depart", headers,
                                            {"location_id": locs[0].get("id")})
                        msg = str(dig(dbody, "msg") or "")
                        if dcode == 403 and msg.strip().lower() == "no active buddy":
                            parts.append("派 Buddy 跳过：尚未领养 Buddy")
                        elif _check_auth(dcode):
                            return _stop_for_auth(dcode, "派 Buddy")
                        elif _api_success(dcode, dbody):
                            location = dig(dbody, "location")
                            location = location if isinstance(location, dict) else {}
                            loc_name = location.get("name", "?")
                            dur = dig(dbody, "duration_hours") or location.get("duration_hours", "?")
                            parts.append("派 Buddy 去%s（%s 小时后回）" % (loc_name, dur))
                            successes += 1
                        else:
                            parts.append("派 Buddy 失败：%s" % (msg or "HTTP %s" % dcode))
                            failures += 1
                            hard_failures += _is_hard_failure(dcode)
            except Exception as e:
                parts.append("派 Buddy 模块异常（%s: %s）" % (type(e).__name__, e))
                failures += 1
                hard_failures += 1

    # --- 7. 能量 & 连签状态（纯展示值，预算不够就直接不取，不计失败）---
    energy = None
    streak_days = None
    if _budget_left() > 0:
        try:
            ecode, ebody = get(base + "/energy", headers)
            if not _check_auth(ecode):
                energy = dig(ebody, "balance") if (200 <= ecode < 300) else None
        except Exception:
            pass

    # 连签天数：第 3 段已经取过 /streak，没补登过就直接复用，别在同一轮里打两次同一个接口。
    # 补登成功会改变天数（streak_stale），那时才有必要重新取。
    try:
        if streak_body is not None and not streak_stale:
            streak_obj = dig(streak_body, "streak") or {}
            streak_days = streak_obj.get("days") if isinstance(streak_obj, dict) else None
        elif _budget_left() > 0:
            scode2, sbody2 = get(base + "/streak", headers)
            if not _check_auth(scode2):
                streak_obj = dig(sbody2, "streak") or {}
                streak_days = streak_obj.get("days") if isinstance(streak_obj, dict) else None
    except Exception:
        pass

    remaining_credits = _fetch_remaining_credits(headers, endpoint)

    tail = []
    if energy is not None:
        tail.append("能量 %s" % energy)
    if streak_days is not None:
        tail.append("连签 %s 天" % streak_days)
    if remaining_credits is not None:
        tail.append("余额 %s 积分" % remaining_credits)
    if credits_gained:
        tail.append("本次 +共 %s 积分" % credits_gained)

    if parts:
        report = "；".join(parts)
    elif failures:
        report = "成长中心各步骤均失败"
    else:
        report = "成长中心无可领取项"
    if tail:
        report += "（%s）" % "，".join(tail)

    # 已获得的奖励仍保留在汇报里，但不能掩盖其他步骤需要处理的失败。
    # 已识别的正常业务状态（如旅行名额用完、日期无需补登）不会计入 hard_failures。
    result_code = 1 if hard_failures else 0
    # idle = 这一轮既没领到东西也没出错，纯空跑（Buddy 还在路上 / 今日名额已用完 /
    # 确实没有可领项）。轮询任务靠它决定要不要写日志。
    idle = (successes == 0 and failures == 0)
    out = {"result": "GROWTH", "report": report, "credits_gained": credits_gained,
           "energy": energy, "streak_days": streak_days, "idle": idle,
           **({"remaining_credits": remaining_credits} if remaining_credits is not None else {}),
           **({"pending_activities": pending_activities} if pending_activities else {}),
           **({"failures": failures} if failures else {})}
    return result_code, out


def _checkin_status_error(scode, sbody, *, recheck=False):
    step = "回查签到状态" if recheck else "查签到状态"
    if scode == CODE_BUDGET_OUT:
        report = ("领取请求已提交，预算不足以回查签到状态，下一轮确认结果"
                  if recheck else "已达本次运行时间预算，签到跳过，下次自动重试")
        return {"result": "TIMEOUT", "step": step, "report": report}
    if scode == CODE_NO_NETWORK:
        error = dig(sbody, "error")
        report = ("领取请求已提交，回查时网络不可达，下一轮确认结果"
                  if recheck else "网络不可达，签到跳过，下次自动重试")
        return {"result": "NETWORK", "step": step, "error": error,
                "report": "%s（%s）" % (report, error or "")}
    if scode in (401, 403):
        return _auth_failure(scode, step)
    if not _api_success(scode, sbody):
        detail = dig(sbody, "msg") or _http_label(scode)
        return {"result": "ERROR", "step": step, "http": scode, "status_body": sbody,
                "report": "签到状态查询失败（%s）" % detail}
    return None


def _recheck_claim(headers, endpoint):
    """等进行中的领取落库，按回查结果汇报。"""
    scode, status = CODE_BUDGET_OUT, {}
    # 请求层要求至少留出 1 秒预算才会发出回查。
    if _budget_left() > CLAIM_IN_FLIGHT_WAIT + 1:
        time.sleep(CLAIM_IN_FLIGHT_WAIT)
        scode, status = post(endpoint + "/v2/billing/meter/checkin-activity-status",
                             headers, retry=True)
    error = _checkin_status_error(scode, status, recheck=True)
    if error:
        return 1, error

    checked_in = dig(status, "today_checked_in")
    if checked_in in (True, 1):
        return 0, _already_report(status, via="今日已签过（服务端已处理同一笔领取）")
    if checked_in in (False, 0):
        return 0, {
            "result": "DEFERRED",
            "report": "服务端正在处理同一笔领取，回查时仍未签到，留到下一轮确认",
        }
    return 1, {"result": "UNKNOWN", "step": "回查签到状态", "http": scode, "status_body": status,
               "report": "回查签到状态缺失或无法识别，等待下一轮确认"}


def run_auto(headers, endpoint):
    """每日自动化主逻辑：查状态→未签才领→返回一行汇报。"""
    scode, sbody = post(endpoint + "/v2/billing/meter/checkin-activity-status", headers, retry=True)
    error = _checkin_status_error(scode, sbody)
    if error:
        return 1, error

    status = sbody if isinstance(sbody, dict) else {}
    active = dig(status, "active")
    activity_name = dig(status, "activity_name")

    if active is False:
        report = "签到活动未开启" + ("（%s）" % activity_name if activity_name else "")
        return 0, {"result": "INACTIVE", "report": report, "active": False}

    checked_in = dig(status, "today_checked_in")
    if checked_in in (True, 1):
        return 0, _already_report(status)
    if checked_in not in (False, 0):
        return 1, {
            "result": "UNKNOWN",
            "report": "签到状态缺失或无法识别，跳过本轮领取",
        }

    ccode, cbody = post(endpoint + "/v2/billing/meter/daily-checkin", headers, retry=True)

    if ccode in (CODE_NO_NETWORK, CODE_BUDGET_OUT):
        return 1, {
            "result": "NETWORK" if ccode == CODE_NO_NETWORK else "TIMEOUT",
            "report": "领取请求未能送达，下次自动重试（%s）" % (
                (cbody.get("error") or "") if isinstance(cbody, dict) else ""),
        }

    # 认证或权限拒绝先于“已签”判断。
    if ccode in (401, 403):
        return 1, _auth_failure(ccode, "领取每日积分")

    if _is_already_checked_in(ccode, cbody):
        scode2, sbody2 = post(endpoint + "/v2/billing/meter/checkin-activity-status", headers, retry=True)
        fresh = sbody2 if isinstance(sbody2, dict) and _api_success(scode2, sbody2) else status
        return 0, _already_report(fresh, via="今日已签过（服务端判定已领取）")

    if _is_claim_in_flight(ccode, cbody):
        code, out = _recheck_claim(headers, endpoint)
        if code != 0:
            out.update(claim_http=ccode, claim_body=cbody)
        elif out["result"] == "DEFERRED":
            out.update(http=ccode, claim_body=cbody)
        return code, out

    credit = dig(cbody, "credit")
    if _api_success(ccode, cbody) and credit is not None:
        scode2, sbody2 = post(endpoint + "/v2/billing/meter/checkin-activity-status", headers, retry=True)
        fresh = sbody2 if isinstance(sbody2, dict) and _api_success(scode2, sbody2) else status
        streak_days = dig(fresh, "streak_days") or dig(status, "streak_days")
        total_credits = dig(fresh, "total_credits")
        is_streak_day = dig(fresh, "is_streak_day")
        next_streak_day = dig(fresh, "next_streak_day")
        bonus = "，且为连签奖励日" if is_streak_day else ""
        cum = "，累计 %s 积分" % fmt_credit(total_credits) if total_credits is not None else ""
        # streak_days 缺失时不要把 None 打进文案
        streak = "（连续 %s 天%s）" % (streak_days, cum) if streak_days is not None else (
            "（%s）" % cum.lstrip("，") if cum else "")
        report = "成功领取 %s 积分%s%s" % (fmt_credit(credit), bonus, streak)
        return 0, {
            "result": "CLAIMED",
            "report": report,
            "credit": credit,
            "streak_days": streak_days,
            "total_credits": total_credits,
            "is_streak_day": is_streak_day,
            "next_streak_day": next_streak_day,
        }

    if isinstance(cbody, dict) and ("code" in cbody or "msg" in cbody):
        msg = cbody.get("msg") or ("code %s" % cbody.get("code"))
        return 1, {
            "result": "ERROR",
            "report": "领取失败：%s（HTTP %s）" % (msg, ccode),
            "http": ccode,
            "claim_body": cbody,
        }

    return 1, {
        "result": "UNKNOWN",
        "report": "未识别的领取返回，请检查接口：%s" % json.dumps(cbody, ensure_ascii=False)[:200],
        "http": ccode,
        "claim_body": cbody,
    }


def run_daily(headers, endpoint):
    """一轮完整的日常：查状态→未签才领→再跑成长中心。返回 (退出码, 输出, 是否空跑)。

    这是 auto / silent / silent-poll 三条路径的共用实现。轮询之所以要跑它而不是
    "只跑成长中心"，是因为签到原本一天只有 00:05 这一次机会：那一次撞上关机、
    睡眠、或刚开机网络还没就绪，当天就再无补救，连签直接断。让每一次轮询都带上
    签到，等于一天七次机会，且不会重复领取——接口幂等，已签会直接返回 ALREADY。

    第三个返回值是给轮询用的静默判据：这一轮没有任何值得一提的事（已签 + 成长
    中心无可领取项）。定时任务不关心它，照写日志；轮询靠它决定要不要落盘。
    """
    code, out = run_auto(headers, endpoint)
    # 网络本就不可达时不必再跑成长中心的一串请求（每个都要重试+等待），也免得
    # 汇报出"无可领取项"这种假的安心话
    if out.get("result") in ("NETWORK", "TIMEOUT"):
        out["growth"] = "网络不可达或时间预算耗尽，成长中心跳过"
        out["growth_result"] = out["result"]
        return code, out, False
    # 认证/权限被拒绝时，停止使用同一凭据继续请求。
    if out.get("result") in ("NO_SESSION", "AUTH_REJECTED", "FORBIDDEN"):
        out["growth"] = "认证或权限检查未通过，成长中心跳过"
        out["growth_result"] = out["result"]
        return code, out, False
    # 签到后顺带跑成长中心；它出任何问题都不能吞掉签到已成功的事实
    try:
        gcode, gout = run_growth(headers, endpoint)
    except AuthError as e:
        gcode, gout = 1, e.output()
    except Exception as e:
        gcode, gout = 1, {"result": "ERROR",
                          "report": "成长中心异常（%s: %s）" % (type(e).__name__, e)}
    out["growth"] = gout.get("report")
    out["growth_result"] = gout.get("result")
    if "step" in gout:
        out["growth_step"] = gout["step"]
    out.update({key: gout[key] for key in GROWTH_REPORT_FIELDS if key in gout})
    # 统一积分口径：本次新领到的 = 签到实发（仅 CLAIMED）+ 成长中心实发。
    # ALREADY 里的 today_credit / total_credits 是历史值，绝不能算进"本次新增"，否则
    # 多账号汇总会把每天的历史积分重复累加。
    growth_credits = as_int(gout.get("credits_gained"), 0)
    checkin_credits = as_int(out.get("credit"), 0) if out.get("result") == "CLAIMED" else 0
    out["growth_credits"] = growth_credits
    out["credits_gained"] = checkin_credits + growth_credits
    if growth_credits or gcode != 0:
        out["report"] += "；" + gout["report"]
    # 成长中心有需要处理的失败即返回非零；保留签到成功结果，同时透传提醒。
    if gcode != 0 and code == 0:
        code = gcode
    out["needs_attention"] = code != 0
    quiet = out.get("result") in ("ALREADY", "INACTIVE") and bool(gout.get("idle"))
    return code, out, quiet


def _help_output():
    return {"result": "HELP", "usage": [
        "signin.py [auto|silent|growth|silent-poll|silent-growth|status|claim|all|help]",
    ], "report": "GitHub Actions 精简版：凭据通过 WORKBUDDY_AUTH_FILE 提供"}


def _parse_argv(argv):
    positional = []
    for arg in argv:
        if arg in ("-h", "--help", "help"):
            return "help"
        if arg.startswith("-"):
            raise ValueError("未知参数：%s" % arg)
        positional.append(arg)
    if len(positional) > 1:
        raise ValueError("参数过多：%s" % " ".join(positional[1:]))
    return positional[0] if positional else "auto"


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        action = _parse_argv(args)
    except ValueError as e:
        emit({"result": "ERROR", "needs_attention": True,
              "report": "命令行参数无效：%s" % e}, args[0] if args else "auto")
        return 2
    try:
        return _run(action)
    except AuthError as e:
        emit(e.output(), action)
        return 1
    except Exception as e:
        emit({"result": "ERROR", "needs_attention": True,
              "report": "脚本运行异常（%s: %s）" % (type(e).__name__, e)}, action)
        return 2


def _dispatch(action, headers, endpoint):
    """单账号动作，返回 (code, out, quiet, steps)。"""
    if action in ("auto", "silent"):
        code, out, quiet = run_daily(headers, endpoint)
        return code, out, quiet, []
    if action in POLL_ACTIONS:
        code, out, quiet = run_daily(headers, endpoint)
        out["trigger"] = "poll"
        return code, out, quiet, []
    if action == "growth":
        code, out = run_growth(headers, endpoint)
        out["needs_attention"] = code != 0
        return code, out, False, []
    steps = []
    if action in ("status", "all"):
        scode, sbody = post(endpoint + "/v2/billing/meter/checkin-activity-status",
                            headers, retry=True)
        if scode in (401, 403):
            out = dict(_auth_failure(scode), step="status")
            steps.append(out)
            return 1, out, False, steps
        ok = _api_json_success(scode, sbody)
        out = {"step": "status", "http": scode, "body": sbody, "needs_attention": not ok}
        steps.append(out)
        if not ok:
            return 1, out, False, steps
    if action in ("claim", "all"):
        ccode, cbody = post(endpoint + "/v2/billing/meter/daily-checkin", headers, retry=True)
        if ccode in (401, 403):
            out = dict(_auth_failure(ccode), step="claim")
            steps.append(out)
            return 1, out, False, steps
        out = {"step": "claim", "http": ccode, "body": cbody}
        if _is_claim_in_flight(ccode, cbody):
            code, out["recheck"] = _recheck_claim(headers, endpoint)
        else:
            success = _is_already_checked_in(ccode, cbody) or _api_json_success(ccode, cbody)
            code = 0 if success else 1
        out["needs_attention"] = code != 0
        steps.append(out)
        return code, out, False, steps
    return 0, {"result": "OK"}, False, steps


def _run(action):
    _start_budget(action)
    if action not in KNOWN_ACTIONS:
        emit({"result": "ERROR", "needs_attention": True,
              "report": "未知命令：%s（可用：%s）" % (action, " / ".join(KNOWN_ACTIONS))}, action)
        return 2
    if action == "help":
        emit(_help_output(), action)
        return 0

    auth_file, looked_in = find_auth_file()
    if not auth_file:
        emit({"result": "NO_AUTH", "needs_attention": True,
              "report": "未找到 WorkBuddy 登录凭据；请设置 WORKBUDDY_AUTH_FILE 指向 workbuddy-desktop.info",
              "looked_in": looked_in}, action)
        return 2
    try:
        session = load_session_retry(auth_file)
        session = resolve_session(session)
        headers = build_headers(session)
    except json.JSONDecodeError as e:
        emit({"result": "ERROR", "needs_attention": True,
              "report": "登录凭据文件不是合法 JSON（%s）" % e}, action)
        return 2
    except AuthError as e:
        emit(e.output(), action)
        return 1
    except Exception as e:
        emit({"result": "ERROR", "needs_attention": True,
              "report": "读取登录凭据失败（%s: %s）" % (type(e).__name__, e)}, action)
        return 2

    endpoint = ((session.get("auth") or {}).get("endpoint") or DEFAULT_ENDPOINT).rstrip("/")
    code, out, quiet, steps = _dispatch(action, headers, endpoint)
    for step in steps:
        emit(step, action)
    if not steps:
        if action in POLL_ACTIONS:
            if (not quiet) or _env_flag("WORKBUDDY_GROWTH_LOG_EMPTY"):
                emit(out, action)
        else:
            emit(out, action)
    return code


if __name__ == "__main__":
    sys.exit(main())
