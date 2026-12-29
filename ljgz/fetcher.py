from __future__ import annotations

import os
import re
import sys
import urllib.error
import urllib.request
from typing import List

from . import __version__

# ---------------------------------------------------------------------------
# 3. 下载层: fetch_text + 重试
# ---------------------------------------------------------------------------

class FetchError(Exception):
    """所有下载失败的统一异常。http_code 供源级体检表使用。"""

    def __init__(self, message: str = "", http_code: int = None):
        super().__init__(message)
        self.http_code = http_code


class HTTPStatusError(FetchError):
    def __init__(self, status: int):
        super().__init__(f"HTTP {status}", http_code=status)
        self.status = status


# 不重试的 4xx: 客户端错误, 重试无意义 (429 Too Busy 除外, 会重试)
_NO_RETRY_STATUS = {400, 401, 403, 404, 405, 406, 410}

DEFAULT_UA = ("Mozilla/5.0 (compatible; AdFilterMerge/{}; +https://github.com)"
              .format(__version__))

# --- 源级默认策略 (config.json 里可逐源覆盖, 见 load_sources) ---------------
DEFAULT_TIMEOUT = 30.0
DEFAULT_RETRIES = 3
# 单源体积上限: 实测最大的上游是 adguard-tracking (filters/3.txt) **17.8 MB**,
# hagezi-tif 同量级。默认取 32MB 留一倍增长余量, 同时仍能挡住"上游挂掉返回
# 巨型错误页 / 被投毒"这类异常膨胀 (量级远超 32MB) —— 否则一个坏源就能把
# 内存与产物撑爆。
DEFAULT_MAX_BYTES = 32_000_000


def _http_get(url: str, timeout: float = 30, max_bytes: int = 0):
    """默认传输: 返回 (text, http_code)。max_bytes>0 时超限直接拒绝。"""
    req = urllib.request.Request(url, headers={"User-Agent": DEFAULT_UA})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        code = getattr(resp, "status", None) or resp.getcode() or 200
        raw = resp.read() if not max_bytes else resp.read(max_bytes + 1)
    if max_bytes and len(raw) > max_bytes:
        raise FetchError(f"{url}: 响应超过 max_bytes={max_bytes}", http_code=int(code))
    try:
        return raw.decode("utf-8-sig"), int(code)   # 兼容 BOM; 普通 UTF-8 同样可解
    except UnicodeDecodeError:
        return raw.decode("latin-1"), int(code)     # 非 UTF-8 列表: 按字节直通


def _urllib_transport(url: str, timeout: float = 30) -> str:
    """默认传输: urllib (零第三方依赖)。requests 可用在环境时优先使用。"""
    return _http_get(url, timeout)[0]


def _urllib_status_error(exc: urllib.error.HTTPError) -> HTTPStatusError:
    return HTTPStatusError(exc.code)


def fetch_text(url: str, *, transport=None, retries: int = 3,
               retry_delay: float = 2.0, timeout: float = 30) -> str:
    """下载一个上游列表, 返回解码文本。带指数退避重试。"""
    import time as _time

    transport = transport or _urllib_transport
    last_exc: Exception = None
    for attempt in range(max(1, retries)):
        try:
            return transport(url, timeout)
        except HTTPStatusError as e:
            if e.status in _NO_RETRY_STATUS:
                raise FetchError(f"{url}: HTTP {e.status} (不重试)") from e
            last_exc = e
        except urllib.error.HTTPError as e:          # 默认传输抛出
            if e.code in _NO_RETRY_STATUS:
                raise FetchError(f"{url}: HTTP {e.code} (不重试)") from e
            last_exc = _urllib_status_error(e)
        except Exception as e:                        # OSError / 超时 / 解码异常
            last_exc = e
        if attempt < retries - 1 and retry_delay > 0:
            _time.sleep(retry_delay * (2 ** attempt))
    raise FetchError(f"{url}: {last_exc}") from last_exc


def _byte_len(text: str) -> int:
    """按 UTF-8 字节估算体积 (max_bytes 与 stats 用同一口径)。"""
    return len(text) if text.isascii() else len(text.encode("utf-8", "surrogatepass"))


def _looks_like_html(text: str) -> str:
    """识别"HTTP 200 但内容是错误页"的情形 (登录墙 / 网关页 / 404 模板)。

    真正的过滤列表一定以 ! / [ / 规则本身开头, 不会以 HTML 文档开头;
    这类响应当前会被当成规则全量解析成 invalid, 是静默污染的入口之一。
    返回命中原因, 空串表示不是 HTML。
    """
    head = text[:1024].lstrip().lower()
    if head.startswith("<!doctype html") or head.startswith("<html"):
        return "以 HTML 文档开头"
    if "<html" in head and ("<head" in head or "<body" in head):
        return "含 HTML 骨架标签"
    return ""


def fetch_source(src: dict, *, transport=None, retry_delay: float = 2.0) -> dict:
    """下载单个源, 返回带完整体检信息的 dict —— 永不抛异常。

    成功: status="ok", 含 text / http_code / bytes / elapsed_ms / attempts
    失败: status="failed", text=None, 含 error 与最后一次 http_code
    是否致命由调用方 (run) 依据 critical 判定, 抓取层不做门禁决策。
    """
    import time as _time

    name = src["name"]
    url = src["url"]
    timeout = float(src.get("timeout") or DEFAULT_TIMEOUT)
    retries = int(src.get("retries") or DEFAULT_RETRIES)
    max_bytes = int(src.get("max_bytes") or DEFAULT_MAX_BYTES)
    # 只有默认传输能拿到 http_code 与读取上限; 注入的 transport (测试) 走通用分支
    use_default = transport is None
    transport = transport or _urllib_transport

    t0 = _time.monotonic()
    http_code, attempts, last_exc = None, 0, None
    for attempt in range(max(1, retries)):
        attempts = attempt + 1
        try:
            if use_default:
                text, http_code = _http_get(url, timeout, max_bytes)
            else:
                text = transport(url, timeout)
                http_code = 200
            size = _byte_len(text)
            if size > max_bytes:
                raise FetchError(f"{url}: {size} 字节超过 max_bytes={max_bytes}",
                                 http_code=http_code)
            if not text.strip():
                raise FetchError(f"{url}: 源返回空内容", http_code=http_code)
            html = _looks_like_html(text)
            if html:
                raise FetchError(f"{url}: 返回 HTML 页面而非过滤列表 ({html})",
                                 http_code=http_code)
            return {
                "name": name, "url": url, "text": text, "status": "ok",
                "http_code": http_code, "bytes": size,
                "elapsed_ms": int((_time.monotonic() - t0) * 1000),
                "attempts": attempts, "stale": False, "error": None,
                "critical": bool(src.get("critical")),
            }
        except urllib.error.HTTPError as e:          # 默认传输抛出
            http_code = e.code
            if e.code in _NO_RETRY_STATUS:
                last_exc = FetchError(f"HTTP {e.code} (不重试)", http_code=e.code)
                break
            last_exc = _urllib_status_error(e)
        except HTTPStatusError as e:
            http_code = e.status
            if e.status in _NO_RETRY_STATUS:
                last_exc = FetchError(f"HTTP {e.status} (不重试)", http_code=e.status)
                break
            last_exc = e
        except FetchError as e:
            http_code = e.http_code or http_code
            last_exc = e
            if e.http_code is not None:      # 语义性失败 (超限/空内容/4xx), 重试无意义
                break
        except Exception as e:               # OSError / 超时 / 解码异常
            last_exc = e
        if attempt < retries - 1 and retry_delay > 0:
            _time.sleep(retry_delay * (2 ** attempt))
    return {
        "name": name, "url": url, "text": None, "status": "failed",
        "http_code": http_code, "bytes": 0,
        "elapsed_ms": int((_time.monotonic() - t0) * 1000),
        "attempts": attempts, "stale": False,
        "error": str(last_exc) or "unknown",
        "critical": bool(src.get("critical")),
    }


# ---------------------------------------------------------------------------
# 4. 配置加载: load_sources (config.json / config.yaml)
# ---------------------------------------------------------------------------

def sanitize_url(url: str) -> str:
    """清洗 URL: 自动剥掉首尾空白、反引号、单/双引号 — 防止 Markdown 格式被误写入配置。"""
    if not url:
        return ""
    return url.strip().strip("`").strip("'").strip('"').strip()


def _pick_number(src: dict, key: str, default, *, lo, hi, integer: bool = True):
    """读取源级数值策略位, 做类型与范围校验 (配置写错要早失败, 不能静默忽略)。"""
    raw = src.get(key, None)
    if raw is None:
        return int(default) if integer else float(default)
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ValueError(f"source.{key} 必须是数字: {raw!r}")
    val = int(raw) if integer else float(raw)
    if val < lo or val > hi:
        raise ValueError(f"source.{key} 必须在 {lo}~{hi} 之间, 实际 {val}")
    return val


def _normalize_source(src: dict, url: str) -> dict:
    """把 config 里的一项源补全成完整的源契约 (缺省字段填默认值)。

    新增上游**只需在配置里写 name + url**; timeout / retries / max_bytes /
    critical 都是可选覆盖项, 不写就用全局默认。
    """
    name = src.get("name") or url.rsplit("/", 1)[-1] or url
    critical = src.get("critical", False)
    if not isinstance(critical, bool):
        raise ValueError(f"source.critical 必须是 true/false (源: {name})")
    return {
        "name": name,
        "url": url,
        "critical": critical,
        # 上游已确认的结构性缩水 (如 AdGuard 重构 filter 3): 完整性门禁不告警
        "allow_shrink": bool(src.get("allow_shrink", False)),
        "timeout": _pick_number(src, "timeout", DEFAULT_TIMEOUT,
                                lo=1, hi=300, integer=False),
        "retries": _pick_number(src, "retries", DEFAULT_RETRIES, lo=1, hi=6),
        "max_bytes": _pick_number(src, "max_bytes", DEFAULT_MAX_BYTES,
                                  lo=100_000, hi=128_000_000),
    }


def load_sources(path: str) -> List[dict]:
    """读取配置文件, 返回启用的 sources 列表 (按 URL 去重, 保序)。"""
    import json

    with open(path, "r", encoding="utf-8") as f:
        text = f.read()

    if path.endswith((".yaml", ".yml")):
        try:
            import yaml  # 可选依赖
            data = yaml.safe_load(text)
        except ImportError:
            raise RuntimeError("YAML 配置需要 pyyaml: pip install pyyaml")
    else:
        data = json.loads(text)

    if not isinstance(data, dict):
        raise ValueError("配置文件顶层必须是对象/dict")
    srcs = data.get("sources")
    if not isinstance(srcs, list):
        raise ValueError("config.sources 必须是数组")

    out, seen = [], set()
    for src in srcs:
        if not isinstance(src, dict):
            raise ValueError("config.sources 的每一项必须是对象")
        enabled = src.get("enabled", True)
        if not isinstance(enabled, bool):
            raise ValueError("source.enabled 必须是 true/false, 不能是字符串")
        if not enabled:
            continue
        raw_url = src.get("url", "")
        if not isinstance(raw_url, str):
            raise ValueError("source.url 必须是字符串")
        url = sanitize_url(raw_url)
        if not url.lower().startswith(("http://", "https://")):
            raise ValueError(f"source.url 仅允许 http(s): {url!r}")
        if url != raw_url.strip():
            name = src.get("name") or url.rsplit("/", 1)[-1] or url
            print(f"[config warn] 源 '{name}' 的 URL 含多余字符, 已自动清洗: "
                  f"{raw_url!r} → {url!r}", file=sys.stderr)
        if url in seen:
            continue
        seen.add(url)
        out.append(_normalize_source(src, url))
    if not out:
        raise ValueError("config.sources 没有启用的源")
    return out


def _load_config_data(path: str) -> dict:
    import json

    with open(path, "r", encoding="utf-8") as f:
        text = f.read()
    if path.endswith((".yaml", ".yml")):
        try:
            import yaml
        except ImportError:
            raise RuntimeError("YAML 配置需要 pyyaml")
        data = yaml.safe_load(text) or {}
    else:
        data = json.loads(text)
    if not isinstance(data, dict):
        raise ValueError("配置文件顶层必须是对象/dict")
    return data


def load_extra_rules(path: str) -> List[str]:
    """读取配置的 extra_rules: 本地补充规则 (上游未覆盖的缺口, 自主可控)。"""
    rules = _load_config_data(path).get("extra_rules", [])
    if not isinstance(rules, list):
        raise ValueError("config.extra_rules 必须是数组")
    out = []
    for ln in rules:
        if not isinstance(ln, str):
            raise ValueError("config.extra_rules 的每一项必须是字符串")
        ln = ln.strip()
        if ln and ln not in out:
            out.append(ln)
    return out


# 订阅只能调用客户端内置的 scriptlet, 不能下发任意 JS
SCRIPTLET_MARKERS = ("##+js(", "#%#//scriptlet(")
# scriptlet 前缀的域名可以宽松一些 (仍会挡掉明显畸形值), 但**不能复用**
# _DOMAIN_RE —— 那会覆盖上面的严格域名校验, 让裸 IP / 通配 / 下划线混进
# hosts 与纯域名产物。
_SCRIPTLET_DOMAIN_RE = re.compile(
    r"^[a-z0-9]([a-z0-9.*_-]*[a-z0-9])?(\.[a-z0-9_-]+)+$", re.I)


def _parens_balanced(s: str) -> bool:
    """括号配对检查, 跳过转义字符、引号字符串与字符类内的括号。

    朴素的 count("(") == count(")") 会把参数里含转义括号的合法正则
    (如 `##+js(acs, /a\\(b/)`) 误判成语法错误。
    """
    depth = 0
    quote = ""
    in_class = False
    i = 0
    while i < len(s):
        c = s[i]
        if c == "\\":
            i += 2
            continue
        if quote:
            if c == quote:
                quote = ""
        elif c in "'\"":
            quote = c
        elif in_class:
            if c == "]":
                in_class = False
        elif c == "[":
            in_class = True
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth < 0:
                return False
        i += 1
    return depth == 0 and not quote and not in_class


def load_scriptlet_rules(path: str) -> List[str]:
    """读取自研 scriptlet 文件 (config 的 scriptlet_file)。

    每行必须是 `<域名>` + `##+js(...)` / `#%#//scriptlet(...)`, 只允许调用
    客户端内置 scriptlet。无域名的通用 scriptlet 会报错 —— 这是本项目的
    策略 (uBO 官方允许 `##+js(...)`), 用于避免全局误伤。语法错误直接抛
    ValueError —— 带病规则会被客户端忽略 (等于没写), 必须在合并之前拦住。
    """
    if not path or not os.path.exists(path):
        return []
    out: List[str] = []
    with open(path, "r", encoding="utf-8") as f:
        for lineno, raw in enumerate(f, 1):
            ln = raw.strip()
            # 无域名的通用 scriptlet: uBO 允许, 但本项目只接收域名级规则;
            # 明确报错, 不要静默当成注释跳过。
            if ln.startswith(("#%#//scriptlet(", "##+js")):
                raise ValueError(
                    f"{path}:{lineno} 缺少域名 (本项目要求 <域名>##+js(...)): {ln!r}")
            if not ln or ln.startswith("!") or ln.startswith("#"):
                continue
            marker = next((m for m in SCRIPTLET_MARKERS if m in ln), None)
            if marker is None:
                raise ValueError(f"{path}:{lineno} 不是 scriptlet 规则: {ln!r}")
            domain = ln.split(marker, 1)[0].strip()
            if not _SCRIPTLET_DOMAIN_RE.match(domain):
                raise ValueError(f"{path}:{lineno} 域名不合法: {domain!r}")
            if not _parens_balanced(ln):
                raise ValueError(f"{path}:{lineno} 括号不配对: {ln!r}")
            # 名称允许带引号写法: #%#//scriptlet('name', ...)
            if not re.search(re.escape(marker) + r"\s*['\"]?[a-z0-9-]+", ln, re.I):
                raise ValueError(f"{path}:{lineno} 缺少 scriptlet 名称: {ln!r}")
            if ln not in out:
                out.append(ln)
    return out


def load_scriptlet_file(config_path: str) -> List[str]:
    """按 config.scriptlet_file 读取, 路径相对配置文件所在目录。"""
    data = _load_config_data(config_path)
    rel = str(data.get("scriptlet_file") or "").strip()
    if not rel:
        return []
    base = os.path.dirname(os.path.abspath(config_path))
    candidate = os.path.abspath(os.path.join(base, rel))
    try:
        inside = os.path.commonpath([base, candidate]) == base
    except ValueError:                       # Windows 跨盘符: 必然在目录外
        inside = False
    if not inside:
        raise ValueError(f"config.scriptlet_file 必须是配置目录内的相对路径: {rel!r}")
    return load_scriptlet_rules(candidate)


