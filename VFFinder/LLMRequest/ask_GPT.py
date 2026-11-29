"""Thay the VFFinder/LLMRequest/ask_GPT.py (v2): goi Gemini, co CACHE tren dia va GIAN NHIP theo hang muc.
Giu NGUYEN ten ham query_chat_gpt(message)->str.

Bien moi truong:
  VFF_LLM_MODEL  (mac dinh gemini-3.5-flash-lite)
  VFF_LLM_CACHE  (duong dan file cache .jsonl)
  VFF_LLM_RPM    so lenh goi toi da moi phut (mac dinh 10; goi mien phi cua model nay: 15/phut)
Khi gap loi 429, tu doc 'retry in Ns' trong thong bao va cho dung ngan do; neu het han muc THEO NGAY thi dung han.
"""
import hashlib, json, os, pathlib, re, time
from google import genai
from google.genai import types

MODEL = os.environ.get("VFF_LLM_MODEL", "gemini-3.5-flash-lite")
CACHE_PATH = pathlib.Path(os.environ.get("VFF_LLM_CACHE", "llm_cache.jsonl"))
RPM = float(os.environ.get("VFF_LLM_RPM", "10"))
_MIN_GAP = 60.0 / RPM if RPM > 0 else 0.0
_client = None
_cache = None
_last_call = 0.0


def _get_client():
    global _client
    if _client is None:
        key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
        if not key:
            raise RuntimeError("Chua dat GEMINI_API_KEY")
        _client = genai.Client(api_key=key)
    return _client


def _load_cache():
    global _cache
    if _cache is None:
        _cache = {}
        if CACHE_PATH.exists():
            for line in CACHE_PATH.read_text(encoding="utf-8").splitlines():
                try:
                    d = json.loads(line)
                    _cache[d["k"]] = d["v"]
                except Exception:
                    pass
    return _cache


def _key(message):
    return hashlib.sha256((MODEL + "\x00" + message).encode("utf-8")).hexdigest()


def _throttle():
    """Dam bao khoang cach toi thieu giua hai lan goi API THAT (cache hit khong bi tinh)."""
    global _last_call
    wait = _MIN_GAP - (time.monotonic() - _last_call)
    if wait > 0:
        time.sleep(wait)
    _last_call = time.monotonic()


def _retry_delay(msg):
    m = re.search(r"retry in ([\d.]+)\s*s", msg, re.I) or re.search(r"retryDelay['\"]?\s*:\s*['\"]?(\d+)s", msg)
    return float(m.group(1)) if m else None


def query_chat_gpt(message: str, max_retries: int = 6, base_delay: float = 2.0) -> str:
    cache = _load_cache()
    k = _key(message)
    if k in cache:
        return cache[k]
    cfg = types.GenerateContentConfig(temperature=0, system_instruction="You are a helpful assistant.")
    last = None
    for i in range(max_retries):
        _throttle()
        try:
            r = _get_client().models.generate_content(model=MODEL, contents=message, config=cfg)
            text = (r.text or "").strip()
            if not text:
                raise RuntimeError("Phan hoi rong")
            cache[k] = text
            with CACHE_PATH.open("a", encoding="utf-8") as f:
                f.write(json.dumps({"k": k, "v": text}, ensure_ascii=False) + "\n")
            return text
        except Exception as e:
            last = e
            msg = str(e)
            if "PerDay" in msg:                         # het han muc THEO NGAY: cho them cung vo ich
                raise RuntimeError("Het han muc API THEO NGAY. Chay lai sau (cache giu nguyen tien do). Chi tiet: " + msg[:200])
            delay = _retry_delay(msg)
            delay = (delay + 2.0) if delay is not None else base_delay * (2 ** i)
            time.sleep(delay)
    raise RuntimeError(f"Gemini that bai sau {max_retries} lan: {last}")


def query_chat_gpt_api_key(message, api_key=None):   # tuong thich ham cu
    return query_chat_gpt(message)
