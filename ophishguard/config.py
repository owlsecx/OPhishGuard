

from __future__ import annotations
from .deps import Any, Dict, List, Path, json
from .ui import err

# ═══════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════

_APP_DIR     = Path.home() / "OPhishGuard"
_CONFIG_FILE = _APP_DIR / "config.json"

_DEFAULT_CONFIG: Dict[str, Any] = {
    "save_dir":            str(_APP_DIR),
    "clipboard":           True,
    "suspicious_at":       25,
    "phish_at":            55,
    "max_eml_mb":          50,
    "max_urls":            500,
    "max_body_chars":      2_000_000,
    "show_benign_signals": True,
    "stale_days":          30,
    "future_minutes":      15,
    "hop_delay_minutes":   60,
    "trusted_domains":     [],
    "extra_brands":        [],
    "recursive_dir":       True,
}

CONFIG_PROBLEMS: List[str] = []

def _usable(old: Any, new: Any) -> bool:
    if isinstance(old, bool) or isinstance(new, bool):
        return type(old) is type(new)
    if isinstance(old, int):
        return isinstance(new, int) and new >= 0
    if isinstance(old, list):
        return isinstance(new, list) and all(isinstance(x, str) for x in new)
    return isinstance(new, str) and bool(new)

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if _CONFIG_FILE.exists():
            data = json.loads(_CONFIG_FILE.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError("an object with settings is expected")
            for k, v in data.items():
                if k not in cfg:
                    CONFIG_PROBLEMS.append(f"unknown setting: {k}")
                elif not _usable(cfg[k], v):
                    CONFIG_PROBLEMS.append(f"{k}: {v!r} cannot be used, {cfg[k]!r} is")
                else:
                    cfg[k] = v
            if not 0 < cfg["suspicious_at"] < cfg["phish_at"] <= 100:
                CONFIG_PROBLEMS.append("suspicious_at must lie below phish_at, both from 1 to 100: 25 and 55 are used")
                cfg["suspicious_at"], cfg["phish_at"] = 25, 55
    except (OSError, ValueError) as e:
        CONFIG_PROBLEMS.append(f"{_CONFIG_FILE} not read, defaults are used: {e}")
    return cfg

def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except OSError as e:
        err(f"Could not save config: {e}")
        return False

CONFIG: Dict[str, Any] = load_config()
