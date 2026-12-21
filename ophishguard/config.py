

from __future__ import annotations
from .deps import Any, Dict, Path, json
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

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if _CONFIG_FILE.exists():
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k, v in data.items():
                    if k not in cfg:
                        continue
                    if isinstance(cfg[k], bool):
                        if isinstance(v, bool):
                            cfg[k] = v
                    elif isinstance(cfg[k], (int, float)) and isinstance(v, (int, float)) \
                            and not isinstance(v, bool):
                        cfg[k] = type(cfg[k])(v)
                    elif isinstance(v, type(cfg[k])):
                        cfg[k] = v
    except (OSError, ValueError):
        pass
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
