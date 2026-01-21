
"""Configuration settings for the Grype Vulnerability Viewer."""
import os
from pathlib import Path

# Page configuration
PAGE_TITLE = "Grype 脆弱性ビューア"
PAGE_LAYOUT = "wide"

# Directory paths
JSON_DIR = Path(os.getenv("JSON_DIR", r"\\128.1.115.41\temp\SEQ\JSON"))
CSV_DIR = Path(os.getenv("CSV_DIR", r"\\128.1.115.41\temp\SEQ\CSV"))

# Choices for responses and statuses
RESPONSE_CHOICES = [
    "",
    "パッチ適用",
    "バージョンアップ",
    "設定変更",
    "無効化",
    "レジストリ変更",
    "例外（容認）",
    "その他",
]
STATUS_CHOICES = ["", "未対応", "対応中", "完了", "保留"]

# Severity levels
SEVERITY_LEVELS = ["", "Critical", "High", "Medium", "Low", "Negligible", "Unknown"]

# 色設定（RGBタプル）
SEVERITY_COLOR_RGB = {
    "Critical": (230, 184, 183),
    "High": (252, 213, 180),
    "Medium": (216, 228, 188),
    "Low": (183, 222, 232),
}
ROW_COMPLETE_GRAY_RGB = (217, 217, 217)

# Logging configuration
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
LOG_FORMAT = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
