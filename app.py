
"""Grype Vulnerability Viewer - Grypeの脆弱性データを管理するStreamlitアプリ。"""
import json
import logging
import re
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional, Tuple, Union

import pandas as pd
import streamlit as st
from dotenv import load_dotenv

# ▼ 変更：PatternFill を使用
from openpyxl.styles import Font, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl import Workbook

from config import (
    CSV_DIR,
    JSON_DIR,
    LOG_FORMAT,
    LOG_LEVEL,
    PAGE_LAYOUT,
    PAGE_TITLE,
    RESPONSE_CHOICES,
    SEVERITY_LEVELS,
    STATUS_CHOICES,
    # ▼ 追加インポート
    SEVERITY_COLOR_RGB,
    ROW_COMPLETE_GRAY_RGB,
)

# 環境変数をロード
load_dotenv()

# ログ設定
logging.basicConfig(level=LOG_LEVEL, format=LOG_FORMAT)
logger = logging.getLogger(__name__)

# ページ設定
st.set_page_config(page_title=PAGE_TITLE, layout=PAGE_LAYOUT)
st.markdown("", unsafe_allow_html=True)

# ディレクトリチェック（既存）
if not JSON_DIR.exists():
    st.error(f"JSONディレクトリが見つかりません: {JSON_DIR}")
    logger.error(f"JSON directory not found: {JSON_DIR}")
    st.stop()
if not CSV_DIR.exists():
    st.error(f"CSVディレクトリが見つかりません: {CSV_DIR}")
    logger.error(f"CSV directory not found: {CSV_DIR}")
    st.stop()

st.title("[SBOM Grype] 脆弱性ビューア")
st.caption("Grype の JSON を読み込み、対応方針/状況/メモを CSV（共有フォルダ）で管理します。")

def open_in_explorer(path: Path) -> Tuple[bool, Optional[str]]:
    """指定したパスでWindowsエクスプローラを開く。"""
    try:
        subprocess.Popen(["cmd", "/c", "start", "", str(path)], shell=False)
        logger.info(f"エクスプローラを開きました: {path}")
        return True, None
    except Exception as e:
        logger.error(f"エクスプローラ起動エラー: {e}")
        return False, str(e)

def parse_server_and_source(file_path: Path) -> Tuple[str, str]:
    """ファイル名からサーバー名とソースタグを解析。"""
    stem = file_path.stem
    match = re.match(r"^grype_(.+?)_\d{8}_\d{4}$", stem, flags=re.IGNORECASE)
    server = match.group(1) if match else stem
    return server, stem

def parse_vulnerability_record(match: Dict) -> Dict:
    """Grype JSONの単一脆弱性レコードを解析。"""
    vuln = match.get("vulnerability", {})
    artifact = match.get("artifact", {})

    vid = vuln.get("id", "")
    severity = (vuln.get("severity", "Unknown")).title()
    description = vuln.get("description", "")

    # CVSS: 最大baseScoreを代表値に
    cvss = None
    for metric in vuln.get("cvss", []):
        score = metric.get("metrics", {}).get("baseScore")
        if isinstance(score, (int, float)):
            cvss = max(cvss or 0, score)

    # 参照URL
    urls = vuln.get("urls", [])
    refs_str = "\n".join(urls) if isinstance(urls, list) else str(urls)

    # EPSS: 最大値を代表値に
    epss = None
    for e in vuln.get("epss", []):
        try:
            val = float(e.get("epss"))
            epss = max(epss or 0.0, val)
        except (ValueError, TypeError):
            pass

    pkg_name = artifact.get("name", "")
    pkg_ver = artifact.get("version", "")
    file_path = ""
    locations = artifact.get("locations", [])
    if locations and isinstance(locations, list):
        file_path = locations[0].get("path", "")

    # Fix情報
    fix = vuln.get("fix", {})
    fix_state = fix.get("state", "")
    fixed_versions = fix.get("versions", [])
    fixed_versions_str = ", ".join(fixed_versions)
    suggested_fix = ""
    for md in match.get("matchDetails", []):
        suggested_fix = md.get("fix", {}).get("suggestedVersion", "") or suggested_fix

    return {
        "id": vid,
        "severity": severity,
        "cvss": cvss,
        "package": pkg_name,
        "package_version": pkg_ver,
        "file_path": file_path,
        "description": description,
        "references": refs_str,
        "epss": epss,
        "fix_state": fix_state,
        "fixed_versions": fixed_versions_str,
        "suggested_fix": suggested_fix,
    }

def parse_cyclonedx_record(vuln: Dict) -> Dict:
    """CycloneDX JSONの単一脆弱性レコードを解析。"""
    vid = vuln.get("id", "")
    severity = (vuln.get("severity", "Unknown")).title()
    description = vuln.get("description", "")

    cvss = None
    for metric in vuln.get("cvss", []):
        score = metric.get("metrics", {}).get("baseScore")
        if isinstance(score, (int, float)):
            cvss = max(cvss or 0, score)

    urls = vuln.get("urls", [])
    refs_str = "\n".join(urls) if isinstance(urls, list) else str(urls)

    return {
        "id": vid,
        "severity": severity,
        "cvss": cvss,
        "package": "",
        "package_version": "",
        "file_path": "",
        "description": description,
        "references": refs_str,
        "epss": None,
        "fix_state": "",
        "fixed_versions": "",
        "suggested_fix": "",
    }

def load_grype_json(file_path: Union[str, Path]) -> pd.DataFrame:
    """Grype/CycloneDX を DataFrame 化。"""
    try:
        with open(file_path, "r", encoding="utf-8") as fp:
            data = json.load(fp)
    except (FileNotFoundError, json.JSONDecodeError, UnicodeDecodeError) as e:
        logger.error(f"JSON読み込みエラー {file_path}: {e}")
        st.error(f"JSON読み込みエラー: {e}")
        return pd.DataFrame()

    records = []
    if isinstance(data, dict) and "matches" in data:
        # Grype標準形式
        for match in data.get("matches", []):
            records.append(parse_vulnerability_record(match))
    elif isinstance(data, dict) and "vulnerabilities" in data:
        # CycloneDX形式
        for vuln in data.get("vulnerabilities", []):
            records.append(parse_cyclonedx_record(vuln))

    df = pd.DataFrame.from_records(records)

    required_cols = [
        "id", "severity", "cvss", "package", "package_version",
        "file_path", "description", "references", "epss",
        "fix_state", "fixed_versions", "suggested_fix"
    ]
    for col in required_cols:
        if col not in df.columns:
            df[col] = ""

    # 重複排除
    df = df.drop_duplicates(subset=["id", "package", "file_path"]).reset_index(drop=True)
    return df

def load_all_vulnerabilities() -> pd.DataFrame:
    """JSON_DIR内の全JSONを結合。"""
    frames = []
    json_files = sorted(JSON_DIR.glob("*.json"))
    for file_path in json_files:
        df = load_grype_json(file_path)
        if df.empty:
            continue
        server, source_tag = parse_server_and_source(file_path)
        df["server"] = server
        df["source_tag"] = source_tag
        df["json_path"] = str(file_path)
        frames.append(df)
    return pd.concat(frames, ignore_index=True) if frames else pd.DataFrame()

def response_csv_path(source_tag: str) -> Path:
    return CSV_DIR / f"responses_{source_tag}.csv"

def load_existing_responses_all(source_tags: List[str]) -> pd.DataFrame:
    frames = []
    for tag in sorted(set(source_tags)):
        csv_path = response_csv_path(tag)
        if csv_path.exists():
            try:
                df = pd.read_csv(csv_path, encoding="utf-8")
            except UnicodeDecodeError:
                df = pd.read_csv(csv_path, encoding="cp932")
            df["source_tag"] = tag
            frames.append(df)
    if not frames:
        return pd.DataFrame(columns=[
            "id", "package", "package_version",
            "file_path", "response", "status", "memo", "source_tag"
        ])
    return pd.concat(frames, ignore_index=True)

def merge_with_responses_multi(vuln_df: pd.DataFrame, resp_df_all: pd.DataFrame) -> pd.DataFrame:
    merged = vuln_df.copy()
    for col in ["response", "status", "memo"]:
        if col not in merged.columns:
            merged[col] = ""
    if resp_df_all is None or resp_df_all.empty:
        return merged

    if {"package_version", "file_path"}.issubset(resp_df_all.columns):
        new_df = resp_df_all.dropna(subset=["id", "package"]).copy()
        merged = merged.merge(
            new_df[
                ["id", "package", "package_version",
                 "file_path", "response", "status", "memo", "source_tag"]
            ],
            how="left",
            on=["id", "package", "package_version", "file_path", "source_tag"],
            suffixes=("", "_y")
        )
        for col in ["response", "status", "memo"]:
            if f"{col}_y" in merged.columns:
                merged[col] = merged[f"{col}_y"].fillna(merged[col])
                merged.drop(columns=[f"{col}_y"], inplace=True)
    return merged

# ▼ 追加：RGB→ARGB(hex) 変換（openpyxl用）
def rgb_to_argb(rgb: Tuple[int, int, int]) -> str:
    r, g, b = rgb
    return f"FF{r:02X}{g:02X}{b:02X}"


def export_to_excel_styled(df: pd.DataFrame, columns: List[str], output_path: Path) -> None:
    """DataFrameをスタイル付きExcelへエクスポート（色付け＋フィルタ＋枠固定＋フォント Meiryo UI＋ヘッダー背景色）。"""
    wb = Workbook()
    ws = wb.active

    # フォント
    header_font = Font(name="Meiryo UI", bold=True)
    body_font = Font(name="Meiryo UI")

    # ヘッダー背景色（221,217,196）
    header_fill = PatternFill(
        fill_type="solid",
        fgColor=rgb_to_argb((221, 217, 196))
    )

    # ヘッダー書き込み
    for col_num, col_name in enumerate(columns, 1):
        cell = ws.cell(row=1, column=col_num, value=col_name)
        cell.font = header_font
        cell.fill = header_fill

    # データ
    for row_num, (_, row) in enumerate(df[columns].iterrows(), 2):
        for col_num, col_name in enumerate(columns, 1):
            cell = ws.cell(row=row_num, column=col_num, value=row[col_name])
            cell.font = body_font

    # 列幅調整
    for col_num, col_name in enumerate(columns, 1):
        column_letter = get_column_letter(col_num)
        max_length = max(len(str(col_name)), df[col_name].astype(str).map(len).max())
        ws.column_dimensions[column_letter].width = min(max_length + 2, 50)

    # 色付け（重大度 & 完了行）
    col_index = {name: idx for idx, name in enumerate(columns, 1)}
    sev_col = col_index.get("severity")
    status_col = col_index.get("status")

    sev_fill_map = {
        key: PatternFill(fill_type="solid", fgColor=rgb_to_argb(rgb))
        for key, rgb in SEVERITY_COLOR_RGB.items()
    }
    done_fill = PatternFill(fill_type="solid", fgColor=rgb_to_argb(ROW_COMPLETE_GRAY_RGB))

    max_row = ws.max_row
    max_col = ws.max_column

    # ① 重大度セルの色
    if sev_col:
        for r in range(2, max_row + 1):
            key = str(ws.cell(row=r, column=sev_col).value).title()
            fill = sev_fill_map.get(key)
            if fill:
                ws.cell(row=r, column=sev_col).fill = fill

    # ② 完了行グレー上書き（優先）
    if status_col:
        for r in range(2, max_row + 1):
            if str(ws.cell(row=r, column=status_col).value) == "完了":
                for c in range(1, max_col + 1):
                    ws.cell(row=r, column=c).fill = done_fill

    # オートフィルタ
    ws.auto_filter.ref = ws.dimensions

    # ウィンドウ枠固定
    ws.freeze_panes = "A2"

    wb.save(output_path)


# ====== 以下、画面UI（既存＋プレビュー追加） ======

# Load data
vuln_df = load_all_vulnerabilities()
if vuln_df is None or vuln_df.empty:
    st.info("JSONフォルダ内に読み込めるファイルが見つかりません。JSON を配置して［更新］してください。")
    st.stop()

# Merge with existing responses
resp_all = load_existing_responses_all(
    vuln_df["source_tag"].unique().tolist()
)
df = merge_with_responses_multi(vuln_df, resp_all)

# Filter panel
with st.expander("フィルター", expanded=True):
    col1, col2, col3 = st.columns(3)
    with col1:
        sev = st.selectbox("重大度（単一選択）", SEVERITY_LEVELS, index=0)
    with col2:
        cve_query = st.text_input("ID（CVE/GHSA等）部分一致", value="")
    with col3:
        pkg_query = st.text_input("パッケージ名 部分一致", value="")

    col4, col5, col6 = st.columns(3)
    with col4:
        only_not_started = st.checkbox("未対応のみ", value=False)
    with col5:
        only_done = st.checkbox("完了のみ", value=False)
    with col6:
        only_crit_high = st.checkbox("Critical/High のみ", value=False)

    show_detail_cols = st.checkbox(
        "詳細列（説明・参照URL・入力ファイル・ソース）を表示",
        value=False
    )

    f = df.copy()
    if sev:
        f = f[f["severity"].str.lower() == sev.lower()]
    if cve_query:
        f = f[f["id"].str.contains(cve_query, case=False, na=False)]
    if pkg_query:
        f = f[f["package"].str.contains(pkg_query, case=False, na=False)]
    if only_crit_high:
        f = f[f["severity"].isin(["Critical", "High"])]
    if only_not_started or only_done:
        conditions = []
        if only_not_started:
            conditions.append(f["status"] == "未対応")
        if only_done:
            conditions.append(f["status"] == "完了")
        if conditions:
            mask = conditions[0]
            for cond in conditions[1:]:
                mask &= cond
            f = f[mask]

    st.caption(f"表示件数: {len(f)} / 総件数: {len(df)}")

# Define visible columns
base_cols = [
    "server", "id", "severity", "cvss",
    "package", "package_version",
    "file_path", "response", "status", "memo"
]
detail_cols = ["description", "references", "json_path", "source_tag"]
visible_cols = base_cols + (detail_cols if show_detail_cols else [])

# Ensure columns exist
for col in base_cols + detail_cols:
    if col not in f.columns:
        f[col] = ""

# Column configuration for data_editor
column_config = {
    "server": st.column_config.TextColumn("サーバー", width=100),
    "id": st.column_config.TextColumn("ID", width=130),
    "severity": st.column_config.TextColumn("重大度", width=90),
    "cvss": st.column_config.NumberColumn("CVSS", step=0.1, width=80),
    "package": st.column_config.TextColumn("パッケージ", width=160),
    "package_version": st.column_config.TextColumn("バージョン", width=120),
    "file_path": st.column_config.TextColumn("パス", width=320),
    "response": st.column_config.SelectboxColumn("対応方針", options=RESPONSE_CHOICES, width=120),
    "status": st.column_config.SelectboxColumn("状況", options=STATUS_CHOICES, width=100),
    "memo": st.column_config.TextColumn("メモ", width=220),
    "description": st.column_config.TextColumn("説明", width=420),
    "references": st.column_config.TextColumn("参照URL", width=420),
    "json_path": st.column_config.TextColumn("入力ファイル（UNC）", width=380),
    "source_tag": st.column_config.TextColumn("ソース", width=160),
}

st.subheader("脆弱性一覧")
st.write("右側の列で対応方針・状況・メモを編集できます。")

# Data editor (編集用)
edited_result = st.data_editor(
    f[visible_cols],
    hide_index=True,
    use_container_width=True,
    column_config=column_config,
    height=600
)
edited = edited_result

# Sidebar operations（既存）
st.sidebar.header("操作パネル")

with st.sidebar.expander("① 入力ファイル", expanded=False):
    col_open1, col_open2 = st.columns(2)
    with col_open1:
        if st.button("JSON", use_container_width=True, key="sb_btn_open_json_folder"):
            ok, err = open_in_explorer(JSON_DIR)
            if not ok:
                st.sidebar.error(f"起動エラー: {err}")
    with col_open2:
        if st.button("CSV", use_container_width=True, key="sb_btn_open_csv_folder"):
            ok, err = open_in_explorer(CSV_DIR)
            if not ok:
                st.sidebar.error(f"起動エラー: {err}")
    st.caption("パス（コピー用）")
    st.code(str(JSON_DIR))
    st.code(str(CSV_DIR))

with st.sidebar.expander("② 更新 / 再読み込み", expanded=False):
    st.write("JSON を追加・差し替えたら再読み込みしてください。")
    if st.button("更新 / 再読み込み", use_container_width=True, key="sb_btn_reload"):
        st.experimental_rerun()

with st.sidebar.expander("③ 保存", expanded=True):
    edited_full = edited.copy()
    required_for_save = [
        "id", "package", "package_version",
        "file_path", "response", "status", "memo", "source_tag"
    ]
    for col in required_for_save:
        if col not in edited_full.columns:
            if col in f.columns:
                edited_full[col] = f.loc[edited.index, col].values
            else:
                edited_full[col] = ""
    if "package_version" in f.columns:
        edited_full["package_version"] = f.loc[edited.index, "package_version"].values

    st.write("共有フォルダ（CSV）に source_tag 単位で保存します。")

    def save_responses_multi(df_editable: pd.DataFrame) -> None:
        need = ["id", "package", "package_version", "file_path",
                "response", "status", "memo", "source_tag"]
        for col in need:
            if col not in df_editable.columns:
                df_editable[col] = ""
        subset = df_editable[need].dropna(subset=["id"])
        for tag, grp in subset.groupby("source_tag"):
            out = (
                grp[["id", "package", "package_version", "file_path",
                     "response", "status", "memo"]]
                .drop_duplicates(subset=["id", "package", "package_version", "file_path"])
            )
            out.to_csv(response_csv_path(tag), index=False, encoding="utf-8-sig")

    if st.button("CSVに保存", type="primary", use_container_width=True, key="sb_btn_save_csv"):
        save_responses_multi(edited_full[required_for_save])
        st.success("保存しました（CSVフォルダに source_tag ごとに出力）", icon="✅")
        st.rerun()

with st.sidebar.expander("④ エクスポート", expanded=False):
    edited_for_export = edited.copy()
    for col in visible_cols:
        if col not in edited_for_export.columns and col in f.columns:
            edited_for_export[col] = f.loc[edited.index, col].values

    if st.button("CSVダウンロード（表示列）", use_container_width=True, key="sb_btn_prep_csv_dl"):
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        file_name = f"responses_view_{ts}.csv"
        st.download_button(
            label="このボタンでダウンロード",
            data=edited_for_export[visible_cols].to_csv(index=False).encode("utf-8-sig"),
            file_name=file_name,
            mime="text/csv",
            key="sb_dl_csv",
            use_container_width=True
        )

    if st.button("Excelダウンロード（xlsx／表示列）", use_container_width=True, key="sb_btn_prep_xlsx_dl"):
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")  # ← 書式微修正
        xlsx_name = f"grype_export_view_{ts}.xlsx"
        tmp_path = Path(f"./{xlsx_name}")
        try:
            export_to_excel_styled(edited_for_export, visible_cols, tmp_path)
            with open(tmp_path, "rb") as fbin:
                st.download_button(
                    label="このボタンでダウンロード",
                    data=fbin.read(),
                    file_name=xlsx_name,
                    mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    key="sb_dl_xlsx",
                    use_container_width=True
                )
        finally:
            try:
                tmp_path.unlink(missing_ok=True)
            except Exception:
                pass

st.caption("※ ブラウザ設定により file:// リンクが無効な場合は、『入力ファイル（UNC）』をコピーしてエクスプローラに貼り付けてください。")
