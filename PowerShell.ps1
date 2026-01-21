
# 1) 作業フォルダへ移動
cd C:\grype-viewer

# 2) 仮想環境の作成（できていればスキップ可）
python -m venv .venv

# 3) PowerShellでアクティベート
.venv\Scripts\activate

# 依存インストール
pip install -r requirements.txt
# requirements.txt が無ければ
# pip install streamlit

# アプリ起動
streamlit run app.py --server.port 8501
# streamlit run app.py --server.address 0.0.0.0 --server.port 8501
