# Windows Defender 隔離ファイル復元ツール

![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg) ![Python](https://img.shields.io/badge/Python-3.7+-blue.svg) ![Platform](https://img.shields.io/badge/Platform-Windows-blue.svg) ![Release](https://img.shields.io/github/v/release/ana464646/restore_file)

**言語:** 日本語 | [English](README.md)

Windows Defender に隔離されたファイルを復元するツールです。従来形式と Windows 11 の新しい隔離形式の両方に対応します。

## 機能

- Windows Defender が隔離したファイルの復元
- 従来形式と Windows 11 形式の両対応
- 複数の場所から隔離ファイルを自動検索
- レジストリからの隔離場所の検出
- RC4 暗号化 / XPRESS 圧縮ファイルの処理
- 保護された場所にアクセスするための権限昇格
- 詳細なエラーメッセージとデバッグ情報

## 必要要件

- Windows 10/11
- Python 3.6 以降
- 管理者権限
- 依存パッケージ: `pip install -r requirements.txt`

## 使い方

管理者権限で実行します。

```
python restore_file.py C:\
```

オプション:
- `-d, --dump`: 隔離ファイルをすべて TAR アーカイブ（quarantine.tar）に書き出す

## 動作の流れ

1. 管理者権限を確認
2. 既定の Defender パス・レジストリ指定の場所・過去のスキャン場所から隔離ファイルを検索
3. シグネチャで隔離ファイルを判別
4. 内容を復号／展開
5. 元のデータでファイルを復元
6. `restored_files` フォルダに保存

## セキュリティ上の注意

- 復元したファイルは使用前に必ずウイルススキャンをかけてください。
- 不明なファイルの復元は慎重に行ってください。
- 保護されたシステム領域へのアクセスには管理者権限が必要です。

## クレジット

Nikola Knežević (2021) の成果に基づいています。
参考: https://github.com/ernw/quarantine-formats

## ライセンス

MIT（詳細は LICENSE を参照）。
