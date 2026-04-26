# ebpfproxy

`ebpfproxy` は cgroup eBPF を使って TCP `connect()` をローカルリレーへ透過的にリダイレクトし、元の宛先へ中継するプロキシです。

## 設計詳細

### 全体構成

- eBPF プログラム（`cgroup/connect4`, `cgroup/connect6`, `cgroup/sock_ops`）が対象通信を選別してリダイレクト
- Rust ユーザー空間プロセスがローカル待受し、eBPF マップから元宛先を復元して upstream へ接続
- `tokio::io::copy_bidirectional` でクライアント-上流間を双方向中継

### データフロー

1. アプリが TCP `connect()` を発行
2. `cgroup/connect{4,6}` が以下を満たす場合のみ書き換え
   - `target_ports` にポートが含まれる
   - 除外 CIDR（`exclude4`/`exclude6`）に該当しない
   - 明示プロキシ例外（`explicit4`/`explicit6`）に該当しない
3. 元宛先を `cookie_orig` に保存し、宛先を `listen`（ローカルリレー）へ変更
4. `cgroup/sock_ops` が接続確立時に `cookie_orig` から `(client_ip, client_port) -> orig_dst` の `tuple*_orig` へ昇格
5. ユーザー空間の `accept()` 後、`peer` をキーに `tuple*_orig` から元宛先を取得
6. 上流へ接続し、以後はバイトストリームを中継

### 主要モジュール

- `ebpfproxy/bpf/redirect.bpf.c`
  - eBPF 本体。リダイレクト判定、元宛先保持、tuple マップ管理を担当
- `ebpfproxy/src/bpf.rs`
  - BPF オブジェクトのロード/アタッチ
  - 設定値を map へ投入（`cfg_map`, `exclude*`, `explicit*`）
  - `tuple*_orig` の参照/削除 API
- `ebpfproxy/src/config.rs`
  - YAML 設定ロード
  - 除外 CIDR と明示プロキシ例外のパース
- `ebpfproxy/src/main.rs`
  - アプリ起動、設定読込、BPF attach、TCP リレーのセッション処理

## 設定ファイル

デフォルト設定ファイル名は `ebpfproxy.yaml`（`--config` で変更可）です。

```yaml
listen:
  addr: "127.0.0.1"
  port: 8443

cgroup_path: "/sys/fs/cgroup"

target_ports: [80, 443]

exclusions:
  use_builtin_private: true
  use_builtin_local: true
  extra_cidrs: []

# host:port / ip:port / ip(ポート任意) を指定可能
explicit_proxies: []
```

### 補足

- `target_ports` は最大 16 エントリ（eBPF 側固定配列）
- `listen` が IPv6 の場合、この実装では IPv4-mapped IPv6 または IPv4 listen を想定
- `explicit_proxies` は「すでに明示プロキシとして扱う宛先」をバイパスする用途

## ビルド方法

### 前提

- Linux（cgroup eBPF が利用可能なカーネル）
- Rust toolchain（stable）
- `clang`（BPF ターゲットでコンパイル可能）
  - e.g.) sudo apt install build-essential libbpf-dev clang llvm linux-tools-generic pkg-config
- 実行時は root 権限推奨（cgroup attach のため）

### 手順

```bash
# ワークスペース直下で実行
cargo build -p ebpfproxy --release
```

`build.rs` が `ebpfproxy/bpf/redirect.bpf.c` を `clang -target bpf` でコンパイルし、生成物をアプリに埋め込みます。

## 実行方法

1. 設定ファイルを作成（例: `ebpfproxy.yaml`）
2. root 権限で起動

```bash
sudo RUST_LOG=info ./target/release/ebpfproxy --config ./ebpfproxy.yaml
```

起動後、指定 `listen` でリレー待受し、対象ポートの `connect()` が透過的にリダイレクトされます。

## 動作確認の最小例

- `target_ports: [80, 443]` のまま起動
- 別プロセスから `curl http://example.com` などを実行
- ログに `relay` が出力され、`upstream_addr` が元宛先になっていることを確認

## トラブルシュート

- `missing orig tuple ...`
  - `cgroup/sock_ops` の attach 失敗、またはカーネル/権限要件未充足の可能性
- `open cgroup path ...` エラー
  - `cgroup_path` が誤っている、または権限不足
- BPF コンパイル失敗
  - `clang` と BPF ターゲットサポートを確認
