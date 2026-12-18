[English](README.md) · [한국어](README.ko.md) · [日本語](README.ja.md) · [简体中文](README.zh-CN.md)

# dnsbench — いまいる場所で最速の DNS リゾルバを見つける

ページの読み込みはいつも DNS 検索から始まります。しかしネット上の「最速 DNS」ランキングは、他人のネットワークで測った結果です。dnsbench は **あなたの** ネットワークから測ります。有名な公開リゾルバと現在のシステムリゾルバに実在の人気ドメインを問い合わせ、キャッシュ済みと未キャッシュの検索を分けて順位を付け、その推奨がどの程度確かかも示します。打ち間違えたドメインを広告ページへこっそり誘導するリゾルバを見つけ、DNSSEC を検証しているリゾルバも表示します。DNS 実装を内蔵した小さな単一バイナリなので、`dig` もランタイムも不要です。

## キラー機能

- **正直な推奨付きのランキング。** キャッシュ済み・未キャッシュ検索の中央値レイテンシでスコアを付け、失敗とタイムアウトにはペナルティを与えます。推奨には信頼度(high / medium / low)が付き、上位 2 つの差が誤差の範囲なら、そう伝えます。0.3 ms のためにプロバイダを替える必要はありません。`--json` でスクリプト用の全数値を出力できます。
- **NXDOMAIN ハイジャック検査と DNSSEC 報告。** 存在しえないランダムな名前には NXDOMAIN が返るべきです。そこにアドレスを返すリゾルバは `REDIRECT` と表示され、推奨されることはありません。すべての応答の AD ビットを記録するので、どのリゾルバが DNSSEC を検証しているかが分かります(cloudflare.com や ietf.org など署名済みドメインが対象)。
- **棒グラフ付き HTML レポート。** `--html report.html` で、ランキング表とキャッシュ済み/未キャッシュのレイテンシ棒グラフを含む単独のページを書き出します(JavaScript も外部ファイルも不要)。チケットへの添付や顧客への送付に便利です。

## 機能

- UDP 上の DNS ワイヤーフォーマットを独自実装: EDNS0 付き A/AAAA クエリ、名前圧縮、標準 RCODE すべて、クエリ ID の照合。
- 内蔵リスト: Cloudflare、Google、Quad9、OpenDNS、AdGuard、韓国 ISP の KT、SK Broadband、LG U+ のリゾルバ(`--all` でセカンダリアドレス、`--ipv6` で IPv6 リゾルバを追加、`--list` で一覧表示)。
- システムリゾルバは `/etc/resolv.conf` から読み込みます(Linux/macOS)。Windows では現在の DNS サーバーを `--resolver` で追加してください。
- 独自のリゾルバ: `--resolver 192.168.0.1`、`--resolver Office=10.0.0.2`、`--resolver 127.0.0.1:5353`、それだけを測るなら `--only`。
- キャッシュ済みレイテンシ = ウォームアップ後に人気ドメインを繰り返し検索した時間、未キャッシュレイテンシ = 新しい再帰検索を強制するランダムなサブドメイン(`dnsbench-xxxx.<ドメイン>`)の検索時間です。
- リゾルバごとの統計: 最小、中央値、平均、p90、最大、標準偏差、成功率、タイムアウト、失敗(SERVFAIL、REFUSED など)。
- 応答しないリゾルバはウォームアップの 3 クエリで検出するので、実行全体が止まりません。すべてのリゾルバを並列にテストします。
- ドメインリスト(`--domain`、`--domains-file`)、ラウンド数、タイムアウト、AAAA モードを変更できます。
- `--demo` はネットワークなしで、127.0.0.1 の偽サーバーに対して全工程を実行します。
- 終了コード: 1 つでも応答があれば 0、どれも応答しなければ 1、使い方の誤りは 2。

## インストール

```sh
cargo build --release
# バイナリ: target/release/dnsbench  (Windows では target/release/dnsbench.exe)
```

## 使い方

```sh
dnsbench                                   # 内蔵リスト + システムリゾルバ
dnsbench --rounds 5 --html report.html     # サンプルを増やし HTML レポートを出力
dnsbench --only -r 1.1.1.1 -r Router=192.168.0.1 -d naver.com -d kakao.com
dnsbench --json > result.json
dnsbench --list
dnsbench --demo                            # ローカルの偽サーバーによるオフラインデモ
```

出力例(`dnsbench --demo -n 2`。偽サーバーの遅延は固定です):

```text
 #  Resolver             Address                    Cached   Uncached   Unc. p90   OK%  T/O  NXDOMAIN   DNSSEC
 1  demo-fast            127.0.0.1:40589            3.2 ms     3.2 ms     3.2 ms   100    0  ok         AD 20/20
 2  demo-slow            127.0.0.1:33711           25.3 ms    25.3 ms    25.4 ms   100    0  ok         no AD
 3  demo-hijacker        127.0.0.1:53455            2.2 ms     2.2 ms     2.2 ms   100    0  REDIRECT   no AD
 -  demo-broken          127.0.0.1:55189                 -          -          -     0    0  ?          -
 -  demo-dead            127.0.0.1:52081        unreachable (no reply to warm-up queries)

Recommendation: demo-fast (127.0.0.1:40589) — confidence: High
  demo-fast is clearly fastest, 698% ahead of demo-slow.
Warning: demo-hijacker answered a nonexistent name with 198.51.100.7 (NXDOMAIN redirection). Typos may lead to ad or tracking pages.
Note: demo-broken replied but never with an answer: SERVFAIL for google.com
```

列の意味: **Cached** / **Uncached** は中央値、**Unc. p90** は未キャッシュ検索の 90 パーセンタイル、**OK%** は NOERROR または NXDOMAIN で応答したクエリの割合、**T/O** はタイムアウト数、**NXDOMAIN** はハイジャック検査、**DNSSEC** は AD ビットが立った応答の数です。

注意: ISP のリゾルバは自社の契約者にしか応答しないことが多く、他のネットワークからは応答なしと表示されますが、これは想定どおりです。結果は時間帯によって変わるので、ルーターの設定を変える前に何度か実行してください。

## ライセンス

[Apache License 2.0](LICENSE-APACHE) または [MIT License](LICENSE-MIT) のいずれかを選んで利用できます。
