[English](README.md) · [한국어](README.ko.md) · [日本語](README.ja.md) · [简体中文](README.zh-CN.md)

# dnsbench — 找出你所在位置最快的 DNS 解析器

每次打开网页都从一次 DNS 查询开始，而网上的"最快 DNS"排行榜是在别人的网络里测出来的。dnsbench 从**你的**网络出发进行测量：它用真实的热门域名查询知名公共解析器和你当前的系统解析器，区分缓存与未缓存的查询，给出排名，并告诉你这个推荐有多可靠。它还能揪出把拼错的域名悄悄重定向到广告页的解析器，并显示哪些解析器会做 DNSSEC 验证。它是一个自带 DNS 实现的小型单文件程序，不需要 `dig`，也不需要运行时。

## 杀手级功能

- **带有诚实推荐的排名。** 按缓存和未缓存查询的中位延迟打分，失败和超时会被扣分。推荐附带置信度(high / medium / low)，当前两名的差距在误差范围内时会明确说明——没必要为了 0.3 ms 更换服务商。`--json` 可输出完整数据供脚本使用。
- **NXDOMAIN 劫持检测与 DNSSEC 报告。** 一个不可能存在的随机域名必须返回 NXDOMAIN；对它返回地址的解析器会被标记为 `REDIRECT`，并且永远不会被推荐。每个响应的 AD 位都会被记录，因此可以看到哪些解析器验证 DNSSEC(针对 cloudflare.com、ietf.org 等已签名域名)。
- **带柱状图的 HTML 报告。** `--html report.html` 生成一个独立页面(无 JavaScript、无外部文件)，包含排名表以及缓存/未缓存延迟柱状图，方便附在工单里或发给客户。

## 功能

- 自行实现基于 UDP 的 DNS 报文格式：带 EDNS0 的 A/AAAA 查询、名称压缩、全部标准 RCODE、查询 ID 匹配。
- 内置列表：Cloudflare、Google、Quad9、OpenDNS、AdGuard，以及韩国运营商 KT、SK Broadband、LG U+ 的解析器(`--all` 加入备用地址，`--ipv6` 加入 IPv6 解析器，`--list` 查看列表)。
- 系统解析器从 `/etc/resolv.conf` 读取(Linux/macOS)。在 Windows 上请用 `--resolver` 添加当前使用的 DNS 服务器。
- 自定义解析器：`--resolver 192.168.0.1`、`--resolver Office=10.0.0.2`、`--resolver 127.0.0.1:5353`，只测这些时加 `--only`。
- 缓存延迟 = 预热后重复查询热门域名的耗时；未缓存延迟 = 查询随机子域名(`dnsbench-xxxx.<域名>`)、强制进行新的递归查询的耗时。
- 每个解析器的统计：最小值、中位数、平均值、p90、最大值、标准差、成功率、超时、失败(SERVFAIL、REFUSED 等)。
- 无响应的解析器在三次预热查询后即被识别，不会拖慢整体运行。所有解析器并行测试。
- 可自定义域名列表(`--domain`、`--domains-file`)、轮数、超时和 AAAA 模式。
- `--demo` 无需网络，对 127.0.0.1 上的模拟服务器运行完整流程。
- 退出码：至少一个解析器有响应时为 0，全部无响应时为 1，用法错误为 2。

## 安装

```sh
cargo build --release
# 可执行文件：target/release/dnsbench  (Windows 上为 target/release/dnsbench.exe)
```

## 用法

```sh
dnsbench                                   # 内置列表 + 系统解析器
dnsbench --rounds 5 --html report.html     # 增加样本并输出 HTML 报告
dnsbench --only -r 1.1.1.1 -r Router=192.168.0.1 -d naver.com -d kakao.com
dnsbench --json > result.json
dnsbench --list
dnsbench --demo                            # 使用本地模拟服务器的离线演示
```

示例输出(`dnsbench --demo -n 2`，模拟服务器的延迟是固定的)：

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

各列含义：**Cached** / **Uncached** 为中位数，**Unc. p90** 为未缓存查询的第 90 百分位，**OK%** 为以 NOERROR 或 NXDOMAIN 应答的查询比例，**T/O** 为超时次数，**NXDOMAIN** 为劫持检测，**DNSSEC** 为带 AD 位的响应数。

说明：运营商解析器通常只回应自家用户，因此从其他网络测试时会显示为无响应，这是正常的。结果会随时段变化，修改路由器设置前请多运行几次。

## 许可证

可任选 [Apache License 2.0](LICENSE-APACHE) 或 [MIT License](LICENSE-MIT) 使用。
