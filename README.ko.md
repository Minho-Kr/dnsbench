[English](README.md) · [한국어](README.ko.md) · [日本語](README.ja.md) · [简体中文](README.zh-CN.md)

# dnsbench — 지금 있는 곳에서 가장 빠른 DNS 리졸버를 찾아 줘요

모든 페이지 로딩은 DNS 조회로 시작해요. 그런데 인터넷에 돌아다니는 "가장 빠른 DNS" 목록은 다른 사람의 네트워크에서 잰 결과예요. dnsbench는 **여러분의** 네트워크에서 직접 재요. 잘 알려진 공용 리졸버와 지금 쓰고 있는 시스템 리졸버에 실제 인기 도메인을 질의하고, 캐시된 조회와 캐시되지 않은 조회를 나눠서 순위를 매기고, 추천을 얼마나 믿을 수 있는지도 알려 줘요. 오타 주소를 광고 페이지로 몰래 돌리는 리졸버를 잡아내고, 어떤 리졸버가 DNSSEC를 검증하는지도 보여 줘요. DNS 구현을 직접 담은 작은 실행 파일 하나라서 `dig`도 런타임도 필요 없어요.

## 핵심 기능

- **정직한 추천이 붙은 순위표.** 캐시/비캐시 조회의 중앙값 지연 시간으로 점수를 매기고, 실패와 타임아웃에는 벌점을 줘요. 추천에는 신뢰도(high / medium / low)가 함께 나와서, 1·2위 차이가 오차 범위 안이면 그렇다고 알려 줘요. 0.3 ms 때문에 업체를 바꿀 필요는 없으니까요. `--json`으로 스크립트용 전체 수치를 받을 수 있어요.
- **NXDOMAIN 하이재킹 검사와 DNSSEC 보고.** 존재할 수 없는 무작위 이름은 NXDOMAIN을 돌려줘야 해요. 여기에 주소로 답하는 리졸버는 `REDIRECT`로 표시되고 절대 추천되지 않아요. 모든 응답의 AD 비트를 기록해서 어떤 리졸버가 DNSSEC를 검증하는지 보여 줘요(cloudflare.com, ietf.org처럼 서명된 도메인 기준).
- **막대그래프가 있는 HTML 보고서.** `--html report.html`은 순위표와 캐시/비캐시 지연 시간 막대그래프가 담긴 독립 페이지 하나를 만들어요(JavaScript나 외부 파일 없음). 티켓에 첨부하거나 고객에게 보내기 좋아요.

## 기능

- UDP 위의 DNS 패킷 처리를 직접 구현했어요: EDNS0를 포함한 A/AAAA 질의, 이름 압축, 모든 표준 RCODE, 질의 ID 대조.
- 내장 목록: Cloudflare, Google, Quad9, OpenDNS, AdGuard, 그리고 KT, SK브로드밴드, LG U+의 국내 ISP 리졸버(`--all`은 보조 주소, `--ipv6`은 IPv6 리졸버를 추가하고, `--list`로 목록을 볼 수 있어요).
- 시스템 리졸버는 `/etc/resolv.conf`에서 읽어요(Linux/macOS). Windows에서는 지금 쓰는 DNS 서버를 `--resolver`로 추가해 주세요.
- 직접 지정한 리졸버: `--resolver 192.168.0.1`, `--resolver Office=10.0.0.2`, `--resolver 127.0.0.1:5353`, 그것만 테스트하려면 `--only`.
- 캐시 지연 = 워밍업 뒤 인기 도메인을 반복 조회한 시간, 비캐시 지연 = 새 재귀 조회를 강제하는 무작위 하위 도메인(`dnsbench-xxxx.<도메인>`) 조회 시간이에요.
- 리졸버별 통계: 최솟값, 중앙값, 평균, p90, 최댓값, 표준편차, 성공률, 타임아웃, 실패(SERVFAIL, REFUSED 등).
- 응답 없는 리졸버는 워밍업 질의 세 번 만에 걸러내서 전체 실행이 멈추지 않아요. 모든 리졸버를 병렬로 테스트해요.
- 도메인 목록(`--domain`, `--domains-file`), 라운드 수, 타임아웃, AAAA 모드를 바꿀 수 있어요.
- `--demo`는 네트워크 없이 127.0.0.1의 가짜 서버로 전체 과정을 실행해요.
- 종료 코드: 하나라도 응답하면 0, 아무도 응답하지 않으면 1, 사용법 오류는 2.

## 설치

```sh
cargo build --release
# 실행 파일: target/release/dnsbench  (Windows는 target/release/dnsbench.exe)
```

## 사용법

```sh
dnsbench                                   # 내장 목록 + 시스템 리졸버
dnsbench --rounds 5 --html report.html     # 표본을 늘리고 HTML 보고서 작성
dnsbench --only -r 1.1.1.1 -r Router=192.168.0.1 -d naver.com -d kakao.com
dnsbench --json > result.json
dnsbench --list
dnsbench --demo                            # 로컬 가짜 서버로 하는 오프라인 데모
```

출력 예시(`dnsbench --demo -n 2`, 가짜 서버는 지연 시간이 고정돼 있어요):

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

열 설명: **Cached** / **Uncached**는 중앙값, **Unc. p90**은 비캐시 조회의 90번째 백분위수, **OK%**는 NOERROR나 NXDOMAIN으로 답한 질의 비율, **T/O**는 타임아웃 수, **NXDOMAIN**은 하이재킹 검사, **DNSSEC**는 AD 비트가 켜진 응답 수예요.

참고: ISP 리졸버는 자기 가입자에게만 답하는 경우가 많아서 다른 통신사 망에서는 응답 없음으로 나올 수 있어요. 정상이에요. 결과는 시간대에 따라 달라지니, 공유기 설정을 바꾸기 전에 몇 번 돌려 보세요.

## 라이선스

[Apache License 2.0](LICENSE-APACHE)과 [MIT 라이선스](LICENSE-MIT) 중 원하는 쪽을 골라 쓸 수 있어요.
