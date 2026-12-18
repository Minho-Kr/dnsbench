# Monetization — dnsbench

## English

**Who pays:** IT staff and MSPs who set up office networks and routers, network/installer engineers who need a quick "is DNS the problem?" check on site, gamers and home-lab users who tune their routers, and support teams who want a report a customer can send them.

**Model:** free CLI (benchmark, hijack/DNSSEC check, JSON, HTML report). A paid **dnsbench Pro** as a one-time license (e.g. Gumroad or itch.io) or a small desktop/tray app in an app store. Optional sponsorship (GitHub Sponsors) for the free CLI.

**Suggested price:** around USD 9–19 one-time for Pro, or a per-seat price for MSPs. This is a starting point to test, not a researched number.

**Pro ideas:**
1. **Scheduled monitoring:** run every N minutes, keep history, chart latency by hour of day, and alert when the system resolver slows down or starts redirecting NXDOMAIN.
2. **Encrypted DNS:** benchmark DoH / DoT / DoQ endpoints next to plain UDP, and show the overhead of encryption.
3. **One-click apply + branded reports:** set the recommended resolver on Windows/macOS network adapters, and add the MSP's logo and customer name to the HTML report.

**To do before launch (your steps):**
- [ ] Run it from a few real networks (home, office, mobile hotspot, a Korean ISP). In the build sandbox, DNS traffic was intercepted locally, so real-world numbers were never seen.
- [ ] Re-check the built-in resolver addresses (especially the Korean ISP ones) and whether each answers non-subscribers.
- [ ] Test on Windows and macOS (only built and run on Linux so far).
- [ ] Check the license terms of every dependency (`cargo tree`): currently clap, serde, serde_json and their dependencies, all MIT or Apache-2.0.
- [ ] Decide price and store; check the store's current fees yourself.
- [ ] Code-sign the Windows and macOS binaries.
- [ ] Write a short EULA for the Pro build.

## 한국어

**누가 돈을 내나요:** 사무실 네트워크와 공유기를 구축하는 IT 담당자와 MSP, 현장에서 "DNS가 문제인가?"를 빨리 확인해야 하는 네트워크/설치 엔지니어, 공유기를 튜닝하는 게이머와 홈랩 사용자, 그리고 고객이 보내 줄 수 있는 보고서가 필요한 지원팀이에요.

**모델:** 무료 CLI(벤치마크, 하이재킹/DNSSEC 검사, JSON, HTML 보고서). 유료 **dnsbench Pro**는 일회성 라이선스(예: Gumroad, itch.io)나 앱 스토어의 작은 데스크톱/트레이 앱으로 판매해요. 무료 CLI를 위한 후원(GitHub Sponsors)도 선택 사항이에요.

**제안 가격:** Pro는 일회성 약 9–19달러, MSP에는 좌석당 가격을 생각해 볼 수 있어요. 조사한 숫자가 아니라 시험해 볼 출발점이에요.

**Pro 아이디어:**
1. **예약 모니터링:** N분마다 실행해서 기록을 남기고, 시간대별 지연 그래프를 그리고, 시스템 리졸버가 느려지거나 NXDOMAIN을 돌리기 시작하면 알려 줘요.
2. **암호화 DNS:** 일반 UDP와 함께 DoH / DoT / DoQ 엔드포인트도 측정해서 암호화에 드는 비용을 보여 줘요.
3. **원클릭 적용 + 브랜드 보고서:** 추천 리졸버를 Windows/macOS 네트워크 어댑터에 바로 설정하고, HTML 보고서에 MSP 로고와 고객 이름을 넣어요.

**출시 전에 할 일(직접 하실 일):**
- [ ] 실제 네트워크 몇 곳(집, 사무실, 모바일 핫스팟, 국내 통신사)에서 돌려 보세요. 빌드 샌드박스에서는 DNS 트래픽이 로컬에서 가로채져서 실제 수치를 확인하지 못했어요.
- [ ] 내장 리졸버 주소(특히 국내 ISP 주소)와 각 리졸버가 비가입자에게도 답하는지 다시 확인해 주세요.
- [ ] Windows와 macOS에서 테스트해 주세요(지금까지는 Linux에서만 빌드하고 실행했어요).
- [ ] 모든 의존성의 라이선스를 확인해 주세요(`cargo tree`): 현재 clap, serde, serde_json과 그 의존성으로 모두 MIT 또는 Apache-2.0이에요.
- [ ] 가격과 판매처를 정하고, 판매처의 현재 수수료는 직접 확인해 주세요.
- [ ] Windows와 macOS 실행 파일에 코드 서명을 해 주세요.
- [ ] Pro 버전용 짧은 EULA를 작성해 주세요.
