# loghunt-kr

[![CI](https://github.com/ohhyeongeun/loghunt-kr/actions/workflows/ci.yml/badge.svg)](https://github.com/ohhyeongeun/loghunt-kr/actions/workflows/ci.yml)

**Zeek HTTP·DNS 로그와 Windows Sysmon 로그**에서 이상징후를 찾아 한국어 보고서를 만드는 방어용 보안관제 도구입니다. SIEM 없이 Python만 있으면 되고, 로그는 컴퓨터 밖으로 나가지 않습니다.

*A dependency-free CLI that hunts for suspicious activity in Zeek HTTP/DNS and Sysmon logs and writes a Korean HTML report.*

<img src="docs/report.png" width="760" alt="먼저 볼 호스트 순위와 탐지 근거가 있는 보고서">

## 바로 실행해 보기

Python 3.11 이상이 필요합니다.

```bash
pip install git+https://github.com/ohhyeongeun/loghunt-kr
loghunt demo
```

가상 반도체 공장망의 로그를 만들고 분석해 `loghunt-report/report.html`과 `findings.json`을 저장합니다.

## 내 로그 분석하기

분석 권한이 있는 시스템의 로그만 사용하세요.

```bash
loghunt init-config          # loghunt.toml 생성: 내부망 대역, 사내 DNS 서버 등을 수정
loghunt scan http.log dns.log sysmon.xml -c loghunt.toml
```

폴더를 지정하면 안에 있는 로그를 모두 읽습니다.

| 로그 | 지원 형식 |
|---|---|
| Zeek `http.log`, `dns.log` | 기본 TSV, JSON Lines, gzip 압축 |
| Sysmon | 이벤트 XML, 필드가 펼쳐진 JSON |

Sysmon 로그는 관리자 권한 명령 프롬프트에서 내보냅니다.

```bat
wevtutil qe Microsoft-Windows-Sysmon/Operational /f:xml > sysmon.xml
```

## 탐지 규칙

| ID | 이상징후 | ATT&CK |
|---|---|---|
| HTTP-01 | OPTIONS, TRACE, DELETE 등 비정상 메소드 반복 | T1595 |
| HTTP-02 | 외부로 업로드가 다운로드보다 많은 통신 | T1048 |
| HTTP-03 | 사이트 이동 후 IP 주소에서 실행파일 다운로드 | T1189 |
| HTTP-04 | 그림이나 문서로 위장한 실행파일 | T1036 |
| HTTP-05 | 허가되지 않은 프록시 | T1090 |
| HTTP-06 | HTTP 4xx/5xx 오류 응답 집중(Rust 스캐너) | T1595 |
| DNS-01 | 비정상적으로 긴 서브도메인(터널링) | T1071.004 |
| DNS-02 | 비허가 DNS 서버 사용 | T1071.004 |
| DNS-03 | 없는 도메인 반복 질의(DGA) | T1568.002 |
| END-01 | 휴지통, 임시 폴더 등에서 프로그램 실행 | T1204.002 |
| END-02 | 실행 후 자기 파일 삭제 | T1070.004 |
| END-03 | 실행 후 외부 접속 다수 | T1071 |
| END-04 | netsh로 방화벽이나 포트 전달 조작 | T1562.004 |

`loghunt rules`로 각 규칙의 설명을 볼 수 있습니다. ATT&CK 번호는 참고용으로 가장 가까운 기법을 적은 것입니다.

보고서는 탐지마다 근거 로그, 시간, 대응 방법을 보여 줍니다. Sysmon의 컴퓨터 이름과 네트워크 로그의 IP를 연결해, 여러 로그에서 함께 의심되는 호스트를 맨 위에 올립니다.

## 한계

- 탐지는 **조사할 단서**이지 침해의 증거가 아닙니다. 정상 프로그램도 탐지될 수 있으니 임계값과 예외를 환경에 맞게 조정하세요.
- 탐지되지 않았다고 안전한 것도 아닙니다. HTTPS 안의 내용은 Zeek `http.log`에 남지 않습니다.
- 모의 데이터로 검증했으며 실제 침해 로그로 탐지율을 측정하지는 않았습니다.
- 실시간 감시가 아닌 파일 분석 도구입니다. 로그를 모두 메모리에 올립니다.
- 등록 도메인은 `co.kr` 같은 흔한 형태만 구분하며 Public Suffix List 전체를 쓰지 않습니다.

## 개발

```bash
git clone https://github.com/ohhyeongeun/loghunt-kr
cd loghunt-kr
pip install -e ".[dev]"
ruff check .
pytest
```

규칙은 [`rules.py`](src/loghunt/rules.py)에 함수 하나씩으로 되어 있어 추가하기 쉽습니다. 오탐 제보를 환영합니다. **실제 로그를 이슈에 올릴 때는 IP, 계정, 도메인을 꼭 가려 주세요.**

## 출처와 라이선스

보안관제 강의의 종합 과제 주제(산업망 HTTP·DNS·Sysmon 로그 분석)에서 출발해 새로 작성한 독립 프로젝트입니다. 강의 자료는 포함하지 않으며, 강의 제공 기관과 관련이 없습니다. 데모 데이터는 모두 가상이고 예약된 문서용 주소를 사용합니다.

[MIT License](LICENSE)

