# PQC Auth Lab

[English](README.md) · [저장된 결과 미리보기](https://nowhappy.github.io/pqc-auth-lab/) · [검증 범위](docs/verification.md)

미리보기는 이전 실행 결과를 보여주는 정적 페이지이며, 브라우저에서 암호 연산을 새로 실행하지 않습니다. 실제 검증은 아래 로컬 명령으로 실행합니다.

**PQC 서명으로 바꾸면, 기존 API는 그 토큰을 받아줄까요?** 가상 JWT를 실제 Spring Security API에 보내 기존 RSA 설정과 PQC 검증을 추가한 설정을 비교하는 로컬 실험실입니다. Rust 서버와 영어 웹 화면에서 HTTP 응답·거부 사유·실행 버전을 확인하고 결과 JSON을 저장할 수 있습니다. TLS 키 교환과 토큰 서명을 비교하는 기존 실험도 함께 제공합니다.

현재는 로컬 프로토타입입니다. Keycloak 대체품, OIDC 공급자, 실제 사용자 로그인 시스템은 아직 구현하지 않았습니다.

## 실행

```sh
git clone https://github.com/NowHappy/pqc-auth-lab.git
cd pqc-auth-lab
./run-demo.sh
```

크롬에서 <http://127.0.0.1:8769>을 열고 **Run Spring comparison**을 누릅니다. 잠시 후 두 설정의 200/401 응답과 검증 사유가 표시됩니다. 결과는 화면에서 JSON으로 내려받습니다. 실행한 터미널에서 `Ctrl+C`로 종료합니다.

`run-demo.sh`는 Gradle Wrapper로 Java consumer를 빌드한 뒤 Rust 대시보드를 시작합니다. 최초 실행에는 의존성 다운로드가 필요합니다. 기존 TLS·서명 실험만 실행하려면 `./run.sh`를 사용할 수 있으며, 이 경우 Spring JAR가 준비되지 않았다면 Spring 실험이 준비 안내를 표시합니다.

- Rust stable/Cargo, C 컴파일러, CMake와 Perl이 필요합니다. Cargo는 PATH에서 찾으며, 공개 저장소 밖의 개발자 전용 설치 경로에 의존하지 않습니다.
- Spring 실험은 빌드와 실행에 JDK 25가 필요합니다. `JAVA_HOME`으로 지정할 수 있으며 현재 셸의 Java가 오래된 경우 macOS에서는 설치된 JDK 25를 이 프로세스에 자동 선택합니다. 셸의 전역 설정은 바꾸지 않습니다. `JAVA_BIN`은 실험 프로세스가 사용할 Java 실행 파일을 지정합니다.
- 토큰 연산은 ML-DSA를 지원하는 OpenSSL CLI가 필요합니다. OpenSSL 3.5 이상에서 ML-DSA 지원이 도입됐으며, 현재 검증한 환경은 OpenSSL 4.1.0입니다. 실제 provider 설정에 따라 사용 가능 여부는 달라질 수 있습니다.
- 실행 파일 지정: `OPENSSL_BIN=/path/to/openssl ./run.sh`. 미지정 시 Homebrew 경로를 먼저 확인한 뒤 PATH의 `openssl`을 사용합니다.
- 포트 변경: `PQC_LAB_PORT=8770 ./run.sh`. 서버는 `127.0.0.1`에만 바인딩합니다.
- Cargo.lock에 의존성을 고정했습니다. 최초 빌드에는 패키지 다운로드가 필요하고, 실험 실행 자체에는 외부 연결이 필요하지 않습니다.

## Spring에서 어디가 달라지는가

두 API는 동일한 고정 issuer·audience·필수 claims·시간·헤더 정책을 사용합니다. `legacy`는 표준 Nimbus RSA 서명 검증기를, `pqc`는 여기에 JDK ML-DSA-65 검증기를 명시적으로 추가한 실험용 decoder를 사용합니다. 확장 프로필은 Spring의 기본 PQC 지원을 뜻하지 않습니다.

| 정상 서명 토큰 | 기존 RSA 설정 | PQC 검증 추가 |
|---|---|---|
| RS256 | 200 · API 접근 | 200 · API 접근 |
| ML-DSA-65 | 401 · 지원하지 않는 알고리즘 | 200 · API 접근 |

이 표는 실험의 기대 동작이며, 화면에서는 매 실행에서 관측한 값을 별도로 표시합니다. 401인 칸이 있어도 기대한 호환성 한계를 재현했다면 검사는 통과합니다. 검사 통과는 전체 시스템의 PQC 전환 완료를 의미하지 않습니다.

Rust/OpenSSL이 임시 개인키로 토큰을 만든 뒤 개인키를 삭제하고, 공개키와 가상 토큰만 Java에 전달합니다. Java는 임시 포트에서 실제 Spring Security 필터 체인을 시작하여 보호된 API를 호출하고 종료합니다. 키는 외부 JWKS나 토큰 헤더에서 가져오지 않습니다.

알고리즘별 13개 사례와 토큰 누락 1개를 두 설정에 보내 **54개 HTTP 결과**를 수집합니다. 상태 코드와 인증된 subject 또는 거부 사유를 검증하고, Rust에서도 기대 결과와 독립적으로 대조합니다. 중복·누락 결과나 사유가 맞지 않는 거부를 성공으로 표시하지 않습니다.

기준 버전과 라이브러리 지원 조사는 [구조와 표준](docs/architecture.md)에 있습니다. 실행 결과의 `versions`가 실제 빌드·런타임 버전입니다. 특정 버전·명시된 구성의 호환성 실험이며 모든 Spring 환경의 자동 진단은 아닙니다.

2026-12-11 실제 검증은 **54/54 HTTP 결과, Rust 5개·Java 4개 테스트, Chrome 화면·JSON 저장**을 통과했습니다. [검증 기록](docs/verification.md)과 [실측 JSON](docs/recorded-spring-report.json)을 확인할 수 있습니다.

## 실제 실행되는 것

| 영역 | 구현 | 확인하는 결과 |
|---|---|---|
| 기존 TLS | Rust 클라이언트와 서버의 실제 TCP/TLS 1.3 연결, X25519만 허용 | 협상 그룹, 인증서·호스트명, 데이터 왕복 |
| 하이브리드 TLS | X25519MLKEM768만 허용하는 별도 연결 | 실제 협상 그룹, 핸드셰이크 시간·송수신량 |
| 기존 토큰 서명 | OpenSSL Ed25519, 고정된 실험용 JWT 프로필 | 정상 서명·claims 검증 및 거부 시나리오 |
| PQC 토큰 서명 | OpenSSL ML-DSA-65, pure ML-DSA·빈 context | 정상 서명·claims 검증 및 거부 시나리오 |
| 호환성 정책 | 지원 알고리즘 allowlist를 달리 적용 | ML-DSA 미지원 검증 정책의 거부 |
| Spring API 호환성 | 독립 Java 프로세스의 실제 Spring Security HTTP API 호출 | 인증 성공, 호환성 차이, 변조·정책 거부 사유 |

암호 연산을 직접 구현하지 않습니다. TLS는 `rustls`와 `aws-lc-rs`, 토큰 서명은 외부 OpenSSL CLI를 사용합니다. 따라서 **전체 암호 구현이 순수 Rust인 제품은 아닙니다.**

브라우저 → 대시보드와 Spring 실험의 API 호출은 로컬 HTTP입니다. TLS 실험은 Rust 프로세스가 생성하는 별도 loopback 연결이며, Spring API나 종단 간 로그인으로 연결되어 있지 않습니다. 인증서 서명은 두 TLS 사례 모두 **ECDSA P-256/SHA-256**입니다. 하이브리드 키 교환만으로 전체 시스템의 양자내성을 주장하지 않습니다.

JWT의 내용은 암호화되지 않습니다. 가상 사용자 `fictional-demo-user`, 예약된 `.invalid` 발급자, 정상 토큰은 실행 시각 기준 5분 만료값을 사용합니다. JWT 검증은 알고리즘과 임시 공개키를 고정한 제한된 프로필입니다. 기존 22개 검사 화면의 클라이언트 정책은 로컬 allowlist 실험이고, 새 Spring 화면은 실제 HTTP 검증입니다. Keycloak·외부 SDK·OIDC 로그인과의 상호운용성은 아직 검증하지 않았습니다.

## 검사와 결과

화면에서 확인하는 **22개 항목**은 TLS 거부 검사 2개와 토큰 알고리즘별 검사 10개입니다. 정상 토큰 수용 검사도 포함하므로 모두 공격·거부 검사인 것은 아닙니다.

- TLS: 공통 키 교환 그룹 없음, 인증서 호스트명 불일치.
- 각 토큰: 정상 서명과 claims, 서명 변조, 본문 변조, 만료 경계, 다른 issuer, 다른 audience, 미래 iat, 미지원 알고리즘, `alg=none`, 기존 알고리즘만 허용하는 정책.
- 만료·issuer·audience 변경은 **다시 정상 서명한 토큰**으로 검증합니다. 서명 실패와 claims 정책 거부를 구분합니다.
- provider 실행 실패는 검증 거부 성공으로 계산하지 않습니다.

2026-12-11 저장한 [기존 TLS·토큰 실험 결과](docs/recorded-crypto-report.json):

| 값 | Ed25519 | ML-DSA-65 |
|---|---:|---:|
| 서명 크기 | 64 B | 3,309 B |
| 같은 claims를 담은 JWT 크기 | 326 B | 4,657 B |

JWT 크기에는 알고리즘별 헤더와 Base64url 인코딩도 포함됩니다. 시간은 로컬 단일 샘플이며, 토큰 시간에는 프로세스 시작·파일 I/O가 포함됩니다. 이 숫자로 순수 암호 알고리즘 성능이나 운영 처리량의 우열을 결론 내리지 않습니다.

## 재검증

Rust/Cargo와 JDK 25를 준비한 뒤 프로젝트 루트에서 실행합니다.

```sh
cargo fmt -- --check
cargo test --locked
./spring-consumer/gradlew -p spring-consumer test
./run-demo.sh --interop-report > interop-report.json
```

`--report`는 부분 실패도 JSON에 기록하며, TLS 왕복·거부 검사 또는 토큰 검사 중 하나라도 실패하거나 provider를 사용할 수 없으면 종료 코드 1을 반환합니다. 자세한 원인은 JSON의 `error`, `available`, `checks[].passed`에서 확인할 수 있습니다.

서버가 실행 중인 상태에서:

```sh
python3 scripts/smoke.py
python3 scripts/interop-smoke.py
node scripts/browser-smoke.mjs
```

웹 서버 없이 Spring 교차 검증 JSON만 생성하려면 `./run-demo.sh --interop-report`를 사용합니다. Java의 단위 검증은 `./spring-consumer/gradlew -p spring-consumer test`로 실행합니다. `--interop-report`는 실행 실패·예상과 다른 응답이면 종료 코드 1을 반환합니다. `--interop-fixtures`는 테스트용 공개키와 가상 토큰을 출력하며 개인키를 출력하지 않습니다.

`browser-smoke.mjs`는 Node 22 이상과 Chrome을 사용하고, 별도 임시 프로필에서 검사합니다. `CHROME_BIN`으로 Chrome 경로, `PQC_LAB_URL`로 테스트 서버 URL을 지정할 수 있습니다. 데스크톱·모바일 캡처를 `evidence/`에 저장합니다. 사용자의 Chrome 로그인 프로필은 테스트에 사용하지 않습니다.

검증 기록과 재현 명령은 [검증 문서](docs/verification.md)에 정리했습니다. 로컬 로그와 임시 실행 산출물은 공개 소스에 포함하지 않습니다.

## 구조와 범위

```text
src/main.rs        로컬 HTTP 서버, 실험 실행 API, JSON 출력
src/tls_lab.rs     실제 TLS 연결, 협상값·트래픽 측정, 거부 검사
src/token_lab.rs   OpenSSL 호출, 샘플 JWT 프로필, 변조·정책 검사
src/interop_lab.rs Spring 프로세스 수명 관리, 결과와 예상 상태·사유 대조
spring-consumer/  실제 Spring Security API, 명시적 ML-DSA decoder, HTTP 검사
web/              외부 의존성 없는 화면
scripts/          HTTP·Chrome 통합 검증
docs/             구조, 검증 범위와 저장된 실행 결과
evidence/         로컬 실행 결과와 검증 로그 (Git 추적 제외)
```

키는 매 실험 새로 생성합니다. TLS 키는 프로세스 메모리에만 두고, OpenSSL용 임시 디렉터리는 Unix 권한 `0700`, 파일은 `0600`으로 생성하여 결과 반환 전 삭제합니다. 오류 경로도 정리를 시도합니다. 프로세스 강제 종료·시스템 장애 시 삭제나 디스크상의 안전한 소거를 보장하지 않습니다. 키는 API 결과나 로그에 포함하지 않습니다.

OpenSSL 명령마다 10초 제한, TLS 소켓에 5초 제한, Java 실험 프로세스에 45초 제한을 둡니다. 로컬 요청의 Host·Origin과 실행용 헤더를 검사하며 웹 API는 외부 토큰·키·임의 경로를 받지 않습니다. 인증 제품으로서의 보안 감사나 FIPS 모듈 검증을 받은 것은 아닙니다.

## 다음 검증 단계

1. 다른 실제 JWT 라이브러리·Spring 버전으로 같은 시나리오를 실행하여 호환성 행렬 확장.
2. 데모를 본 백엔드 개발자가 실제 전환 판단에 필요한 결과가 무엇인지 검증.
3. 기존 OIDC 로그인과 연결할 때의 키 배포·회전·철회 모델 설계. PQC 인증서는 별도 단계에서 지원 범위 검토.

현재 구현에 SSO, MFA, 사용자 관리, 세션 관리, OIDC discovery, JWKS 배포, SAML, LDAP, 운영 키 저장소는 포함하지 않습니다.

## 공식 자료

- [NIST FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204: ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [RFC 9964: ML-DSA for JOSE and COSE](https://www.rfc-editor.org/rfc/rfc9964.html)
- [RFC 9864: fully specified JOSE/COSE algorithms](https://www.rfc-editor.org/rfc/rfc9864.html)
- [rustls 0.23.48](https://docs.rs/rustls/0.23.48/rustls/)
- [OpenSSL ML-DSA signature provider](https://docs.openssl.org/4.0/man7/EVP_SIGNATURE-ML-DSA/)

## 기여와 라이선스

[기여 안내](CONTRIBUTING.md)와 [다음 검증 과제](docs/roadmap.md)를 참고하세요. 오리지널 코드는 [MIT](LICENSE), Gradle Wrapper는 별도의 [Apache-2.0 라이선스](docs/third-party/Gradle-LICENSE)를 따릅니다. 코드와 문서는 OpenAI Codex의 도움을 받아 작성했습니다.
