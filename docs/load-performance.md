# Fleet 부하 측정 결과 — 2026-10-29

단일 Controller·SQLite·Linux 시험에서 D-008의 개선·회귀 기준과 실행 정확성 검사를
통과했다. 대표 부하의 작업 완료 확인 p95는 반복별 중앙값 기준 **8.589초 → 3.429초**로
60.1% 줄었다. 최초 확정 기준선 8.311초와 비교하면 58.7% 개선이다.

이 결과의 적용 범위는 아래 고정 실험이다. 현재 working tree의 미배포 변경을 측정했으며,
운영 지원 범위와 출시 인수는 [feature matrix](feature-matrix.md)와
[release gate](release-gate.md)를 따른다. 숫자 원문·입력 지문·판정값은
[측정 snapshot](load-performance-summary.json)에 있다.

## 시험 조건

- Linux x86_64 VM 한 대, 2 vCPU, RAM 4,202,545,152 bytes. 실제 Agent 프로세스 16개가
  Controller·생성기와 같은 VM에서 실행된다.
- Release build, Rust 1.95.0·GCC 13.2.0. 두 바이너리의 ELF compiler 정보도 대조했다.
- HTTPS/WSS와 개인 관리자 인증, 매 실행 clean 데이터, 동일 seed·도구·측정 간격.
- 반복마다 200 Jobs·800 Assignments, 최대 동시 Job 4개, Agent당 실행 1개,
  할당당 출력 4KiB. 별도 warmup 4 Jobs는 측정에서 제외한다. 총 3회 반복한다.
- [확정 프로필](../scripts/fleet_load/profiles/representative-candidate.json),
  [D-008 정책](../scripts/fleet_load/profiles/accepted-D008.json)과
  [재현 절차](load-testing.md)를 사용한다. 정책의 원래 기준선을 갱신하지 않았다.

완료 확인 시간은 클라이언트의 제출·승인·polling을 포함한다. 서버 내부 dispatch 시간과는
측정 경계가 다르다. p95는 nearest-rank이며 각 반복의 표본은 200 Jobs다.

## 대표 부하

| 항목 | 개선 전 | 개선 후 | 판정 |
| --- | ---: | ---: | --- |
| 반복별 완료 확인 p95 | 8.652 / 8.342 / 8.589초 | 3.418 / 3.487 / 3.429초 | 세 반복 모두 보존 |
| 위 p95의 중앙값 | 8.589초 | 3.429초 | 고정 상한 6.648초 통과 |
| 가장 느린 반복 p95 | 8.652초 | 3.487초 | 원래 최선 7.925초보다 빠름 |
| workload 시간 중앙값 | 332.686초 | 121.720초 | 동일 작업·대상·출력 |
| 합계 RSS 표본 최대값 | 455.30MiB | 502.89MiB | 1.5GiB 이내 |
| 프로세스 표본 최대값 | 29 | 34 | 고정 한도 48 이내 |
| 정상 오류·중복 효과·출력 누락 | 0 | 0 | canonical API·marker·digest·offline receipt 대조 |

메모리와 프로세스 표본 피크는 증가했다. 설정한 동시성은 유지했으며 메모리는 합의한
절대 상한으로 판정했다. API 지연에는 최초 기준선과 새 paired-before 중 더 엄격한
10% 회귀 상한을 적용했다.

| API 작업 | 개선 전 최악 반복 p95 | 개선 후 최악 반복 p95 |
| --- | ---: | ---: |
| Agents 조회 | 3.015초 | 0.295초 |
| Jobs 조회 | 3.265초 | 0.312초 |
| Job 생성 | 0.817초 | 0.127초 |
| 승인 | 1.889초 | 0.455초 |
| Job 상세 | 4.058초 | 1.723초 |
| 출력 페이지 | 3.251초 | 0.599초 |

모든 API의 고정 회귀 상한을 통과했다. 개선 전·후 각각 600 Jobs·2,400 Assignments의
동결된 대상, 실제 marker 횟수, 연속 출력과 정확한 바이트/digest, terminal 상태,
보고 inbox/receipt 및 Agent journal 정리를 확인했다.

## 선택한 개선

기존 대표 실행에서 Controller의 관찰된 store lock hold 합은 약 262초였고,
Controller CPU는 약 19초였다. 같은 VM의 별도 단일 연결 시험에서 100번의 4KiB FULL
커밋을 각각 3회 측정한 중앙값은 rollback 0.718초, WAL 0.283초였다. 이 진단으로
Controller의 durable commit I/O를 개선 대상으로 선택했다.

파일 store bootstrap에 WAL과 명시적인 FULL 동기화를 적용했다. SQLite의 기본
automatic checkpoint는 유지한다. WAL-reset 결함이 수정된 bundled SQLite 3.51.3으로
갱신하고, 기존 unsigned SQL 범위 검사를 보존했다. Unix Controller의 SIGINT·SIGTERM은
기존 서버 종료 경로로 연결해 종료 후 checkpoint와 백업이 가능하도록 했다.

Job/Assignment, 승인·서명, report/receipt transaction, Agent journal의 DELETE/FULL,
quota, 동시성, schema/wire version은 유지했다. 기존 바이너리로 후보가 만든 시험
Controller의 4 Agents·1 Job·2 Assignments·출력·receipt 이력을 백업·복원하고,
서명 identity 보존과 delivery epoch 회전도 확인한 뒤 후보 바이너리를 교체했다.

## 장시간·장애 시험

장시간 시험은 같은 16개 Agent에 15초마다 4 Jobs를 보내 총 164 Jobs·656 Assignments를
실행했다. 조회 worker 두 개는 응답 사이에 1초씩 쉬며 각각 601회 조회했다.

| 항목 | 개선 전 | 개선 후 |
| --- | ---: | ---: |
| workload 유지 시간 | 647.10초 | 612.71초 |
| 작업 완료 확인 p95 | 2.782초 | 1.696초 |
| RSS 표본 최대값 | 483.35MiB | 532.31MiB |
| 마지막 fixture 크기 표본 | 12.69MiB | 16.34MiB |

164개 Job slot을 모두 보냈고, 개선 후 최대 지연은 5.85ms로 100ms 허용치 안에 있었다.
출력·감사·nonce·inbox/receipt 보존과 WAL sidecar가 저장 공간에 포함된다. 정리 전
Agent의 미처리 보고·실행·민감 파일 cleanup parent는 모두 0이었다. 기록을 지워
저장 증가를 숨기지 않았다.

연결 하나 끊기, 전체 16개 동시 재접속, Controller→Agent 수신 6초 정지를 개선 전·후
동일 프로필로 각각 실행했다. 모든 사례가 복구·다음 작업·출력·receipt·정리 검사를
통과했다. 전체 단절의 개선 후 실행에서는 미수락 4개 할당/1개 Job이 기존 G2 정책에
따라 `failed/execution_outcome_unknown`으로 남았다. 이를 기대한 장애 결과로 별도
집계했고, 자동 재실행·중복 효과·거짓 성공은 없었다.

## 검증 범위와 한계

Rust workspace 1,542개, Web Admin 209개 테스트와 fmt/clippy, Postgres feature compile,
npm wrapper·설치·demo, HTTP/TLS·즉시 dispatch·서명·보안 smoke를 통과했다. 실제 Linux의
소유 프로세스 종료 테스트 7개와 동적 심볼 요구 GLIBC 2.17(허용 상한 2.35)도 확인했다. 파일 commit/rollback,
SIGKILL 복구, WAL 증가 상한, 정상 종료 후 immutable backup 검사를 추가했다.
Postgres의 운영 지원은 기존 partial 상태를 유지한다.

strict TypeScript 5.9.3의 1,662개 진단은 HEAD와 동일한 기존 과제다. API surface 검사와
strict compiler 결과를 구분했으며 compiler 설정을 완화하지 않았다. 실제 Chrome에서
확인한 결과 화면은 합성 API fixture 범위이고, 실제 Controller 실행 정확성은 별도의
HTTPS/Linux 시험이 담당한다.

RSS/CPU/프로세스는 250ms 표본으로 검사하므로 짧은 피크를 놓칠 수 있다. 생성기의
관찰 thread CPU는 두 arm 모두 한 코어의 약 9.4~9.6%였고 측정에서 제외하지 않았다.
FieldDebug 관찰과 safety monitor를 양쪽에 유지했다. 10분 이상 시험과 프로세스 강제
종료 검증은 해당 기간·장애 범위의 증거다. 하드웨어 정전, HA, 물리 서버 16대,
OpenBao provider 부하나 더 큰 운영 규모의 인수는 별도 조건으로 검증해야 한다.

개선 후 4Agent calibration도 logging arm별로 3회 확인했다. p95 중앙값은 FieldDebug
0.794초, Product 0.831초였고 반복 범위가 겹쳤다. 이 작은 차이로 logging의 순수 비용을
확정하지 않는다. 두 arm 모두 counter와 safety sampler를 포함한다.

로컬 `target/fleet-load/`에는 원시 숫자 표본, 실패 시도, 동결된 before/after·비교 및
build manifest를 보존한다. snapshot에는 이들 지문을 기록하고 credential·실제 출력·
운영 DB를 포함하지 않는다.
