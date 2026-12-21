# Fleet 문서 지도

기준일: 2026-11-04. 이 지도는 재정립한 제품 정의를 전체 계획·기능·계약에 연결한다.
문서 작성은 기능 구현이나 검증 통과를 뜻하지 않는다.

## 처음 읽을 때

1. [루트 README](../README.md) 또는 [한국어 안내](../README.ko.md)에서 제품과 사용 흐름을 읽는다.
2. 작업자는 [AGENTS.md](../AGENTS.md)의 적용 규칙을 확인한다.
3. [제품 범위와 성공 기준](product/overview.md), [기능 지도](product/capabilities.md)를 읽는다.
4. [시스템과 소유권](architecture/system.md)을 확인하고 [전체 계획](plans/plan.md)에서 다음 범위를 찾는다.
5. 해당 기능 명세 → 현재 계약 → 관련 source/test → 실행 task 순서로 좁힌다.

## 사실별 기준 위치

| 사실 / 작업 | 먼저 읽을 기준 | 함께 확인할 근거 |
| --- | --- | --- |
| 외부 소개·설치·실행 | 루트 README EN/KO | 실제 CLI·npm manifest |
| 목표·출시 범위·제외 범위 | [product/overview.md](product/overview.md) | [결정 기록](decisions/decisions.md) |
| 제품 기능·우선순위·상세화 상태 | [product/capabilities.md](product/capabilities.md) | 현재 구현 세부표는 [docs/feature-matrix.md](../docs/feature-matrix.md), 최종 사실은 source/test |
| 구조·dependency·state owner | [architecture/system.md](architecture/system.md) | Cargo manifests, 각 `source.md`, AGENTS |
| 품질 목표·측정 조건 | [architecture/quality-targets.md](architecture/quality-targets.md) | 아직 합의하지 않은 수치는 목표로 강제하지 않음 |
| 인증·권한·secret·서명·audit 변경 | [docs/security.md](../docs/security.md), [checklist](../docs/security-checklist.md) | API permission matrix, domain/application tests |
| 데이터·migration·보관·복구 변경 | [docs/storage.md](../docs/storage.md), [retention](../docs/retention.md) | migration fixtures와 실제 store tests |
| HTTP API 변경 | [docs/api.md](../docs/api.md), [OpenAPI](../docs/openapi.json) | [Admin schema](../web-admin/api.schema.json), client coverage |
| wire·receipt·실행 복구 변경 | [docs/protocol.md](../docs/protocol.md) | `fleet-protocol`, Agent/Controller/Store contract tests |
| 전체 순서·착수·완료 기준 | [plans/plan.md](plans/plan.md) | 기능·사례 ID와 결정 기록 |
| 개발 계획과 다음 우선순위 | [.tasks/plan.md](../.tasks/plan.md), [P-07](plans/plan.md#p-07) | Linux 인수와 Controller HTTPS 서비스 설치·재시작 검증 완료 |
| 최근 완료 기록 | [phase017](../.tasks/phase017/task-list.md), [RES-004](domains/execution/features/RES-004-storage-pressure.md) | 저장소 관찰·새 실행 보호 B-1의36파일/17task·진행33개. 기존 phase002–phase016 보존; 새 phase017은 내부 이동 |
| 완료 task·실제 시험 결과 | [phase011](../.tasks/phase011/task-list.md), [phase012](../.tasks/phase012/task-list.md), [phase013](../.tasks/phase013/task-list.md), [phase014](../.tasks/phase014/task-list.md), [phase015](../.tasks/phase015/task-list.md), [phase016](../.tasks/phase016/task-list.md) | P-01–03·개인 계정·OpenBao·P-06 제한된 부하/개선·UI-002 및 일반 Runbook 보고 복구 인수와 정리 기록. phase016은21파일/18task·ART-AC-00–09. .tasks는 Git ignored 로컬 기록이며 배포 checkout에 없을 수 있음 |
| 서비스·장애·release 작업 | [service install](../docs/service-install.md), [release gate](../docs/release-gate.md) | 기존 scripts, 정확한 환경·소스 기준·시험 증거 |

API/schema와 실행 기록은 도구가 사용하는 기존 경로를 유지한다. `.docs/plans/plan.md`는
프로젝트 수준의 순서를 소유하고 `.tasks/`의 task checkbox나 검증 결과를 복제해 관리하지 않는다.
실행 기록이 없는 checkout에서는 ‘미확인’으로 두고 재검증한다.

## 이번에 정리한 위치

| 이전 위치 / 내용 | 현재 기준 / 처리 |
| --- | --- |
| `PROJECT.md` 제품·기능·설계·Phase 0–15 | `product/overview.md`, `product/capabilities.md`, `architecture/system.md`, `plans/plan.md`로 재작성. 원문은 [초기 제안](archive/project-proposal.md), 기존 경로는 안내만 유지 |
| `REMAINING.md` R1–R7 | 기능 ID와 단계에 흡수. [이전 검토](archive/remaining-review.md)를 보존하고 기존 경로는 새 기준으로 안내 |
| `docs/architecture.md` | [architecture/system.md](architecture/system.md)로 통합, 기존 경로는 안내 |
| `docs/feature-matrix.md` 과거 실행 phase 표 | 안정적인 기능 ID로 교체. 구현 세부표는 그 경로에 유지하고 전체 일정 소유권은 제거 |
| `docs/security.md`, `storage.md`, `release-gate.md` 등의 과거 Phase 참조 | 현재 계약은 유지. 과거 번호임을 표시하고 새 기능/계획으로 연결. 아래 대응표 참조 |
| .tasks root의 이전 계획·실행 기록 78개 | 사용자 D-012에 따라 phase011로 이동. 기존 phase002–phase010은 유지. 과거 phase 번호는 전체 계획 단계와 무관 |
| `RESEARCH.md` | 초기 시장 조사, 현재 요구·지원 계약이 아님. 이번 재계획에서 외부 시장 수치를 재검증하지 않음 |

과거 번호 대응: template/artifact 1·4 → RBK-001/RES-003/EXT-003;
remediation 2 → DRF-001; Postgres 3 → EXT-002; 보안 5 → SEC-001/SEC-002/EXT-001;
identity 6 → IAM-001/IAM-002; Git catalog → CAT-001/CAT-002;
알림 8 → EXT-004; 배포/update 9 → EXT-005; HA 10 → EXT-007;
감사 11 → EXT-008; 플랫폼 12 → EXT-006; Ansible 13 → EXT-009;
plugin 14 → EXT-010; scale 15 → QUA-001.

현재 문서의 진입 링크는 갱신했다. 과거 archive와 실행 task의 당시 서술은 이력으로 유지한다.
외부 위키·북마크의 존재/갱신은 확인하지 않았으며 기존 경로 안내로 연결한다.

## 상세화 수준과 남은 결정

확정된 기반은 단일 Controller·SQLite·Linux, 정적 Web Admin, `fleet` 단일 binary,
AGPL-3.0-only, v2 paired cutover다. 사용자 확정 순서는 [D-005](decisions/decisions.md#d-005)다.

[Linux 복구 검증](domains/execution/features/RES-002-linux-recovery.md),
[장시간 관찰](domains/execution/features/UI-001-job-observation.md),
[catalog 실행 연결](domains/catalog/features/CAT-002-catalog-execution.md)은 완료 증거를 phase011에 보관했다.
[개인별 로컬 관리자 계정](domains/identity/features/IAM-001-local-accounts.md)은 D-012/013 기준의
제한된 실제 HTTPS/Linux 인수·최종 정리를 완료했고 phase012에41개 파일을 이동 보관했다.
[SEC-002 OpenBao KV v2](domains/security/features/SEC-002-openbao-kv-v2.md)의 완료 계획·기록21개는 사용자 결정으로 [phase013](../.tasks/phase013/task-list.md)에 보관했다. D-017의 P-06 [보관 실행 계획](../.tasks/phase014/plan.md)과 [실측 결과](../docs/load-performance.md)는 부하 검증·commit I/O 개선의 근거를 연결한다.
[D-007/014](decisions/decisions.md#d-007)로 backend·Agent 직접 조회·AppRole/준비별 단기 인증을 확정했다.
안전 파일·persistent Agent·metadata 보고를 연결하고 제한된 실제 HTTPS/두 Linux의 실패·교체·중단/receipt·비노출 인수를 완료했다. D-008의16Agent 부하 인수도 통과했다.
P-06 완료 기록18개는 [D-018](decisions/decisions.md#d-018)에 따라 phase014로 이동 보관했다.
[Web Admin 타입 안정화 계획](../.tasks/phase015/plan.md)은 로컬 인수를 완료했다. 착수 전1662개 진단은 역사적 기준선으로 보존한다.
고정 compiler의 전체 strict0, 독립 API 검사, 실패/회복·CI/publish dependency, 새 공식 binary/실제 Controller 자산과
native browser1440/1024/768, 전체 local gate·소유 자원 정리를 검증했다. 원격 workflow 실행·manual/registry·publish는 별도 미실행이다.
기준별 실제 결과와 범위는 [phase015](../.tasks/phase015/task-list.md)에서 확인하며 이 완료를 전체 P-07 출시 인수로 확대하지 않는다.
완료된 UI-002 기록21개는 D-019로 phase015에 이동 보관했다. 이후 일반 Runbook의 영구 보고·exact replay는
기존 한도·terminal·비밀 경계를 유지하며 자동·실제 Linux/API/Admin 인수와 소유 자원 정리를 완료했다.
그21개 기록은 D-020으로 [phase016](../.tasks/phase016/task-list.md)에 보관했다.
이후 [RES-004](domains/execution/features/RES-004-storage-pressure.md)의 실제 저장 경로 관찰·새 실행 보호 B-1도
범위 한정 인수를 완료했다. 완료 기록36개는 D-021로 [phase017](../.tasks/phase017/task-list.md)에 보관했다.
[정책 수정·재검증 A-2](domains/execution/features/RES-003-remediation-verification.md)는 Linux·Chrome 및
기본 릴리스 검사의 범위 한정 인수를 완료했다. [Linux 테스트 서버 인수](plans/plan.md#p-07)는 GitHub 연동을 제외한 범위에서 완료했다.
더 큰 운영 규모는 추가 측정으로 검증하며, 미지원 결과 경로의 출시 정책은
[D-009](decisions/decisions.md#pending-decisions)에서 P-07 단위A/B/C와 출시 지원 판정 전에 결정한다.
