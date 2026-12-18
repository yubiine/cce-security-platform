# SECURECHECK 통합 백엔드 — B/C/D

B팀 v2.2 진단기, C팀 AI 분석기, D팀 위험평가/자산/QA를 **하나의 로컬 Flask API**에서 통합합니다.

- B는 Ubuntu Lima VM `cce-lab-01`에서 읽기 전용으로 진단합니다. 원본 VM 설정·배포 쇼핑몰은 수정하지 않습니다.
- C는 로컬 Ollama가 실행될 때만 실제 AI 분석을 합니다. Ollama가 없으면 **과거 v2.1 분석 중 최신 스캔 항목과 관측값이 일치하는 내용만** 출처/한계와 함께 표시합니다.
- D의 자체 위험평가기준표를 적용해 **새 스캔마다 위험점수를 재계산**합니다. 기존 QA 15/15는 2026-12-14의 판정 재현성이고 새로운 스캔의 정확성 인증이 아닙니다.
- E팀의 정적 대시보드는 아직 변경하지 않았습니다. 이후 `main.js` API 연동 작업에서 `/api/assessments/latest`를 사용하면 됩니다.

## 실행 (맥북)

```bash
cd ~/Projects/cce-security-platform/backend
python3 -m venv .venv            # 최초 1회
.venv/bin/pip install -r requirements.txt  # 최초 1회
.venv/bin/python app.py
```

**대시보드:** [http://127.0.0.1:5055/](http://127.0.0.1:5055/) — E팀의 기존 화면을 복제해 동일한 Flask 서버에서 제공함. 원본 `cce-review/최종본/CCE_Dashboard_Final` 변경 없음. `데이터 새로고침`, `새 진단 실행`, `AI 개선안 생성` 버튼 제공. QA는 현재 스캔에 적용되는 경우와 과거 기록인 경우를 구분함. VM 신규 스캔 시각은 VM UTC에서 KST로 환산해 표시함. `GET /api/health`에서 상태 확인이 가능합니다. 모든 서비스는 **맥북 localhost 전용**입니다. Tailscale Funnel로 외부 공개하지 마세요. 소담상점의 웹/API/DB와는 독립된 서비스입니다.

## API

| 메서드/경로 | 내용 |
| --- | --- |
| `GET /api/health` | 백엔드 및 현재 스캔 정보 |
| `GET /api/assessments/latest` | B 진단 + C AI + D 위험평가/QA 통합 결과 |
| `GET /api/scans/latest` | B 최신 진단 결과 |
| `GET /api/analyses/latest` | C 분석 결과와 출처/이전 버전 여부 |
| `GET /api/risks/latest` | 최신 스캔에 대해 D 기준으로 다시 계산한 위험도 |
| `GET /api/qa/reference` | D의 과거 B/D 15항목 QA 재현성 결과 |
| `GET /api/assets/current` | D의 SV-01 자산 중요도 |
| `POST /api/scans` | Lima VM에서 B 스캐너 `scan_all()`을 읽기 전용 실행, 스냅샷 저장 |
| `POST /api/analyses` | 현재 스캔을 C 분석기로 실제 Ollama 분석, 결과 저장 |

### 호출 예시

```bash
# 과거 검증된 v2.2 스냅샷 통합 조회
curl -s http://127.0.0.1:5055/api/assessments/latest

# VM의 설정을 변경하지 않고 새로 진단 (localhost에서만 가능)
curl -X POST http://127.0.0.1:5055/api/scans

# Ollama 실행 + 모델 준비 이후에만 수행
curl -X POST http://127.0.0.1:5055/api/analyses \
  -H 'Content-Type: application/json' -d {"model":"qwen3.5:latest"}'
```

**AI 모델이 실행되지 않을 때** `POST /api/analyses`는 503을 반환하며 가상의 분석을 저장하지 않습니다. 최신 스캔이 바뀌면 이전 분석은 새 스캔과 자동 연결되지 않습니다. 시범 데이터는 `data/reference/`, 실행 결과는 `data/scans/`와 `data/analyses/`에 보관합니다.

## 테스트

```bash
cd ~/Projects/cce-security-platform/backend
.venv/bin/python -m unittest discover -s tests -v
```

**위험평가 주의:** 발생가능성·보완통제 미반영. 심각도는 B 스캐너 JSON의 잠정 값. 수동확인·점검오류는 미산정 상태로 유지합니다. 공식 CCE 매핑·심각도 검증 등 미확정 사항은 별도 D 검토 필요.

## 대시보드 통합(2단계) 검증

- `frontend/`의 HTML/CSS/JS는 E팀 원본을 복사하여 API 호출로 변경한 통합본입니다. 정적 `localhost:8000` 원본은 독립적으로 유지합니다.
- `GET /` 및 JS/CSS 제공은 Flask가 담당해 CORS 설정 없이 같은 출처(`/api/assessments/latest`)를 호출합니다.
- `POST /api/scans`는 Ubuntu VM 내부에서 진단만 수행하며 설정을 변경하지 않습니다. 실행 후 D 위험평가를 최신 진단 기준으로 재계산합니다.
- 이전 `analysis_result.json`은 최신 스캔 AI 분석 결과로 표시하지 않습니다. 새 진단은 기본적으로 `AI 분석 미실행` 상태입니다.
- `POST /api/analyses`는 로컬 Ollama 모델이 설치·기동한 이후 사용 가능합니다. 모델이 없으면 에러를 표시하며 분석을 날조하지 않습니다.
- E팀 원본의 수동 JSON 업로드는 API 결과와 혼합 위험이 있어 **통합본에서 제거**했습니다. 기존 정적 대시보드에는 남아 있습니다.
- 2026-12-18 실습 VM은 UTC 시간대를 사용함을 확인했습니다. API JSON은 B팀 스캐너 원본 시간을 유지하고, 화면에서는 KST로 변환하여 표시합니다.
- Flask 개발 서버는 인증이 없는 localhost 전용 테스트 도구입니다. 외부 공개 시 반드시 별도 인증·접근통제·운영서버 구성이 필요합니다.

실제 Chrome을 통한 수동/자동 UI 검증: 취약점 15개·필터·상세·보고서·VM 새 진단 및 과거 QA 구분. 브라우저 시험 스크립트는 `tests/browser_smoke.cjs`로 보관했습니다.

## Ollama 모델 설정 (2026-12-18)

이 맥북에는 `qwen3.5:latest`, `qwen3.5-32k:latest`(각 9.7B)가 설치되어 있습니다. 기본값은 **`qwen3.5:latest`**이며 `CCE_OLLAMA_MODEL` 환경변수 또는 `POST /api/analyses`의 `model` 속성으로 바꿀 수 있습니다. 서버 시작 전 `ollama list` 및 `curl http://127.0.0.1:11434/api/tags`로 현재 설치 모델을 확인하세요.

```bash
# 기본 설치 모델 사용 (model 필드 없이 요청)
curl -X POST http://127.0.0.1:5055/api/analyses -H 'Content-Type: application/json' -d '{}'

# 다른 설치 모델을 명시적으로 선택
curl -X POST http://127.0.0.1:5055/api/analyses -H 'Content-Type: application/json' \
  -d '{"model":"qwen3.5-32k:latest"}'
```

**주의:** 모델 자체의 출력이 보안 진단을 검증한 것은 아닙니다. C팀 분석 결과는 개선안 초안이며 운영 변경 전 별도 검토해야 합니다.

### Qwen3.5 실측 분석 결과 및 근거 기반 처리

- 이 로컬 모델은 긴 구조화 JSON 요청에서 120초 타임아웃이 발생해, 통합본 `engines/ai_analyzer.py`에서는 `think:false`, JSON 스트리밍, 짧은 출력으로 변경했습니다. C팀 원본은 보존했습니다.
- 점검 증적과 기준이 명확한 U-47/U-48/U-11은 신뢰 가능한 **규칙 기반 개선안(`rule_grounded`)**을 즉시 생성하며 LLM이 쓴 것으로 가장하지 않습니다.
- 증거가 불충분한 U-03/U-05/U-18/U-43은 `evidence_gate`로 보류합니다. U-02는 Ollama로 실제 추론하되, 증적 밖의 단정 또는 불필요한 재부팅 권고 등을 금지하고 응답을 검증합니다.
- 2026-12-18 현재 스캔 테스트에서 `POST /api/analyses`의 HTTP 201 및 Ollama 모델 응답·저장·통합조회 성공. 단, U-02는 모델이 `needs_review`로 판단하여 확정 개선안을 출력하지 않았습니다. 개발 테스트 성공과 모든 개선안의 품질 검증은 별개입니다.
