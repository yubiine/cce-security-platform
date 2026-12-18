"""Read-only integration of B scanner, C AI consulting, and D risk/QA outputs."""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.error import URLError
from urllib.request import urlopen
from uuid import uuid4

from engines.ai_analyzer import analyze_scan, requires_review, validate_scan

from engines.risk_proposal import propose, compare

ROOT = Path(__file__).resolve().parent
REFERENCE_DIR = ROOT / 'data' / 'reference'
DATA_DIR = ROOT / 'data'
VM_NAME = 'cce-lab-01'
VALID_STATUSES = {'양호', '취약', '수동확인필요', '점검오류', '해당없음'}


class IntegrationError(Exception):
    """A non-destructive integration failure suitable for an API error."""


def read_json(path: Path) -> dict:
    with path.open(encoding='utf-8-sig') as f:
        obj = json.load(f)
    if not isinstance(obj, dict):
        raise IntegrationError(f'JSON object expected: {path.name}')
    return obj


def write_json_atomic(path: Path, obj: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f'.{path.name}.{uuid4().hex}.tmp')
    try:
        with temporary.open('x', encoding='utf-8') as stream:
            json.dump(obj, stream, ensure_ascii=False, indent=2)
            stream.write('\n')
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def ensure_scan(scan: dict) -> dict:
    validate_scan(scan)
    if not isinstance(scan.get('scan_metadata'), dict):
        raise IntegrationError('scan_metadata must be an object')
    if not scan['details']:
        raise IntegrationError('Empty scans are not supported')
    for item in scan['details']:
        sev = item.get('severity')
        if type(sev) is not int or not 1 <= sev <= 3:
            raise IntegrationError(f"Invalid severity for {item['item_id']}")
    counts = Counter(row['status'] for row in scan['details'])
    expected = {'total_items':len(scan['details']),**{s:counts[s] for s in VALID_STATUSES}}
    summary = scan.get('summary')
    if not isinstance(summary,dict) or any(summary.get(key)!=value for key,value in expected.items()):
        raise IntegrationError('Scan summary does not match details')
    return scan


def current_scan(data_dir:Path=DATA_DIR,reference_dir:Path=REFERENCE_DIR) -> tuple[str,dict,str]:
    latest=data_dir/'scans/latest.json'
    if latest.exists():
        wrapper=read_json(latest)
        return wrapper['scan_id'],ensure_scan(wrapper['scan']),'vm_live'
    scan=ensure_scan(read_json(reference_dir/'scan_result.json'))
    return 'reference-v2.2-20261214',scan,'reference_snapshot'


def risk_from_scan(scan:dict,reference_dir:Path=REFERENCE_DIR)->dict:
    """D's project rule: risk = asset importance × scanner severity (provisional)."""
    ensure_scan(scan)
    template=read_json(reference_dir/'risk_assessment.json')
    asset=read_json(reference_dir/'asset_info.json')
    importance=asset['importance_value']
    if type(importance) is not int or not 1<=importance<=3:
        raise IntegrationError('Invalid asset importance')
    details=[]
    for item in scan['details']:
        status=item['status']; severity=item['severity']
        if status=='취약':
            score=importance*severity
            if 6<=score<=9: grade,priority='상 (High)',1
            elif 3<=score<=4: grade,priority='중 (Medium)',2
            elif 1<=score<=2: grade,priority='하 (Low)',3
            else: raise IntegrationError(f'Undefined D risk grade for score {score}')
            note=''
        elif status=='양호':
            score,grade,priority,note=0,'양호',None,''
        elif status=='해당없음':
            score,grade,priority,note=None,'해당 없음',None,'점검 대상 아님; 위험평가 제외'
        else:
            score,grade,priority,note=None,'확인 필요',None,'수동 확인 또는 점검 오류로 평가 보류'
        details.append({'item_id':item['item_id'],'status':status,'severity':severity,
                        'asset_importance':importance,'risk_score':score,'risk_grade':grade,
                        'priority':priority,'note':note})
    return {'model_name':template['model_name'],'version':template['version'],
            'asset':asset,'formula':template['formula'],
            'grade_thresholds':template['grade_thresholds'],'limitations':template['limitations'],
            'source_scan_time':scan['scan_metadata'].get('scan_time'),'details':details}


def compatible_legacy_analysis(scan:dict,reference_dir:Path=REFERENCE_DIR)->dict:
    """Surface comparable historical C advice; never claim it is newly generated AI."""
    old=read_json(reference_dir/'analysis_result.json')
    by_id={x['item_id']:x for x in scan['details']}
    chosen=[];excluded=[]
    match_fields=('item_id','title','status','current_value','standard_value','evidence')
    for row in old.get('analyses',[]):
        now=by_id.get(row.get('item_id'))
        if now is None or now['status'] in ('양호','해당없음'):
            excluded.append({'item_id':row.get('item_id'),'reason':'no longer an AI analysis target'})
            continue
        if any(now.get(k)!=row.get(k) for k in match_fields):
            excluded.append({'item_id':row['item_id'],'reason':'scanner observation or status changed'})
            continue
        if requires_review(now) and row.get('decision')!='needs_review':
            excluded.append({'item_id':row['item_id'],'reason':'current evidence gate requires manual review'})
            continue
        item={**row,'analysis_origin':'historical_v2.1_compatible_observation'}
        chosen.append(item)
    return {'scan_metadata':scan['scan_metadata'],'model':old.get('model'),
            'source':'historical_compatible_only','original_scan_metadata':old.get('scan_metadata'),
            'warning':'이전 v2.1에서 생성된 분석 중 관측값이 동일한 것만 표시. 현재 v2.2 재추론 결과가 아님.',
            'excluded':excluded,'analyses':chosen}


def current_analysis(scan_id:str,scan:dict,data_dir:Path=DATA_DIR,reference_dir:Path=REFERENCE_DIR)->dict:
    latest=data_dir/'analyses/latest.json'
    if latest.exists():
        wrapper=read_json(latest)
        if wrapper.get('scan_id')==scan_id:
            a=wrapper['analysis']
            if a.get('scan_metadata')!=scan['scan_metadata']:
                raise IntegrationError('Stored analysis metadata differs from current scan')
            return {**a,'source':'ollama_generated_for_current_scan','generated_at':wrapper['created_at']}
    if scan_id=='reference-v2.2-20261214':
        return compatible_legacy_analysis(scan,reference_dir)
    return {'scan_metadata':scan['scan_metadata'],'model':None,'source':'not_analyzed',
            'warning':'새 스캔에 대한 AI 분석이 아직 실행되지 않았습니다.','analyses':[]}


def combined_assessment(data_dir:Path=DATA_DIR,reference_dir:Path=REFERENCE_DIR)->dict:
    scan_id,scan,source=current_scan(data_dir,reference_dir)
    risk=risk_from_scan(scan,reference_dir)
    ai=current_analysis(scan_id,scan,data_dir,reference_dir)
    qa=read_json(reference_dir/'qa_summary.json')
    qa_applies=(source=='reference_snapshot' and
                scan['scan_metadata'].get('scan_time')==qa['source_scan_time'] and
                scan['scan_metadata'].get('scanner_version')==qa['scanner_version'])
    risks={x['item_id']:x for x in risk['details']}
    analyses={x['item_id']:x for x in ai['analyses']}
    joined=[{**item,'risk':risks[item['item_id']],'ai':analyses.get(item['item_id']),
             'comparison':compare(item,risks[item['item_id']],analyses.get(item['item_id']))}
            for item in scan['details']]
    return {'scan_id':scan_id,'scan_source':source,'scan':scan,'analysis':ai,'risk_assessment':risk,
            'asset':risk['asset'],'qa':{'reference_result':qa,'applies_to_current_scan':qa_applies,
                   'interpretation':'과거 B/D 스캔의 판정 재현성 비교이며 진단 정확도 측정이 아닙니다.'},
            'joined_findings':joined,
            'comparison_summary':dict(Counter(x['comparison']['status'] for x in joined)),
            'counts':{'total':len(joined),'ai_matched':sum(x['ai'] is not None for x in joined),
                      'risk_high':sum(x['risk']['risk_grade']=='상 (High)' for x in joined),
                      'risk_pending':sum(x['risk']['risk_grade']=='확인 필요' for x in joined)}}


def scan_vm_readonly(data_dir:Path=DATA_DIR,engine_path:Path=ROOT/'engines/cce_scanner.py')->dict:
    """Execute B's pure scan_all inside the existing Lima VM; never run __main__ writes."""
    source=engine_path.read_text(encoding='utf-8')
    runner=('import json,sys; scope={"__name__":"integrated_scanner_module"}; '
            'exec(compile(sys.stdin.read(),"cce_scanner.py","exec"),scope); '
            'print(json.dumps(scope["scan_all"](),ensure_ascii=False))')
    try:
        result=subprocess.run(['limactl','shell',VM_NAME,'--','python3','-c',runner],
                              input=source,capture_output=True,text=True,timeout=120,check=False)
    except (OSError,subprocess.TimeoutExpired) as exc:
        raise IntegrationError(f'VM scanner unavailable: {exc}') from exc
    if result.returncode!=0:
        raise IntegrationError(f'VM scanner failed (exit {result.returncode}): {result.stderr[-500:]}')
    try:
        scan=ensure_scan(json.loads(result.stdout.strip()))
    except (json.JSONDecodeError,KeyError,ValueError,TypeError) as exc:
        raise IntegrationError(f'VM scanner response invalid: {exc}') from exc
    scan_id=datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')+'-'+uuid4().hex[:8]
    wrapper={'scan_id':scan_id,'created_at':datetime.now(timezone.utc).isoformat(),
             'scan':scan}
    write_json_atomic(data_dir/'scans'/f'{scan_id}.json',wrapper)
    write_json_atomic(data_dir/'scans/latest.json',wrapper)
    return wrapper


def run_ai_analysis(scan_id:str,scan:dict,model:str,data_dir:Path=DATA_DIR)->dict:
    """Requires local Ollama; never save partial or synthetic AI responses as actual results."""
    if not re.fullmatch(r'[\w.:/-]{1,100}',model,flags=re.ASCII):
        raise IntegrationError('Invalid Ollama model name')
    try:
        with urlopen('http://127.0.0.1:11434/api/tags',timeout=2) as response:
            tags=json.load(response)
    except (URLError,OSError,ValueError) as exc:
        raise IntegrationError('Ollama is not running on localhost:11434') from exc
    if model not in {item.get('name') for item in tags.get('models',[])}:
        raise IntegrationError(f'Model {model} is not installed in Ollama')
    try:
        output=analyze_scan(scan,model,propose_risk=propose)
    except (ValueError,URLError,TimeoutError) as exc:
        raise IntegrationError(f'C AI analysis failed: {exc}') from exc
    wrapper={'scan_id':scan_id,'created_at':datetime.now(timezone.utc).isoformat(),
             'analysis':output}
    write_json_atomic(data_dir/'analyses'/f'{scan_id}.json',wrapper)
    write_json_atomic(data_dir/'analyses/latest.json',wrapper)
    return {**output,'source':'ollama_generated_for_current_scan','generated_at':wrapper['created_at']}
