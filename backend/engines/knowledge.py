import json
import re
from pathlib import Path
KB=json.loads(Path(__file__).with_name('knowledge_base.json').read_text())

def context(item):
    return KB.get(item['item_id'],{})

def validate_text(item, text):
    k=context(item)
    if not k:
        return
    for path in re.findall(r'/etc/[A-Za-z0-9_./-]+',text):
        if path.rstrip('.') not in k['paths']:
            raise ValueError('허용되지 않은 설정 경로: '+path)
    if item['item_id']=='U-11' and ('로그 파일' in text or '로그 데이터' in text):
        raise ValueError('설정 파일과 로그 데이터 혼동 가능성')
    if item['item_id']=='U-48' and ('이력' not in text and '재사용' not in text):
        raise ValueError('비밀번호 이력 우회 목적 누락')
    if item['item_id']=='U-47' and any(x in text for x in ('영구적인 접근','영구 접근')):
        raise ValueError('위험 과장')
