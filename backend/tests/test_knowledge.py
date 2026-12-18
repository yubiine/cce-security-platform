import unittest
from unittest.mock import patch
from engines.knowledge import KB,validate_text
from engines.risk_proposal import propose
import service
class KnowledgeTests(unittest.TestCase):
    def test_coverage(self):
        _,scan,_=service.current_scan()
        self.assertEqual(set(KB),{x['item_id'] for x in scan['details']})
    def test_errors(self):
        for i,t in [('U-47','/etc/pam.d/system-auth'),('U-48','장기간 접근'),('U-11','로그 파일 권한')]:
            with self.assertRaises(ValueError): validate_text({'item_id':i},t)
    def test_retry(self):
        with patch('engines.risk_proposal._propose',side_effect=[ValueError('bad'),{'severity':2}]) as m:
            self.assertEqual(propose({},'model')['attempts'],2)
            self.assertEqual(m.call_count,2)
        with patch('engines.risk_proposal._propose',side_effect=ValueError('bad')):
            self.assertEqual(propose({},'model')['validation'],'failed')
