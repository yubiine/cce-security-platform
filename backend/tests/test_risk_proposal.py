import unittest
from engines.risk_proposal import compare

class RiskComparisonTests(unittest.TestCase):
    def test_comparison(self):
        risk={'risk_score':6,'risk_grade':'상 (High)','severity':2,'asset_importance':3}
        item={'status':'취약'}
        for severity,expected in [(2,'match'),(3,'mismatch'),(None,'needs_review'),(True,'needs_review')]:
            ai={'decision':'analyzed','risk_proposal':{'source':'ollama','severity':severity}}
            self.assertEqual(compare(item,risk,ai)['status'],expected)
        self.assertEqual(compare(item,risk,None)['status'],'not_analyzed')
        self.assertEqual(compare(item,risk,{'decision':'needs_review'})['status'],'needs_review')
        self.assertEqual(compare({'status':'양호'},risk,None)['status'],'not_applicable')
        self.assertEqual(risk['risk_score'],6)
