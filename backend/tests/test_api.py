"""B/C/D integration tests without changing the Ubuntu VM or E frontend."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
from unittest import TestCase
from unittest.mock import patch
from urllib.error import URLError

from app import create_app
import service


class IntegrationTests(TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='cce-api-test-')
        self.data=Path(self.tmp.name)
        self.client=create_app(data_dir=self.data).test_client()

    def tearDown(self):
        self.tmp.cleanup()

    def test_integrated_dashboard_is_served_with_api_wiring(self):
        resp=self.client.get('/')
        self.assertEqual(resp.status_code,200)
        html=resp.get_data(as_text=True)
        resp.close()
        self.assertIn('SECURECHECK',html)
        self.assertIn('id="scan-button"',html)
        self.assertIn('id="analyze-button"',html)
        script=self.client.get('/main.js')
        self.assertEqual(script.status_code,200)
        js=script.get_data(as_text=True)
        script.close()
        self.assertIn('/api/assessments/latest',js)
        self.assertIn('performAction("/api/scans"',js)
        self.assertIn('state.qaApplies',js)
        self.assertNotIn('fetch("./scan_result.json")',js)
        css=self.client.get('/style.css')
        self.assertEqual(css.get_data().decode('utf-8')[:7],'@import')
        css.close()
        favicon=self.client.get('/favicon.svg')
        self.assertEqual(favicon.status_code,200)
        favicon.close()
        for path in ['/scan_result.json','/analysis_result.json','/risk_assessment.json']:
            self.assertEqual(self.client.get(path).status_code,404)

    def test_all_get_endpoints(self):
        paths=['/api/health','/api/assessments/latest','/api/scans/latest',
               '/api/analyses/latest','/api/risks/latest','/api/qa/reference','/api/assets/current']
        for path in paths:
            with self.subTest(path=path):
                response=self.client.get(path)
                self.assertEqual(response.status_code,200)
                self.assertIsInstance(response.json,dict)

    def test_initial_scan_matches_B_v22_and_D_reproducibility(self):
        data=self.client.get('/api/assessments/latest').json
        self.assertEqual(data['scan_source'],'reference_snapshot')
        self.assertEqual(data['scan']['scan_metadata']['scanner_version'],'2.2')
        self.assertEqual(len(data['joined_findings']),15)
        self.assertTrue(data['qa']['applies_to_current_scan'])
        qa=data['qa']['reference_result']
        self.assertEqual((qa['total_items'],qa['matched_items'],qa['match_rate']),(15,15,100.0))
        self.assertEqual(data['counts']['risk_high'],5)
        self.assertEqual(data['counts']['risk_pending'],3)

    def test_D_risk_calculation_exactly_matches_E_reference_risk_data(self):
        scan=service.read_json(service.REFERENCE_DIR/'scan_result.json')
        actual=service.risk_from_scan(scan)['details']
        expected=service.read_json(service.REFERENCE_DIR/'risk_assessment.json')['details']
        # D's placeholder note for '해당없음' can vary; all numeric decisions must agree.
        by_id={row['item_id']:row for row in expected}
        for row in actual:
            other=by_id[row['item_id']]
            for key in ('item_id','status','severity','asset_importance','risk_score','risk_grade','priority'):
                with self.subTest(item=row['item_id'],key=key):
                    self.assertEqual(row[key],other[key])

    def test_legacy_AI_is_not_mislabeled_as_new_v22_ollama(self):
        data=self.client.get('/api/assessments/latest').json
        ai=data['analysis']
        self.assertEqual(ai['source'],'historical_compatible_only')
        self.assertEqual(len(ai['analyses']),7)
        ids={x['item_id'] for x in ai['analyses']}
        self.assertNotIn('U-01',ids)
        self.assertNotIn('U-03',ids)
        self.assertTrue(all(x['analysis_origin']=='historical_v2.1_compatible_observation' for x in ai['analyses']))
        self.assertEqual(data['counts']['ai_matched'],7)

    def test_new_scan_never_inherits_old_AI_or_QA_claim(self):
        raw=service.read_json(service.REFERENCE_DIR/'scan_result.json')
        raw['scan_metadata']['scan_time']='2099-01-01 00:00:00'
        w={'scan_id':'mock-new','created_at':'2099-01-01T00:00:00Z','scan':raw}
        service.write_json_atomic(self.data/'scans/latest.json',w)
        data=self.client.get('/api/assessments/latest').json
        self.assertEqual(data['scan_source'],'vm_live')
        self.assertEqual(data['analysis']['source'],'not_analyzed')
        self.assertFalse(data['qa']['applies_to_current_scan'])
        self.assertEqual(data['counts']['ai_matched'],0)

    def test_mixed_llm_and_rule_based_processing_is_honestly_labeled(self):
        from engines.ai_analyzer import analyze_scan
        scan=service.read_json(service.REFERENCE_DIR/'scan_result.json')
        def fake_llm(item,model):
            self.assertEqual(item['item_id'],'U-02')
            self.assertEqual(model,'qwen3.5:latest')
            return {'decision':'needs_review','cause':None,'remediation':[],
                    'additional_checks':['활성 PAM 경로를 확인하세요.']}
        output=analyze_scan(scan,'qwen3.5:latest',generate=fake_llm)
        byid={x['item_id']:x for x in output['analyses']}
        self.assertEqual(len(byid),8)
        self.assertEqual(byid['U-02']['analysis_method'],'ollama')
        for i in ['U-47','U-48','U-11']:
            self.assertEqual(byid[i]['analysis_method'],'rule_grounded')
            self.assertEqual(byid[i]['decision'],'analyzed')
            self.assertTrue(byid[i]['remediation'])
        for i in ['U-03','U-05','U-18','U-43']:
            self.assertEqual(byid[i]['analysis_method'],'evidence_gate')
            self.assertEqual(byid[i]['decision'],'needs_review')

    def test_model_default_uses_installed_qwen35_and_can_override(self):
        from unittest.mock import patch
        with patch.object(service,'run_ai_analysis',return_value={'scan_metadata':{},'analyses':[]}) as mocked:
            r=self.client.post('/api/analyses',json={})
            self.assertEqual(r.status_code,201)
            self.assertEqual(mocked.call_args.args[2],'qwen3.5:latest')
        self.assertEqual(self.client.get('/api/health').json['ai_model_default'],'qwen3.5:latest')

    def test_missing_ollama_returns_503_without_writing_AI_result(self):
        with patch.object(service,'urlopen',side_effect=URLError('not running')):
            response=self.client.post('/api/analyses',json={'model':'qwen2.5:1.5b'})
        self.assertEqual(response.status_code,503)
        self.assertIn('Ollama',response.json['message'])
        self.assertFalse((self.data/'analyses/latest.json').exists())

    def test_scan_post_routes_to_safe_vm_runner(self):
        b=service.read_json(service.REFERENCE_DIR/'scan_result.json')
        w={'scan_id':'test-scan','scan':b}
        with patch.object(service,'scan_vm_readonly',return_value=w) as mock_runner:
            response=self.client.post('/api/scans')
        self.assertEqual(response.status_code,201)
        self.assertEqual(response.json['scan_id'],'test-scan')
        self.assertTrue(mock_runner.called)

    def test_remote_mutations_rejected(self):
        response=self.client.post('/api/scans',environ_base={'REMOTE_ADDR':'192.0.2.100'})
        self.assertEqual(response.status_code,403)
        response=self.client.post('/api/analyses',json={},environ_base={'REMOTE_ADDR':'192.0.2.100'})
        self.assertEqual(response.status_code,403)

    def test_cross_origin_operations_rejected(self):
        with patch.object(service,'scan_vm_readonly') as runner:
            response=self.client.post('/api/scans',headers={'Origin':'https://example.org'})
        self.assertEqual(response.status_code,403)
        runner.assert_not_called()

    def test_invalid_risk_or_scan_data_cannot_fake_quality(self):
        b=service.read_json(service.REFERENCE_DIR/'scan_result.json')
        b['details'][0]['severity']=0
        with self.assertRaises(service.IntegrationError):
            service.risk_from_scan(b)
        b=service.read_json(service.REFERENCE_DIR/'scan_result.json')
        b['summary']['양호']=999
        with self.assertRaises(service.IntegrationError):
            service.ensure_scan(b)


if __name__=='__main__':
    import unittest
    unittest.main()
