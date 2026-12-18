"""SECURECHECK local-only integration API (B scanner + C AI + D risk/QA)."""
from pathlib import Path
import os
from flask import Flask, jsonify, request, send_from_directory
import service


def create_app(data_dir=None,reference_dir=None):
    app=Flask(__name__)
    app.json.ensure_ascii=False
    app.config['CCE_OLLAMA_MODEL']=os.environ.get('CCE_OLLAMA_MODEL','qwen3.5:latest')

    @app.get('/')
    def dashboard():
        return send_from_directory('frontend','index.html',max_age=0)

    @app.get('/favicon.svg')
    def dashboard_favicon():
        return send_from_directory('frontend','favicon.svg',max_age=0)

    @app.get('/main.js')
    def dashboard_js():
        return send_from_directory('frontend','main.js',max_age=0)

    @app.get('/style.css')
    def dashboard_css():
        return send_from_directory('frontend','style.css',max_age=0)

    @app.after_request
    def no_cache_for_api(response):
        if request.path.startswith('/api/'):
            response.headers['Cache-Control']='no-store'
        return response
    d=Path(data_dir) if data_dir else service.DATA_DIR
    ref=Path(reference_dir) if reference_dir else service.REFERENCE_DIR

    @app.errorhandler(service.IntegrationError)
    def integration_error(exc):
        return jsonify({'error':'integration_error','message':str(exc)}),503

    @app.errorhandler(ValueError)
    def invalid_data(exc):
        return jsonify({'error':'invalid_data','message':str(exc)}),422

    @app.get('/api/health')
    def health():
        scan_id,scan,source=service.current_scan(d,ref)
        return jsonify({'status':'ok','service':'SECURECHECK Integration API',
                        'scanner_version':scan['scan_metadata'].get('scanner_version'),
                        'scan_id':scan_id,'scan_source':source,
                        'ai_model_default':app.config['CCE_OLLAMA_MODEL']})

    @app.get('/api/assessments/latest')
    def assessment():
        return jsonify(service.combined_assessment(d,ref))

    @app.get('/api/scans/latest')
    def scans():
        scan_id,scan,source=service.current_scan(d,ref)
        return jsonify({'scan_id':scan_id,'source':source,'scan':scan})

    @app.get('/api/analyses/latest')
    def analyses():
        scan_id,scan,_=service.current_scan(d,ref)
        return jsonify(service.current_analysis(scan_id,scan,d,ref))

    @app.get('/api/risks/latest')
    def risk():
        _,scan,_=service.current_scan(d,ref)
        return jsonify(service.risk_from_scan(scan,ref))

    @app.get('/api/qa/reference')
    def qa():
        return jsonify({'source':'D team historical B-v2.2 retest',
                        'qa':service.read_json(ref/'qa_summary.json'),
                        'warning':'이 결과는 2026-12-14 재현성 비교이며 신규 스캔의 QA 결과가 아닙니다.'})

    @app.get('/api/assets/current')
    def asset():
        return jsonify(service.read_json(ref/'asset_info.json'))

    def is_authorized_local_operation():
        # Reject browser requests from unrelated websites to prevent localhost CSRF.
        origin=request.headers.get('Origin')
        return (request.remote_addr in ('127.0.0.1','::1') and
                (not origin or origin in ('http://127.0.0.1:5055','http://localhost:5055')))

    @app.post('/api/scans')
    def run_scan():
        # Only loopback callers may trigger a scan. This app must not be publicly exposed.
        if not is_authorized_local_operation():
            return jsonify({'error':'forbidden','message':'Only local scan operations are allowed'}),403
        wrapper=service.scan_vm_readonly(data_dir=d)
        return jsonify({'scan_id':wrapper['scan_id'],'scan':wrapper['scan'],
                        'source':'vm_live','warning':'read-only scan only, no server settings modified'}),201

    @app.post('/api/analyses')
    def run_analysis():
        if not is_authorized_local_operation():
            return jsonify({'error':'forbidden','message':'Only local AI operations are allowed'}),403
        body=request.get_json(silent=True) or {}
        if not isinstance(body,dict):
            return jsonify({'error':'invalid_request','message':'Expected a JSON object'}),400
        model=body.get('model',app.config['CCE_OLLAMA_MODEL'])
        if not isinstance(model,str):
            return jsonify({'error':'invalid_request','message':'model must be a string'}),400
        scan_id,scan,_=service.current_scan(d,ref)
        return jsonify(service.run_ai_analysis(scan_id,scan,model,d)),201

    return app


app=create_app()

if __name__=='__main__':
    # Development/server local only, not an authenticated public API.
    app.run(host='127.0.0.1',port=int(os.environ.get('PORT','5055')),debug=False)
