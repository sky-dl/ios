"""Read-only workflow connection check; creates no certificate or signing job."""
import json
import os
import urllib.request

token = os.environ.get('IOS_SIGNING_TOKEN')
assert token and os.environ.get('CERT_PASSWORD'), 'Required Actions secrets are missing'
request = urllib.request.Request('https://ios-cert-app.pages.dev/api/signing/internal/health', headers={
    'Authorization': 'Bearer ' + token,
    'User-Agent': 'ios-cert-workflow-check/1.0',
})
with urllib.request.urlopen(request, timeout=60) as response:
    data = json.load(response)
assert data.get('success') is True
assert data['repository'] == 'sky-dl/ios' and data['private'] is False
assert data['ref'] == 'main'
assert data['certificate_ready'] and data['apple_configured'], 'Certificate configuration is incomplete'
active = {item['path'] for item in data['workflows'] if item['state'] == 'active'}
assert {'.github/workflows/queued-sign.yml', '.github/workflows/generate-shadan-certificate.yml'} <= active
print(json.dumps(data, ensure_ascii=False, indent=2))
print('PASS: public Actions runner -> authenticated Pages service -> public repository and private certificate storage')
