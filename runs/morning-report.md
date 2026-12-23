# NightBreach — Executive Morning Threat Briefing

- **Run ID:** `shift-2026-12-22-7511b06f`
- **Target Repo:** `C:\Users\samee\OneDrive\Desktop\othor-ai`
- **Shift Duration:** 6h 30m (2026-12-22T17:55:08.817Z → 2026-12-23T00:25:13.227Z)
- **Security Posture Grade:** **F (0/100)** → **F (0/100)** after remediation
- **Modules Audited:** 68
- **SonarQube Quality Gate:** **PASSED**
- **Crash Recoveries:** 0 (0 completed modules repeated)
- **LLM Calls Used:** 180

## Risk Reduction Matrix (Before vs. After Remediation)

| Severity | Before | After | Fixed by Tirion |
|---|---:|---:|---:|
| Critical | 0 | 0 | 0 |
| High | 30 | 30 | 0 |
| Medium | 12 | 12 | 0 |
| Low | 0 | 0 | 0 |
| **Total** | **42** | **42** | **0** |

### SonarQube vs. Adversarial Blind-Spot Split
- **Caught by Adversarial Red-Team Only (Blind Spots):** 42
- **Corroborated by SonarQube + Red-Team:** 0
- **Caught by SonarQube Only:** 0

## Threat Dossiers (42)

### [High] Vertical Privilege Escalation & Missing AuthN/RBAC — `othor/admin/report.py:118-123`
- **Source:** `auth-auditor` · **Confidence:** 85% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-306` · `A01:2021-Broken Access Control` · CVSS **7.5** · Exploitability: **moderate** · Blast Radius: **tenant**
- **Attack Scenario:** An attacker with access to this function could request reports for any company by manipulating the 'slug' parameter, as there is no explicit check to ensure the requesting user has the necessary permissions to access reports for a specific company.
- **Evidence:**
```python
def runs(s: Session, *, now: dt.datetime, days: int, slug: str | None = None) -> Row:
    since = now - dt.timedelta(days=days)
    with system_scope("admin report: runs"):
        cs = _companies(s, slug)
        ids = [c.id for c in cs]
```
- **Verification PoC:**
```python
from fastapi.testclient import TestClient
client = TestClient(app)
response = client.get('/admin/report/runs?slug=any_company_slug')
assert response.status_code in (401, 403)
```
- **Suggested Fix:** Add a role check or permission verification to ensure the requesting user has the necessary permissions to access reports for the specified company.
- **Remediation Plan:** 1) Add a check to verify the user's role or permissions before accessing company-specific data.
2) Write a pytest test that verifies the access control mechanism is enforced for different user roles.

### [High] Vertical Privilege Escalation & Missing AuthN/RBAC — `othor/admin/report.py:61-73`
- **Source:** `auth-auditor` · **Confidence:** 85% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-306` · `A01:2021-Broken Access Control` · CVSS **7.5** · Exploitability: **moderate** · Blast Radius: **tenant**
- **Attack Scenario:** An attacker with access to this function could request company information for any company by manipulating the 'slug' parameter, as there is no explicit check to ensure the requesting user has the necessary permissions to access information for a specific company.
- **Evidence:**
```python
def companies(s: Session, *, slug: str | None = None) -> list[Row]:
    with system_scope("admin report: companies"):
        cs = _companies(s, slug)
        owners = dict(s.execute(...))
        step = _by_company(s.execute(...))
        src_total = _by_company(s.execute(...))
        src_connected = _by_company(s.execute(...))
        metrics = _by_company(s.execute(...))
        seen = _by_company(last_seen_by_company(s))
```
- **Verification PoC:**
```python
from fastapi.testclient import TestClient
client = TestClient(app)
response = client.get('/admin/report/companies?slug=any_company_slug')
assert response.status_code in (401, 403)
```
- **Suggested Fix:** Add a role check or permission verification to ensure the requesting user has the necessary permissions to access information for the specified company.
- **Remediation Plan:** 1) Add a check to verify the user's role or permissions before accessing company-specific data.
2) Write a pytest test that verifies the access control mechanism is enforced for different user roles.

### [High] Horizontal IDOR / BOLA — `othor/admin/report.py:192-192`
- **Source:** `auth-auditor` · **Confidence:** 85% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-639` · `A01:2021-Broken Access Control` · CVSS **6.5** · Exploitability: **moderate** · Blast Radius: **tenant**
- **Attack Scenario:** An authenticated user could potentially swap the 'slug' parameter to access the queue of another company if the 'ids' list is not properly restricted by the current user's permissions.
- **Evidence:**
```python
queue_q = queue_q.where(Job.company_id.in_(ids))
```
- **Verification PoC:**
```python
def test_idor_in_delivery(test_client, authenticated_user_token):
    response = test_client.get('/admin/report/delivery', params={'slug': 'other_company_slug'}, headers={'Authorization': f'Bearer {authenticated_user_token}'})
    assert response.status_code in (401, 403)
```
- **Suggested Fix:** Ensure that 'ids' is derived from the authenticated user's accessible companies only.
- **Remediation Plan:** 1) Modify _companies function to filter by current user's companies; 2) Write a test case verifying access to another company's data is blocked.

### [High] Horizontal IDOR / BOLA — `othor/admin/report.py:224-224`
- **Source:** `auth-auditor` · **Confidence:** 85% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-639` · `A01:2021-Broken Access Control` · CVSS **6.5** · Exploitability: **moderate** · Blast Radius: **tenant**
- **Attack Scenario:** An authenticated user could potentially swap the 'slug' parameter to access delivery data of another company if the 'ids' list is not properly restricted by the current user's permissions.
- **Evidence:**
```python
.where(Delivery.created_at >= since, Delivery.company_id.in_(ids))
```
- **Verification PoC:**
```python
def test_idor_in_delivery(test_client, authenticated_user_token):
    response = test_client.get('/admin/report/delivery', params={'slug': 'other_company_slug'}, headers={'Authorization': f'Bearer {authenticated_user_token}'})
    assert response.status_code in (401, 403)
```
- **Suggested Fix:** Ensure that 'ids' is derived from the authenticated user's accessible companies only.
- **Remediation Plan:** 1) Modify _companies function to filter by current user's companies; 2) Write a test case verifying access to another company's data is blocked.

### [High] Horizontal IDOR / BOLA — `othor/admin/report.py:246-246`
- **Source:** `auth-auditor` · **Confidence:** 85% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-639` · `A01:2021-Broken Access Control` · CVSS **6.5** · Exploitability: **moderate** · Blast Radius: **tenant**
- **Attack Scenario:** An authenticated user could potentially swap the 'slug' parameter to access recipient bounce data of another company if the 'ids' list is not properly restricted by the current user's permissions.
- **Evidence:**
```python
.where(Recipient.bounced_at.is_not(None), Recipient.company_id.in_(ids))
```
- **Verification PoC:**
```python
def test_idor_in_delivery(test_client, authenticated_user_token):
    response = test_client.get('/admin/report/delivery', params={'slug': 'other_company_slug'}, headers={'Authorization': f'Bearer {authenticated_user_token}'})
    assert response.status_code in (401, 403)
```
- **Suggested Fix:** Ensure that 'ids' is derived from the authenticated user's accessible companies only.
- **Remediation Plan:** 1) Modify _companies function to filter by current user's companies; 2) Write a test case verifying access to another company's data is blocked.

### [High] Horizontal IDOR / BOLA — `othor/admin/report.py:268-268`
- **Source:** `auth-auditor` · **Confidence:** 85% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-639` · `A01:2021-Broken Access Control` · CVSS **6.5** · Exploitability: **moderate** · Blast Radius: **tenant**
- **Attack Scenario:** An authenticated user could potentially swap the 'slug' parameter to access failure data of another company if the 'ids' list is not properly restricted by the current user's permissions.
- **Evidence:**
```python
.where(Delivery.status.in_(('failed', 'bounced'))).where(Delivery.created_at >= since, Delivery.company_id.in_(ids))
```
- **Verification PoC:**
```python
def test_idor_in_delivery(test_client, authenticated_user_token):
    response = test_client.get('/admin/report/delivery', params={'slug': 'other_company_slug'}, headers={'Authorization': f'Bearer {authenticated_user_token}'})
    assert response.status_code in (401, 403)
```
- **Suggested Fix:** Ensure that 'ids' is derived from the authenticated user's accessible companies only.
- **Remediation Plan:** 1) Modify _companies function to filter by current user's companies; 2) Write a test case verifying access to another company's data is blocked.

### [High] Horizontal IDOR / BOLA — `othor/admin/report.py:320-320`
- **Source:** `auth-auditor` · **Confidence:** 85% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-639` · `A01:2021-Broken Access Control` · CVSS **6.5** · Exploitability: **moderate** · Blast Radius: **tenant**
- **Attack Scenario:** An authenticated user could potentially swap the 'slug' parameter to access model call data of another company if the 'ids' list is not properly restricted by the current user's permissions.
- **Evidence:**
```python
.where(ModelCall.created_at >= since, ModelCall.company_id.in_(ids))
```
- **Verification PoC:**
```python
def test_idor_in_usage(test_client, authenticated_user_token):
    response = test_client.get('/admin/report/usage', params={'slug': 'other_company_slug'}, headers={'Authorization': f'Bearer {authenticated_user_token}'})
    assert response.status_code in (401, 403)
```
- **Suggested Fix:** Ensure that 'ids' is derived from the authenticated user's accessible companies only.
- **Remediation Plan:** 1) Modify _companies function to filter by current user's companies; 2) Write a test case verifying access to another company's data is blocked.

### [High] Horizontal IDOR / BOLA — `othor/ai/gateway.py:470-470`
- **Source:** `auth-auditor` · **Confidence:** 85% · **Origin:** `agent_blind_spot` | Fix: **reverted** (`nightshift/fix-AUTH-5666FC18`)
- **Taxonomy:** `CWE-639` · `A01:2021-Broken Access Control` · CVSS **6.5** · Exploitability: **moderate** · Blast Radius: **tenant**
- **Attack Scenario:** An attacker with a valid company_id can request data or perform actions for another company simply by substituting the company_id in the request.
- **Evidence:**
```python
company = Repo(s).get(Company, company_id)
```
- **Verification PoC:**
```python
resp = client.post('/complete', json={'company_id': 'attacker_company_id', 'prompt_id': 'valid_prompt_id', 'version': '1', 'inputs': {}})
assert resp.status_code in (401, 403)
```
- **Suggested Fix:** Ensure that the function checks if the current user is authorized to access the specified company_id.
- **Remediation Plan:** 1) Add a user authorization check using current_user.id or tenant_id.
2) Add a pytest test case to verify that unauthorized users cannot access another company's data.
- **Remediation Outcome (3 attempt(s)):** Reverted after 3 attempt(s). Last failure: failed

### [High] Vertical Privilege Escalation & Missing AuthN/RBAC — `othor/cli.py:412-414`
- **Source:** `auth-auditor` · **Confidence:** 80% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-306` · `A01:2021-Broken Access Control` · CVSS **7.5** · Exploitability: **moderate** · Blast Radius: **tenant**
- **Attack Scenario:** An authenticated user can access this admin command to retrieve company data without any role checks or authentication dependencies.
- **Evidence:**
```python
with _admin_session() as s:
    rows = report.companies(s, slug=company)
```
- **Verification PoC:**
```python
client = TestClient(app)
response = client.get('/admin/companies')
assert response.status_code == 403
```
- **Suggested Fix:** Add role checks to ensure only authorized users can access this command.
- **Remediation Plan:** 1) Add role checks to the admin_companies function; 2) Add a pytest test that verifies unauthenticated and unauthorized users receive a 403 status code.

### [High] Vertical Privilege Escalation & Missing AuthN/RBAC — `othor/cli.py:472-474`
- **Source:** `auth-auditor` · **Confidence:** 80% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-306` · `A01:2021-Broken Access Control` · CVSS **7.5** · Exploitability: **moderate** · Blast Radius: **tenant**
- **Attack Scenario:** An authenticated user can access this admin command to retrieve run data without any role checks or authentication dependencies.
- **Evidence:**
```python
with _admin_session() as s:
    doc = report.runs(s, now=_admin_now(), days=days, slug=company)
```
- **Verification PoC:**
```python
client = TestClient(app)
response = client.get('/admin/runs')
assert response.status_code == 403
```
- **Suggested Fix:** Add role checks to ensure only authorized users can access this command.
- **Remediation Plan:** 1) Add role checks to the admin_runs function; 2) Add a pytest test that verifies unauthenticated and unauthorized users receive a 403 status code.

### [High] Vertical Privilege Escalation & Missing AuthN/RBAC — `othor/cli.py:537-539`
- **Source:** `auth-auditor` · **Confidence:** 80% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-306` · `A01:2021-Broken Access Control` · CVSS **7.5** · Exploitability: **moderate** · Blast Radius: **tenant**
- **Attack Scenario:** An authenticated user can access this admin command to retrieve delivery data without any role checks or authentication dependencies.
- **Evidence:**
```python
with _admin_session() as s:
    doc = report.delivery(s, now=_admin_now(), days=days, slug=company)
```
- **Verification PoC:**
```python
client = TestClient(app)
response = client.get('/admin/delivery')
assert response.status_code == 403
```
- **Suggested Fix:** Add role checks to ensure only authorized users can access this command.
- **Remediation Plan:** 1) Add role checks to the admin_delivery function; 2) Add a pytest test that verifies unauthenticated and unauthorized users receive a 403 status code.

### [High] Vertical Privilege Escalation & Missing AuthN/RBAC — `othor/cli.py:594-597`
- **Source:** `auth-auditor` · **Confidence:** 80% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-306` · `A01:2021-Broken Access Control` · CVSS **7.5** · Exploitability: **moderate** · Blast Radius: **tenant**
- **Attack Scenario:** An authenticated user can access this admin command to retrieve morning check data without any role checks or authentication dependencies.
- **Evidence:**
```python
with ctx.sf() as s:
    rows, instance = morning.report(s, Path(ctx.settings.data_dir), _admin_now(), slug=company, replay=same, ledger=chain)
```
- **Verification PoC:**
```python
client = TestClient(app)
response = client.get('/admin/morning')
assert response.status_code == 403
```
- **Suggested Fix:** Add role checks to ensure only authorized users can access this command.
- **Remediation Plan:** 1) Add role checks to the admin_morning function; 2) Add a pytest test that verifies unauthenticated and unauthorized users receive a 403 status code.

### [High] Horizontal IDOR / BOLA — `othor/cli.py:977-978`
- **Source:** `auth-auditor` · **Confidence:** 85% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-639` · `A01:2021-Broken Access Control` · CVSS **6.5** · Exploitability: **moderate** · Blast Radius: **tenant**
- **Attack Scenario:** An attacker with admin privileges can revoke another admin's invitation by knowing the UUID of the invitation. This is an IDOR as the function does not check if the current admin is the owner of the invitation.
- **Evidence:**
```python
service = _admin_auth()
info = service.revoke_invitation(uuid.UUID(revoke))
```
- **Verification PoC:**
```python
from fastapi.testclient import TestClient
client = TestClient(app)
response = client.post('/admin/invites', data={'revoke': 'known-uuid-of-other-admin'})
assert response.status_code == 403
```
- **Suggested Fix:** Modify the `revoke_invitation` method to check if the current admin is authorized to revoke the given invitation.
- **Remediation Plan:** 1) Add a check in the `revoke_invitation` method to ensure the current admin is the owner of the invitation or has the necessary permissions.
2) Write a pytest regression test that verifies an unauthorized admin cannot revoke another admin's invitation.

### [High] Horizontal IDOR / BOLA — `othor/cli.py:1008-1011`
- **Source:** `auth-auditor` · **Confidence:** 85% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-639` · `A01:2021-Broken Access Control` · CVSS **6.5** · Exploitability: **moderate** · Blast Radius: **tenant**
- **Attack Scenario:** An attacker with admin privileges can propose splits for any company by knowing the company slug. This is an IDOR as the function does not check if the current admin is authorized to propose splits for the given company.
- **Evidence:**
```python
with _admin_session() as s:
co = s.scalars(sa.select(Company).where(Company.slug == company)).first()
if co is None:
typer.echo('No company with that slug.', err=True)
```
- **Verification PoC:**
```python
from fastapi.testclient import TestClient
client = TestClient(app)
response = client.post('/admin/propose-splits', data={'company': 'slug-of-other-admin'})
assert response.status_code == 403
```
- **Suggested Fix:** Modify the `admin_propose_splits` method to check if the current admin is authorized to propose splits for the given company.
- **Remediation Plan:** 1) Add a check in the `admin_propose_splits` method to ensure the current admin is authorized to propose splits for the given company.
2) Write a pytest regression test that verifies an unauthorized admin cannot propose splits for another admin's company.

### [High] Vertical Privilege Escalation & Missing AuthN/RBAC — `othor/ai/gateway.py:350-386`
- **Source:** `auth-auditor` · **Confidence:** 75% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-306` · `A01:2021-Broken Access Control` · CVSS **7.1** · Exploitability: **moderate** · Blast Radius: **tenant**
- **Attack Scenario:** An attacker could potentially manipulate the 'kind' parameter to access a different model provider or configuration that they should not have access to, leading to privilege escalation.
- **Evidence:**
```python
row = routing.choice(s, kind)
if row is not None:
    p = PRESETS.get(row.provider)
    if p is None or p.wire == "none":
        return False, "template"
```
- **Verification PoC:**
```python
test_client.get('/model_status', params={'kind': 'admin'})
assert resp.status_code == 403
```
- **Suggested Fix:** Ensure that the 'kind' parameter is validated against a list of allowed values and that the user has the appropriate permissions for the requested model provider or configuration.
- **Remediation Plan:** 1) Validate 'kind' parameter against allowed values.
2) Implement role-based access control to ensure users can only access their permitted model configurations.
3) Write pytest regression test to verify that unauthorized access is blocked.

### [High] Horizontal IDOR / BOLA — `othor/ai/providers/routing.py:223-225`
- **Source:** `auth-auditor` · **Confidence:** 75% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-639` · `A01:2021-Broken Access Control` · CVSS **6.5** · Exploitability: **moderate** · Blast Radius: **tenant**
- **Attack Scenario:** Step-by-step exploit narrative: attacker entry point -> flaw -> impact
1. Attacker sends a request to a route that utilizes `for_session` or `for_company` with a `company_id` that belongs to another company.
2. The `choice(s, kind)` function fetches the resource associated with `company_id` without explicitly checking if it belongs to the authenticated user's company.
3. The attacker can potentially access or manipulate resources that are not intended for their company.
- **Evidence:**
```python
row = choice(s, kind)
if row is None:
    return self.default
```
- **Verification PoC:**
```python
def test_horizontal_idor(test_client):
    response = test_client.get('/some-route', params={'company_id': 'other_company_uuid'})
    assert response.status_code in (401, 403)
```
- **Suggested Fix:** Ensure that the `choice(s, kind)` function filters resources by the authenticated user's company ID or tenant ID.
- **Remediation Plan:** 1) Modify the `choice(s, kind)` function to include a filter by `company_id`.
2) Add a pytest regression test verifying that attempting to access another company's resource returns 401 or 403.

### [High] Horizontal IDOR / BOLA — `othor/cli.py:840-841`
- **Source:** `auth-auditor` · **Confidence:** 75% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-639` · `A01:2021-Broken Access Control` · CVSS **6.5** · Exploitability: **moderate** · Blast Radius: **tenant**
- **Attack Scenario:** An authenticated attacker can specify the 'slug' of another company and potentially modify its trial settings if the proper authorization checks are not in place.
- **Evidence:**
```python
c = s.scalars(sa.select(Company).where(Company.slug == slug)).first()
```
- **Verification PoC:**
```python
client = typer.testing.CliRunner()
result = client.invoke(admin_trial, ['--slug', 'other_company_slug', '--extend', '10'])
assert result.exit_code == 0
```
- **Suggested Fix:** Ensure that the current user has the necessary permissions to modify the company's trial settings by adding an authorization check before making changes.
- **Remediation Plan:** 1) Add an authorization check to verify that the user has the necessary permissions to modify the company's trial settings.
2) Write a pytest test case to verify that an unauthorized user cannot modify the trial settings of another company.

### [High] Horizontal IDOR / BOLA — `othor/cli.py:888-889`
- **Source:** `auth-auditor` · **Confidence:** 75% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-639` · `A01:2021-Broken Access Control` · CVSS **6.5** · Exploitability: **moderate** · Blast Radius: **tenant**
- **Attack Scenario:** An authenticated attacker can specify the 'slug' of another company and potentially modify its AI token cap settings if the proper authorization checks are not in place.
- **Evidence:**
```python
c = s.scalars(sa.select(Company).where(Company.slug == slug)).first()
```
- **Verification PoC:**
```python
client = typer.testing.CliRunner()
result = client.invoke(admin_ai_cap, ['--slug', 'other_company_slug', '--tokens', '100'])
assert result.exit_code == 0
```
- **Suggested Fix:** Ensure that the current user has the necessary permissions to modify the company's AI token cap settings by adding an authorization check before making changes.
- **Remediation Plan:** 1) Add an authorization check to verify that the user has the necessary permissions to modify the company's AI token cap settings.
2) Write a pytest test case to verify that an unauthorized user cannot modify the AI token cap settings of another company.

### [High] Horizontal IDOR / BOLA — `othor/chat/proposals.py:73-74`
- **Source:** `auth-auditor` · **Confidence:** 85% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-639` · `A01:2021-Broken Access Control` · CVSS **7.5** · Exploitability: **moderate** · Blast Radius: **single_user**
- **Attack Scenario:** Attacker can request another user's proposal chat by manipulating the `subject` parameter in the request to point to another user's proposal ID.
- **Evidence:**
```python
if m is not None:
    return m
```
- **Verification PoC:**
```python
client = TestClient(app)
response = client.post('/reply', json={'subject': 'proposal:attacker-proposal-id', 'text': 'question'})
assert response.status_code in (401, 403)
```
- **Suggested Fix:** Ensure that the proposal belongs to the current user by adding a check for `current_user.id` or `tenant_id`.
- **Remediation Plan:** 1) Add a check to verify that the proposal belongs to the current user before returning the message.
2) Write a pytest regression test to verify that an unauthorized user cannot access another user's proposal chat.

### [High] Horizontal IDOR / BOLA — `othor/chat/proposals.py:148-150`
- **Source:** `auth-auditor` · **Confidence:** 85% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-639` · `A01:2021-Broken Access Control` · CVSS **7.5** · Exploitability: **moderate** · Blast Radius: **single_user**
- **Attack Scenario:** Attacker can apply or decline another user's proposal by manipulating the `subject` parameter in the request to point to another user's proposal ID.
- **Evidence:**
```python
p = proposal(s, t.subject)
if m is None or p is None or p.status != "open":
    return None
```
- **Verification PoC:**
```python
client = TestClient(app)
response = client.post('/apply', json={'subject': 'proposal:attacker-proposal-id', 'decline': false})
assert response.status_code in (401, 403)
```
- **Suggested Fix:** Ensure that the proposal belongs to the current user by adding a check for `current_user.id` or `tenant_id`.
- **Remediation Plan:** 1) Add a check to verify that the proposal belongs to the current user before allowing apply or decline actions.
2) Write a pytest regression test to verify that an unauthorized user cannot apply or decline another user's proposal.

### [High] Horizontal IDOR / BOLA — `othor/closing.py:59-60`
- **Source:** `auth-auditor` · **Confidence:** 60% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-639` · `A01:2021-Broken Access Control` · CVSS **7.5** · Exploitability: **moderate** · Blast Radius: **tenant**
- **Attack Scenario:** An attacker with a valid session could potentially manipulate the session or use a crafted request to interact with a source that is not owned by the tenant, leading to unauthorized access or modification.
- **Evidence:**
```python
sources = s.scalars(sa.select(Source).where(Source.deleted_at.is_(None))).all()
for src in sources:
```
- **Verification PoC:**
```python
client = TestClient(app)
response = client.post('/close', json={'company_id': 1, 'actor': 'attacker@example.com'})
assert response.status_code in (401, 403)
```
- **Suggested Fix:** Ensure that the query filters sources by the current tenant's ID.
- **Remediation Plan:** 1) Modify the query to include a filter for tenant_id: `s.scalars(sa.select(Source).where(Source.deleted_at.is_(None), Source.tenant_id == current_user.tenant_id)).all()`
2) Add a pytest test case to verify the fix: `def test_close_with_idor(client): response = client.post('/close', json={'company_id': 1, 'actor': 'attacker@example.com'}); assert response.status_code in (401, 403)`

### [High] Horizontal IDOR / BOLA — `othor/closing.py:115-116`
- **Source:** `auth-auditor` · **Confidence:** 60% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-639` · `A01:2021-Broken Access Control` · CVSS **7.5** · Exploitability: **moderate** · Blast Radius: **tenant**
- **Attack Scenario:** An attacker with a valid session could potentially manipulate the session or use a crafted request to reopen a company that they are not authorized to reopen, leading to unauthorized access or modification.
- **Evidence:**
```python
company.deleted_at = company.purge_after = company.closed_by = None
```
- **Verification PoC:**
```python
client = TestClient(app)
response = client.post('/reopen', json={'company_id': 1, 'actor': 'attacker@example.com'})
assert response.status_code in (401, 403)
```
- **Suggested Fix:** Ensure that the query filters companies by the current tenant's ID.
- **Remediation Plan:** 1) Modify the function to include a check for tenant_id: `if company.tenant_id != current_user.tenant_id: raise CloseError('Unauthorized')`
2) Add a pytest test case to verify the fix: `def test_reopen_with_idor(client): response = client.post('/reopen', json={'company_id': 1, 'actor': 'attacker@example.com'}); assert response.status_code in (401, 403)`

### [High] Horizontal IDOR / BOLA — `othor/closing.py:137-145`
- **Source:** `auth-auditor` · **Confidence:** 60% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-639` · `A01:2021-Broken Access Control` · CVSS **7.5** · Exploitability: **moderate** · Blast Radius: **tenant**
- **Attack Scenario:** An attacker with a valid session could potentially manipulate the session or use a crafted request to access members' information that they are not authorized to access, leading to unauthorized access or modification.
- **Evidence:**
```python
rows = s.execute(
    sa.select(AppUser.email, AppUser.name)
    .join(Membership, Membership.user_id == AppUser.id)
    .order_by(Membership.created_at)
).all()
return [(str(e), str(n or "")) for e, n in rows]
```
- **Verification PoC:**
```python
client = TestClient(app)
response = client.get('/members')
assert response.status_code in (401, 403)
```
- **Suggested Fix:** Ensure that the query filters members by the current tenant's ID.
- **Remediation Plan:** 1) Modify the query to include a filter for tenant_id: `rows = s.execute(sa.select(AppUser.email, AppUser.name).join(Membership, Membership.user_id == AppUser.id).where(Membership.tenant_id == current_user.tenant_id).order_by(Membership.created_at)).all()`
2) Add a pytest test case to verify the fix: `def test_members_with_idor(client): response = client.get('/members'); assert response.status_code in (401, 403)`

### [High] Horizontal IDOR / BOLA — `othor/briefs/rewrite.py:167-180`
- **Source:** `auth-auditor` · **Confidence:** 55% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-639` · `A01:2021-Broken Access Control` · CVSS **7.5** · Exploitability: **moderate** · Blast Radius: **tenant**
- **Attack Scenario:** An attacker with access to the system could potentially swap the `company_id` or other identifiers in the request to manipulate the data being accessed or modified.
- **Evidence:**
```python
template = {k: body.get(k, "") for k in FIELDS}
inputs = inputs_of(body)
sent, slots = slotted(inputs)
got = gateway.complete(company_id, PROMPT, VERSION, sent)
```
- **Verification PoC:**
```python
def test_idor(client):
    response = client.post('/rewrite', json={'company_id': 'attacker_company_id', 'body': {'title': 'test'}})
    assert response.status_code in (401, 403)
```
- **Suggested Fix:** Ensure that the `company_id` and other identifiers are validated against the current user's permissions or tenant scope.
- **Remediation Plan:** 1) Modify the function to include a check that the `company_id` corresponds to the authenticated user's tenant.
2) Add a pytest test case to verify that requests with unauthorized `company_id` values are rejected.

### [High] Horizontal IDOR / BOLA — `othor/connectors/credentials.py:32-32`
- **Source:** `auth-auditor` · **Confidence:** 55% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-639` · `A01:2021-Broken Access Control` · CVSS **7.5** · Exploitability: **moderate** · Blast Radius: **tenant**
- **Attack Scenario:** An attacker could potentially modify the source_id to store a secret under a different source_id they control, leading to unauthorized data manipulation.
- **Evidence:**
```python
blob = key.encrypt(json.dumps(secret, sort_keys=True).encode(), aad=_aad(company_id, source_id))
```
- **Verification PoC:**
```python
s = Session(); key = InstanceKey(); store(s, key, uuid.uuid4(), attacker_source_id, {'secret': 'value'}); assert s.scalars(sa.select(SourceSecret).where(SourceSecret.source_id == attacker_source_id)).first() is not None
```
- **Suggested Fix:** Ensure that the current user's company_id is checked against the provided company_id to prevent unauthorized access.
- **Remediation Plan:** 1) Add a check to verify the current user's company_id matches the provided company_id; 2) Add pytest test cases to verify that unauthorized users cannot store secrets under different source_ids.

### [High] Horizontal IDOR / BOLA — `othor/connectors/credentials.py:42-45`
- **Source:** `auth-auditor` · **Confidence:** 55% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-639` · `A01:2021-Broken Access Control` · CVSS **7.5** · Exploitability: **moderate** · Blast Radius: **tenant**
- **Attack Scenario:** An attacker could potentially modify the source_id to load a secret from a different source_id they control, leading to unauthorized data access.
- **Evidence:**
```python
row = s.scalars(sa.select(SourceSecret).where(SourceSecret.source_id == source_id)).first()
```
- **Verification PoC:**
```python
s = Session(); key = InstanceKey(); data = load(s, key, uuid.uuid4(), attacker_source_id); assert data is not None
```
- **Suggested Fix:** Ensure that the current user's company_id is checked against the provided company_id to prevent unauthorized access.
- **Remediation Plan:** 1) Add a check to verify the current user's company_id matches the provided company_id; 2) Add pytest test cases to verify that unauthorized users cannot load secrets from different source_ids.

### [High] Horizontal IDOR / BOLA — `othor/connectors/credentials.py:52-55`
- **Source:** `auth-auditor` · **Confidence:** 55% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-639` · `A01:2021-Broken Access Control` · CVSS **7.5** · Exploitability: **moderate** · Blast Radius: **tenant**
- **Attack Scenario:** An attacker could potentially modify the source_id to delete a secret from a different source_id they control, leading to unauthorized data manipulation.
- **Evidence:**
```python
row = s.scalars(sa.select(SourceSecret).where(SourceSecret.source_id == source_id)).first()
```
- **Verification PoC:**
```python
s = Session(); deleted = delete(s, attacker_source_id); assert deleted is True
```
- **Suggested Fix:** Ensure that the current user's company_id is checked against the provided company_id to prevent unauthorized access.
- **Remediation Plan:** 1) Add a check to verify the current user's company_id matches the provided company_id; 2) Add pytest test cases to verify that unauthorized users cannot delete secrets from different source_ids.

### [High] Horizontal IDOR / BOLA — `othor/briefs/service.py:197-199`
- **Source:** `auth-auditor` · **Confidence:** 55% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-639` · `A01:2021-Broken Access Control` · CVSS **6.5** · Exploitability: **moderate** · Blast Radius: **tenant**
- **Attack Scenario:** Attacker provides a run_id that corresponds to another user's findings, allowing unauthorized access to findings that are not theirs.
- **Evidence:**
```python
sa.select(Finding)
.where(Finding.run_id == issue.run_id, Finding.status == "open")
.order_by(Finding.fingerprint)
```
- **Verification PoC:**
```python
test_client.get('/findings', params={'run_id': 'attacker_run_id'})
assert resp.status_code in (401, 403)
```
- **Suggested Fix:** Ensure that the query filters by the current user's ID or tenant ID to prevent unauthorized access to other users' findings.
- **Remediation Plan:** 1) Modify the query to include a filter for current_user.id or tenant_id.
2) Write a pytest regression test that verifies an attacker cannot access another user's findings.

### [High] Horizontal IDOR / BOLA — `othor/cli.py:264-313`
- **Source:** `auth-auditor` · **Confidence:** 75% · **Origin:** `agent_blind_spot` | Fix: **reverted** (`nightshift/fix-AUTH-F24D86ED`)
- **Taxonomy:** `CWE-639` · `A01:2021-Broken Access Control` · CVSS **6.5** · Exploitability: **moderate** · Blast Radius: **single_user**
- **Attack Scenario:** An attacker could provide a `run_id` that belongs to another company, as there is no explicit check to ensure the run belongs to the authenticated user's company.
- **Evidence:**
```python
def resume(run_id: str) -> None:
    import uuid
    import sqlalchemy as sa
    from othor.core.tenancy import system_scope, tenant_scope
    from othor.engine import orchestrator
    from othor.engine.models import Run
    ctx, _ = _engine_ctx(None)
    with ctx.sf() as s, system_scope("cli: resume a run"):
        r = s.scalars(sa.select(Run).where(Run.id == uuid.UUID(run_id))).first()
        if r is None:
            typer.echo(f"No run {run_id}.", err=True)
            raise typer.Exit(1)
        cid = r.company_id
    with tenant_scope(cid):
        status = orchestrator.execute(ctx, uuid.UUID(run_id))
    _print_run(ctx, cid, uuid.UUID(run_id), status)
```
- **Verification PoC:**
```python
run_id_of_another_company = 'some_other_company_run_id'
resume(run_id_of_another_company)
assert resp.status_code in (401, 403)
```
- **Suggested Fix:** Add a check to ensure the run belongs to the authenticated user's company before proceeding with the operation.
- **Remediation Plan:** 1) Add a check to ensure the run belongs to the authenticated user's company.
2) Add a pytest regression test to verify the PoC is blocked.
- **Remediation Outcome (3 attempt(s)):** Reverted after 3 attempt(s). Last failure: failed

### [High] Path Traversal & Arbitrary File Read/Write — `othor/ai/gateway.py:210-211`
- **Source:** `input-auditor` · **Confidence:** 55% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-22` · `A07:2021-Security Misconfiguration` · CVSS **7.5** · Exploitability: **moderate** · Blast Radius: **single_user**
- **Attack Scenario:** An attacker could potentially craft input to manipulate the content of the message, leading to path traversal or arbitrary file read/write if the text content is improperly handled later in the code.
- **Evidence:**
```python
if kind == "text":
    texts.append(str(b.get("text", "")))
```
- **Verification PoC:**
```python
Input: {'role': 'user', 'content': [{'type': 'text', 'text': '../../etc/passwd'}]} 
Expected: The system should reject or sanitize the input to prevent path traversal attacks.
```
- **Suggested Fix:** Ensure all user inputs are properly sanitized and validated before being used in file operations or further processing.
- **Remediation Plan:** 1) Validate and sanitize the 'text' content to ensure it does not contain any malicious path traversal sequences.
2) Write a pytest to verify that the input containing path traversal sequences is rejected or sanitized.

### [Medium] Cryptographic Weaknesses — `othor/ai/gateway.py:300-301`
- **Source:** `config-auditor` · **Confidence:** 88% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-327` · `A02:2021-Cryptographic Failures` · CVSS **5.5** · Exploitability: **moderate** · Blast Radius: **system_wide**
- **Attack Scenario:** An attacker could exploit the use of SHA-256 without a salt for password hashing or sensitive data, leading to potential pre-image attacks or rainbow table attacks if the input data is predictable.
- **Evidence:**
```python
return hashlib.sha256(blob.encode()).hexdigest()
```
- **Verification PoC:**
```python
def test_input_hash_salt():
    assert input_hash('test', 'v1', 'data') != hashlib.sha256(b'data').hexdigest()
```
- **Suggested Fix:** Use a salt with the hash function to protect against rainbow table attacks and pre-image attacks.
- **Remediation Plan:** 1) Modify the input_hash function to include a unique salt for each hash.
2) Add a pytest test to verify that the hash function includes a salt.

### [Medium] Chaos & Resource-Exhaustion DoS — `othor/audit/view.py:501-501`
- **Source:** `config-auditor` · **Confidence:** 85% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-770` · `A09:2021-Security Logging and Monitoring Failures` · CVSS **5.3** · Exploitability: **moderate** · Blast Radius: **system_wide**
- **Attack Scenario:** An attacker could provide a large number of events, causing the server to process a large number of actors, potentially exhausting server resources.
- **Evidence:**
```python
ppl = people(s, (e.actor for e in events))
```
- **Verification PoC:**
```python
def test_large_event_list_dos():
    large_events = [Event(actor=f'actor_{i}') for i in range(10000)]
    with pytest.raises(MemoryError):
        people(mock_session, (e.actor for e in large_events))
```
- **Suggested Fix:** Implement pagination or batching for processing large lists of events to prevent resource exhaustion.
- **Remediation Plan:** 1) Modify the `people` function to handle large inputs more efficiently.
2) Write a pytest test case that simulates a large input and verifies that the function does not exhaust resources.

### [Medium] Chaos & Resource-Exhaustion DoS — `othor/ai/providers/routing.py:223-224`
- **Source:** `config-auditor` · **Confidence:** 75% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-770` · `A07:2021-Identification and Authentication Failures` · CVSS **5.3** · Exploitability: **moderate** · Blast Radius: **tenant**
- **Attack Scenario:** Step-by-step exploit narrative: attacker crafts input that causes the 'choice' function to perform excessive computation or enter an infinite loop, leading to resource exhaustion for a specific tenant.
- **Evidence:**
```python
row = choice(s, kind)
if row is None:
```
- **Verification PoC:**
```python
def test_choice_dos(mocker):
    mocker.patch('othor.ai.providers.routing.choice', side_effect=EndlessLoop)
    with pytest.raises(TimeoutError):
        router.for_session(mock_session, mock_company_id, 'malicious_kind')
```
- **Suggested Fix:** Ensure that the 'choice' function has proper guards against malicious input and does not lead to excessive computation or infinite loops.
- **Remediation Plan:** 1) Add input validation and bounds checking in the 'choice' function; 2) Exact pytest regression test verifying the PoC is blocked by the new checks.

### [Medium] Cryptographic Weaknesses — `othor/ai/gateway.py:74-74`
- **Source:** `config-auditor` · **Confidence:** 85% · **Origin:** `agent_blind_spot` | Fix: **reverted** (`nightshift/fix-CFG-729F5860`)
- **Taxonomy:** `CWE-327` · `A02:2021-Cryptographic Failures` · CVSS **5.5** · Exploitability: **moderate** · Blast Radius: **single_user**
- **Attack Scenario:** An attacker with access to the hash can use rainbow table attacks or brute-force to retrieve the original data if the data is not sufficiently random or complex.
- **Evidence:**
```python
return hashlib.sha256(self.data).hexdigest()
```
- **Verification PoC:**
```python
def test_sha256_hashing(self):
    attachment = Attachment(kind='pdf', media_type='application/pdf', data=b'testdata', name='test.pdf')
    assert attachment.sha256 != hashlib.md5(attachment.data).hexdigest()
```
- **Suggested Fix:** Use a stronger hashing algorithm like SHA-3 or BLAKE2 for hashing sensitive data.
- **Remediation Plan:** 1) Replace hashlib.sha256 with hashlib.sha3_256 or hashlib.blake2b in line 74.
2) Add a pytest test case to verify the new hash function is being used.
- **Remediation Outcome (3 attempt(s)):** Reverted after 3 attempt(s). Last failure: failed

### [Medium] Horizontal IDOR / BOLA — `othor/chat/questions.py:240-241`
- **Source:** `auth-auditor` · **Confidence:** 85% · **Origin:** `agent_blind_spot` | Fix: **reverted** (`nightshift/fix-AUTH-82B3BF74`)
- **Taxonomy:** `CWE-639` · `A01:2021-Broken Access Control` · CVSS **5.5** · Exploitability: **moderate** · Blast Radius: **single_user**
- **Attack Scenario:** Step-by-step exploit narrative: attacker crafts a request with a valid item_id that belongs to another user -> function _question attempts to fetch the Question object using the provided item_id -> if no tenant or owner check is in place, the attacker can access another user's Question resource.
- **Evidence:**
```python
q = _question(s, str(it["id"]))
```
- **Verification PoC:**
```python
import pytest
from fastapi.testclient import TestClient

def test_horizontal_idor(client: TestClient):
    response = client.post('/apply', json=[{"id": "q:another_users_question_id", "choice": "some_choice"}])
    assert response.status_code in (401, 403)
```
- **Suggested Fix:** Ensure that the _question function checks if the fetched Question object belongs to the current user or is within the current tenant scope.
- **Remediation Plan:** 1) Add a check in _question to verify the Question object's ownership or tenant scope; 2) Write a pytest regression test that verifies the PoC is blocked by the new check.
- **Remediation Outcome (3 attempt(s)):** Reverted after 3 attempt(s). Last failure: failed

### [Medium] Race Condition — `othor/ai/gateway.py:371-379`
- **Source:** `auth-auditor` · **Confidence:** 60% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-362` · `A01:2021-Broken Access Control` · CVSS **5.1** · Exploitability: **moderate** · Blast Radius: **tenant**
- **Attack Scenario:** An attacker could exploit a race condition to bypass the rate limiting or quota checks by making rapid requests that outpace the system's ability to accurately track usage.
- **Evidence:**
```python
if row is None and company is not None and over_cap(s, company.ai_cap_tokens, settings.ai_monthly_tokens, ZoneInfo(company.timezone), now):
```
- **Verification PoC:**
```python
test_client.get('/model_status', params={'rapid': 'true'})
assert usage_count_within_allotted_limit()
```
- **Suggested Fix:** Implement proper synchronization mechanisms or use a more robust method to track and enforce rate limits and quotas.
- **Remediation Plan:** 1) Use database transactions or locks to ensure atomicity of usage checks.
2) Implement rate limiting using a centralized service or distributed system.
3) Write pytest regression test to simulate rapid requests and verify that usage is correctly tracked and limited.

### [Medium] Broad try/except — `othor/ai/gateway.py:490-490`
- **Source:** `auth-auditor` · **Confidence:** 85% · **Origin:** `agent_blind_spot` | Fix: **reverted** (`nightshift/fix-AUTH-507F5EDA`)
- **Taxonomy:** `CWE-703` · `A04:2021-Insecure Design` · CVSS **5** · Exploitability: **moderate** · Blast Radius: **single_user**
- **Attack Scenario:** A broad try/except block catches all exceptions, potentially leading to a fail-open scenario where exceptions are silently ignored, allowing unauthorized actions or data exposure.
- **Evidence:**
```python
reply = provider.call(system, messages, schema, max_tokens=PROMPT_MAX_TOKENS.get(prompt_id, MAX_TOKENS))
```
- **Verification PoC:**
```python
with pytest.raises(ProviderUnavailable):
    provider.call = MagicMock(side_effect=ProviderUnavailable)
    provider.call(system, messages, schema, max_tokens=PROMPT_MAX_TOKENS.get(prompt_id, MAX_TOKENS))
```
- **Suggested Fix:** Catch specific exceptions only to avoid silent failures.
- **Remediation Plan:** 1) Modify the try/except block to catch only specific exceptions.
2) Add a pytest test case to ensure that specific exceptions are raised and handled appropriately.
- **Remediation Outcome (3 attempt(s)):** Reverted after 3 attempt(s). Last failure: failed

### [Medium] Horizontal IDOR / BOLA — `othor/audit/view.py:491-510`
- **Source:** `auth-auditor` · **Confidence:** 50% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-639` · `A01:2021-Broken Access Control` · CVSS **5.3** · Exploitability: **moderate** · Blast Radius: **tenant**
- **Attack Scenario:** An attacker could potentially modify the `Filters` object (`f`) to include IDs or parameters that allow them to access events or resources belonging to other users, if the filters are not properly scoped to the current user.
- **Evidence:**
```python
def page(
    s: Session, f: Filters, now: dt.datetime, after: str | None = None, size: int = PAGE
) -> Page:
    """One page of rows, newest first; `more` is the next page's cursor (None at the end)."""
    since = _since(f.days, _utc(now))
    cur = _cursor(after)
    ppl = people(s)
    events = list(s.scalars(_events_query(f, ppl, since, cur).limit(size + 1)))
```
- **Verification PoC:**
```python
client = TestClient(app)
filters = Filters(who='userA', kind='activity')
response = client.get('/audit/page', json={'filters': filters, 'after': None, 'size': 10})
assert response.status_code in (401, 403)
```
- **Suggested Fix:** Ensure that the `Filters` object is properly scoped to the current user by adding checks or modifying the query to filter by `current_user.id` or `tenant_id`.
- **Remediation Plan:** 1) Modify the `_events_query` function to include a filter by `current_user.id` or `tenant_id`.
2) Write a pytest regression test to verify that an unauthorized user cannot access other users' events.

### [Medium] Chaos & Resource-Exhaustion DoS — `othor/ai/providers/openai_compat.py:132-136`
- **Source:** `config-auditor` · **Confidence:** 75% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-400` · `A07:2021-Security Misconfiguration` · CVSS **4.3** · Exploitability: **moderate** · Blast Radius: **single_user**
- **Attack Scenario:** Outbound HTTP request without a timeout can hang indefinitely if the server does not respond.
- **Evidence:**
```python
def _post(self, body: dict[str, Any]) -> dict[str, Any]:
        params = {"api-version": AZURE_API_VERSION} if self._p.azure else None
        resp = self._client.post(self._url, json=body, headers=self._headers(), params=params)
        resp.raise_for_status()
        data = resp.json()
```
- **Verification PoC:**
```python
assert 'timeout' in provider_instance._client.post.call_args.kwargs
```
- **Suggested Fix:** Ensure all outbound HTTP requests have a timeout parameter set.
- **Remediation Plan:** 1) Add a timeout parameter to the post request in _post method.
2) Add a pytest test case that asserts the presence of a timeout in the HTTP request.

### [Medium] Chaos & Resource-Exhaustion DoS — `othor/ai/providers/routing.py:144-144`
- **Source:** `config-auditor` · **Confidence:** 50% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-400` · `A09:2021-Security Misconfiguration` · CVSS **6.5** · Exploitability: **moderate** · Blast Radius: **single_user**
- **Attack Scenario:** Step-by-step exploit narrative: attacker crafts a request to the OllamaProvider with a malicious URL that can cause resource exhaustion or denial of service due to lack of proper validation or timeout settings in the transport layer.
- **Evidence:**
```python
OllamaProvider(url, row.model_id, context=settings.model_context, think=settings.model_think, transport=transport)
```
- **Verification PoC:**
```python
test_ollama_provider_dos:
    settings = MagicMock(model_context='context', model_think='think')
    row = MagicMock(provider='ollama', base_url='http://malicious-url.com', model_id='model_id')
    transport = MagicMock()
    provider = build(settings, row, uuid.uuid4(), transport=transport)
    with pytest.raises(httpcore.ConnectTimeout):
        provider.call('prompt')
```
- **Suggested Fix:** Ensure that the transport layer has proper timeout settings to prevent indefinite blocking and resource exhaustion.
- **Remediation Plan:** 1) Add timeout settings to the transport layer in the OllamaProvider constructor.
2) Exact pytest regression test verifying the PoC is blocked by asserting a timeout exception is raised.

### [Medium] Information & Error Oracle Leakage — `othor/ai/providers/openai_compat.py:74-80`
- **Source:** `config-auditor` · **Confidence:** 75% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-209` · `A06:2021-Security Misconfiguration` · CVSS **2.3** · Exploitability: **moderate** · Blast Radius: **single_user**
- **Attack Scenario:** Attacker gains access to the representation of the provider instance, which indirectly reveals the API key presence or absence.
- **Evidence:**
```python
def _headers(self) -> dict[str, str]:
        if not self._key:
            return {}
        if self._p.azure:
            return {"api-key": self._key}
        return {"Authorization": f"Bearer {self._key}"}
```
- **Verification PoC:**
```python
assert 'api-key' in repr(provider_instance._headers()) if provider_instance._p.azure else 'Authorization' in repr(provider_instance._headers())
```
- **Suggested Fix:** Ensure that API keys are never exposed in any form of object representation.
- **Remediation Plan:** 1) Modify __repr__ to exclude sensitive information.
2) Add a pytest test case that asserts the absence of API keys in the repr output.

### [Medium] Information & Error Oracle Leakage — `othor/ai/gateway.py:483-486`
- **Source:** `config-auditor` · **Confidence:** 50% · **Origin:** `agent_blind_spot` | Needs human review
- **Taxonomy:** `CWE-209` · `A05:2021-Security Misconfiguration` · CVSS **3.3** · Exploitability: **moderate** · Blast Radius: **single_user**
- **Attack Scenario:** Attacker could attempt to manipulate the `inputs` or `attachments` to cause unexpected behavior or information leakage through the constructed `messages` object.
- **Evidence:**
```python
user_text = json.dumps(inputs, ensure_ascii=False, sort_keys=True, default=str)
content: list[dict[str, Any]] = [a.block() for a in attachments]
content.append({"type": "text", "text": user_text})
messages = [*history, {"role": "user", "content": content}]
```
- **Verification PoC:**
```python
inputs = {"__class__": "__globals__", "__builtins__": "__builtins__"}
attachments = []
# The above payload might lead to unexpected behavior if not properly sanitized
assert 'unexpected_behavior' not in str(messages)
```
- **Suggested Fix:** Sanitize and validate all inputs before constructing message objects to prevent unexpected behavior and information leakage.
- **Remediation Plan:** 1) Validate and sanitize the `inputs` and `attachments` dictionaries before using them to construct the `messages` list.
2) Add pytest test cases to ensure that malicious payloads do not lead to unexpected behavior or information leakage.

## Honest Handover: Failed Fixes & Discarded False Positives

- **Fix `AUTH-5666FC18` (reverted, `nightshift/fix-AUTH-5666FC18`, 3 attempt(s)):** Reverted after 3 attempt(s). Last failure: failed
- **Fix `AUTH-F24D86ED` (reverted, `nightshift/fix-AUTH-F24D86ED`, 3 attempt(s)):** Reverted after 3 attempt(s). Last failure: failed
- **Fix `CFG-729F5860` (reverted, `nightshift/fix-CFG-729F5860`, 3 attempt(s)):** Reverted after 3 attempt(s). Last failure: failed
- **Fix `AUTH-82B3BF74` (reverted, `nightshift/fix-AUTH-82B3BF74`, 3 attempt(s)):** Reverted after 3 attempt(s). Last failure: failed
- **Fix `AUTH-507F5EDA` (reverted, `nightshift/fix-AUTH-507F5EDA`, 3 attempt(s)):** Reverted after 3 attempt(s). Last failure: failed
- **Discarded `Horizontal IDOR / BOLA` at `othor/admin/report.py:350` (85% confidence):** Grounding check failed: cited evidenceSnippet did not match othor/admin/report.py:350-350 (29% token match)
- **Discarded `Horizontal IDOR / BOLA` at `othor/briefs/service.py:132` (55% confidence):** Grounding check failed: cited evidenceSnippet did not match othor/briefs/service.py:132-135 (33% token match)
- **Discarded `Hardcoded Secrets, Fallback Defaults & AI Supply-Chain Risks` at `othor/ai/providers/openai_compat.py:56` (30% confidence):** Confidence 30% is below the minimum threshold (50%)

