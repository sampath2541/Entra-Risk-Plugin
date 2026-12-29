# Internal Entra ID Application Security Policy (2026)

## 1. Client Secrets & Certificates
- Client secrets MUST NOT have a lifetime exceeding 180 days (6 months).
- Expired credentials must be removed within 7 days of expiration.
- Production applications with high-privilege Graph permissions should use Managed Identity or Federated Identity Credentials instead of client secrets.

## 2. Microsoft Graph API Permissions
- Application permissions (App-only) such as Directory.ReadWrite.All, RoleManagement.ReadWrite.Directory, and Mail.ReadWrite are classified as CRITICAL and require CISO sign-off plus quarterly access review.
- Applications must follow least privilege and prefer Delegated permissions over Application permissions whenever a signed-in user is present.

## 3. SLA for Remediation
- CRITICAL findings: remediate or disable the app within 24 hours.
- HIGH findings: remediate within 7 calendar days.
- MEDIUM findings: remediate within 30 calendar days.
