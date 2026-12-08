# Historical validation report

This report was inherited from the 1.2.2 baseline. Its original template files
are not included here and were not reverified for this development revision.
The current checks and limitations are in [review-summary.md](review-summary.md).
Explicit source references are now retained without a three-entry cap.


Validated against:

- `vulnerabilities-json.json` — official JSON import template supplied by the user
- `vulnerabilities-csv.csv` — official CSV import template supplied by the user
- `Web Application Penetration Test.json` — demo project export supplied by the user

## Confirmed contract

The JSON and CSV templates agree on the seven required narrative/import fields:
title, affected asset, priority, description, attack scenario, remediation
recommendation, and proof of concept. They also support independent numeric
severity and likelihood values, CVSS vector, notes, tags, and zero-day status.

The demo export confirms:

- CVSS vector and calculated base/temporal/environmental scores are dedicated
  vulnerability fields. A CVSS score must not be duplicated into description or
  the independent `severity` field.
- References use the vulnerability custom-field key `references`.
- Testing type uses the affected-asset custom-field key `finding_types`.
- The demonstrated testing-type option is `web_application`, displayed as “Web
  Application Assessment”. Other option values are tenant configuration and
  cannot be safely inferred from this export.

## Enforced checks

- Every generated vulnerability has all seven required fields.
- Priority is normalized; severity and likelihood remain independent 1–10 values.
- Every CVSS vector is syntactically validated and its base score is calculable.
- CVSS vectors are rejected if duplicated in narrative sections.
- Burp `Affected scope:` and similar scanner metadata are removed from description.
- Burp reference sections are extracted from remediation into `custom_fields` with
  key `references`.
- Burp hosts become affected assets and issue locations/paths become components;
  endpoint detail and HTTP evidence are stored on those components so the main
  finding narrative remains reusable.
- One to three references are guaranteed for every module.
- Source IDs, notes, useful source metadata, and grouped assets are retained.
- Burp HTTP evidence redacts authorization, cookies, API keys, passwords, and tokens.

## Automated coverage

The test suite exercises Burp, SpiderFoot JSON, SpiderFoot SQLite, Prowler,
PingCastle, BloodHound, and AzureHound. It validates the resulting AttackForge
document for every source module. Real-world source exports should still be added
as regression fixtures when available because vendor export shapes evolve.
