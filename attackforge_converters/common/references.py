from __future__ import annotations

from typing import Iterable

DEFAULT_REFERENCES = {
    "burp": ["https://portswigger.net/web-security", "https://owasp.org/www-project-web-security-testing-guide/", "https://cwe.mitre.org/"],
    "spiderfoot": ["https://www.spiderfoot.net/documentation/", "https://attack.mitre.org/tactics/TA0043/", "https://owasp.org/www-project-web-security-testing-guide/"],
    "prowler": ["https://docs.prowler.com/", "https://www.cisecurity.org/cis-benchmarks", "https://csrc.nist.gov/publications/detail/sp/800-53/rev-5/final"],
    "pingcastle": ["https://www.pingcastle.com/documentation/", "https://attack.mitre.org/matrices/enterprise/windows/", "https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/"],
    "bloodhound": ["https://bloodhound.specterops.io/", "https://attack.mitre.org/techniques/T1484/", "https://learn.microsoft.com/windows-server/identity/ad-ds/plan/security-best-practices/"],
    "azurehound": ["https://bloodhound.specterops.io/collect-data/ce-collection/azurehound", "https://attack.mitre.org/matrices/enterprise/cloud/", "https://learn.microsoft.com/entra/architecture/security-operations-introduction"],
}


def ensure(source: str, values: Iterable[str] | None, minimum: int = 1, maximum: int = 3) -> list[str]:
    result: list[str] = []
    for value in list(values or []):
        value = str(value).strip()
        if value.startswith(("https://", "http://")) and value not in result:
            result.append(value)
    for value in DEFAULT_REFERENCES.get(source.lower(), []):
        if len(result) >= maximum:
            break
        if value not in result:
            result.append(value)
    if len(result) < minimum:
        result.append("https://attack.mitre.org/")
    return result
