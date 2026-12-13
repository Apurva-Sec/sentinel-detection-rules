# External Mailbox Forwarding Rule Detection

## Overview

This Microsoft Sentinel KQL detection is designed to identify Exchange Online inbox rules that forward or redirect messages to **external recipients**. It reduces noise from rules that target known internal domains, while retaining visibility into potentially unauthorized external forwarding.

> **Status:** Detection-tuning example. Validate the query against your tenant's `OfficeActivity` event formats before using it as a production analytics rule.

## Detection details

| Field | Value |
| --- | --- |
| Platform | Microsoft Sentinel / Exchange Online |
| Data source | `OfficeActivity` |
| Relevant actions | `ForwardTo`, `RedirectTo`, and `RuleActions` forwarding or redirect actions |
| MITRE ATT&CK | [T1114.003 - Email Collection: Email Forwarding Rule](https://attack.mitre.org/techniques/T1114/003/) |
| Objective | Detect forwarding or redirecting to recipients outside approved internal domains |

## Why this detection matters

An attacker with access to a mailbox may configure an inbox rule to silently forward or redirect incoming messages to an external address. However, internal forwarding rules can also be legitimate and may generate unnecessary alerts. This detection focuses investigation on external recipients rather than all forwarding-rule activity.

## Detection logic

1. Select Exchange-related audit records from `OfficeActivity`.
2. Parse `OperationProperties` and `Parameters` to identify rule actions.
3. Extract recipients from `ForwardTo`, `RedirectTo`, or relevant `RuleActions` entries.
4. Exclude recipients whose domains match the configured internal-domain allowlist.
5. Return mailbox owner, actor, recipient, rule information, source IP, client details, and result status where available.

**Scope note:** The underlying query must be tested to distinguish *new rule creation* from *rule modification*. Do not describe all matching records as newly created rules unless the operation and rule state support that conclusion.

## Configuration

Replace the sample domains in your `.kql` file with your organization's approved internal domains:

- `contoso.com`
- `contoso.onmicrosoft.com`

Do not publish client-specific domains, mailbox addresses, IP addresses, or audit records in a public repository without authorization.

## Recommended investigation

- Verify whether the external recipient and forwarding configuration are business-approved.
- Identify the mailbox owner and the account that created or modified the rule.
- Review associated sign-ins, source IPs, device context, and authentication anomalies.
- Check for additional suspicious inbox rules and other mailbox activity.
- If unauthorized, follow the organization's incident response process to contain access, remove the rule, and assess possible exposure.

## False-positive considerations

- Legitimate forwarding to external partners or managed services may still trigger.
- Internal-domain lists must be maintained as domains change.
- Recipient values may have different formats across Exchange audit operations.
- A forwarding rule is not, by itself, proof of compromise or data exfiltration.

## Validation checklist

- [ ] Confirm the relevant operation names in your environment.
- [ ] Test `Parameters`-based forwarding and redirect events.
- [ ] Test `OperationProperties.RuleActions`-based events.
- [ ] Confirm internal recipients are excluded, including case variations.
- [ ] Confirm external recipients are included.
- [ ] Verify multiple-recipient and structured-recipient formats.
- [ ] Confirm creation versus modification behavior.
- [ ] Review known legitimate external forwarding examples.

## Expected outcome

A more focused set of Exchange Online mailbox forwarding alerts involving external recipients, helping analysts prioritize validation and investigation. **No quantitative false-positive reduction is claimed without testing.**

## Disclaimer

This detection is provided for educational and defensive security purposes. Adapt and validate it against your own environment before production deployment.
