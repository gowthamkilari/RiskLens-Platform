# RiskLens V2 — reporting and consulting extension

All original files remain unchanged. This optional extension turns the existing risk and AI summary APIs into a self-contained HTML review. It does not change risk scoring, authorization, database schemas or service deployment.

## Quick demonstration
From the project root, run `python enhancements/report.py --demo --output demo-review.html` and open the HTML in your browser. A generated example is also included in this folder. All demonstration records are synthetic.

## Live workflow
1. Follow the original README to generate secrets, start Docker Compose and run the smoke test.
2. Run `python enhancements/report.py --username admin --output live-review.html` (or use an authorized read-only account).
3. Enter the password at the prompt. The script reads the risk register and summary endpoints, and the AI summary. It does not create or modify risk records. Login itself may create audit events.
4. Review the heatmap, residual risk register, remediation workstream, financial risks and AI lifecycle counts. Use browser Print to save a PDF if needed. Keep live reports confidential.

The output file must not already exist. Use a different output name for each review. Remote endpoints require HTTPS. No external Python packages are required for this extension.

## Validation
Run `cd enhancements` followed by `python -m unittest -v test_report.py`. These tests cover rendering, synthetic heatmap totals, HTML escaping, closed risk filtering and suggested actions. They do not replace the original integration tests.

## Consulting interpretation
Inherent risk = likelihood × impact. Residual risk uses the original platform's multiplicative control reductions. Review overdue tests and missing ownership separately; a residual score is not proof of control effectiveness. Risk acceptance is a governance decision, not an automatic remediation. Financial risk scores are not loss estimates. AI fairness and drift indicators require contextual review and do not prove legal compliance.

## Scope and limitations
This is an additive reporting extension, not a new service. The HTML is a static snapshot, not a real-time interactive dashboard. Recommendations are deterministic rules, not an LLM. No regulatory framework mapping, live deployment, or production certification is claimed. The original API summary caps its risk scan at 5,000; sequential reads are not a transactionally consistent snapshot. Original Kubernetes deployment still requires image and secret configuration.
