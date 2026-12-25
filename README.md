# Cloud Security Toolkit

Eight small command-line tools for checking cloud settings, code and logins. They use only the Python standard library (3.10 or newer), so there is nothing to install.

| Tool | What it checks |
|---|---|
| `iam_policy_linter.py` | Access policies that allow too much |
| `secret_scanner.py` | Passwords and keys left in code |
| `storage_bucket_auditor.py` | Public, unencrypted or unlogged storage |
| `firewall_rule_auditor.py` | Services open to the whole internet |
| `login_anomaly_detector.py` | Password guessing and impossible travel |
| `risk_register.py` | Ranks risks before and after controls |
| `security_headers_checker.py` | Protective headers on a website |
| `tls_expiry_checker.py` | Certificates about to run out |

Run any tool with no arguments to see how to use it. Run the tests with:

```
python -m unittest
```

The first six read files that you export yourself, so they never need access to a cloud account. Only scan systems that you own or have permission to test.

Built with AI assistance (Claude).
