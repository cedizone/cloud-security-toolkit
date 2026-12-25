# Cloud Security Toolkit

Eight small command-line tools for finding common security mistakes in cloud settings, code and logins, before someone else does.

## Projects

| Project | File | What it does |
|---|---|---|
| [IAM Policy Linter](#iam-policy-linter) | `iam_policy_linter.py` | Catch access rules that allow too much |
| [Secret Scanner](#secret-scanner) | `secret_scanner.py` | Find secrets before someone else does |
| [Storage Bucket Auditor](#storage-bucket-auditor) | `storage_bucket_auditor.py` | Is your cloud storage safe? |
| [Firewall Rule Auditor](#firewall-rule-auditor) | `firewall_rule_auditor.py` | Find the doors left open |
| [Login Anomaly Detector](#login-anomaly-detector) | `login_anomaly_detector.py` | Spot a stolen account |
| [Risk Register](#risk-register) | `risk_register.py` | Put the biggest risks first |
| [Security Headers Checker](#security-headers-checker) | `security_headers_checker.py` | Grade a website's defenses |
| [TLS Expiry Checker](#tls-expiry-checker) | `tls_expiry_checker.py` | Never let a certificate expire |

## Quick start

You need Python 3.10 or newer and nothing else.

```
git clone https://github.com/cedizone/cloud-security-toolkit
cd cloud-security-toolkit
python secret_scanner.py path/to/your/code
```

Run any tool with no arguments to see how to use it. Run the tests with `python -m unittest`.

The first six tools read files that you export yourself, so they never need access to a cloud account. **Only scan systems that you own or have permission to test.**

---

## IAM Policy Linter

### What it is

A command-line tool that reads cloud access policies and points out the risky ones. IAM stands for identity and access management.

### The problem it solves

When something in the cloud does not work, the quick fix is to allow everything. Those rules are then forgotten, and one stolen password opens the whole account. This tool finds them before an attacker does.

### How it works

1. It reads a policy written in the JSON format that AWS uses.
2. Rules that deny access are skipped, because they cannot give anything away.
3. It looks for rules that allow every action, or a whole service at once.
4. It flags sensitive actions, such as managing users or keys, when they apply to every resource.
5. It flags rules that are open to anyone with no condition.
6. Each finding is marked critical, high or medium.

### What you need

- **Language:** Python 3.10 or newer. There is nothing else to install.
- **Computer:** Windows, Mac or Linux
- **Input:** a policy file. You can copy one from the AWS console or export it with the AWS command line.

### Build it yourself

1. Clone the repository and open the folder in a terminal.
2. Save a policy as `policy.json`.
3. Run `python iam_policy_linter.py policy.json`.
4. Fix the critical findings first. Replace `*` with the exact actions and resources that are needed.
5. Add it to your build pipeline. It returns an error code when it finds a problem, which can stop a risky change.

### Limits

It checks one policy at a time. It does not work out what several policies allow together.

### Use it responsibly

Only scan systems and code that you own or have permission to test.

---

## Secret Scanner

### What it is

A tool that searches a folder of code for passwords, keys and tokens that should not be there.

### The problem it solves

Developers paste a key into code to test something and forget it. Once it reaches a public repository, automated programs can find it within minutes. It is far cheaper to catch it first.

### How it works

1. It walks through every text file, and skips folders such as `.git` and `node_modules`.
2. It looks for known shapes: AWS keys, GitHub tokens and private key files.
3. It also looks for lines such as `password = "..."`.
4. It measures how random each value is. Real keys look random, and words such as "changeme" are ignored.
5. Results show the file, the line and only the first four characters, so that the report does not leak the secret.

### What you need

- **Language:** Python 3.10 or newer. There is nothing else to install.
- **Computer:** Windows, Mac or Linux
- **Input:** any folder of source code

### Build it yourself

1. Clone the repository and open the folder in a terminal.
2. Run `python secret_scanner.py path/to/your/code`.
3. If it finds a real secret, cancel that key first. Deleting the line is not enough, because Git keeps the history.
4. Move secrets into environment variables or a secrets manager.
5. Run it before every commit with a Git hook.

### Limits

It checks the files as they are now, not the Git history. It can also flag harmless text, so read each result.

### Use it responsibly

Only scan systems and code that you own or have permission to test.

---

## Storage Bucket Auditor

### What it is

A tool that gives every cloud storage bucket a safety score out of 100. A bucket is a folder in cloud storage.

### The problem it solves

Many data leaks come from a storage bucket that someone left open to the public by mistake. With dozens of buckets, no one remembers the settings of each. A score shows where to look first.

### How it works

1. It reads a list of buckets and their settings.
2. Public access costs 50 points, missing encryption 25, no versioning 15 and no logging 10.
3. Confidential data that is public scores zero, whatever else is right.
4. A missing setting counts as unsafe, so nothing passes just because it was not checked.
5. The worst buckets are listed first, with advice for each.

### What you need

- **Language:** Python 3.10 or newer. There is nothing else to install.
- **Computer:** Windows, Mac or Linux
- **Input:** a JSON file that lists your buckets. The format is shown at the top of the tool.

### Build it yourself

1. Clone the repository and open the folder in a terminal.
2. List your buckets in `buckets.json`, with these settings: public, encrypted, versioning, logging and the type of data.
3. Run `python storage_bucket_auditor.py buckets.json`.
4. Fix anything marked urgent today.
5. Run it again each month and compare the scores.

### What I would add

A step that reads the settings straight from a cloud account, so that the list is always current.

### Use it responsibly

Only scan systems and code that you own or have permission to test.

---

## Firewall Rule Auditor

### What it is

A tool that reads firewall rules and ranks the dangerous ones.

### The problem it solves

A database or remote desktop that is open to the internet will be found and attacked. These openings are often temporary rules that nobody closed.

### How it works

1. It reads the rules from a CSV file and looks at incoming traffic only.
2. It works out how many addresses each rule allows.
3. It checks for risky services, including SSH, Remote Desktop, MySQL, PostgreSQL, Redis and MongoDB.
4. A risky service that is open to everyone is critical. A risky service open to a large public range is high.
5. Web traffic on ports 80 and 443 is expected, so it is not flagged.

### What you need

- **Language:** Python 3.10 or newer. There is nothing else to install.
- **Computer:** Windows, Mac or Linux
- **Input:** a CSV file with these columns: name, direction, protocol, from_port, to_port, source

### Build it yourself

1. Clone the repository and open the folder in a terminal.
2. Export your firewall or security group rules to `rules.csv`.
3. Run `python firewall_rule_auditor.py rules.csv`.
4. For each critical rule, ask who really needs it. Limit it to a VPN or an office address.
5. Delete rules that nobody can explain, one at a time.

### Limits

It judges each rule alone. It does not know whether another firewall is blocking the same traffic.

### Use it responsibly

Only scan systems and code that you own or have permission to test.

---

## Login Anomaly Detector

### What it is

A tool that reads login records and raises an alert when something does not fit.

### The problem it solves

A stolen password works like a real one, so a normal login page cannot tell the difference. The pattern around the login often can.

### How it works

1. It puts the login records in time order.
2. Five failed logins for one user within ten minutes suggest that someone is guessing the password.
3. A success right after those failures is more serious, because the guess may have worked.
4. For two successful logins, it measures the distance and the time between them.
5. If the trip would need more than 900 km/h, about the speed of a jet, it reports impossible travel.

### What you need

- **Language:** Python 3.10 or newer. There is nothing else to install.
- **Computer:** Windows, Mac or Linux
- **Input:** a CSV file with these columns: time, user, success, lat, lon. Many sign-in services can export this.

### Build it yourself

1. Clone the repository and open the folder in a terminal.
2. Export your login records to `logins.csv`.
3. Run `python login_anomaly_detector.py logins.csv`.
4. Contact the user by phone, not by email, because the email account may also be stolen.
5. Reset the password, end the open sessions and turn on two-step sign-in.

### Limits

A VPN can make a person seem to travel in seconds, so an alert is a reason to look and not proof.

### Use it responsibly

Only scan systems and code that you own or have permission to test.

---

## Risk Register

### What it is

A tool that turns a list of risks into a ranked report. It uses the same likelihood and impact method that risk teams use.

### The problem it solves

Every organization has more risks than time. Without a score, the loudest problem gets attention, and that is not always the largest one.

### How it works

1. Each risk has a likelihood and an impact, both from 1 to 5. Multiplied together, they give the risk before any protection.
2. Each risk also records how well the current safeguards work, in percent.
3. The tool works out what is left after the safeguards.
4. What is left decides the level: critical from 15, high from 10, medium from 5, and low below that.
5. The report shows both scores side by side, so weak safeguards stand out.

### What you need

- **Language:** Python 3.10 or newer. There is nothing else to install.
- **Computer:** Windows, Mac or Linux
- **Input:** a CSV file with these columns: risk, likelihood, impact, control, owner

### Build it yourself

1. Clone the repository and open the folder in a terminal.
2. Hold a short meeting and list your risks. Give each one an owner.
3. Save the list as `risks.csv`.
4. Run `python risk_register.py risks.csv > report.md`.
5. Agree on one action for each critical and high risk.
6. Score the list again every three months.

### Why I made it

I worked on information security risk as an intern. The score matters less than the conversation it starts.

---

## Security Headers Checker

### What it is

A tool that checks the protective headers of a website and grades it from A to F.

### The problem it solves

With every page, a website can send instructions that tell the browser to be strict: always use a secure connection, and only run scripts from trusted places. They are free and quick to add, and many sites do not have them.

### How it works

1. It requests the page and reads the headers. It does not attack or change anything.
2. It checks five headers. A content security policy is worth the most.
3. It gives a score out of 100 and a letter.
4. For each missing header, it explains what the header protects against.

### What you need

- **Language:** Python 3.10 or newer. There is nothing else to install.
- **Computer:** Windows, Mac or Linux
- **Internet access:** to reach the site
- **To fix what it finds:** access to your web server or hosting settings

### Build it yourself

1. Clone the repository and open the folder in a terminal.
2. Run `python security_headers_checker.py https://your-site.com`.
3. Add the simple headers first: `X-Content-Type-Options: nosniff` and a `Referrer-Policy`.
4. Add `Strict-Transport-Security` once HTTPS works on every page.
5. Add a content security policy in report-only mode, fix what it reports, and then enforce it.
6. Run the check again.

### Limits

It checks that a header is present, not that its value is strong.

### Use it responsibly

Only scan systems and code that you own or have permission to test.

---

## TLS Expiry Checker

### What it is

A tool that shows how many days are left on the security certificate of each website you run.

### The problem it solves

When a certificate expires, visitors see a full-page warning and leave. It happens to large companies too, usually because a renewal failed and nobody noticed.

### How it works

1. It connects to each site as a browser would and reads the certificate.
2. It counts the days until the certificate ends.
3. It marks each site: OK, RENEW SOON at 30 days, URGENT at 7 days, or EXPIRED.
4. If one site cannot be reached, it reports the error and moves on to the next.

### What you need

- **Language:** Python 3.10 or newer. There is nothing else to install.
- **Computer:** Windows, Mac or Linux
- **Internet access:** to reach the sites
- **For daily checks:** cron on Mac or Linux, or Task Scheduler on Windows

### Build it yourself

1. Clone the repository and open the folder in a terminal.
2. Run `python tls_expiry_checker.py example.com another.com`.
3. Put your own sites in the command.
4. Schedule it to run each morning and send you the result.
5. When a site says RENEW SOON, find out why automatic renewal has not worked.

### What I would add

An email or chat message when a site drops below 30 days, so that nobody has to read a report.

---

More of my work: [ebenezermensah.com](https://ebenezermensah.com/projects/)
