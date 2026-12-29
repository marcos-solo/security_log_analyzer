# Security Log Analysis Report

- Source: `sample_logs\auth.log`
- Records: 6
- Findings: 2

## [HIGH] Possible brute-force attack

5 failed logins from 192.0.2.10 in 10 minutes against admin

### Evidence

- `2026-01-01T12:01:00Z server sshd[100]: Failed password for invalid user admin from 192.0.2.10 port 51201`
- `2026-01-01T12:02:00Z server sshd[101]: Failed password for invalid user admin from 192.0.2.10 port 51202`
- `2026-01-01T12:03:00Z server sshd[102]: Failed password for invalid user admin from 192.0.2.10 port 51203`
- `2026-01-01T12:04:00Z server sshd[103]: Failed password for invalid user admin from 192.0.2.10 port 51204`
- `2026-01-01T12:05:00Z server sshd[104]: Failed password for invalid user admin from 192.0.2.10 port 51205`

## [LOW] Login outside normal hours

1 successful login(s) occurred between 22:00 and 06:00

### Evidence

- `2026-01-01T23:30:00Z server sshd[105]: Accepted publickey for alice from 198.51.100.2 port 50210`
