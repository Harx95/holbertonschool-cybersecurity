# Linux Security — Module 1

First module of the Holberton School Cybersecurity specialization. Its goal is **operational fluency on Linux**: filesystem, permissions, users, processes, logs, automation and hardening. Every later module (network, pentest, forensics, cloud…) builds on it.

---

## Projects

| # | Project | What it covers | Folder | Learning |
| :-: | :--- | :--- | :--- | :--- |
| **P1** | Linux Fundamentals & Security Baseline | FHS, rwx permissions, octal/symbolic, SUID/SGID/Sticky, `find`, `grep`, `chattr`, sudo least privilege, logrotate | [1x00_linux_fundamentals](./1x00_linux_fundamentals) | [learning_M1_P1](./1x00_linux_fundamentals/learning_M1_P1.md) |
| **P2** | The Shell Operations | Standard streams, redirections, pipes, process substitution, `grep`, `sed`, `awk`, `xargs`, loops, log analysis | [1x01_shell_ops](./1x01_shell_ops) | [learning_M1_P2](./1x01_shell_ops/learning_M1_P2.md) |
| **P3** | Identity & Access Management | `/etc/passwd`, `/etc/shadow`, hash formats, UID 0 backdoors, dangerous groups, SSH hardening, PAM password policy, key-only onboarding, least-privilege sudo | [1x02_identity_management](./1x02_identity_management) | [learning_M1_P3](./1x02_identity_management/learning_M1_P3.md) |
| **P4** | System Visibility | Processes (PID, PPID, states, zombies), `/proc`, signals (TERM, KILL, STOP), socket states, port-to-process mapping (`ss`, `lsof`), `journalctl`, text logs, kernel messages | [1x03_system_visibility](./1x03_system_visibility) | [learning_M1_P4](./1x03_system_visibility/learning_M1_P4.md) |
| **P5** | Security Automation | Self-healing agent (`sentinel`): config files, idempotence, service healing, file integrity with golden copies, port whitelist, JSON logging, systemd service & timer | [1x04_security_automation](./1x04_security_automation) | [learning_M1_P5](./1x04_security_automation/learning_M1_P5.md) |
| **P6** | Hardening Automation *(capstone)* | Policy to technical controls (STIG/CIS), modular idempotent framework, firewall policy, sysctl, SSH key-only access, PAM password policy & lockout, account cleanup, package hardening, audit report | [1x05_hardening](./1x05_hardening) | [learning_M1_P6](./1x05_hardening/learning_M1_P6.md) |

> Naming: `1x00` = module **1**, project **00** → learning file `learning_M1_P1.md`.

---

## Lab & development environment

| Item | Setup |
| :--- | :--- |
| **Workstation** | Local **Kali Linux** virtual machine |
| **Targets** | Holberton lab machines (containers simulating production servers, e.g. `00-Legacy-Server`) |
| **Access** | VPN connection + SSH key authentication (`student` user) |
| **Editors** | `vi` / `vim` / `nano` |
| **Version control** | Git: scripts written on Kali, then committed and pushed to this repository |

### Workflow (Infrastructure as Code mindset)

Nothing is fixed by hand on the target. Every action is a script that is **written and tested locally**, **deployed** with `scp` and **executed remotely** with `ssh`.

```mermaid
flowchart LR
    A[Write & test<br/>on Kali] --> B[scp to target]
    B --> C[ssh execute]
    C --> D[Retrieve flag<br/>scp back]
    D --> E[git commit & push]
```

### Rules followed in every project

- Scripts start with `#!/bin/bash` and are executable (`chmod +x`).
- Some projects require **two-line scripts** (shebang + one command), which forces the use of pipes and `&&`.
- Clean output only: errors such as `Permission denied` are redirected (`2>/dev/null`) when required.
- Every file ends with a new line.

---

## Folder content

Each project folder contains:

- **`README.md`**: the project tasks.
- **Scripts and config files**: the source code of each task.
- **`N-flag.txt`**: the flag returned by the lab, proof that the task was validated on the target.
- **`learning_M1_PX.md`**: a summary of the concepts learned (cheatsheets, diagrams, pitfalls, self-test questions), written in French.
