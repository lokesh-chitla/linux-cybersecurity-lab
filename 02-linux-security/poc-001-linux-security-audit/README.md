# POC-001: Linux Security Audit Tool

## Objective
Build a read-only Linux host security baseline utility.

## Checks
- Operating system and kernel details
- Accounts with UID 0
- Selected SSH daemon settings
- Listening network sockets
- Firewall status
- Selected kernel security parameters
- Package manager identification

## Environment
Ubuntu 24.04 or compatible Linux distribution.

## Execution
```bash
chmod +x linux_security_audit.sh
./linux_security_audit.sh
```

## Output
A timestamped text report is generated under the reports directory.

## Safety
The script is read-only and does not modify system settings.
