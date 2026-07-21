# Subactor governance connector

Fail-closed URI processes used to validate autonomous remediation plans without
executing them:

- `simulation://remediation/command/run` accepts only a zero-side-effect
  simulation declaration;
- `audit://remediation/command/append` creates a bounded deterministic receipt.

The connector has no network, filesystem or credential access. It does not
execute remediation plans. A future mutating executor must remain a separate
connector with its own capability contract and Founder approval gate.

## Development

```bash
python -m pytest
```

License: Apache-2.0.
