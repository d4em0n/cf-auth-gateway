# Deployment and operations

## Modern profile migration

See [three admission modes](../private/README.md). The sections below describe the historical app-aware compatibility policy and original regression evidence. Modern browser/header-authorized requests pass through without app-specific parsers; only explicitly enabled native routes can be reached before application authentication. Deploy with the new browser secret and ticket Durable Object binding.

- [Deploy an application](setup.md)
- [Protect and verify the origin](origin.md)
- [Rollback, rotation and troubleshooting](operations.md)
