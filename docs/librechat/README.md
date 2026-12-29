# LibreChat compatibility

## Modern mode

See [three admission modes](../private/README.md). The sections below describe the historical app-aware compatibility policy and original regression evidence. Modern browser/header-authorized requests pass through without app-specific parsers; only explicitly enabled native routes can be reached before application authentication. Deploy with the new browser secret and ticket Durable Object binding.

- [Verified version and route policy](profile.md)
- [Reproduce isolated integration tests](testing.md)
- [Evidence and remaining limits](results.md)
