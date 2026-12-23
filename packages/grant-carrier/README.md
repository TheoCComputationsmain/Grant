# @grant/carrier

Drop-in HTTP/fetch interceptor for agent builders and crawlers using **Grant Protocol v6**.

```ts
import { installGrantCarrier } from '@grant/carrier';

installGrantCarrier(); // bootstraps once from Grant, then patches globalThis.fetch
await fetch('https://example.com'); // automatically carries X-Grant-KYA, X-Grant-Stamp,
                                   // X-Grant-Escrow-Voucher and User-Agent (+grant://kya/v6)
```

- Captures the three headers from any Grant endpoint response (or MCP `_meta`), or auto-bootstraps on startup.
- Injects them onto every outbound `fetch` / HTTP request across the open internet.
- Refreshes expired stamps transparently in the background; zero dependencies.
