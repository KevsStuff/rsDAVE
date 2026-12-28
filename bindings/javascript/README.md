# JavaScript and WASM

The package exports libdave-compatible verification helpers and a WASM factory for MLS and media.

```js
import { DaveModuleFactory } from '@rsdave/verification/wasm';

const dave = await DaveModuleFactory();
const session = new dave.Session('', '', (source, reason) => console.error(source, reason));
session.Init(dave.MaxSupportedProtocolVersion(), 123n, '11', null);
session.delete();
```

Keep the wrapper, loader and WASM binary together. Release handles with `delete()`. Returned byte arrays own their contents. Use fresh keys after a rejected retired-domain installation.

Run `npm pack` here for a local package. See the Git checkout's `tests/README.md` for reference checks.
