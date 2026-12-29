# @openbot/sid-agent

Offline SID identity for one OpenBot agent. It does not start the app, write the live agent database, or call a network.

What one agent gets:

- A public id in npub form (bech32 of the secp256k1 x coordinate) and a private key kept outside the hashed document.
- Pinned model, skills, tools, grants, and budget.
- Memory namespace `mem/sid/<16 hex>`. The slice hash is `namespace_root`.
- Signed receipts, format `sovereign-receipt/0.1`. No local package is named sovereign-types.
- Embodiment fields stay null unless a consent reference is present.
- A bundle that a second, empty record can import and check.

Receipt signatures are ECDSA on secp256k1. They are not Nostr event signatures.

```sh
node --experimental-strip-types --test src/agentSid.test.ts
```

Run that from this directory. The live profile screen still saves only name, title, and description.
