# Socket Chat

Two people, one invite link. The browsers try to connect directly. If that fails, each person can opt in to an encrypted WebSocket relay.

[Open Socket Chat](https://socket-chat-aryan.brainybay262144.chatgpt.site/) · [Pairing and client code](worker/index.js) · [Room tests](tests/rooms.test.js) · [Fallback test](tests/blocked.test.js)

## Try it

1. Create a room and share the link privately. Keep the creator’s tab open.
2. On another device, open the invite and press **Join room**. The link expires after ten minutes. The first guest to join takes the available seat.
3. If the direct connection stalls, both people can choose **Use relay**. End the chat from either device.

## Connection paths

- **Same browser.** Two tabs can use a local channel. This is useful for development but does not test a cellular network.
- **Direct.** A Worker exchanges encrypted WebRTC setup information. A conditional SQL update gives the guest seat to one request even if two people tap Join together. The browsers use a data channel for the conversation.
- **Fallback.** The Worker records two independent approvals and selects a route. After both agree, the clients use Web Crypto to encrypt messages before sending them through itty.ws. A direct connection can win while the second approval is pending.

The [database migrations](drizzle) define temporary pairing state. The Worker has no chat transcript endpoint. An expired pairing is rejected and swept on a subsequent creation. The visible chat clears when the session ends or a disconnect is detected, which can take longer in a suspended tab.

## Limits

Treat the invite as sensitive. The link does not prove the other person’s identity. Direct connections can disclose network addresses to the peer and use Cloudflare STUN for setup. The optional relay can observe addresses, timing and encrypted traffic. Third-party operations are outside this repository. Recipients can save text or screenshots. Delivery depends on both networks and the availability of the selected transport.

## Run locally

Use Node.js 24. The local adapter uses the built-in SQLite module in memory and reads the SQL migrations on startup.

```sh
npm test
npm run dev
```

Open [127.0.0.1 on port 5173](http://127.0.0.1:5173/). Two tabs exercise the local path. Use the hosted HTTPS page for a cross-device test. The automated suite checks room expiry, competing claims, transport consent, teardown and a simulated network failure. It does not establish that a specific cellular carrier can reach the relay.
