# Pulse Desktop Prototype

This walkthrough demonstrates one-to-one encrypted messaging between two Pulse desktop installations. It uses manual ciphertext exchange, so the development relay does not need to be exposed to a network. It is a prototype, not a recommendation for sensitive communications.

## Build and launch

On each Windows computer, install Rust 1.95 or newer and run the pinned compiler helper and test suite from the repository's `rust` directory:

```powershell
.\scripts\test.ps1
cargo run -p pulse-desktop
```

On macOS or Linux, install `protoc` 36.2 and the platform's Rust/desktop build prerequisites, then run from `rust`:

```sh
cargo test --workspace --locked
cargo run -p pulse-desktop
```

Cross-platform runtime validation is still pending. See the [roadmap](roadmap.md).

## Exchange identities and verify contacts

Complete these steps on both computers:

1. Open **Local account** and create a local account.
2. Copy the private USID and the **signed public bundle JSON**. Send both to the other person using a private channel. The JSON bundle contains public keys; never send account-vault files or credentials.
3. Open **Contacts**. Enter the peer's name and USID, paste their signed bundle, and select **Load public bundle**. The app checks that the bundle route matches the supplied USID and fills the identity public key.
4. Select **Compute safety number**. Compare the entire number with the peer over a separate trusted channel. Do this independently on both computers.
5. Check the confirmation box, enter the exact compared number, and select **Trust and save contact**.

Do not treat a handle lookup or relay-provided bundle as identity verification. The out-of-band safety-number comparison is the trust step.

## Send and receive the first message

1. Choose the verified contact under **Chats** and select **Start encrypted session** with the peer's signed bundle.
2. Type a message, select **Scan draft**, then **Encrypt and prepare envelope**. Copy the resulting ciphertext JSON and deliver it to the peer over the private channel.
3. On the peer's computer, open **Chats**, select the sender, paste the JSON into the incoming-envelope field, and select **Decrypt envelope**. The plaintext appears locally and is committed to encrypted history.
4. The peer can now compose, scan, encrypt, and return a reply using the same process.

Only ciphertext envelopes are exchanged as messages. The relay is not involved in this walkthrough. Manual exchange does not provide online presence, delivery receipts, or automatic retries.

## Relay mode

The relay and desktop include authenticated registration, key claims, and mailbox send/receive. The relay deliberately binds to loopback only, so it is suitable for local development and tests, not direct use between computers. Do not change the bind restriction or expose the relay remotely until the security gates in [the protocol draft](../rust/PROTOCOL.md) pass.
