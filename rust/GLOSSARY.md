# Pulse Rust glossary

| Term | Meaning | Rust name |
| --- | --- | --- |
| USID | Private app-level pseudonym shared directly between contacts. | To be defined with identity schema. |
| `hashedUsid` | Canonical relay routing identifier in the legacy behavior inventory. | Legacy wire field; replacement type pending protocol specification. |
| DID | Optional public AT Protocol account identifier. | No type yet; publishing stays off by default. |
| Identity key | libsignal protocol identity key, distinct from a DID. | libsignal `IdentityKey` behind the adapter. |
| Fingerprint | libsignal-computed comparison value exchanged independently by users. | libsignal `Fingerprint`. |
| Relay | Service that routes and queues ciphertext without reading plaintext. | `pulse_app::http` is only the initial server shell. |
| DLP | Client-side inspection of draft plaintext before encryption. | `pulse_core::dlp::Engine`. |
| Violation | A local DLP rule match. | `pulse_core::dlp::Violation`; `matched_text` is plaintext and must not be persisted. |

