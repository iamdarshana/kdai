# KDAI implementation plan

## Assessment requirements mapped to the existing project

| Requirement | Existing foundation | Work to complete |
|---|---|---|
| PKI, identities, certificate validation and revocation | `internal/pki`: root and issuing CAs, CSR issuance, policy extensions, CRLs | Expose usable workflows through a CLI and document trust setup and revocation checks |
| Authenticated artifact | `internal/canon` and `internal/sig` | Define a versioned signed deployment bundle; bind manifest, signer certificate and metadata; verify trust, purpose, policy, CRL and signature |
| Confidentiality | `internal/hybrid`: ECDH P-256, HKDF-SHA-256, AES-256-GCM | Connect encrypted secret fields to the bundle; ensure associated data binds their Kubernetes context |
| Key lifecycle | `internal/keystore`: Argon2id and AES-GCM sealed keys | Make secure defaults and passphrase handling explicit; document rotation, backup and compromise response |
| Attack resistance and demonstrations | Crypto components exist, no end-to-end scenarios | Add reproducible scenarios for content/signature tampering, revoked and untrusted signers, impersonation, replay/context substitution |
| Multi-user use | PKI can issue distinct developer identities | Demonstrate two authorized developers with separate namespace policy and an unauthorized identity |
| Open-source engineering | Go module and MIT license | Add CLI, build/configuration/usage docs, dependency lock information, tests and CI |

## Delivery stages

1. **Inspect and preserve** the crypto foundation; identify API boundaries and defaults.
2. **Implement an end-to-end local workflow:** initialize PKI, create developer keys/CSRs, issue identity certificates, sign a Kubernetes YAML artifact, and verify the signed bundle fail-closed.
3. **Connect confidentiality:** encrypt secret values to a cluster recipient key and authenticate their namespace/name/key context.
4. **Demonstrate assessment cases:** tampered content/signature, revoked certificate, untrusted CA, unauthorized identity/policy, and multi-user behavior.
5. **Ship engineering evidence:** automated tests, example workflow, installation and configuration instructions, crypto rationale, threat model, limitations, and CI.
6. **Integrate with Kubernetes/GitHub:** only after the local bundle format and verification semantics are stable; add admission webhook/controller adapters and a GitHub Actions example as a separate deployable layer.

## Acceptance criteria

- A clean checkout can build and run documented commands.
- Valid bundles verify only with explicitly configured trust and current revocation information.
- Any manifest, signature, signer, recipient, or bound context mutation fails verification/decryption.
- Tests explain the security property each scenario demonstrates.
- No private key is emitted as plaintext; passphrases are not written into command history or logs.
- Documentation distinguishes the implemented local demonstrator from production Kubernetes deployment requirements.
