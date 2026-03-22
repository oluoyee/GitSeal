# GitSeal

Code authorship verification — commit-level provenance and license enforcement so open-source attribution actually sticks.

GitSeal is a Stacks smart contract written in Clarity that anchors Git commit authorship and repository licensing permanently on-chain. Developers register their identity, repositories are registered with a chosen license, and individual commits are sealed with a cryptographic binding between the commit hash, the repository, and the author's principal. Any third party can query the contract to verify who wrote what and under which license — without trusting any centralized server.

---

## Table of Contents

- [Features](#features)
- [Architecture Overview](#architecture-overview)
- [License Types](#license-types)
- [Error Reference](#error-reference)
- [Contract Functions](#contract-functions)
  - [Developer Registration](#developer-registration)
  - [Repository Management](#repository-management)
  - [Collaborator Management](#collaborator-management)
  - [Commit Sealing](#commit-sealing)
  - [Disputes](#disputes)
  - [Admin Functions](#admin-functions)
  - [Read-Only Functions](#read-only-functions)
- [Data Structures](#data-structures)
- [Installation](#installation)
- [Running Tests](#running-tests)
- [Deployment](#deployment)
- [Security Considerations](#security-considerations)
- [License](#license)

---

## Features

- **Developer identity registry** — principals register a username and a privacy-preserving SHA-256 hash of their email address.
- **Repository registry** — repositories are owned by a registered developer, carry a license tag, and are uniquely namespaced per owner.
- **Commit sealing** — a Git commit hash (SHA-1 or SHA-256 as a 32-byte buffer), an optional parent hash, a message, and the license active at seal time are all written to chain and bound to `tx-sender`.
- **Collaborator model** — repository owners can grant and revoke commit-sealing rights to other registered developers.
- **License snapshots** — every commit seal captures the license that was in force at the moment of sealing, preserving a permanent record even if the repository license changes later.
- **License locking** — owners can permanently lock a repository's license, making future changes impossible.
- **Owner verification** — repository owners can endorse individual commits as owner-verified, adding a second layer of authenticity.
- **Authorship verification** — any caller can check on-chain whether a given principal authored a given commit.
- **Dispute system** — registered developers can raise authorship disputes against sealed commits; the contract owner resolves or dismisses them.
- **Admin controls** — the contract owner can deactivate fraudulent developer accounts and forcibly archive repositories.
- **Global statistics** — total commits, repositories, and developers are tracked and publicly queryable.

---

## Architecture Overview

```
tx-sender (registered developer)
    |
    |-- register-developer()
    |-- register-repo()          --> repositories map
    |-- add-collaborator()       --> collaborators map
    |-- seal-commit()            --> commit-seals map
    |                                author-commit-index map
    |-- raise-dispute()          --> disputes map
    |
CONTRACT-OWNER (deployer)
    |-- resolve-dispute()
    |-- admin-deactivate-developer()
    |-- admin-archive-repo()
```

All state is stored in Clarity maps. Because Clarity does not support dynamic arrays, per-author commit enumeration is implemented with a counter (`author-commit-count`) and an indexed map (`author-commit-index`).

---

## License Types

| Constant | uint tag | SPDX / label |
|---|---|---|
| `LICENSE-MIT` | 1 | MIT |
| `LICENSE-APACHE2` | 2 | Apache-2.0 |
| `LICENSE-GPL3` | 3 | GPL-3.0 |
| `LICENSE-AGPL3` | 4 | AGPL-3.0 |
| `LICENSE-BSL` | 5 | BSL-1.1 |
| `LICENSE-PROPRIETARY` | 6 | Proprietary |
| `LICENSE-CC0` | 7 | CC0-1.0 |
| `LICENSE-CUSTOM` | 99 | Custom |

When `LICENSE-CUSTOM` is used, a `custom-license-uri` string should point to the authoritative license text.

---

## Error Reference

| Constant | Code | Meaning |
|---|---|---|
| `ERR-NOT-AUTHORIZED` | u100 | Caller lacks permission for this action |
| `ERR-ALREADY-REGISTERED` | u101 | Developer or repo name already exists |
| `ERR-NOT-FOUND` | u102 | Requested record does not exist |
| `ERR-INVALID-INPUT` | u103 | An argument failed validation |
| `ERR-REPO-NOT-FOUND` | u104 | Repository ID does not exist |
| `ERR-COMMIT-EXISTS` | u105 | Commit hash already sealed for this repo |
| `ERR-NOT-REPO-OWNER` | u106 | Caller is not the repository owner |
| `ERR-NOT-COMMIT-AUTHOR` | u107 | Caller is not the commit author |
| `ERR-DISPUTE-NOT-FOUND` | u108 | Dispute ID does not exist |
| `ERR-DISPUTE-CLOSED` | u109 | Dispute has already been resolved or dismissed |
| `ERR-NOT-COLLABORATOR` | u110 | Principal is not a collaborator on this repo |
| `ERR-COLLABORATOR-EXISTS` | u111 | Principal is already a collaborator |
| `ERR-SELF-OPERATION` | u112 | Caller attempted an operation against themselves |

---

## Contract Functions

### Developer Registration

---

#### `register-developer`

```clarity
(define-public (register-developer
    (username   (string-ascii 64))
    (email-hash (buff 32))
  ) (response bool uint))
```

Registers the caller (`tx-sender`) as a GitSeal developer.

| Parameter | Type | Description |
|---|---|---|
| `username` | `string-ascii 64` | Public display name. Must be at least one character. |
| `email-hash` | `buff 32` | SHA-256 hash of the developer's email address. Stored for identity correlation without revealing the raw address. |

Returns `(ok true)` on success. Fails with `ERR-ALREADY-REGISTERED` if the principal has already registered, or `ERR-INVALID-INPUT` if `username` is empty.

---

#### `update-developer-profile`

```clarity
(define-public (update-developer-profile
    (username   (string-ascii 64))
    (email-hash (buff 32))
  ) (response bool uint))
```

Updates the username and email hash of an existing developer profile. The developer account must be active.

---

#### `deactivate-developer`

```clarity
(define-public (deactivate-developer) (response bool uint))
```

Soft-deactivates the caller's own developer account. Existing commit seals are unaffected and remain on-chain.

---

### Repository Management

---

#### `register-repo`

```clarity
(define-public (register-repo
    (name               (string-ascii 128))
    (description        (string-ascii 256))
    (license            uint)
    (custom-license-uri (string-ascii 256))
  ) (response uint uint))
```

Registers a new repository. The caller becomes the owner. Repository names are unique per owner principal.

| Parameter | Type | Description |
|---|---|---|
| `name` | `string-ascii 128` | Repository name. Must be non-empty and unique for this owner. |
| `description` | `string-ascii 256` | Human-readable description. |
| `license` | `uint` | One of the supported license uint tags. |
| `custom-license-uri` | `string-ascii 256` | URI to custom license text. Required when `license = LICENSE-CUSTOM`; ignored otherwise. |

Returns `(ok repo-id)` where `repo-id` is the auto-incremented identifier assigned to the repository.

Requires the caller to be a registered developer. Fails with `ERR-ALREADY-REGISTERED` if the owner already has a repository with the same name.

---

#### `update-repo-description`

```clarity
(define-public (update-repo-description
    (repo-id     uint)
    (description (string-ascii 256))
  ) (response bool uint))
```

Updates the description of a repository. Caller must be the repository owner and the repository must be active.

---

#### `update-repo-license`

```clarity
(define-public (update-repo-license
    (repo-id            uint)
    (license            uint)
    (custom-license-uri (string-ascii 256))
  ) (response bool uint))
```

Changes the current license for a repository. Fails if the license has been locked with `lock-repo-license`. Note that previously sealed commits retain the license that was active at their sealing time.

---

#### `lock-repo-license`

```clarity
(define-public (lock-repo-license (repo-id uint)) (response bool uint))
```

Permanently locks the repository's license. This action is irreversible. Once locked, no further calls to `update-repo-license` will succeed for this repository.

---

#### `transfer-repo-ownership`

```clarity
(define-public (transfer-repo-ownership
    (repo-id   uint)
    (new-owner principal)
  ) (response bool uint))
```

Transfers ownership of a repository to another registered developer. The name-index is updated atomically so the new owner holds the name. The previous owner cannot use that name again unless they register a new repository with it.

| Parameter | Type | Description |
|---|---|---|
| `repo-id` | `uint` | ID of the repository to transfer. |
| `new-owner` | `principal` | Principal of the registered developer who will become the new owner. Cannot be the current owner. |

---

#### `archive-repo`

```clarity
(define-public (archive-repo (repo-id uint)) (response bool uint))
```

Soft-deletes a repository by marking it inactive. All sealed commits remain on-chain and continue to be queryable. No new commits can be sealed against an archived repository.

---

### Collaborator Management

---

#### `add-collaborator`

```clarity
(define-public (add-collaborator
    (repo-id      uint)
    (collaborator principal)
  ) (response bool uint))
```

Grants a registered developer the right to seal commits against a repository. The collaborator must already be a registered developer. The repository owner cannot add themselves.

---

#### `remove-collaborator`

```clarity
(define-public (remove-collaborator
    (repo-id      uint)
    (collaborator principal)
  ) (response bool uint))
```

Revokes a collaborator's commit-sealing rights. Does not affect commits already sealed by that collaborator.

---

### Commit Sealing

---

#### `seal-commit`

```clarity
(define-public (seal-commit
    (repo-id     uint)
    (commit-hash (buff 32))
    (message     (string-ascii 256))
    (parent-hash (optional (buff 32)))
  ) (response bool uint))
```

Records a commit's authorship and provenance on-chain. The caller (`tx-sender`) is permanently recorded as the author. Only the repository owner or an authorised collaborator can call this function.

| Parameter | Type | Description |
|---|---|---|
| `repo-id` | `uint` | ID of the repository this commit belongs to. |
| `commit-hash` | `buff 32` | Raw bytes of the Git commit hash (SHA-1 padded to 32 bytes, or native SHA-256). Must be non-empty. |
| `message` | `string-ascii 256` | Commit message or summary. |
| `parent-hash` | `(optional (buff 32))` | Hash of the parent commit, if any. Pass `none` for initial commits. |

On success, the following side effects occur:

- A `commit-seals` record is written with the author, message, parent hash, current block height, the license active on the repo at this moment, and `verified: false`.
- The repository's `commit-count` is incremented.
- The developer's `commit-count` is incremented.
- The commit is appended to the author's personal index.
- The global `total-commits` counter is incremented.

Fails with `ERR-COMMIT-EXISTS` if the same `commit-hash` has already been sealed for this repository.

---

#### `verify-commit`

```clarity
(define-public (verify-commit
    (repo-id     uint)
    (commit-hash (buff 32))
  ) (response bool uint))
```

Allows the repository owner to endorse a sealed commit as owner-verified. Sets the `verified` flag on the commit seal record to `true`. Useful for signalling that the owner has reviewed and endorses the commit's authorship claim.

---

### Disputes

---

#### `raise-dispute`

```clarity
(define-public (raise-dispute
    (repo-id     uint)
    (commit-hash (buff 32))
    (reason      (string-ascii 512))
  ) (response uint uint))
```

Raises an authorship dispute against a specific sealed commit. The caller must be a registered developer and cannot dispute their own commit.

| Parameter | Type | Description |
|---|---|---|
| `repo-id` | `uint` | Repository containing the disputed commit. |
| `commit-hash` | `buff 32` | Hash of the disputed commit. |
| `reason` | `string-ascii 512` | Explanation of the dispute. Must be non-empty. |

Returns `(ok dispute-id)` where `dispute-id` is the auto-incremented identifier for the new dispute.

---

#### `resolve-dispute`

```clarity
(define-public (resolve-dispute
    (dispute-id      uint)
    (resolution-note (string-ascii 512))
    (dismiss         bool)
  ) (response bool uint))
```

Resolves or dismisses an open dispute. Only the contract owner can call this function.

| Parameter | Type | Description |
|---|---|---|
| `dispute-id` | `uint` | ID of the dispute to resolve. |
| `resolution-note` | `string-ascii 512` | Human-readable explanation of the resolution decision. |
| `dismiss` | `bool` | Pass `true` to dismiss the dispute (status becomes `DISPUTE-DISMISSED`); pass `false` to resolve it (status becomes `DISPUTE-RESOLVED`). |

---

### Admin Functions

---

#### `admin-deactivate-developer`

```clarity
(define-public (admin-deactivate-developer (dev principal)) (response bool uint))
```

Forcibly deactivates a developer account. Only the contract owner can call this. Intended for use following confirmed fraud or dispute resolution that found malicious activity.

---

#### `admin-archive-repo`

```clarity
(define-public (admin-archive-repo (repo-id uint)) (response bool uint))
```

Forcibly archives a repository. Only the contract owner can call this.

---

### Read-Only Functions

All read-only functions are free to call and do not require a transaction.

---

#### `get-developer`

```clarity
(define-read-only (get-developer (dev principal))
  (optional { username, email-hash, registered-at, commit-count, active }))
```

Returns the developer profile for the given principal, or `none` if not registered.

---

#### `get-repository`

```clarity
(define-read-only (get-repository (repo-id uint))
  (optional { owner, name, description, license, custom-license-uri,
              created-at, commit-count, active, license-locked }))
```

Returns the full repository record for the given ID, or `none` if not found.

---

#### `get-repo-id-by-name`

```clarity
(define-read-only (get-repo-id-by-name
    (owner principal)
    (name  (string-ascii 128))
  ) (optional { repo-id }))
```

Looks up a repository ID by the owner's principal and the repository name.

---

#### `get-commit-seal`

```clarity
(define-read-only (get-commit-seal
    (repo-id     uint)
    (commit-hash (buff 32))
  ) (optional { author, message, parent-hash, sealed-at, license, verified }))
```

Returns the full commit seal record, or `none` if no seal exists for that commit hash in that repository.

---

#### `verify-authorship`

```clarity
(define-read-only (verify-authorship
    (repo-id     uint)
    (commit-hash (buff 32))
    (claimant    principal)
  ) bool)
```

Returns `true` if and only if `claimant` is the on-chain recorded author of the given commit. Returns `false` if the seal does not exist or if the claimant does not match.

---

#### `get-commit-license`

```clarity
(define-read-only (get-commit-license
    (repo-id     uint)
    (commit-hash (buff 32))
  ) (optional uint))
```

Returns the license uint tag that was active on the repository when the commit was sealed. Because this is snapshotted at seal time, it remains accurate even if the repository license has since changed.

---

#### `is-commit-verified`

```clarity
(define-read-only (is-commit-verified
    (repo-id     uint)
    (commit-hash (buff 32))
  ) bool)
```

Returns `true` if the repository owner has called `verify-commit` for this commit, `false` otherwise.

---

#### `get-collaborator`

```clarity
(define-read-only (get-collaborator
    (repo-id      uint)
    (collaborator principal)
  ) (optional { added-at, added-by }))
```

Returns the collaborator record if the principal is an active collaborator on the repository, or `none` otherwise.

---

#### `check-can-seal`

```clarity
(define-read-only (check-can-seal (repo-id uint) (who principal)) bool)
```

Returns `true` if the given principal is either the repository owner or an authorised collaborator, and therefore permitted to call `seal-commit` for this repository.

---

#### `get-dispute`

```clarity
(define-read-only (get-dispute (dispute-id uint))
  (optional { repo-id, commit-hash, raised-by, against, reason,
              status, raised-at, resolved-at, resolution-note }))
```

Returns the full dispute record for the given ID, or `none` if not found.

Dispute status values:

| uint | Meaning |
|---|---|
| 1 | Open |
| 2 | Resolved |
| 3 | Dismissed |

---

#### `get-author-commit-at-index`

```clarity
(define-read-only (get-author-commit-at-index
    (author principal)
    (index  uint)
  ) (optional { repo-id, commit-hash }))
```

Returns the commit at position `index` in the author's personal commit index. Use together with `get-author-commit-count` to enumerate all commits by a given author.

---

#### `get-author-commit-count`

```clarity
(define-read-only (get-author-commit-count (author principal)) uint)
```

Returns the total number of commits sealed by the given author across all repositories.

---

#### `get-global-stats`

```clarity
(define-read-only (get-global-stats)
  { total-commits, total-repos, total-devs, next-repo-id, next-dispute-id })
```

Returns aggregate statistics for the contract.

---

#### `license-name`

```clarity
(define-read-only (license-name (license uint)) (string-ascii 12))
```

Decodes a license uint tag to its SPDX-style ASCII name (e.g., `u1` returns `"MIT"`, `u3` returns `"GPL-3.0"`). Returns `"Unknown"` for unrecognised values.

---

## Data Structures

### developers map

Key: `{ dev: principal }`

| Field | Type | Description |
|---|---|---|
| `username` | `string-ascii 64` | Display name |
| `email-hash` | `buff 32` | SHA-256 of email address |
| `registered-at` | `uint` | Block height at registration |
| `commit-count` | `uint` | Total commits sealed by this developer |
| `active` | `bool` | Whether the account is active |

### repositories map

Key: `{ repo-id: uint }`

| Field | Type | Description |
|---|---|---|
| `owner` | `principal` | Current owner |
| `name` | `string-ascii 128` | Repository name |
| `description` | `string-ascii 256` | Human-readable description |
| `license` | `uint` | Current license tag |
| `custom-license-uri` | `string-ascii 256` | URI for custom licenses |
| `created-at` | `uint` | Block height at creation |
| `commit-count` | `uint` | Total commits sealed to this repo |
| `active` | `bool` | Whether the repository is active |
| `license-locked` | `bool` | Whether the license is permanently locked |

### commit-seals map

Key: `{ repo-id: uint, commit-hash: buff 32 }`

| Field | Type | Description |
|---|---|---|
| `author` | `principal` | tx-sender at seal time |
| `message` | `string-ascii 256` | Commit message |
| `parent-hash` | `(optional buff 32)` | Parent commit hash |
| `sealed-at` | `uint` | Block height at sealing |
| `license` | `uint` | License snapshot at seal time |
| `verified` | `bool` | Owner endorsement flag |

### disputes map

Key: `{ dispute-id: uint }`

| Field | Type | Description |
|---|---|---|
| `repo-id` | `uint` | Repository involved |
| `commit-hash` | `buff 32` | Disputed commit |
| `raised-by` | `principal` | Principal who raised the dispute |
| `against` | `principal` | On-chain author of the disputed commit |
| `reason` | `string-ascii 512` | Dispute explanation |
| `status` | `uint` | 1 = Open, 2 = Resolved, 3 = Dismissed |
| `raised-at` | `uint` | Block height when raised |
| `resolved-at` | `(optional uint)` | Block height when resolved |
| `resolution-note` | `string-ascii 512` | Admin resolution explanation |

---

## Installation

### Prerequisites

- [Clarinet](https://github.com/hirosystems/clarinet) 2.x or later
- [Node.js](https://nodejs.org/) 18+ (for the Clarinet test runner)
- Git

### Setup

1. Clone the repository:

```
git clone https://github.com/your-org/gitseal.git
cd gitseal
```

2. Install Clarinet (if not already installed):

```
brew install clarinet
```

Or using the installer script:

```
curl -L https://github.com/hirosystems/clarinet/releases/latest/download/clarinet-linux-x64-glibc.tar.gz | tar xz
sudo mv clarinet /usr/local/bin
```

3. Verify the installation:

```
clarinet --version
```

4. Check that the contract compiles without errors:

```
clarinet check
```

---

## Running Tests

Clarinet ships with a Deno-based test runner. Tests live in the `tests/` directory.

Run all tests:

```
clarinet test
```

Run a specific test file:

```
clarinet test tests/gitseal_test.ts
```

To open an interactive REPL with the contract pre-deployed:

```
clarinet console
```

Inside the REPL you can call functions directly. Example session:

```
>> (contract-call? .GitSeal register-developer "alice" 0x000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f)
(ok true)

>> (contract-call? .GitSeal register-repo "my-project" "A sample project" u1 "")
(ok u1)

>> (contract-call? .GitSeal seal-commit u1 0xaabbccddeeff00112233445566778899aabbccddeeff00112233445566778899 "Initial commit" none)
(ok true)

>> (contract-call? .GitSeal verify-authorship u1 0xaabbccddeeff00112233445566778899aabbccddeeff00112233445566778899 tx-sender)
true
```

---

## Deployment

### Testnet (Stacks testnet)

1. Configure your deployer account. Add your testnet private key to `settings/Testnet.toml`:

```toml
[network]
name = "testnet"

[accounts.deployer]
mnemonic = "your twenty four word mnemonic phrase here ..."
```

2. Deploy the contract:

```
clarinet deployments apply --testnet
```

Clarinet generates a deployment plan at `deployments/default.testnet-plan.yaml`. Review it before applying to confirm the contract name and deployer address.

3. Note the deployed contract address. The contract will be available at:

```
ST<DEPLOYER_ADDRESS>.GitSeal
```

### Mainnet

1. Configure your mainnet deployer account in `settings/Mainnet.toml`:

```toml
[network]
name = "mainnet"

[accounts.deployer]
mnemonic = "your twenty four word mnemonic phrase here ..."
```

2. Review the deployment plan:

```
clarinet deployments generate --mainnet
```

3. Apply the deployment:

```
clarinet deployments apply --mainnet
```

Mainnet deployments require STX for transaction fees. Ensure your deployer account is funded before applying.

### Post-Deployment Checklist

- Confirm the contract is indexed on the [Hiro Explorer](https://explorer.hiro.so).
- Call `get-global-stats` to verify initial state: all counters should be `u0` and `next-repo-id` should be `u1`.
- The address that deployed the contract becomes `CONTRACT-OWNER` and is the only principal authorised to resolve disputes and call admin functions. Store this address securely.

---

## Security Considerations

- **CONTRACT-OWNER is set at deploy time** to `tx-sender`. There is no mechanism to transfer contract ownership after deployment. Ensure the deployer key is secured and backed up.
- **Commit hashes are caller-provided buffers.** The contract does not independently verify that a submitted `commit-hash` corresponds to any real Git object. Provenance is only as reliable as the sealing workflow enforcing correctness off-chain.
- **Email hashes use SHA-256.** Because email addresses form a small, enumerable space, the hash does not provide strong anonymity against a determined adversary who can brute-force common addresses. It is intended only to avoid publishing raw email addresses on-chain.
- **License locking is irreversible.** Calling `lock-repo-license` cannot be undone, even by the contract owner. Verify the license is correct before locking.
- **Collaborators are fully trusted to seal commits.** Adding a collaborator grants them the ability to seal any commit hash under their own identity for that repository. Revoke collaborator access promptly when it is no longer needed.
- **Archived repositories retain all sealed data.** Archiving prevents new seals but does not delete or alter existing records. This is by design: provenance records must be immutable.

---

## License

This contract and its accompanying code are released under the MIT License. See the `LICENSE` file for details.