;; GitSeal.clar
;; Code authorship verification -- commit-level provenance and license enforcement
;; so open-source attribution actually sticks.
;;
;; Overview:
;;   - Developers register their identity (principal -> developer profile)
;;   - Repositories are registered with an owner and a chosen license
;;   - Commits are sealed: a commit hash + repo + author are recorded on-chain
;;   - Third parties can verify authorship and license at any commit hash
;;   - License transfers require owner approval
;;   - Disputes can be raised and resolved by a contract admin

;; ---------------------------------------------------------------------------
;; Constants
;; ---------------------------------------------------------------------------

(define-constant CONTRACT-OWNER tx-sender)

(define-constant ERR-NOT-AUTHORIZED        (err u100))
(define-constant ERR-ALREADY-REGISTERED   (err u101))
(define-constant ERR-NOT-FOUND             (err u102))
(define-constant ERR-INVALID-INPUT         (err u103))
(define-constant ERR-REPO-NOT-FOUND        (err u104))
(define-constant ERR-COMMIT-EXISTS         (err u105))
(define-constant ERR-NOT-REPO-OWNER        (err u106))
(define-constant ERR-NOT-COMMIT-AUTHOR     (err u107))
(define-constant ERR-DISPUTE-NOT-FOUND     (err u108))
(define-constant ERR-DISPUTE-CLOSED        (err u109))
(define-constant ERR-NOT-COLLABORATOR      (err u110))
(define-constant ERR-COLLABORATOR-EXISTS   (err u111))
(define-constant ERR-SELF-OPERATION        (err u112))

;; License type identifiers (stored as uint tags)
(define-constant LICENSE-MIT         u1)
(define-constant LICENSE-APACHE2     u2)
(define-constant LICENSE-GPL3        u3)
(define-constant LICENSE-AGPL3       u4)
(define-constant LICENSE-BSL         u5)   ;; Business Source License
(define-constant LICENSE-PROPRIETARY u6)
(define-constant LICENSE-CC0         u7)
(define-constant LICENSE-CUSTOM      u99)

;; Dispute statuses
(define-constant DISPUTE-OPEN       u1)
(define-constant DISPUTE-RESOLVED   u2)
(define-constant DISPUTE-DISMISSED  u3)

;; ---------------------------------------------------------------------------
;; Data vars
;; ---------------------------------------------------------------------------

(define-data-var next-repo-id    uint u1)
(define-data-var next-dispute-id uint u1)
(define-data-var total-commits   uint u0)
(define-data-var total-repos     uint u0)
(define-data-var total-devs      uint u0)

;; ---------------------------------------------------------------------------
;; Data maps
;; ---------------------------------------------------------------------------

;; Developer profiles
(define-map developers
  { dev: principal }
  {
    username:      (string-ascii 64),
    email-hash:    (buff 32),          ;; sha256 of email address for privacy
    registered-at: uint,
    commit-count:  uint,
    active:        bool
  }
)

;; Repository registry
(define-map repositories
  { repo-id: uint }
  {
    owner:              principal,
    name:               (string-ascii 128),
    description:        (string-ascii 256),
    license:            uint,
    custom-license-uri: (string-ascii 256), ;; used when license = LICENSE-CUSTOM
    created-at:         uint,
    commit-count:       uint,
    active:             bool,
    license-locked:     bool              ;; when true, license cannot be changed
  }
)

;; Lookup repo by owner + name (to prevent duplicate repo names per owner)
(define-map repo-name-index
  { owner: principal, name: (string-ascii 128) }
  { repo-id: uint }
)

;; Collaborators: principals authorised to seal commits to a repo
(define-map collaborators
  { repo-id: uint, collaborator: principal }
  { added-at: uint, added-by: principal }
)

;; Commit seals -- keyed by (repo-id, commit-hash)
;; commit-hash is the raw bytes of the git commit hash (SHA-1 or SHA-256) as buff 32
(define-map commit-seals
  { repo-id: uint, commit-hash: (buff 32) }
  {
    author:      principal,
    message:     (string-ascii 256),
    parent-hash: (optional (buff 32)),  ;; optional parent commit hash
    sealed-at:   uint,                  ;; stacks-block-height at sealing time
    license:     uint,                  ;; license active at commit time (snapshot)
    verified:    bool                   ;; owner can endorse a commit as authentic
  }
)

;; Per-author commit index for enumeration
;; Because Clarity maps cannot hold variable-length lists, we track a count
;; and use a separate indexed map.
(define-map author-commit-index
  { author: principal, index: uint }
  { repo-id: uint, commit-hash: (buff 32) }
)

(define-map author-commit-count
  { author: principal }
  { count: uint }
)

;; Disputes
(define-map disputes
  { dispute-id: uint }
  {
    repo-id:         uint,
    commit-hash:     (buff 32),
    raised-by:       principal,
    against:         principal,            ;; alleged false author
    reason:          (string-ascii 512),
    status:          uint,
    raised-at:       uint,
    resolved-at:     (optional uint),
    resolution-note: (string-ascii 512)
  }
)

;; ---------------------------------------------------------------------------
;; Private helpers
;; ---------------------------------------------------------------------------

(define-private (is-contract-owner)
  (is-eq tx-sender CONTRACT-OWNER)
)

(define-private (developer-exists (dev principal))
  (is-some (map-get? developers { dev: dev }))
)

(define-private (is-repo-owner (repo-id uint) (who principal))
  (match (map-get? repositories { repo-id: repo-id })
    repo (is-eq (get owner repo) who)
    false
  )
)

(define-private (is-collaborator (repo-id uint) (who principal))
  (is-some (map-get? collaborators { repo-id: repo-id, collaborator: who }))
)

(define-private (can-seal (repo-id uint) (who principal))
  (or (is-repo-owner repo-id who) (is-collaborator repo-id who))
)

(define-private (valid-license (license uint))
  (or
    (is-eq license LICENSE-MIT)
    (is-eq license LICENSE-APACHE2)
    (is-eq license LICENSE-GPL3)
    (is-eq license LICENSE-AGPL3)
    (is-eq license LICENSE-BSL)
    (is-eq license LICENSE-PROPRIETARY)
    (is-eq license LICENSE-CC0)
    (is-eq license LICENSE-CUSTOM)
  )
)

(define-private (record-author-commit
    (author      principal)
    (repo-id     uint)
    (commit-hash (buff 32))
  )
  (let (
    (current-count
      (default-to u0
        (get count (map-get? author-commit-count { author: author }))
      )
    )
  )
    (map-set author-commit-index
      { author: author, index: current-count }
      { repo-id: repo-id, commit-hash: commit-hash }
    )
    (map-set author-commit-count
      { author: author }
      { count: (+ current-count u1) }
    )
  )
)

;; ---------------------------------------------------------------------------
;; Developer registration
;; ---------------------------------------------------------------------------

;; Register as a developer on GitSeal.
(define-public (register-developer
    (username   (string-ascii 64))
    (email-hash (buff 32))
  )
  (begin
    (asserts! (not (developer-exists tx-sender)) ERR-ALREADY-REGISTERED)
    (asserts! (> (len username) u0) ERR-INVALID-INPUT)
    (map-set developers
      { dev: tx-sender }
      {
        username:      username,
        email-hash:    email-hash,
        registered-at: stacks-block-height,
        commit-count:  u0,
        active:        true
      }
    )
    (var-set total-devs (+ (var-get total-devs) u1))
    (ok true)
  )
)

;; Update username and email-hash on an existing developer profile.
(define-public (update-developer-profile
    (username   (string-ascii 64))
    (email-hash (buff 32))
  )
  (let (
    (profile (unwrap! (map-get? developers { dev: tx-sender }) ERR-NOT-FOUND))
  )
    (asserts! (get active profile) ERR-NOT-AUTHORIZED)
    (asserts! (> (len username) u0) ERR-INVALID-INPUT)
    (map-set developers
      { dev: tx-sender }
      (merge profile {
        username:   username,
        email-hash: email-hash
      })
    )
    (ok true)
  )
)

;; Deactivate own developer account.
(define-public (deactivate-developer)
  (let (
    (profile (unwrap! (map-get? developers { dev: tx-sender }) ERR-NOT-FOUND))
  )
    (map-set developers
      { dev: tx-sender }
      (merge profile { active: false })
    )
    (ok true)
  )
)

;; ---------------------------------------------------------------------------
;; Repository management
;; ---------------------------------------------------------------------------

;; Register a new repository. The caller becomes the owner.
(define-public (register-repo
    (name               (string-ascii 128))
    (description        (string-ascii 256))
    (license            uint)
    (custom-license-uri (string-ascii 256))
  )
  (let (
    (repo-id (var-get next-repo-id))
  )
    (asserts! (developer-exists tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (> (len name) u0) ERR-INVALID-INPUT)
    (asserts! (valid-license license) ERR-INVALID-INPUT)
    (asserts!
      (is-none (map-get? repo-name-index { owner: tx-sender, name: name }))
      ERR-ALREADY-REGISTERED
    )
    (map-set repositories
      { repo-id: repo-id }
      {
        owner:              tx-sender,
        name:               name,
        description:        description,
        license:            license,
        custom-license-uri: custom-license-uri,
        created-at:         stacks-block-height,
        commit-count:       u0,
        active:             true,
        license-locked:     false
      }
    )
    (map-set repo-name-index
      { owner: tx-sender, name: name }
      { repo-id: repo-id }
    )
    (var-set next-repo-id (+ repo-id u1))
    (var-set total-repos  (+ (var-get total-repos) u1))
    (ok repo-id)
  )
)

;; Update a repository's description.
(define-public (update-repo-description
    (repo-id     uint)
    (description (string-ascii 256))
  )
  (let (
    (repo (unwrap! (map-get? repositories { repo-id: repo-id }) ERR-REPO-NOT-FOUND))
  )
    (asserts! (is-eq (get owner repo) tx-sender) ERR-NOT-REPO-OWNER)
    (asserts! (get active repo) ERR-NOT-AUTHORIZED)
    (map-set repositories
      { repo-id: repo-id }
      (merge repo { description: description })
    )
    (ok true)
  )
)

;; Change the license of a repository (owner only, and only when not locked).
(define-public (update-repo-license
    (repo-id            uint)
    (license            uint)
    (custom-license-uri (string-ascii 256))
  )
  (let (
    (repo (unwrap! (map-get? repositories { repo-id: repo-id }) ERR-REPO-NOT-FOUND))
  )
    (asserts! (is-eq (get owner repo) tx-sender) ERR-NOT-REPO-OWNER)
    (asserts! (get active repo) ERR-NOT-AUTHORIZED)
    (asserts! (not (get license-locked repo)) ERR-NOT-AUTHORIZED)
    (asserts! (valid-license license) ERR-INVALID-INPUT)
    (map-set repositories
      { repo-id: repo-id }
      (merge repo {
        license:            license,
        custom-license-uri: custom-license-uri
      })
    )
    (ok true)
  )
)

;; Permanently lock the license -- this action cannot be undone.
(define-public (lock-repo-license (repo-id uint))
  (let (
    (repo (unwrap! (map-get? repositories { repo-id: repo-id }) ERR-REPO-NOT-FOUND))
  )
    (asserts! (is-eq (get owner repo) tx-sender) ERR-NOT-REPO-OWNER)
    (asserts! (get active repo) ERR-NOT-AUTHORIZED)
    (map-set repositories
      { repo-id: repo-id }
      (merge repo { license-locked: true })
    )
    (ok true)
  )
)

;; Transfer repo ownership to another registered developer.
(define-public (transfer-repo-ownership (repo-id uint) (new-owner principal))
  (let (
    (repo (unwrap! (map-get? repositories { repo-id: repo-id }) ERR-REPO-NOT-FOUND))
  )
    (asserts! (is-eq (get owner repo) tx-sender) ERR-NOT-REPO-OWNER)
    (asserts! (developer-exists new-owner) ERR-NOT-FOUND)
    (asserts! (not (is-eq new-owner tx-sender)) ERR-SELF-OPERATION)
    (asserts! (get active repo) ERR-NOT-AUTHORIZED)
    ;; Remove the old name-index entry, add one for the new owner
    (map-delete repo-name-index { owner: tx-sender, name: (get name repo) })
    (map-set repo-name-index
      { owner: new-owner, name: (get name repo) }
      { repo-id: repo-id }
    )
    (map-set repositories
      { repo-id: repo-id }
      (merge repo { owner: new-owner })
    )
    (ok true)
  )
)

;; Archive (soft-delete) a repository. All seals remain on-chain.
(define-public (archive-repo (repo-id uint))
  (let (
    (repo (unwrap! (map-get? repositories { repo-id: repo-id }) ERR-REPO-NOT-FOUND))
  )
    (asserts! (is-eq (get owner repo) tx-sender) ERR-NOT-REPO-OWNER)
    (map-set repositories
      { repo-id: repo-id }
      (merge repo { active: false })
    )
    (ok true)
  )
)

;; ---------------------------------------------------------------------------
;; Collaborator management
;; ---------------------------------------------------------------------------

;; Grant a developer commit-sealing rights for a repository.
(define-public (add-collaborator (repo-id uint) (collaborator principal))
  (let (
    (repo (unwrap! (map-get? repositories { repo-id: repo-id }) ERR-REPO-NOT-FOUND))
  )
    (asserts! (is-eq (get owner repo) tx-sender) ERR-NOT-REPO-OWNER)
    (asserts! (get active repo) ERR-NOT-AUTHORIZED)
    (asserts! (developer-exists collaborator) ERR-NOT-FOUND)
    (asserts! (not (is-eq collaborator tx-sender)) ERR-SELF-OPERATION)
    (asserts! (not (is-collaborator repo-id collaborator)) ERR-COLLABORATOR-EXISTS)
    (map-set collaborators
      { repo-id: repo-id, collaborator: collaborator }
      { added-at: stacks-block-height, added-by: tx-sender }
    )
    (ok true)
  )
)

;; Revoke a collaborator's sealing rights.
(define-public (remove-collaborator (repo-id uint) (collaborator principal))
  (let (
    (repo (unwrap! (map-get? repositories { repo-id: repo-id }) ERR-REPO-NOT-FOUND))
  )
    (asserts! (is-eq (get owner repo) tx-sender) ERR-NOT-REPO-OWNER)
    (asserts! (is-collaborator repo-id collaborator) ERR-NOT-COLLABORATOR)
    (map-delete collaborators { repo-id: repo-id, collaborator: collaborator })
    (ok true)
  )
)

;; ---------------------------------------------------------------------------
;; Commit sealing
;; ---------------------------------------------------------------------------

;; Seal a commit -- record authorship and provenance on-chain.
;; Only the repo owner or an authorised collaborator may call this.
;; The author is cryptographically bound to tx-sender.
(define-public (seal-commit
    (repo-id     uint)
    (commit-hash (buff 32))
    (message     (string-ascii 256))
    (parent-hash (optional (buff 32)))
  )
  (let (
    (repo (unwrap! (map-get? repositories { repo-id: repo-id }) ERR-REPO-NOT-FOUND))
    (dev  (unwrap! (map-get? developers { dev: tx-sender }) ERR-NOT-AUTHORIZED))
  )
    (asserts! (get active repo) ERR-NOT-AUTHORIZED)
    (asserts! (get active dev)  ERR-NOT-AUTHORIZED)
    (asserts! (can-seal repo-id tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (> (len commit-hash) u0) ERR-INVALID-INPUT)
    (asserts!
      (is-none (map-get? commit-seals { repo-id: repo-id, commit-hash: commit-hash }))
      ERR-COMMIT-EXISTS
    )
    ;; Write the seal
    (map-set commit-seals
      { repo-id: repo-id, commit-hash: commit-hash }
      {
        author:      tx-sender,
        message:     message,
        parent-hash: parent-hash,
        sealed-at:   stacks-block-height,
        license:     (get license repo),
        verified:    false
      }
    )
    ;; Update repo commit count
    (map-set repositories
      { repo-id: repo-id }
      (merge repo { commit-count: (+ (get commit-count repo) u1) })
    )
    ;; Update developer commit count
    (map-set developers
      { dev: tx-sender }
      (merge dev { commit-count: (+ (get commit-count dev) u1) })
    )
    ;; Record in per-author index
    (record-author-commit tx-sender repo-id commit-hash)
    (var-set total-commits (+ (var-get total-commits) u1))
    (ok true)
  )
)

;; Repo owner can endorse a sealed commit as owner-verified.
(define-public (verify-commit (repo-id uint) (commit-hash (buff 32)))
  (let (
    (seal (unwrap!
      (map-get? commit-seals { repo-id: repo-id, commit-hash: commit-hash })
      ERR-NOT-FOUND
    ))
  )
    (asserts! (is-repo-owner repo-id tx-sender) ERR-NOT-REPO-OWNER)
    (map-set commit-seals
      { repo-id: repo-id, commit-hash: commit-hash }
      (merge seal { verified: true })
    )
    (ok true)
  )
)

;; ---------------------------------------------------------------------------
;; Disputes
;; ---------------------------------------------------------------------------

;; Raise an authorship dispute against a specific sealed commit.
(define-public (raise-dispute
    (repo-id     uint)
    (commit-hash (buff 32))
    (reason      (string-ascii 512))
  )
  (let (
    (seal (unwrap!
      (map-get? commit-seals { repo-id: repo-id, commit-hash: commit-hash })
      ERR-NOT-FOUND
    ))
    (dispute-id (var-get next-dispute-id))
  )
    (asserts! (developer-exists tx-sender) ERR-NOT-AUTHORIZED)
    (asserts! (not (is-eq tx-sender (get author seal))) ERR-SELF-OPERATION)
    (asserts! (> (len reason) u0) ERR-INVALID-INPUT)
    (map-set disputes
      { dispute-id: dispute-id }
      {
        repo-id:         repo-id,
        commit-hash:     commit-hash,
        raised-by:       tx-sender,
        against:         (get author seal),
        reason:          reason,
        status:          DISPUTE-OPEN,
        raised-at:       stacks-block-height,
        resolved-at:     none,
        resolution-note: ""
      }
    )
    (var-set next-dispute-id (+ dispute-id u1))
    (ok dispute-id)
  )
)

;; Contract owner resolves or dismisses an open dispute.
(define-public (resolve-dispute
    (dispute-id      uint)
    (resolution-note (string-ascii 512))
    (dismiss         bool)
  )
  (let (
    (dispute (unwrap! (map-get? disputes { dispute-id: dispute-id }) ERR-DISPUTE-NOT-FOUND))
  )
    (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
    (asserts! (is-eq (get status dispute) DISPUTE-OPEN) ERR-DISPUTE-CLOSED)
    (map-set disputes
      { dispute-id: dispute-id }
      (merge dispute {
        status:          (if dismiss DISPUTE-DISMISSED DISPUTE-RESOLVED),
        resolved-at:     (some stacks-block-height),
        resolution-note: resolution-note
      })
    )
    (ok true)
  )
)

;; ---------------------------------------------------------------------------
;; Admin functions
;; ---------------------------------------------------------------------------

;; Contract owner can forcibly deactivate a developer (e.g., confirmed fraud).
(define-public (admin-deactivate-developer (dev principal))
  (let (
    (profile (unwrap! (map-get? developers { dev: dev }) ERR-NOT-FOUND))
  )
    (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
    (map-set developers
      { dev: dev }
      (merge profile { active: false })
    )
    (ok true)
  )
)

;; Contract owner can forcibly archive a repository.
(define-public (admin-archive-repo (repo-id uint))
  (let (
    (repo (unwrap! (map-get? repositories { repo-id: repo-id }) ERR-REPO-NOT-FOUND))
  )
    (asserts! (is-contract-owner) ERR-NOT-AUTHORIZED)
    (map-set repositories
      { repo-id: repo-id }
      (merge repo { active: false })
    )
    (ok true)
  )
)

;; ---------------------------------------------------------------------------
;; Read-only functions
;; ---------------------------------------------------------------------------

;; Get a developer profile.
(define-read-only (get-developer (dev principal))
  (map-get? developers { dev: dev })
)

;; Get a repository by ID.
(define-read-only (get-repository (repo-id uint))
  (map-get? repositories { repo-id: repo-id })
)

;; Look up a repo ID by owner principal and repository name.
(define-read-only (get-repo-id-by-name (owner principal) (name (string-ascii 128)))
  (map-get? repo-name-index { owner: owner, name: name })
)

;; Get a full commit seal record.
(define-read-only (get-commit-seal (repo-id uint) (commit-hash (buff 32)))
  (map-get? commit-seals { repo-id: repo-id, commit-hash: commit-hash })
)

;; Verify authorship: returns true only if claimant is the on-chain author.
(define-read-only (verify-authorship
    (repo-id     uint)
    (commit-hash (buff 32))
    (claimant    principal)
  )
  (match (map-get? commit-seals { repo-id: repo-id, commit-hash: commit-hash })
    seal (is-eq (get author seal) claimant)
    false
  )
)

;; Return the license that was active when a commit was sealed.
(define-read-only (get-commit-license (repo-id uint) (commit-hash (buff 32)))
  (match (map-get? commit-seals { repo-id: repo-id, commit-hash: commit-hash })
    seal (some (get license seal))
    none
  )
)

;; Check whether a commit has been owner-verified.
(define-read-only (is-commit-verified (repo-id uint) (commit-hash (buff 32)))
  (match (map-get? commit-seals { repo-id: repo-id, commit-hash: commit-hash })
    seal (get verified seal)
    false
  )
)

;; Get a collaborator record.
(define-read-only (get-collaborator (repo-id uint) (collaborator principal))
  (map-get? collaborators { repo-id: repo-id, collaborator: collaborator })
)

;; Check whether a principal is authorised to seal commits for a repo.
(define-read-only (check-can-seal (repo-id uint) (who principal))
  (can-seal repo-id who)
)

;; Get a dispute by ID.
(define-read-only (get-dispute (dispute-id uint))
  (map-get? disputes { dispute-id: dispute-id })
)

;; Get a commit entry from an author's personal index by position.
(define-read-only (get-author-commit-at-index (author principal) (index uint))
  (map-get? author-commit-index { author: author, index: index })
)

;; Get the total number of commits an author has sealed across all repos.
(define-read-only (get-author-commit-count (author principal))
  (default-to u0 (get count (map-get? author-commit-count { author: author })))
)

;; Get global contract statistics.
(define-read-only (get-global-stats)
  {
    total-commits:   (var-get total-commits),
    total-repos:     (var-get total-repos),
    total-devs:      (var-get total-devs),
    next-repo-id:    (var-get next-repo-id),
    next-dispute-id: (var-get next-dispute-id)
  }
)

;; Decode a license uint tag to its ASCII SPDX-style name.
(define-read-only (license-name (license uint))
  (if (is-eq license LICENSE-MIT)          "MIT"
  (if (is-eq license LICENSE-APACHE2)      "Apache-2.0"
  (if (is-eq license LICENSE-GPL3)         "GPL-3.0"
  (if (is-eq license LICENSE-AGPL3)        "AGPL-3.0"
  (if (is-eq license LICENSE-BSL)          "BSL-1.1"
  (if (is-eq license LICENSE-PROPRIETARY)  "Proprietary"
  (if (is-eq license LICENSE-CC0)          "CC0-1.0"
  (if (is-eq license LICENSE-CUSTOM)       "Custom"
    "Unknown"
  ))))))))
)
