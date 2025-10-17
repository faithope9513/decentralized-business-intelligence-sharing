;; Data Privacy Coordinator
;; Coordinate privacy-preserving data sharing and collaboration, manage data anonymization,
;; ensure compliance with regulations, protect sensitive information, and enable secure insights

(define-constant ERR-NOT-AUTHORIZED (err u100))
(define-constant ERR-DATASET-NOT-FOUND (err u101))
(define-constant ERR-POLICY-NOT-FOUND (err u102))
(define-constant ERR-INVALID-PARAM (err u103))

(define-data-var owner principal tx-sender)

;; Counters
(define-data-var dataset-counter uint u0)
(define-data-var policy-counter uint u0)
(define-data-var access-counter uint u0)

;; Registered data providers and consumers
(define-map participants { who: principal } { role: (string-ascii 20), active: bool, added-at: uint })

;; Dataset registry
(define-map datasets
  { id: uint }
  {
    owner: principal,
    name: (string-ascii 120),
    description: (string-ascii 400),
    schema-hash: (buff 32),
    sensitivity: (string-ascii 20), ;; public|internal|confidential|restricted
    retention-days: uint,
    created-at: uint,
    active: bool
  }
)

;; Privacy policies per dataset
(define-map privacy-policies
  { id: uint }
  {
    dataset-id: uint,
    k-anonymity: uint,
    l-diversity: uint,
    t-closeness: uint,
    pii-masking: bool,
    hashing-salt: (buff 16),
    share-offchain: bool,
    created-at: uint
  }
)

;; Access grants
(define-map access-grants
  { id: uint }
  {
    dataset-id: uint,
    grantee: principal,
    purpose: (string-ascii 120),
    expires-at: uint,
    allow-aggregate-only: bool,
    created-at: uint,
    revoked: bool
  }
)

;; Consent receipts
(define-map consent-receipts
  { dataset-id: uint, subject-hash: (buff 32) }
  {
    consent-given: bool,
    purpose: (string-ascii 120),
    granted-at: uint,
    revoked-at: uint
  }
)

;; Helpers
(define-read-only (get-owner) (var-get owner))
(define-private (is-owner (p principal)) (is-eq p (var-get owner)))

;; Register participant
(define-public (register-participant (role (string-ascii 20)))
  (begin
    (asserts! (> (len role) u0) ERR-INVALID-PARAM)
    (map-set participants { who: tx-sender } { role: role, active: true, added-at: stacks-block-height })
    (ok true)
  )
)

;; Register dataset
(define-public (register-dataset
  (name (string-ascii 120))
  (description (string-ascii 400))
  (schema-hash (buff 32))
  (sensitivity (string-ascii 20))
  (retention-days uint)
)
  (begin
    (asserts! (> (len name) u0) ERR-INVALID-PARAM)
    (let ((id (+ (var-get dataset-counter) u1)))
      (map-set datasets { id: id }
        {
          owner: tx-sender,
          name: name,
          description: description,
          schema-hash: schema-hash,
          sensitivity: sensitivity,
          retention-days: retention-days,
          created-at: stacks-block-height,
          active: true
        }
      )
      (var-set dataset-counter id)
      (ok id)
    )
  )
)

;; Create privacy policy
(define-public (create-policy
  (dataset-id uint)
  (k-anonymity uint)
  (l-diversity uint)
  (t-closeness uint)
  (pii-masking bool)
  (hashing-salt (buff 16))
  (share-offchain bool)
)
  (let ((ds (unwrap! (map-get? datasets { id: dataset-id }) ERR-DATASET-NOT-FOUND)))
    (asserts! (is-eq tx-sender (get owner ds)) ERR-NOT-AUTHORIZED)
    (let ((pid (+ (var-get policy-counter) u1)))
      (map-set privacy-policies { id: pid }
        {
          dataset-id: dataset-id,
          k-anonymity: k-anonymity,
          l-diversity: l-diversity,
          t-closeness: t-closeness,
          pii-masking: pii-masking,
          hashing-salt: hashing-salt,
          share-offchain: share-offchain,
          created-at: stacks-block-height
        }
      )
      (var-set policy-counter pid)
      (ok pid)
    )
  )
)

;; Grant access
(define-public (grant-access
  (dataset-id uint)
  (grantee principal)
  (purpose (string-ascii 120))
  (expires-at uint)
  (aggregate-only bool)
)
  (let ((ds (unwrap! (map-get? datasets { id: dataset-id }) ERR-DATASET-NOT-FOUND)))
    (asserts! (is-eq tx-sender (get owner ds)) ERR-NOT-AUTHORIZED)
    (asserts! (> expires-at stacks-block-height) ERR-INVALID-PARAM)
    (let ((aid (+ (var-get access-counter) u1)))
      (map-set access-grants { id: aid }
        {
          dataset-id: dataset-id,
          grantee: grantee,
          purpose: purpose,
          expires-at: expires-at,
          allow-aggregate-only: aggregate-only,
          created-at: stacks-block-height,
          revoked: false
        }
      )
      (var-set access-counter aid)
      (ok aid)
    )
  )
)

;; Revoke access
(define-public (revoke-access (access-id uint))
  (let ((ag (unwrap! (map-get? access-grants { id: access-id }) ERR-POLICY-NOT-FOUND))
        (ds (unwrap! (map-get? datasets { id: (get dataset-id ag) }) ERR-DATASET-NOT-FOUND)))
    (asserts! (is-eq tx-sender (get owner ds)) ERR-NOT-AUTHORIZED)
    (map-set access-grants { id: access-id } (merge ag { revoked: true }))
    (ok true)
  )
)

;; Record consent
(define-public (record-consent (dataset-id uint) (subject-hash (buff 32)) (purpose (string-ascii 120)) (given bool))
  (begin
    (map-set consent-receipts { dataset-id: dataset-id, subject-hash: subject-hash }
      {
        consent-given: given,
        purpose: purpose,
        granted-at: (if given stacks-block-height u0),
        revoked-at: (if given u0 stacks-block-height)
      }
    )
    (ok given)
  )
)

;; Read-only
(define-read-only (get-dataset (id uint)) (map-get? datasets { id: id }))
(define-read-only (get-policy (id uint)) (map-get? privacy-policies { id: id }))
(define-read-only (get-access (id uint)) (map-get? access-grants { id: id }))
(define-read-only (get-consent (dataset-id uint) (subject-hash (buff 32))) (map-get? consent-receipts { dataset-id: dataset-id, subject-hash: subject-hash }))
(define-read-only (counters) { datasets: (var-get dataset-counter), policies: (var-get policy-counter), access: (var-get access-counter) })
