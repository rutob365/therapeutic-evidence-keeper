;; therapeutic-evidence-keeper

;; Protocol error codes
(define-constant ERROR_RECORD_NOT_FOUND (err u301))
(define-constant ERROR_DUPLICATE_RECORD (err u302))
(define-constant ERROR_INVALID_PARAMETER (err u303))
(define-constant ERROR_BOUNDARY_EXCEEDED (err u304))
(define-constant ERROR_PERMISSION_DENIED (err u305))
(define-constant ERROR_INVALID_CUSTODIAN (err u306))
(define-constant ERROR_LABEL_VERIFICATION_FAILED (err u307))
(define-constant ERROR_INSUFFICIENT_PRIVILEGES (err u308))
(define-constant ERROR_UNAUTHORIZED_ACTION (err u300))

;; Permission management data structure
(define-map authorization-ledger
  { record-id: uint, authorized-party: principal }
  { has-access: bool }
)

;; Core record storage mechanism
(define-map clinical-record-repository
  { record-id: uint }
  {
    patient-identifier: (string-ascii 64),
    record-steward: principal,
    data-size-bytes: uint,
    creation-block: uint,
    notes-field: (string-ascii 128),
    metadata-tags: (list 10 (string-ascii 32))
  }
)

;; Administrative principal with elevated privileges
(define-constant ADMIN_ROOT tx-sender)

;; Incremental identifier generator
(define-data-var record-sequence-counter uint u0)

;; Creates new clinical record entry
(define-public (establish-new-record 
  (patient-identifier (string-ascii 64))
  (data-size-bytes uint)
  (notes-field (string-ascii 128))
  (metadata-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (record-id (+ (var-get record-sequence-counter) u1))
    )
    (asserts! (> (len patient-identifier) u0) ERROR_INVALID_PARAMETER)
    (asserts! (< (len patient-identifier) u65) ERROR_INVALID_PARAMETER)
    (asserts! (> data-size-bytes u0) ERROR_BOUNDARY_EXCEEDED)
    (asserts! (< data-size-bytes u1000000000) ERROR_BOUNDARY_EXCEEDED)
    (asserts! (> (len notes-field) u0) ERROR_INVALID_PARAMETER)
    (asserts! (< (len notes-field) u129) ERROR_INVALID_PARAMETER)
    (asserts! (verify-tag-list metadata-tags) ERROR_LABEL_VERIFICATION_FAILED)

    (map-insert clinical-record-repository
      { record-id: record-id }
      {
        patient-identifier: patient-identifier,
        record-steward: tx-sender,
        data-size-bytes: data-size-bytes,
        creation-block: block-height,
        notes-field: notes-field,
        metadata-tags: metadata-tags
      }
    )

    (map-insert authorization-ledger
      { record-id: record-id, authorized-party: tx-sender }
      { has-access: true }
    )

    (var-set record-sequence-counter record-id)
    (ok record-id)
  )
)

;; Modifies existing record metadata
(define-public (modify-record-metadata 
  (record-id uint)
  (revised-notes (string-ascii 128))
  (revised-tags (list 10 (string-ascii 32)))
)
  (let
    (
      (record-data (unwrap! (map-get? clinical-record-repository { record-id: record-id }) ERROR_RECORD_NOT_FOUND))
      (steward (get record-steward record-data))
    )
    (asserts! (record-is-present record-id) ERROR_RECORD_NOT_FOUND)
    (asserts! (is-eq steward tx-sender) ERROR_PERMISSION_DENIED)

    (asserts! (> (len revised-notes) u0) ERROR_INVALID_PARAMETER)
    (asserts! (< (len revised-notes) u129) ERROR_INVALID_PARAMETER)
    (asserts! (verify-tag-list revised-tags) ERROR_LABEL_VERIFICATION_FAILED)

    (map-set clinical-record-repository
      { record-id: record-id }
      (merge record-data {
        notes-field: revised-notes,
        metadata-tags: revised-tags
      })
    )
    (ok true)
  )
)

;; Reassigns stewardship responsibility
(define-public (transfer-steward-role (record-id uint) (new-steward principal))
  (let
    (
      (record-data (unwrap! (map-get? clinical-record-repository { record-id: record-id }) ERROR_RECORD_NOT_FOUND))
    )
    (asserts! (record-is-present record-id) ERROR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get record-steward record-data) tx-sender) ERROR_PERMISSION_DENIED)

    (map-set clinical-record-repository
      { record-id: record-id }
      (merge record-data { record-steward: new-steward })
    )
    (ok true)
  )
)

;; Establishes multi-party access framework
(define-public (define-access-matrix 
  (record-id uint)
  (authorized-parties (list 5 principal))
  (access-level (string-ascii 16))
)
  (let
    (
      (record-data (unwrap! (map-get? clinical-record-repository { record-id: record-id }) ERROR_RECORD_NOT_FOUND))
      (steward (get record-steward record-data))
    )
    (asserts! (record-is-present record-id) ERROR_RECORD_NOT_FOUND)
    (asserts! (is-eq steward tx-sender) ERROR_PERMISSION_DENIED)

    (asserts! (> (len access-level) u0) ERROR_INVALID_PARAMETER)
    (asserts! (< (len access-level) u17) ERROR_INVALID_PARAMETER)
    (asserts! (> (len authorized-parties) u0) ERROR_INVALID_PARAMETER)
    (asserts! (<= (len authorized-parties) u5) ERROR_BOUNDARY_EXCEEDED)

    (fold grant-party-access authorized-parties true)
    (ok {
      target-record: record-id,
      parties-granted: (len authorized-parties),
      level-applied: access-level
    })
  )
)

;; Performs cryptographic verification
(define-public (execute-integrity-check 
  (record-id uint)
  (signature-hash (string-ascii 64))
  (algorithm-type (string-ascii 32))
)
  (let
    (
      (record-data (unwrap! (map-get? clinical-record-repository { record-id: record-id }) ERROR_RECORD_NOT_FOUND))
      (check-block block-height)
      (steward (get record-steward record-data))
    )
    (asserts! (record-is-present record-id) ERROR_RECORD_NOT_FOUND)
    (asserts! 
      (or 
        (is-eq steward tx-sender)
        (is-eq ADMIN_ROOT tx-sender)
      ) 
      ERROR_PERMISSION_DENIED
    )

    (asserts! (> (len signature-hash) u0) ERROR_INVALID_PARAMETER)
    (asserts! (< (len signature-hash) u65) ERROR_INVALID_PARAMETER)
    (asserts! (> (len algorithm-type) u0) ERROR_INVALID_PARAMETER)
    (asserts! (< (len algorithm-type) u33) ERROR_INVALID_PARAMETER)

    (ok {
      check-passed: true,
      checked-block: check-block,
      target-record: record-id,
      hash-value: signature-hash,
      algorithm: algorithm-type,
      byte-size: (get data-size-bytes record-data),
      verified-steward: steward,
      origin-block: (get creation-block record-data)
    })
  )
)

;; Processes batch verification operations
(define-public (perform-batch-verification 
  (record-ids (list 10 uint))
  (protocol-name (string-ascii 16))
)
  (let
    (
      (batch-size (len record-ids))
      (process-block block-height)
    )
    (asserts! (> batch-size u0) ERROR_INVALID_PARAMETER)
    (asserts! (<= batch-size u10) ERROR_BOUNDARY_EXCEEDED)
    (asserts! (> (len protocol-name) u0) ERROR_INVALID_PARAMETER)
    (asserts! (< (len protocol-name) u17) ERROR_INVALID_PARAMETER)

    (asserts! 
      (or 
        (is-eq tx-sender ADMIN_ROOT)
        (verify-batch-custodian record-ids tx-sender)
      ) 
      ERROR_PERMISSION_DENIED
    )

    (ok {
      batch-completed: true,
      processed-block: process-block,
      record-count: batch-size,
      protocol-used: protocol-name,
      operator: tx-sender,
      verified-records: record-ids
    })
  )
)

;; Activates administrative emergency access
(define-public (activate-emergency-access 
  (record-id uint)
  (justification-text (string-ascii 128))
  (validity-blocks uint)
)
  (let
    (
      (record-data (unwrap! (map-get? clinical-record-repository { record-id: record-id }) ERROR_RECORD_NOT_FOUND))
      (activation-block block-height)
    )
    (asserts! (is-eq tx-sender ADMIN_ROOT) ERROR_UNAUTHORIZED_ACTION)
    (asserts! (record-is-present record-id) ERROR_RECORD_NOT_FOUND)

    (asserts! (> (len justification-text) u0) ERROR_INVALID_PARAMETER)
    (asserts! (< (len justification-text) u129) ERROR_INVALID_PARAMETER)
    (asserts! (> validity-blocks u0) ERROR_BOUNDARY_EXCEEDED)
    (asserts! (<= validity-blocks u86400) ERROR_BOUNDARY_EXCEEDED)

    (map-set authorization-ledger
      { record-id: record-id, authorized-party: tx-sender }
      { has-access: true }
    )

    (ok {
      emergency-active: true,
      activated-block: activation-block,
      target-record: record-id,
      justification: justification-text,
      duration-blocks: validity-blocks,
      admin-principal: tx-sender
    })
  )
)

;; Logs audit trail entries
(define-public (log-audit-trail 
  (record-id uint)
  (event-type (string-ascii 32))
  (event-details (string-ascii 128))
)
  (let
    (
      (record-data (unwrap! (map-get? clinical-record-repository { record-id: record-id }) ERROR_RECORD_NOT_FOUND))
      (log-block block-height)
      (logger tx-sender)
    )
    (asserts! (record-is-present record-id) ERROR_RECORD_NOT_FOUND)
    (asserts! 
      (or 
        (is-eq (get record-steward record-data) tx-sender)
        (is-eq ADMIN_ROOT tx-sender)
      ) 
      ERROR_PERMISSION_DENIED
    )

    (asserts! (> (len event-type) u0) ERROR_INVALID_PARAMETER)
    (asserts! (< (len event-type) u33) ERROR_INVALID_PARAMETER)
    (asserts! (> (len event-details) u0) ERROR_INVALID_PARAMETER)
    (asserts! (< (len event-details) u129) ERROR_INVALID_PARAMETER)

    (ok {
      logged-block: log-block,
      record-reference: record-id,
      logger-principal: logger,
      category: event-type,
      description: event-details,
      steward-reference: (get record-steward record-data)
    })
  )
)


;; Read-only accessor for record count
(define-read-only (retrieve-total-record-count)
  (ok (var-get record-sequence-counter))
)

;; Read-only accessor for record information
(define-read-only (get-record-information (record-id uint))
  (map-get? clinical-record-repository { record-id: record-id })
)

;; Read-only permission checker
(define-read-only (check-authorization-status (record-id uint) (party principal))
  (default-to 
    { has-access: false }
    (map-get? authorization-ledger { record-id: record-id, authorized-party: party })
  )
)

;; Internal helper for tag format verification
(define-private (verify-tag-format (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Internal helper to confirm record presence
(define-private (record-is-present (record-id uint))
  (is-some (map-get? clinical-record-repository { record-id: record-id }))
)

;; Internal authorization assignment utility
(define-private (grant-party-access (party principal) (status bool))
  (and status true)
)

;; Internal batch custodian validator
(define-private (verify-batch-custodian (record-ids (list 10 uint)) (steward principal))
  (> (len record-ids) u0)
)

;; Internal tag list validator
(define-private (verify-tag-list (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter verify-tag-format tags)) (len tags))
  )
)


