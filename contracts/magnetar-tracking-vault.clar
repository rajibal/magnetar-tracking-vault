;; magnetar-tracking-vault
;; Manages cataloging and authority protocols for space remnants

;; ========================================
;; RESPONSE CODES
;; ========================================

(define-constant ERR_RECORD_NOT_FOUND (err u401))
(define-constant ERR_RECORD_EXISTS (err u402))
(define-constant ERR_INVALID_FORMAT (err u403))
(define-constant ERR_MASS_OUT_OF_RANGE (err u404))
(define-constant ERR_NO_AUTHORITY (err u405))
(define-constant ERR_ORIGIN_INVALID (err u406))
(define-constant ERR_ACTION_DENIED (err u407))
(define-constant ERR_ACCESS_DENIED (err u408))
(define-constant ERR_CREDENTIAL_INVALID (err u409))
(define-constant ERR_PRINCIPAL_INVALID (err u410))
(define-constant ERR_ALREADY_WATCHING (err u411))
(define-constant ERR_NOT_WATCHING (err u412))

;; Contract authority principal
(define-constant AUTHORITY_PRINCIPAL tx-sender)

;; ========================================
;; STATE VARIABLES
;; ========================================

(define-data-var registry-count uint u0)

;; ========================================
;; DATA STRUCTURES
;; ========================================

(define-map debris-catalog
  { debris-index: uint }
  {
    designation: (string-ascii 64),
    guardian: principal,
    mass-value: uint,
    registration-height: uint,
    origin-designation: (string-ascii 32),
    detail-text: (string-ascii 128),
    category-tags: (list 10 (string-ascii 32))
  }
)

(define-map observer-registry
  { observer: principal, observed-debris: uint }
  {
    watch-start-height: uint,
    watch-update-height: uint
  }
)

(define-map authorization-registry
  { debris-index: uint, accessor: principal }
  {
    access-allowed: bool,
    authorized-by: principal,
    authorization-height: uint
  }
)

;; ========================================
;; READ-ONLY QUERY FUNCTIONS
;; ========================================

(define-read-only (query-observation-state (debris-index uint))
  (ok (is-debris-observed debris-index tx-sender))
)

(define-read-only (query-access-status (debris-index uint) (accessor principal))
  (ok (verify-access-grant debris-index accessor))
)

;; ========================================
;; VALIDATION HELPERS
;; ========================================

(define-private (validate-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

(define-private (validate-tag-collection (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter validate-tag tags)) (len tags))
  )
)

(define-private (record-exists (debris-index uint))
  (is-some (map-get? debris-catalog { debris-index: debris-index }))
)

(define-private (verify-guardian-role (debris-index uint) (accessor principal))
  (match (map-get? debris-catalog { debris-index: debris-index })
    debris-entry (is-eq (get guardian debris-entry) accessor)
    false
  )
)

(define-private (validate-principal-address (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

(define-private (verify-access-grant (debris-index uint) (accessor principal))
  (match (map-get? authorization-registry { debris-index: debris-index, accessor: accessor })
    auth-entry (get access-allowed auth-entry)
    false
  )
)

(define-private (is-debris-observed (debris-index uint) (accessor principal))
  (is-some (map-get? observer-registry { observer: accessor, observed-debris: debris-index }))
)

(define-private (retrieve-mass-value (debris-index uint))
  (default-to u0 
    (get mass-value 
      (map-get? debris-catalog { debris-index: debris-index })
    )
  )
)

;; ========================================
;; OBSERVATION TRACKING
;; ========================================

(define-public (initiate-observation (debris-index uint))
  (let
    (
      (debris-entry (unwrap! (map-get? debris-catalog { debris-index: debris-index }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists debris-index) ERR_RECORD_NOT_FOUND)
    (asserts! (verify-access-grant debris-index tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (is-debris-observed debris-index tx-sender)) ERR_ALREADY_WATCHING)

    (map-insert observer-registry
      { observer: tx-sender, observed-debris: debris-index }
      {
        watch-start-height: block-height,
        watch-update-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (terminate-observation (debris-index uint))
  (let
    (
      (debris-entry (unwrap! (map-get? debris-catalog { debris-index: debris-index }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists debris-index) ERR_RECORD_NOT_FOUND)
    (asserts! (is-debris-observed debris-index tx-sender) ERR_NOT_WATCHING)

    (map-delete observer-registry { observer: tx-sender, observed-debris: debris-index })
    (ok true)
  )
)

;; ========================================
;; AUTHORIZATION MANAGEMENT
;; ========================================

(define-public (provision-access (debris-index uint) (target-principal principal))
  (let
    (
      (debris-entry (unwrap! (map-get? debris-catalog { debris-index: debris-index }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists debris-index) ERR_RECORD_NOT_FOUND)
    (asserts! (verify-guardian-role debris-index tx-sender) ERR_NO_AUTHORITY)
    (asserts! (not (is-eq target-principal tx-sender)) ERR_CREDENTIAL_INVALID)

    (map-set authorization-registry
      { debris-index: debris-index, accessor: target-principal }
      { 
        access-allowed: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (withdraw-access (debris-index uint) (target-principal principal))
  (let
    (
      (debris-entry (unwrap! (map-get? debris-catalog { debris-index: debris-index }) ERR_RECORD_NOT_FOUND))
      (auth-entry (unwrap! (map-get? authorization-registry { debris-index: debris-index, accessor: target-principal }) ERR_NO_AUTHORITY))
    )
    (asserts! (record-exists debris-index) ERR_RECORD_NOT_FOUND)
    (asserts! (verify-guardian-role debris-index tx-sender) ERR_NO_AUTHORITY)
    (asserts! (not (is-eq target-principal tx-sender)) ERR_CREDENTIAL_INVALID)

    (map-delete authorization-registry { debris-index: debris-index, accessor: target-principal })

    (if (is-debris-observed debris-index target-principal)
      (map-delete observer-registry { observer: target-principal, observed-debris: debris-index })
      true
    )
    (ok true)
  )
)

;; ========================================
;; GUARDIANSHIP OPERATIONS
;; ========================================

(define-public (reassign-guardian (debris-index uint) (successor-principal principal))
  (let
    (
      (debris-entry (unwrap! (map-get? debris-catalog { debris-index: debris-index }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists debris-index) ERR_RECORD_NOT_FOUND)
    (asserts! (verify-guardian-role debris-index tx-sender) ERR_NO_AUTHORITY)
    (asserts! (not (is-eq successor-principal tx-sender)) ERR_CREDENTIAL_INVALID)
    (asserts! (validate-principal-address successor-principal) ERR_PRINCIPAL_INVALID)

    (map-set debris-catalog
      { debris-index: debris-index }
      (merge debris-entry { guardian: successor-principal })
    )

    (map-set authorization-registry
      { debris-index: debris-index, accessor: successor-principal }
      {
        access-allowed: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; CATALOG ENTRY MANAGEMENT
;; ========================================

(define-public (catalog-new-debris (name (string-ascii 64)) (mass uint) (source (string-ascii 32)) 
                                   (details (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (next-index (+ (var-get registry-count) u1))
    )
    (asserts! (> (len name) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len name) u65) ERR_INVALID_FORMAT)
    (asserts! (> mass u0) ERR_MASS_OUT_OF_RANGE)
    (asserts! (< mass u1000000000) ERR_MASS_OUT_OF_RANGE)
    (asserts! (> (len source) u0) ERR_ORIGIN_INVALID)
    (asserts! (< (len source) u33) ERR_ORIGIN_INVALID)
    (asserts! (> (len details) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len details) u129) ERR_INVALID_FORMAT)
    (asserts! (validate-tag-collection tags) ERR_INVALID_FORMAT)

    (map-insert debris-catalog
      { debris-index: next-index }
      {
        designation: name,
        guardian: tx-sender,
        mass-value: mass,
        registration-height: block-height,
        origin-designation: source,
        detail-text: details,
        category-tags: tags
      }
    )

    (map-insert authorization-registry
      { debris-index: next-index, accessor: tx-sender }
      { 
        access-allowed: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )

    (var-set registry-count next-index)
    (ok next-index)
  )
)

(define-public (modify-catalog-entry (debris-index uint) (name (string-ascii 64)) (mass uint) 
                                      (source (string-ascii 32)) (details (string-ascii 128)) 
                                      (tags (list 10 (string-ascii 32))))
  (let
    (
      (debris-entry (unwrap! (map-get? debris-catalog { debris-index: debris-index }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists debris-index) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get guardian debris-entry) tx-sender) ERR_NO_AUTHORITY)
    (asserts! (> (len name) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len name) u65) ERR_INVALID_FORMAT)
    (asserts! (> mass u0) ERR_MASS_OUT_OF_RANGE)
    (asserts! (< mass u1000000000) ERR_MASS_OUT_OF_RANGE)
    (asserts! (> (len source) u0) ERR_ORIGIN_INVALID)
    (asserts! (< (len source) u33) ERR_ORIGIN_INVALID)
    (asserts! (> (len details) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len details) u129) ERR_INVALID_FORMAT)
    (asserts! (validate-tag-collection tags) ERR_INVALID_FORMAT)

    (map-set debris-catalog
      { debris-index: debris-index }
      (merge debris-entry { 
        designation: name, 
        mass-value: mass, 
        origin-designation: source, 
        detail-text: details, 
        category-tags: tags 
      })
    )
    (ok true)
  )
)

(define-public (remove-catalog-entry (debris-index uint))
  (let
    (
      (debris-entry (unwrap! (map-get? debris-catalog { debris-index: debris-index }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists debris-index) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get guardian debris-entry) tx-sender) ERR_NO_AUTHORITY)

    (map-delete debris-catalog { debris-index: debris-index })
    (ok true)
  )
)

;; ========================================
;; SECURITY VERIFICATION
;; ========================================

(define-public (authenticate-credential (debris-index uint) (credential-value uint) (action-label (string-ascii 32)))
  (let
    (
      (debris-entry (unwrap! (map-get? debris-catalog { debris-index: debris-index }) ERR_RECORD_NOT_FOUND))
      (auth-entry (unwrap! (map-get? authorization-registry { debris-index: debris-index, accessor: tx-sender }) ERR_ACCESS_DENIED))
      (hash-result (+ debris-index block-height (get mass-value debris-entry)))
    )
    (asserts! (record-exists debris-index) ERR_RECORD_NOT_FOUND)
    (asserts! (verify-access-grant debris-index tx-sender) ERR_ACCESS_DENIED)
    (asserts! (> (len action-label) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len action-label) u33) ERR_INVALID_FORMAT)
    (asserts! (> credential-value u0) ERR_CREDENTIAL_INVALID)

    (asserts! (is-eq (mod hash-result u1000) (mod credential-value u1000)) ERR_CREDENTIAL_INVALID)

    (map-set authorization-registry
      { debris-index: debris-index, accessor: tx-sender }
      (merge auth-entry { authorization-height: block-height })
    )

    (ok hash-result)
  )
)

(define-public (record-activity-log (debris-index uint) (activity-label (string-ascii 32)) (activity-memo (string-ascii 96)))
  (let
    (
      (debris-entry (unwrap! (map-get? debris-catalog { debris-index: debris-index }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists debris-index) ERR_RECORD_NOT_FOUND)
    (asserts! (verify-access-grant debris-index tx-sender) ERR_ACCESS_DENIED)
    (asserts! (> (len activity-label) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len activity-label) u33) ERR_INVALID_FORMAT)
    (asserts! (> (len activity-memo) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len activity-memo) u97) ERR_INVALID_FORMAT)

    (map-set authorization-registry
      { debris-index: debris-index, accessor: tx-sender }
      { 
        access-allowed: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )

    (ok block-height)
  )
)

(define-public (validate-entry-integrity (debris-index uint))
  (let
    (
      (debris-entry (unwrap! (map-get? debris-catalog { debris-index: debris-index }) ERR_RECORD_NOT_FOUND))
      (guardian-auth (map-get? authorization-registry { debris-index: debris-index, accessor: (get guardian debris-entry) }))
    )
    (asserts! (record-exists debris-index) ERR_RECORD_NOT_FOUND)
    (asserts! (verify-guardian-role debris-index tx-sender) ERR_NO_AUTHORITY)

    (asserts! (is-some guardian-auth) ERR_ACCESS_DENIED)
    (asserts! (and (> (len (get designation debris-entry)) u0) (< (len (get designation debris-entry)) u65)) ERR_INVALID_FORMAT)
    (asserts! (and (> (get mass-value debris-entry) u0) (< (get mass-value debris-entry) u1000000000)) ERR_MASS_OUT_OF_RANGE)
    (asserts! (and (> (len (get origin-designation debris-entry)) u0) (< (len (get origin-designation debris-entry)) u33)) ERR_ORIGIN_INVALID)
    (asserts! (and (> (len (get detail-text debris-entry)) u0) (< (len (get detail-text debris-entry)) u129)) ERR_INVALID_FORMAT)
    (asserts! (validate-tag-collection (get category-tags debris-entry)) ERR_INVALID_FORMAT)

    (ok true)
  )
)

;; ========================================
;; ADMINISTRATIVE FUNCTIONS
;; ========================================

(define-public (force-guardian-override (debris-index uint) (override-principal principal) (justification (string-ascii 64)))
  (let
    (
      (debris-entry (unwrap! (map-get? debris-catalog { debris-index: debris-index }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender AUTHORITY_PRINCIPAL) ERR_NO_AUTHORITY)
    (asserts! (record-exists debris-index) ERR_RECORD_NOT_FOUND)
    (asserts! (validate-principal-address override-principal) ERR_PRINCIPAL_INVALID)
    (asserts! (> (len justification) u0) ERR_INVALID_FORMAT)
    (asserts! (< (len justification) u65) ERR_INVALID_FORMAT)
    (asserts! (not (is-eq override-principal (get guardian debris-entry))) ERR_CREDENTIAL_INVALID)

    (map-set debris-catalog
      { debris-index: debris-index }
      (merge debris-entry { guardian: override-principal })
    )

    (map-set authorization-registry
      { debris-index: debris-index, accessor: override-principal }
      {
        access-allowed: true,
        authorized-by: AUTHORITY_PRINCIPAL,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (revoke-all-access-grants (debris-index uint))
  (let
    (
      (debris-entry (unwrap! (map-get? debris-catalog { debris-index: debris-index }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists debris-index) ERR_RECORD_NOT_FOUND)
    (asserts! (verify-guardian-role debris-index tx-sender) ERR_NO_AUTHORITY)

    (map-set authorization-registry
      { debris-index: debris-index, accessor: tx-sender }
      { 
        access-allowed: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

