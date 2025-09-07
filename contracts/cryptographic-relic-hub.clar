;; Cryptographic Relic Management Hub
;; Enables secure registration, modification, and access control for virtual assets

;; -----------------------------
;; CORE SYSTEM CONSTANTS
;; -----------------------------
(define-constant CONTRACT_OWNER tx-sender)

;; Error response definitions for system operations
(define-constant ERR_ASSET_NOT_FOUND (err u301))
(define-constant ERR_UNAUTHORIZED_ACCESS (err u305))
(define-constant ERR_ASSET_EXISTS (err u302))
(define-constant ERR_INVALID_IDENTIFIER (err u303))
(define-constant ERR_DIMENSION_OUT_OF_RANGE (err u304))
(define-constant ERR_ADMIN_ONLY (err u307))
(define-constant ERR_INVALID_RECIPIENT (err u306))
(define-constant ERR_ACCESS_DENIED (err u308))

;; Global registry metrics tracking
(define-data-var total-registered-assets uint u0)

;; -----------------------------
;; PRIMARY DATA STORAGE MAPS
;; -----------------------------
;; Core asset information storage
(define-map digital-asset-vault
  { asset-identifier: uint }
  {
    asset-title: (string-ascii 64),
    creator-principal: principal,
    size-measurement: uint,
    creation-block-height: uint,
    descriptive-metadata: (string-ascii 128),
    classification-tags: (list 10 (string-ascii 32))
  }
)

;; Access control matrix for assets
(define-map authorization-ledger
  { asset-identifier: uint, requesting-principal: principal }
  { viewing-permitted: bool }
)

;; -----------------------------
;; INTERNAL VALIDATION HELPERS
;; -----------------------------
;; Check if asset exists in the registry
(define-private (does-asset-exist (asset-id uint))
  (is-some (map-get? digital-asset-vault { asset-identifier: asset-id }))
)

;; Verify creator ownership of specific asset
(define-private (verify-creator-ownership (asset-id uint) (creator principal))
  (match (map-get? digital-asset-vault { asset-identifier: asset-id })
    asset-data (is-eq (get creator-principal asset-data) creator)
    false
  )
)

;; Extract size measurement from asset record
(define-private (extract-asset-size (asset-id uint))
  (default-to u0 
    (get size-measurement 
      (map-get? digital-asset-vault { asset-identifier: asset-id })
    )
  )
)

;; Validate individual classification tag format
(define-private (validate-single-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Comprehensive tag collection validation
(define-private (validate-tag-collection (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter validate-single-tag tags)) (len tags))
  )
)

;; String boundary validation utility
(define-private (check-string-boundaries (text (string-ascii 64)) (min-length uint) (max-length uint))
  (and 
    (>= (len text) min-length)
    (<= (len text) max-length)
  )
)

;; Atomic counter increment with previous value return
(define-private (advance-asset-counter)
  (let ((previous-count (var-get total-registered-assets)))
    (var-set total-registered-assets (+ previous-count u1))
    (ok previous-count)
  )
)

;; -----------------------------
;; PUBLIC INTERFACE METHODS
;; -----------------------------
;; Asset registration with comprehensive validation
(define-public (create-digital-asset (title (string-ascii 64)) (size uint) (metadata (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (next-asset-id (+ (var-get total-registered-assets) u1))
    )
    ;; Sequential input validation process
    (asserts! (and (> (len title) u0) (< (len title) u65)) ERR_INVALID_IDENTIFIER)
    (asserts! (and (> size u0) (< size u1000000000)) ERR_DIMENSION_OUT_OF_RANGE)
    (asserts! (and (> (len metadata) u0) (< (len metadata) u129)) ERR_INVALID_IDENTIFIER)
    (asserts! (validate-tag-collection tags) ERR_INVALID_IDENTIFIER)

    ;; Store asset record in primary vault
    (map-insert digital-asset-vault
      { asset-identifier: next-asset-id }
      {
        asset-title: title,
        creator-principal: tx-sender,
        size-measurement: size,
        creation-block-height: block-height,
        descriptive-metadata: metadata,
        classification-tags: tags
      }
    )

    ;; Grant creator initial access permissions
    (map-insert authorization-ledger
      { asset-identifier: next-asset-id, requesting-principal: tx-sender }
      { viewing-permitted: true }
    )

    ;; Update global registry counter
    (var-set total-registered-assets next-asset-id)
    (ok next-asset-id)
  )
)

;; Metadata retrieval for authorized users
(define-public (retrieve-asset-metadata (asset-id uint))
  (let
    (
      (asset-data (unwrap! (map-get? digital-asset-vault { asset-identifier: asset-id }) ERR_ASSET_NOT_FOUND))
    )
    (ok (get descriptive-metadata asset-data))
  )
)

;; Permission verification for specific user and asset
(define-public (check-user-authorization (asset-id uint) (user principal))
  (let
    (
      (auth-record (map-get? authorization-ledger { asset-identifier: asset-id, requesting-principal: user }))
    )
    (ok (is-some auth-record))
  )
)

;; Classification tag enumeration
(define-public (enumerate-asset-tags (asset-id uint))
  (let
    (
      (asset-data (unwrap! (map-get? digital-asset-vault { asset-identifier: asset-id }) ERR_ASSET_NOT_FOUND))
    )
    (ok (len (get classification-tags asset-data)))
  )
)

;; Title format validation service
(define-public (verify-title-format (title (string-ascii 64)))
  (ok (and (> (len title) u0) (<= (len title) u64)))
)

;; Ownership transfer mechanism with validation
(define-public (reassign-asset-ownership (asset-id uint) (new-owner principal))
  (let
    (
      (current-asset-data (unwrap! (map-get? digital-asset-vault { asset-identifier: asset-id }) ERR_ASSET_NOT_FOUND))
    )
    (asserts! (does-asset-exist asset-id) ERR_ASSET_NOT_FOUND)
    (asserts! (is-eq (get creator-principal current-asset-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)

    ;; Execute ownership transfer
    (map-set digital-asset-vault
      { asset-identifier: asset-id }
      (merge current-asset-data { creator-principal: new-owner })
    )
    (ok true)
  )
)

;; Comprehensive asset modification with validation
(define-public (update-asset-properties (asset-id uint) (updated-title (string-ascii 64)) (updated-size uint) (updated-metadata (string-ascii 128)) (updated-tags (list 10 (string-ascii 32))))
  (let
    (
      (existing-asset-data (unwrap! (map-get? digital-asset-vault { asset-identifier: asset-id }) ERR_ASSET_NOT_FOUND))
    )
    ;; Multi-stage validation sequence
    (asserts! (does-asset-exist asset-id) ERR_ASSET_NOT_FOUND)
    (asserts! (is-eq (get creator-principal existing-asset-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)
    (asserts! (and (> (len updated-title) u0) (< (len updated-title) u65)) ERR_INVALID_IDENTIFIER)
    (asserts! (and (> updated-size u0) (< updated-size u1000000000)) ERR_DIMENSION_OUT_OF_RANGE)
    (asserts! (and (> (len updated-metadata) u0) (< (len updated-metadata) u129)) ERR_INVALID_IDENTIFIER)
    (asserts! (validate-tag-collection updated-tags) ERR_INVALID_IDENTIFIER)

    ;; Apply comprehensive property updates
    (map-set digital-asset-vault
      { asset-identifier: asset-id }
      (merge existing-asset-data { 
        asset-title: updated-title, 
        size-measurement: updated-size, 
        descriptive-metadata: updated-metadata, 
        classification-tags: updated-tags 
      })
    )
    (ok true)
  )
)

;; Asset removal with authorization checks
(define-public (delete-digital-asset (asset-id uint))
  (let
    (
      (target-asset-data (unwrap! (map-get? digital-asset-vault { asset-identifier: asset-id }) ERR_ASSET_NOT_FOUND))
    )
    (asserts! (does-asset-exist asset-id) ERR_ASSET_NOT_FOUND)
    (asserts! (is-eq (get creator-principal target-asset-data) tx-sender) ERR_UNAUTHORIZED_ACCESS)

    ;; Execute permanent asset removal
    (map-delete digital-asset-vault { asset-identifier: asset-id })
    (ok true)
  )
)


